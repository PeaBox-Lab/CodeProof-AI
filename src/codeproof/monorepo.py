"""Discover projects and aggregate independent scan evidence for monorepos.

Discovery reads marker files only. Aggregation runs the normal per-project scan
engine with each project's effective policy, then computes a weighted average
score. Policy still requires *every* selected project to pass, so a strong
project cannot average away a weak one.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from html import escape
from itertools import islice
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import __version__
from .config import Config, load, semgrep_uses_network
from .core import grade, scan
from .extensions import registry
from .files import EXCLUDED
from .models import WorkspaceProjectReport, WorkspaceReport

MANIFEST = ".codeproof-workspace.yml"
MAX_PROJECTS = 50
MAX_MANIFEST_BYTES = 200_000
MARKERS = (
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    ".codeproof-project.yml",
)
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


class ProjectSpec(BaseModel):
    """One project entry from a workspace manifest."""

    model_config = ConfigDict(extra="forbid")

    name: str
    path: str
    policy: str | None = None
    weight: float = Field(default=1, ge=0, le=1_000_000, allow_inf_nan=False)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        if not _NAME.fullmatch(value):
            raise ValueError("must be 1-64 lowercase letters, digits or '-'")
        return value

    @field_validator("path")
    @classmethod
    def valid_path(cls, value: str) -> str:
        text = value.replace("\\", "/").strip()
        parts = [part for part in text.split("/") if part]
        if not text or text.startswith("/") or ":" in parts[0]:
            raise ValueError("must be a relative repository path")
        if any(part in {"..", "~"} for part in parts):
            raise ValueError("must stay inside the repository")
        if len(text) > 500:
            raise ValueError("must be at most 500 characters")
        return "/".join(parts) or "."

    @field_validator("policy")
    @classmethod
    def valid_policy(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.replace("\\", "/").strip()
        parts = [part for part in text.split("/") if part]
        if not text or text.startswith("/") or ":" in parts[0]:
            raise ValueError("policy must be a relative repository path")
        if any(part in {"..", "~"} for part in parts):
            raise ValueError("policy must stay inside the repository")
        if len(text) > 500:
            raise ValueError("policy must be at most 500 characters")
        return "/".join(parts)


class WorkspaceSpec(BaseModel):
    """Validated contents of ``.codeproof-workspace.yml``."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    fail_under: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    projects: list[ProjectSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def check_projects(self) -> WorkspaceSpec:
        if not self.projects:
            raise ValueError("workspace manifest must list at least one project")
        if len(self.projects) > MAX_PROJECTS:
            raise ValueError(
                f"workspace manifest is limited to {MAX_PROJECTS} projects"
            )
        names = [project.name for project in self.projects]
        if len(names) != len(set(names)):
            raise ValueError("project names must be unique")
        paths = [project.path for project in self.projects]
        if len(paths) != len(set(paths)):
            raise ValueError("project paths must be unique")
        return self


def _safe_path(root: Path, relative: str, *, directory: bool) -> Path:
    candidate = root / Path(relative)
    if candidate.is_symlink():
        raise ValueError(f"symlinked paths are not supported: {relative}")
    target = candidate.resolve()
    base = root.resolve()
    if target != base and base not in target.parents:
        raise ValueError(f"path escapes the repository: {relative}")
    if directory and not target.is_dir():
        raise ValueError(f"project directory does not exist: {relative}")
    if not directory and not target.is_file():
        raise ValueError(f"policy file does not exist: {relative}")
    return target


def read_spec(root: Path, explicit: Path | None = None) -> WorkspaceSpec | None:
    """Read a workspace manifest, or return None when none is present."""
    path = explicit or root / MANIFEST
    if not path.exists():
        if explicit is not None:
            raise ValueError(f"Workspace manifest not found: {path}")
        return None
    if path.is_symlink():
        raise ValueError(f"Symlinked workspace manifests are not supported: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Cannot read workspace manifest: {exc}") from exc
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"Workspace manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Invalid workspace manifest: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise TypeError("Workspace manifest must be a YAML mapping")
    return WorkspaceSpec.model_validate(data)


def _slug(relative: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "-", relative.lower()).strip("-")
    return name[:64].strip("-") or "project"


def discover(root: Path, max_depth: int = 6) -> list[dict[str, Any]]:
    """Find project markers without executing code or following symlinks."""
    found: list[dict[str, Any]] = []
    used: set[str] = set()
    base = root.resolve()
    for directory, folders, names in os.walk(base, followlinks=False):
        folders[:] = sorted(
            name
            for name in folders
            if name not in EXCLUDED and not (Path(directory) / name).is_symlink()
        )
        relative = Path(directory).relative_to(base)
        depth = 0 if relative == Path(".") else len(relative.parts)
        if depth > max_depth:
            folders[:] = []
            continue
        if not any(marker in names for marker in MARKERS):
            continue
        path = "." if relative == Path(".") else relative.as_posix()
        name = _slug(path if path != "." else base.name)
        if name in used:
            suffix = 2
            while f"{name}-{suffix}" in used:
                suffix += 1
            name = f"{name}-{suffix}"
        used.add(name)
        found.append({"name": name, "path": path, "policy": None, "weight": 1.0})
    return found[:MAX_PROJECTS]


def projects_for(
    root: Path, explicit: Path | None = None
) -> tuple[WorkspaceSpec | None, list[dict[str, Any]]]:
    """Return a validated manifest and its project entries, or discovered entries."""
    spec = read_spec(root, explicit)
    if spec is None:
        entries = discover(root)
    else:
        entries = [
            project.model_dump(mode="json")
            for project in spec.projects
            if project.enabled
        ]
        if not entries:
            raise ValueError("workspace manifest has no enabled projects")
    if not entries:
        raise ValueError("No projects found; add .codeproof-workspace.yml")
    for entry in entries:
        _safe_path(root, entry["path"], directory=True)
        if entry.get("policy"):
            _safe_path(root, entry["policy"], directory=False)
    return spec, entries


def _policy_source(root: Path, project: Path, declared: str | None) -> Path | None:
    if declared:
        return _safe_path(root, declared, directory=False)
    local = project / ".codeproof.yml"
    if local.is_file() and not local.is_symlink():
        return local
    inherited = root.resolve() / ".codeproof.yml"
    if inherited.is_file() and not inherited.is_symlink():
        return inherited
    return None


def _label(root: Path, source: Path | None) -> str:
    if source is None:
        return "built-in defaults"
    try:
        return source.relative_to(root.resolve()).as_posix()
    except ValueError:
        return source.name


def capabilities(cfg: Config, root: Path) -> tuple[list[str], bool, bool]:
    """Report enabled checks and the consent a project scan would require.

    Consent flags come from the adapter registry (the single source of
    truth); Semgrep is the one config-dependent exception, classified by
    its configured rule source instead of the generic adapter flag.
    """
    enabled = [name for name, check in cfg.checks.items() if check.enabled]
    execution = False
    network = False
    for name in enabled:
        adapter = registry.get(name)
        if adapter is None:
            continue
        execution = execution or adapter.executes_code
        if name == "semgrep":
            semgrep_config = (
                cfg.checks["semgrep"].config if "semgrep" in cfg.checks else None
            )
            network = network or semgrep_uses_network(semgrep_config)
        else:
            network = network or adapter.network
    return enabled, execution, network


def project_overview(root: Path, explicit: Path | None = None) -> dict[str, Any]:
    """Describe discovered or manifest projects without executing repository code."""
    spec, entries = projects_for(root, explicit)
    records: list[dict[str, Any]] = []
    for entry in entries:
        project = _safe_path(root, entry["path"], directory=True)
        source = _policy_source(root, project, entry.get("policy"))
        _, execution, network = capabilities(load(project, source), project)
        records.append(
            {
                "name": entry["name"],
                "path": entry["path"],
                "weight": float(entry.get("weight", 1)),
                "policy_source": _label(root, source),
                "execution": execution,
                "network": network,
            }
        )
    return {
        "source": "manifest" if spec is not None else "discovered",
        "manifest": MANIFEST if spec is not None else None,
        "fail_under": float(spec.fail_under) if spec and spec.fail_under else None,
        "projects": records,
        "max_projects": MAX_PROJECTS,
    }


def aggregate(
    root: Path,
    explicit: Path | None = None,
    names: list[str] | None = None,
    jobs: int | None = None,
    cache: bool | None = None,
) -> WorkspaceReport:
    """Scan each selected project and build an honest aggregate report."""
    spec, entries = projects_for(root, explicit)
    by_name = {entry["name"]: entry for entry in entries}
    if names:
        unknown = [name for name in names if name not in by_name]
        if unknown:
            raise ValueError("Unknown project(s): " + ", ".join(sorted(unknown)))
        selected = [by_name[name] for name in dict.fromkeys(names)]
    else:
        selected = entries
    if len(selected) > MAX_PROJECTS:
        raise ValueError(f"aggregate scans are limited to {MAX_PROJECTS} projects")

    if jobs is not None and not 1 <= jobs <= 8:
        raise ValueError("jobs must be between 1 and 8")
    workers = jobs if jobs is not None else 1

    def scan_entry(entry: dict[str, Any]) -> WorkspaceProjectReport:
        project = _safe_path(root, entry["path"], directory=True)
        source = _policy_source(root, project, entry.get("policy"))
        config = load(project, source)
        # `jobs` is a total concurrency budget: with project-level
        # parallelism the checks inside one project run serially, so the
        # machine never sees workers squared subprocesses.
        result = scan(project, config, jobs=1 if workers > 1 else jobs, cache=cache)
        return WorkspaceProjectReport(
            name=entry["name"],
            path=entry["path"],
            policy_source=_label(root, source),
            weight=float(entry.get("weight", 1)),
            report=result,
        )

    if workers > 1 and len(selected) > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=min(workers, len(selected))) as pool:
            # map preserves project order; the first error in project order
            # propagates, exactly as the sequential loop behaved.
            scanned = list(pool.map(scan_entry, selected))
    else:
        scanned = [scan_entry(entry) for entry in selected]

    threshold = (
        float(spec.fail_under)
        if spec is not None and spec.fail_under is not None
        else max(item.report.fail_under for item in scanned)
    )
    total_weight = sum(item.weight for item in scanned)
    score = (
        round(
            sum(item.weight * item.report.score for item in scanned) / total_weight, 2
        )
        if total_weight
        else 0.0
    )
    passed = all(item.report.policy_passed for item in scanned) and score >= threshold
    findings = sum(
        len(result.findings) for item in scanned for result in item.report.results
    )
    limitations = [
        "Aggregate score is a weighted average of independent project scores.",
        "Every selected project policy must pass; a strong project cannot offset a failed one.",
        "Findings are not deduplicated across projects.",
        "Each project scan is a snapshot of its own source and effective policy.",
    ]
    for item in scanned:
        limitations.extend(
            f"{item.name}: {text}" for text in item.report.limitations[:10]
        )
    source_revision = next(
        (
            item.report.source_revision
            for item in scanned
            if item.report.source_revision
        ),
        None,
    )
    policy_data = (
        spec.model_dump(mode="json")
        if spec is not None
        else {"version": 1, "fail_under": threshold, "projects": selected}
    )
    return WorkspaceReport(
        root=str(root.resolve()),
        generated_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version=__version__,
        score=score,
        grade=grade(score),
        fail_under=threshold,
        policy_passed=passed,
        source_revision=source_revision,
        projects=scanned,
        counts={
            "projects": len(scanned),
            "passed": sum(1 for item in scanned if item.report.policy_passed),
            "failed": sum(1 for item in scanned if not item.report.policy_passed),
            "findings": findings,
            "severity_blocked": sum(
                1 for item in scanned if item.report.severity_blocked
            ),
        },
        limitations=limitations[:60],
        policy=policy_data,
    )


def _short(value: object, limit: int = 200) -> str:
    return str(value or "")[:limit]


def summary(report: WorkspaceReport) -> dict[str, Any]:
    """Return a bounded UI payload for an aggregate report."""
    return {
        "generated_at": _short(report.generated_at, 40),
        "score": report.score,
        "grade": _short(report.grade, 10),
        "fail_under": report.fail_under,
        "policy_passed": report.policy_passed,
        "source_revision": _short(report.source_revision, 64),
        "counts": {
            key: value
            for key, value in islice(report.counts.items(), 12)
            if isinstance(value, (int, float, bool))
        },
        "projects": [
            {
                "name": _short(item.name, 64),
                "path": _short(item.path, 500),
                "policy_source": _short(item.policy_source, 200),
                "weight": item.weight,
                "score": item.report.score,
                "grade": _short(item.report.grade, 10),
                "policy_passed": item.report.policy_passed,
                "findings": sum(len(result.findings) for result in item.report.results),
            }
            for item in islice(report.projects, MAX_PROJECTS)
        ],
        "limitations": [_short(text, 300) for text in islice(report.limitations, 20)],
    }


def _cell(value: Any) -> str:
    return escape(str(value).replace("|", "\\|").replace("\n", " "))


def markdown(report: WorkspaceReport) -> str:
    """Render a compact, shareable aggregate summary."""
    lines = [
        "# CodeProof workspace report",
        "",
        f"**Score:** {report.score:g}/100 ({report.grade}) · "
        f"**Threshold:** {report.fail_under:g} · "
        f"**Policy:** {'PASS' if report.policy_passed else 'FAIL'}",
        "",
        "| Project | Path | Score | Project policy | Findings | Policy |",
        "|---|---|---:|---|---:|---|",
    ]
    for item in report.projects:
        finding_count = sum(len(result.findings) for result in item.report.results)
        lines.append(
            f"| {_cell(item.name)} | {_cell(item.path)} | "
            f"{item.report.score:g} | {_cell(item.policy_source)} | "
            f"{finding_count} | {'PASS' if item.report.policy_passed else 'FAIL'} |"
        )
    lines.extend(["", "## Limits", ""])
    lines.extend(f"- {_cell(text)}" for text in report.limitations)
    lines.extend(
        [
            "",
            "A passing workspace report means the configured checks passed in "
            "every selected project. It is not proof of correctness.",
            "",
        ]
    )
    return "\n".join(lines)


def html(report: WorkspaceReport) -> str:
    """Render a self-contained HTML summary with no external assets."""
    rows = "".join(
        "<tr>"
        f"<td>{escape(item.name)}</td><td>{escape(item.path)}</td>"
        f"<td>{item.report.score:g}</td><td>{escape(item.policy_source)}</td>"
        f"<td>{'PASS' if item.report.policy_passed else 'FAIL'}</td>"
        "</tr>"
        for item in report.projects
    )
    limits = "".join(f"<li>{escape(text)}</li>" for text in report.limitations)
    payload = escape(json.dumps(report.model_dump(mode="json")), quote=True)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CodeProof workspace report</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:2rem;color:#1a2430}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccd;padding:.5rem;text-align:left}}
code,pre{{overflow-wrap:anywhere}}header{{margin-bottom:1rem}}.muted{{color:#536}}
</style></head><body>
<header><h1>CodeProof workspace report</h1>
<p class="muted">Score {report.score:g}/100 ({report.grade}) · threshold {report.fail_under:g} · policy {"PASS" if report.policy_passed else "FAIL"}</p></header>
<table><thead><tr><th>Project</th><th>Path</th><th>Score</th><th>Policy source</th><th>Policy</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>Limits</h2><ul>{limits}</ul>
<p>A passing report means configured checks passed; it is not proof of correctness.</p>
<script type="application/json" id="codeproof-workspace-data">{payload}</script>
</body></html>
"""


def sarif(report: WorkspaceReport) -> dict[str, Any]:
    """Merge per-project SARIF runs into one multi-run document.

    Each project keeps its own SARIF run (tool driver + results) exactly
    as the single-project exporter produces it, annotated with run-level
    ``properties.project``/``path`` so code-scanning consumers can tell
    projects apart. Findings are never deduplicated across projects.
    """
    from .reporting_sarif import sarif as project_sarif

    runs = []
    for item in report.projects:
        run = project_sarif(item.report)["runs"][0]
        properties = dict(run.get("properties") or {})
        properties.update({"project": item.name, "path": item.path})
        run["properties"] = properties
        runs.append(run)
    return {"version": "2.1.0", "runs": runs}


def write(report: WorkspaceReport, out: Path, fmt: str) -> list[Path]:
    """Write aggregate reports with names distinct from single-project scans."""
    out.mkdir(parents=True, exist_ok=True)
    made: list[Path] = []
    if fmt in {"all", "json"}:
        path = out / "codeproof-workspace-report.json"
        path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        made.append(path)
    if fmt in {"all", "markdown"}:
        path = out / "codeproof-workspace-report.md"
        path.write_text(markdown(report), encoding="utf-8")
        made.append(path)
    if fmt in {"all", "html"}:
        path = out / "codeproof-workspace-report.html"
        path.write_text(html(report), encoding="utf-8")
        made.append(path)
    if fmt == "sarif":
        path = out / "codeproof-workspace-report.sarif"
        path.write_text(json.dumps(sarif(report), indent=2) + "\n", encoding="utf-8")
        made.append(path)
    return made
