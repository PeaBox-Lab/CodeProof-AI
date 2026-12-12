"""A repository-scoped local workspace with bounded, durable scan history."""

import json
import secrets
import shutil
import sqlite3
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from pathlib import Path
from subprocess import TimeoutExpired
from typing import Annotated, Any, Literal
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .advice import actions_for, full_command
from .changes import git_changes, scope_report
from .config import PRESETS, CheckConfig, load
from .core import scan
from .evidence import (
    MAX_ARTIFACTS as MAX_BUNDLE_ARTIFACTS,
)
from .evidence import (
    BundleArtifact,
)
from .evidence import (
    add_artifact as add_bundle_artifact,
)
from .evidence import (
    create as create_bundle,
)
from .evidence import (
    is_valid_name as is_valid_bundle_name,
)
from .evidence import (
    parse_artifact_spec as parse_bundle_artifact_spec,
)
from .evidence import (
    provenance as bundle_provenance,
)
from .evidence import (
    read as read_bundle,
)
from .evidence import (
    to_json as bundle_to_json,
)
from .extensions import registry
from .i18n import catalog_payload
from .insights import insights_for
from .models import ScanReport, WorkspaceReport
from .monorepo import (
    MAX_PROJECTS,
    capabilities,
)
from .monorepo import (
    aggregate as aggregate_projects,
)
from .monorepo import (
    project_overview as monorepo_project_overview,
)
from .monorepo import (
    summary as workspace_summary,
)
from .monorepo import (
    write as write_workspace_report,
)
from .process import run_bounded
from .reporting import compare_reports, html, markdown, sarif
from .repositories import (
    browse_directory,
    clone_github_repository,
    preview_github_url,
    preview_local_path,
    resolve_local_path,
)

DEFAULT_RETENTION = 50
MAX_RETENTION = 500
MAX_BUNDLE_LIST = 50
MAX_AGGREGATE_DOCUMENT_BYTES = 5_000_000
AGGREGATE_FORMATS = {
    "json": ("application/octet-stream", "json"),
    "markdown": ("text/markdown", "md"),
    "html": ("text/html", "html"),
}

# Workspace profiles are aliases over the CLI presets: tool selection is
# derived from PRESETS so the two vocabularies cannot drift apart. Profile
# keys/labels stay stable for API and UI compatibility.
PROFILES = {
    "quality": {
        "label": "Code quality",
        "description": "Lint, types, tests and security before you commit.",
        "tools": list(PRESETS["balanced"]["weights"]),
    },
    "quick": {
        "label": "Fast feedback",
        "description": "Static checks plus your required policy gates.",
        "tools": list(PRESETS["fast"]["weights"]),
    },
    "security": {
        "label": "Security review",
        "description": "Security patterns and dependency vulnerabilities.",
        "tools": list(PRESETS["security"]["weights"]),
    },
    "policy": {
        "label": "Repository policy",
        "description": "Run every enabled check in your policy.",
        "tools": [],
    },
}


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["quality", "quick", "security", "policy"] = "quality"
    fail_under: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    jobs: int = Field(default=1, ge=1, le=8)
    allow_execution: bool = False
    allow_network: bool = False


def selected_policy(root: Path, request: ScanRequest):
    cfg = load(root)
    if request.profile != "policy":
        selected = set(PROFILES[request.profile]["tools"]) | set(cfg.required_tools)
        for name in PROFILES[request.profile]["tools"]:
            if name not in cfg.checks:
                cfg.checks[name] = CheckConfig(weight=10)
        for name, check in cfg.checks.items():
            check.enabled = check.enabled and name in selected
    cfg.jobs = request.jobs
    if request.fail_under is not None:
        cfg.fail_under = request.fail_under
    return cfg


def read_history(
    root: Path, limit: int = DEFAULT_RETENTION, full: bool = False
) -> list[dict]:
    """Read saved runs without constructing a Workspace (which mutates state)."""
    database = root / ".codeproof" / "workspace" / "history.sqlite3"
    if not database.is_file():
        return []
    columns = (
        "id,created,status,profile,score,passed,findings,error,report"
        if full
        else "id,created,status,profile,score,passed,findings,error"
    )
    connection = sqlite3.connect(database, timeout=10)
    try:
        rows = connection.execute(
            f"SELECT {columns} FROM runs ORDER BY created DESC LIMIT ?", (limit,)
        ).fetchall()
    finally:
        connection.close()
    records = []
    for row in rows:
        record = {
            "id": row[0],
            "created": row[1],
            "status": row[2],
            "profile": row[3],
            "score": row[4],
            "policy_passed": bool(row[5]) if row[5] is not None else None,
            "findings": row[6] or 0,
            "error": row[7],
        }
        if full:
            record["report"] = row[8]
        records.append(record)
    return records


MAX_COMMAND_SECONDS = 60
MAX_COMMAND_CHARS = 20_000
_ALLOWED_EXECUTABLES = {
    "python",
    "ruff",
    "mypy",
    "pytest",
    "bandit",
    "semgrep",
    "codeproof",
    "pip-audit",
}


class CommandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run: str = Field(min_length=1, max_length=64)
    action: int = Field(ge=0, le=50)
    command: int = Field(ge=0, le=5)


class LocalRepositoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=500)


class GitHubRepositoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=500)
    allow_network: Literal[True]


class BrowseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str | None = Field(default=None, max_length=500)


class RepositoryPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["local", "github"]
    path: str | None = Field(default=None, max_length=500)
    url: str | None = Field(default=None, max_length=500)


class RetentionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    retention: int = Field(strict=True, ge=1, le=MAX_RETENTION)


class BundleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)
    artifacts: list[Annotated[str, Field(min_length=1, max_length=300)]] = Field(
        default_factory=list, max_length=MAX_BUNDLE_ARTIFACTS
    )
    replace: bool = False


class BundleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)


class AggregateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    projects: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=MAX_PROJECTS
    )
    jobs: int = Field(default=1, ge=1, le=8)
    cache: bool = False
    allow_execution: bool = False
    allow_network: bool = False


def _resolved_argv(argv: list[str]) -> list[str]:
    if not isinstance(argv, list) or not 1 <= len(argv) <= 12:
        raise ValueError("Suggested command is malformed")
    for part in argv:
        if not isinstance(part, str) or len(part) > 200 or "\0" in part:
            raise ValueError("Suggested command is malformed")
        if any(char in part for char in "\r\n"):
            raise ValueError("Suggested command is malformed")
    executable = argv[0]
    if executable not in _ALLOWED_EXECUTABLES:
        raise ValueError(f"Command '{executable}' is not in the local allowlist")
    if executable in {"python", "py"}:
        if len(argv) < 3 or argv[1] != "-m":
            raise ValueError("Only 'python -m ...' commands can run here")
        return [sys.executable, *argv[1:]]
    if executable == "codeproof":
        return [sys.executable, "-m", "codeproof.cli", *argv[1:]]
    found = shutil.which(executable)
    if not found:
        raise ValueError(f"'{executable}' is not installed on PATH")
    return [found, *argv[1:]]


def select_command(
    workspace: "Workspace", run: str, action_index: int, command_index: int
) -> dict[str, Any]:
    """Select one advice-generated command; never accept a caller-supplied argv."""
    plan = actions_for(workspace.report(run))
    actions = plan.get("actions", [])
    if action_index >= len(actions):
        raise ValueError("Action is not in the saved plan")
    details = actions[action_index].get("command_details", [])
    if command_index >= len(details):
        raise ValueError("Command is not in the saved plan")
    spec = details[command_index]
    if not isinstance(spec, dict):
        raise ValueError("Suggested command is malformed")
    _resolved_argv(list(spec.get("argv", [])))
    return spec


def run_advice_command(
    workspace: "Workspace", request: CommandRequest
) -> dict[str, Any]:
    """Run one bounded, allowlisted command in the repository root."""
    with workspace.command_lock:
        with workspace.lock:
            if workspace.changing:
                raise RuntimeError("The repository is changing. Try again shortly.")
        spec = select_command(workspace, request.run, request.action, request.command)
        argv = _resolved_argv(list(spec["argv"]))
        cwd = workspace.root
        try:
            completed = run_bounded(
                argv,
                cwd=cwd,
                timeout=MAX_COMMAND_SECONDS,
                max_output_bytes=MAX_COMMAND_CHARS // 2,
            )
        except TimeoutExpired as exc:
            raise ValueError(
                f"Command timed out after {MAX_COMMAND_SECONDS} seconds"
            ) from exc
        except OSError as exc:
            raise ValueError(str(exc)) from exc
        stdout, stderr = completed.stdout, completed.stderr
        truncated = completed.truncated or len(stdout) + len(stderr) > MAX_COMMAND_CHARS
        return {
            "command": spec["command"],
            "cwd": str(cwd),
            "exit_code": completed.returncode,
            "stdout": stdout[:MAX_COMMAND_CHARS],
            "stderr": stderr[:MAX_COMMAND_CHARS],
            "truncated": truncated,
            "execution": bool(spec.get("execution")),
            "network": bool(spec.get("network")),
            "install": bool(spec.get("install")),
        }


class Workspace:
    def __init__(
        self,
        root: Path,
        retention: int = DEFAULT_RETENTION,
        allowed_roots: list[Path] | tuple[Path, ...] | None = None,
        clone_root: Path | None = None,
    ):
        if (
            isinstance(retention, bool)
            or not isinstance(retention, int)
            or not 1 <= retention <= MAX_RETENTION
        ):
            raise ValueError(f"retention must be between 1 and {MAX_RETENTION}")
        self.root = root.resolve()
        if not self.root.is_dir():
            raise ValueError("Repository directory does not exist")
        self.retention = retention
        self.clone_root = (
            clone_root.expanduser().resolve()
            if clone_root is not None
            else self.root.parent / "codeproof-clones"
        )
        candidates = [self.root]
        candidates.extend(allowed_roots or [self.root, Path.home()])
        candidates.append(self.clone_root)
        roots: list[Path] = []
        for candidate in candidates:
            try:
                resolved = candidate.expanduser().resolve()
            except (OSError, RuntimeError):
                continue
            if resolved not in roots:
                roots.append(resolved)
        self.allowed_roots = tuple(roots)
        self.lock = threading.Lock()
        self.command_lock = threading.Lock()
        self.repo_lock = threading.Lock()
        self.aggregate_lock = threading.Lock()
        self.active: str | None = None
        self.active_aggregate: str | None = None
        self.aggregate_state: dict[str, Any] = self._empty_aggregate()
        self.changing = False
        self.desktop = False
        self.token = secrets.token_urlsafe(32)
        self._prepare_history()
        self._restore_aggregate()

    def _prepare_history(self):
        self.directory = self.root / ".codeproof" / "workspace"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.db = self.directory / "history.sqlite3"
        with self.connect() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, created TEXT NOT NULL, status TEXT NOT NULL, profile TEXT NOT NULL, report TEXT, error TEXT, score REAL, passed INTEGER, findings INTEGER)"
            )
            db.execute(
                "UPDATE runs SET status='interrupted', error='Workspace stopped before this scan completed' WHERE status='running'"
            )

    @staticmethod
    def _empty_aggregate() -> dict[str, Any]:
        return {
            "status": "idle",
            "id": None,
            "created": None,
            "error": None,
            "report": None,
            "formats": [],
        }

    def _restore_aggregate(self):
        path = self.root / ".codeproof" / "reports" / "codeproof-workspace-report.json"
        try:
            if path.is_symlink():
                return
            raw = path.read_bytes()
            if len(raw) > MAX_AGGREGATE_DOCUMENT_BYTES:
                return
            report = WorkspaceReport.model_validate_json(raw.decode("utf-8"))
        except (ValueError, TypeError, OSError, UnicodeError):
            return
        with self.aggregate_lock:
            self.aggregate_state = {
                "status": "complete",
                "id": None,
                "created": report.generated_at,
                "error": None,
                "report": workspace_summary(report),
                "formats": list(AGGREGATE_FORMATS),
            }

    @contextmanager
    def repository_change(self):
        with self.lock:
            if self.active or self.active_aggregate or self.changing:
                raise RuntimeError("Finish the current scan or repository change first")
            self.changing = True
        if not self.repo_lock.acquire(blocking=False):
            with self.lock:
                self.changing = False
            raise RuntimeError("Another repository change is in progress")
        if not self.command_lock.acquire(blocking=False):
            self.repo_lock.release()
            with self.lock:
                self.changing = False
            raise RuntimeError("Wait for the local command to finish first")
        try:
            yield
        finally:
            self.command_lock.release()
            self.repo_lock.release()
            with self.lock:
                self.changing = False

    def _apply_root(self, target: Path):
        load(target)  # Validate the new repository policy before switching.
        self.root = target
        self._prepare_history()
        with self.aggregate_lock:
            self.aggregate_state = self._empty_aggregate()

    def use_local_path(self, value: object) -> dict[str, Any]:
        with self.repository_change():
            target = resolve_local_path(value, list(self.allowed_roots), self.root)
            self._apply_root(target)
        return self.metadata()

    def clone_from_github(self, value: object) -> dict[str, Any]:
        with self.repository_change():
            cloned = clone_github_repository(value, self.clone_root)
            self._apply_root(cloned.path)
        return {
            **self.metadata(),
            "clone": {
                "url": cloned.spec.clone_url,
                "branch": cloned.spec.branch,
                "path": str(cloned.path),
                "output": cloned.output,
                "truncated": cloned.truncated,
            },
        }

    def browse_repository(self, value: object | None = None) -> dict[str, Any]:
        with self.lock:
            if self.changing:
                raise RuntimeError("The repository is changing. Try again shortly.")
            base = self.root
        return browse_directory(
            value if value not in (None, "") else str(base),
            list(self.allowed_roots),
            base,
        )

    def preview_repository(self, request: RepositoryPreviewRequest) -> dict[str, Any]:
        with self.lock:
            if self.changing:
                raise RuntimeError("The repository is changing. Try again shortly.")
            base, roots, clone_root = (
                self.root,
                list(self.allowed_roots),
                self.clone_root,
            )
        if request.kind == "local":
            if not request.path:
                raise ValueError("Folder path is required")
            return preview_local_path(request.path, roots, base)
        if not request.url:
            raise ValueError("GitHub URL is required")
        return preview_github_url(request.url, clone_root)

    def project_overview(self) -> dict[str, Any]:
        """Describe projects for the GUI without executing repository code."""
        with self.repo_lock:
            with self.lock:
                if self.changing:
                    raise RuntimeError("The repository is changing. Try again shortly.")
                base = self.root
            return monorepo_project_overview(base)

    def start_aggregate(self, request: AggregateRequest) -> dict[str, Any]:
        """Start a bounded aggregate job after verifying explicit consents."""
        with self.repo_lock:
            with self.lock:
                if self.changing:
                    raise RuntimeError("The repository is changing. Try again shortly.")
                if self.active or self.active_aggregate:
                    raise RuntimeError(
                        "A scan or aggregation is already running. Finish it first"
                    )
                base = self.root
            overview = monorepo_project_overview(base)
            known = [item["name"] for item in overview["projects"]]
            selected = request.projects or known
            duplicates = sorted({name for name in selected if selected.count(name) > 1})
            if duplicates:
                raise ValueError("Duplicate project(s): " + ", ".join(duplicates))
            unknown = sorted(set(selected) - set(known))
            if unknown:
                raise ValueError("Unknown project(s): " + ", ".join(unknown))
            if not selected:
                raise ValueError("No projects found; add .codeproof-workspace.yml")
            need_execution = any(
                item["execution"]
                for item in overview["projects"]
                if item["name"] in selected
            )
            need_network = any(
                item["network"]
                for item in overview["projects"]
                if item["name"] in selected
            )
            if need_execution and not request.allow_execution:
                raise ValueError(
                    "Selected projects execute repository or package code. Enable execution to continue."
                )
            if need_network and not request.allow_network:
                raise ValueError(
                    "Selected projects use network services. Enable network access to continue."
                )
            id_ = uuid4().hex
            created = datetime.now(timezone.utc).isoformat()
            with self.lock:
                self.active_aggregate = id_
            with self.aggregate_lock:
                self.aggregate_state = {
                    "status": "running",
                    "id": id_,
                    "created": created,
                    "error": None,
                    "report": None,
                    "formats": [],
                }
        threading.Thread(
            target=self._execute_aggregate,
            args=(id_, base, selected, request.jobs, request.cache),
            daemon=True,
        ).start()
        return {"id": id_}

    def _execute_aggregate(
        self, id_: str, base: Path, names: list[str], jobs: int, cache: bool
    ):
        try:
            report = aggregate_projects(base, names=names, jobs=jobs, cache=cache)
            destination = base / ".codeproof" / "reports"
            write_workspace_report(report, destination, "all")
            with self.aggregate_lock:
                if self.active_aggregate == id_:
                    self.aggregate_state = {
                        "status": "complete",
                        "id": id_,
                        "created": report.generated_at,
                        "error": None,
                        "report": workspace_summary(report),
                        "formats": list(AGGREGATE_FORMATS),
                    }
        except Exception as exc:
            with self.aggregate_lock:
                if self.active_aggregate == id_:
                    self.aggregate_state = {
                        "status": "error",
                        "id": id_,
                        "created": datetime.now(timezone.utc).isoformat(),
                        "error": str(exc)[:500],
                        "report": None,
                        "formats": [],
                    }
        finally:
            with self.lock:
                if self.active_aggregate == id_:
                    self.active_aggregate = None

    def aggregate_status(self) -> dict[str, Any]:
        with self.aggregate_lock:
            return dict(self.aggregate_state)

    def aggregate_document(self, fmt: str) -> tuple[str, str, str]:
        if fmt not in AGGREGATE_FORMATS:
            raise ValueError(
                "Unknown aggregate format: " + ", ".join(sorted(AGGREGATE_FORMATS))
            )
        with self.aggregate_lock:
            if self.aggregate_state["status"] != "complete":
                raise ValueError("No completed workspace aggregation")
        with self.repo_lock:
            name = "codeproof-workspace-report." + AGGREGATE_FORMATS[fmt][1]
            path = self.root / ".codeproof" / "reports" / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("Aggregate report is not available")
            raw = path.read_bytes()
            if len(raw) > MAX_AGGREGATE_DOCUMENT_BYTES:
                raise ValueError("Aggregate report is too large")
        return raw.decode("utf-8"), *AGGREGATE_FORMATS[fmt]

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.db, timeout=10)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _cache_info(self):
        from .cache import stats

        info = stats(self.root)
        return {**info, "enabled": load(self.root).cache_enabled}

    def metadata(self):
        cfg = load(self.root)
        profiles = {}
        for key, info in PROFILES.items():
            selected = selected_policy(self.root, ScanRequest(profile=key))
            enabled, execution, network = capabilities(selected, self.root)
            profiles[key] = {
                **info,
                "tools": enabled,
                "execution": execution,
                "network": network,
            }
        return {
            "project": self.root.name,
            "target": str(self.root),
            "platform": sys.platform,
            "desktop": self.desktop,
            "repository_roots": [str(root) for root in self.allowed_roots],
            "clone_root": str(self.clone_root),
            "repository": preview_local_path(str(self.root), [self.root], self.root),
            "token": self.token,
            "policy": cfg.model_dump(mode="json"),
            "policy_yaml": yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            "presets": {
                name: {
                    "label": info["label"],
                    "description": info["description"],
                    "tools": list(info["weights"]),
                    "required": info["required"],
                    "fail_under": info["fail_under"],
                    "severity_gate": info["severity_gate"],
                }
                for name, info in PRESETS.items()
            },
            "profiles": profiles,
            "cache": self._cache_info(),
            "retention": self.retention,
            "retention_max": MAX_RETENTION,
            "tools": [
                {
                    "id": info.name,
                    "label": info.purpose,
                    "description": info.description,
                    "available": info.available,
                    "install": f"pip install 'codeproof-ai[{info.install_extra}]'"
                    if info.install_extra
                    else (
                        "Installed adapter" if info.source != "built-in" else "Included"
                    ),
                }
                for info in registry.info()
            ],
        }

    def history(self):
        with self.connect() as db:
            rows = db.execute(
                f"SELECT id,created,status,profile,score,passed,findings,error FROM runs ORDER BY created DESC LIMIT {self.retention}"
            ).fetchall()
        summaries = []
        for id_, created, status, profile, score, passed, findings, error in rows:
            summaries.append(
                {
                    "id": id_,
                    "created": created,
                    "status": status,
                    "profile": profile,
                    "score": score,
                    "policy_passed": bool(passed) if passed is not None else None,
                    "findings": findings or 0,
                    "error": error,
                }
            )
        return summaries

    def set_retention(self, value: object) -> dict[str, Any]:
        """Apply a bounded retention limit and prune older runs immediately."""
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"retention must be between 1 and {MAX_RETENTION}")
        if not 1 <= value <= MAX_RETENTION:
            raise ValueError(f"retention must be between 1 and {MAX_RETENTION}")
        with self.lock:
            with self.connect() as db:
                cursor = db.execute(
                    "DELETE FROM runs WHERE id NOT IN "
                    f"(SELECT id FROM runs ORDER BY created DESC LIMIT {value})"
                )
                pruned = max(cursor.rowcount, 0)
            self.retention = value
        return {"retention": value, "pruned": pruned}

    def report(self, id_: str):
        with self.connect() as db:
            row = db.execute("SELECT report FROM runs WHERE id=?", (id_,)).fetchone()
        if not row or row[0] is None:
            raise KeyError("Completed report not found")
        return ScanReport.model_validate_json(row[0])

    def _bundle_folder(self) -> Path:
        return self.root / ".codeproof" / "bundles"

    def _bundle_file(self, name: object) -> Path:
        if not is_valid_bundle_name(name):
            raise ValueError(
                "Bundle name must be 1-64 letters, digits, '.', '_' or '-'"
            )
        base = self._bundle_folder().resolve()
        candidate = (base / f"{name}.json").resolve()
        if candidate.parent != base:
            raise ValueError("Bundle name must stay inside the bundle folder")
        return candidate

    @staticmethod
    def _bundle_metadata(bundle, path: Path) -> dict[str, Any]:
        info = bundle_provenance(bundle, path)
        report = ScanReport.model_validate(bundle.report)
        info["report"] = {
            "project": report.project,
            "score": report.score,
            "grade": report.grade,
            "policy_passed": report.policy_passed,
            "generated_at": report.generated_at,
        }
        return info

    def list_bundles(self) -> list[dict[str, Any]]:
        directory = self._bundle_folder()
        if not directory.is_dir():
            return []
        records: list[dict[str, Any]] = []
        paths = sorted(directory.glob("*.json"), key=lambda item: item.name)
        for path in islice(paths, MAX_BUNDLE_LIST):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                records.append(self._bundle_metadata(read_bundle(path), path))
            except (ValueError, TypeError, OSError):
                records.append(
                    {
                        "name": path.stem,
                        "source": path.name,
                        "verified": False,
                        "error": "Bundle could not be verified",
                    }
                )
        return records

    def create_bundle(self, request: BundleCreateRequest) -> dict[str, Any]:
        with self.repo_lock:
            with self.lock:
                if self.changing:
                    raise RuntimeError("The repository is changing. Try again shortly.")
            base = self.root
            saved = self.report(request.run)
            embedded: list[BundleArtifact] = []
            for spec in request.artifacts:
                role, relative = parse_bundle_artifact_spec(spec)
                embedded.append(
                    add_bundle_artifact(base, relative, role, existing=embedded)
                )
            bundle = create_bundle(saved, request.name, request.description, embedded)
            directory = self._bundle_folder()
            directory.mkdir(parents=True, exist_ok=True)
            destination = self._bundle_file(bundle.name)
            try:
                with destination.open(
                    "w" if request.replace else "x", encoding="utf-8"
                ) as handle:
                    handle.write(bundle_to_json(bundle))
            except FileExistsError as exc:
                raise ValueError(
                    "Bundle exists; enable replace to overwrite it"
                ) from exc
            return self._bundle_metadata(bundle, destination)

    def inspect_bundle(self, request: BundleRequest) -> dict[str, Any]:
        with self.repo_lock:
            path = self._bundle_file(request.name)
            return self._bundle_metadata(read_bundle(path), path)

    def verify_bundle(self, request: BundleRequest) -> dict[str, Any]:
        with self.repo_lock:
            bundle = read_bundle(self._bundle_file(request.name))
        return {
            "name": bundle.name,
            "verified": True,
            "artifacts": len(bundle.artifacts),
            "sha256": bundle.bundle_sha256,
            "signature": "none; checksum integrity only",
        }

    def bundle_document(self, name: object) -> str:
        with self.repo_lock:
            return bundle_to_json(read_bundle(self._bundle_file(name)))

    def start(self, request: ScanRequest):
        cfg = selected_policy(self.root, request)
        _, execution, network = capabilities(cfg, self.root)
        if execution and not request.allow_execution:
            raise ValueError(
                "This profile executes repository or package code. Enable execution to continue."
            )
        if network and not request.allow_network:
            raise ValueError(
                "This profile uses network services. Enable network access to continue."
            )
        with self.lock:
            if self.active or self.active_aggregate:
                raise RuntimeError("A scan is already running. Wait for it to finish.")
            if self.changing:
                raise RuntimeError("The repository is changing. Try again shortly.")
            id_ = uuid4().hex
            with self.connect() as db:
                db.execute(
                    "INSERT INTO runs(id,created,status,profile) VALUES(?,?,?,?)",
                    (
                        id_,
                        datetime.now(timezone.utc).isoformat(),
                        "running",
                        request.profile,
                    ),
                )
                db.execute(
                    f"DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY created DESC LIMIT {self.retention})"
                )
            self.active = id_
            threading.Thread(target=self._execute, args=(id_, cfg), daemon=True).start()
        return id_

    def _execute(self, id_, cfg):
        try:
            report = scan(self.root, cfg)
            with self.connect() as db:
                db.execute(
                    "UPDATE runs SET status='complete',report=?,score=?,passed=?,findings=? WHERE id=?",
                    (
                        report.model_dump_json(),
                        report.score,
                        int(report.policy_passed),
                        sum(len(r.findings) for r in report.results),
                        id_,
                    ),
                )
        except Exception as exc:
            with self.connect() as db:
                db.execute(
                    "UPDATE runs SET status='error',error=? WHERE id=?", (str(exc), id_)
                )
        finally:
            with self.lock:
                self.active = None


def make_server(
    workspace: Workspace, host="127.0.0.1", port=8765, allowed_host: str | None = None
):
    assets = Path(__file__).with_name("web")
    allowed = {"localhost", "127.0.0.1", "::1"}
    if allowed_host:
        allowed.add(allowed_host.lower())

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *args):
            pass

        def respond(
            self, data, status=200, content_type="application/json", attachment=None
        ):
            body = (
                json.dumps(data).encode()
                if content_type == "application/json"
                else data.encode()
            )
            self.send_response(status)
            self.send_header("Content-Type", content_type + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
            if attachment:
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{attachment}"'
                )
            self.end_headers()
            self.wfile.write(body)

        def valid_host(self):
            try:
                return (
                    urlsplit("http://" + self.headers.get("Host", "")).hostname
                    in allowed
                )
            except ValueError:
                return False

        def drain_request_body(self):
            """Consume a bounded body before an early rejection closes the socket."""
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return
            if length > 0:
                self.rfile.read(min(length, 65536))

        def do_GET(self):
            if not self.valid_host():
                self.respond({"error": "Host is not allowed"}, 403)
                return
            path = urlsplit(self.path).path
            try:
                if path == "/api/workspace":
                    self.respond(workspace.metadata())
                elif path == "/api/i18n":
                    self.respond(catalog_payload())
                elif path == "/api/advice":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    if run_id:
                        target = workspace.report(run_id)
                    else:
                        completed = next(
                            (
                                run
                                for run in workspace.history()
                                if run["status"] == "complete"
                            ),
                            None,
                        )
                        if completed is None:
                            raise KeyError("No completed scan for advice")
                        target = workspace.report(completed["id"])
                    payload = actions_for(target)
                    payload["actions"] = payload["actions"][:8]
                    for action in payload["actions"]:
                        for spec in action.get("command_details", []):
                            spec["full_command"] = full_command(
                                spec["command"], workspace.root, sys.platform
                            )
                    self.respond(payload)
                elif path == "/api/insights":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    if run_id:
                        target = workspace.report(run_id)
                    else:
                        completed = next(
                            (
                                run
                                for run in workspace.history()
                                if run["status"] == "complete"
                            ),
                            None,
                        )
                        if completed is None:
                            raise KeyError("No completed scan for insights")
                        target = workspace.report(completed["id"])
                    payload = insights_for(target, workspace.root, limit=8)
                    self.respond(payload)
                elif path == "/api/runs":
                    self.respond(workspace.history())
                elif path == "/api/projects":
                    self.respond(workspace.project_overview())
                elif path == "/api/aggregate":
                    self.respond(workspace.aggregate_status())
                elif path == "/api/aggregate/download":
                    query = parse_qs(urlsplit(self.path).query)
                    fmt = query.get("format", ["json"])[0]
                    content, kind, filename = workspace.aggregate_document(fmt)
                    self.respond(
                        content,
                        content_type=kind,
                        attachment=f"codeproof-workspace-report.{filename}",
                    )
                elif path == "/api/bundles":
                    self.respond(workspace.list_bundles())
                elif path.startswith("/api/bundles/"):
                    parts = path.split("/")
                    if len(parts) == 4:
                        self.respond(
                            workspace.inspect_bundle(BundleRequest(name=parts[3]))
                        )
                    elif len(parts) == 5 and parts[4] == "download":
                        self.respond(
                            workspace.bundle_document(parts[3]),
                            content_type="application/octet-stream",
                            attachment=f"codeproof-bundle-{parts[3]}.json",
                        )
                    else:
                        self.respond({"error": "Not found"}, 404)
                elif path == "/api/changes":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    base = query.get("base", ["HEAD"])[0] or None
                    flags = {
                        key: query.get(key, ["false"])[0].lower()
                        in {"1", "true", "yes"}
                        for key in ("staged", "whole_files")
                    }
                    if run_id:
                        target = workspace.report(run_id)
                    else:
                        completed = next(
                            (
                                run
                                for run in workspace.history()
                                if run["status"] == "complete"
                            ),
                            None,
                        )
                        if completed is None:
                            raise KeyError("No completed scan to scope")
                        target = workspace.report(completed["id"])
                    changes = git_changes(
                        workspace.root, base=base, staged=flags["staged"]
                    )
                    result = scope_report(
                        target, changes, whole_files=flags["whole_files"]
                    )
                    self.respond(result.model_dump(mode="json"))
                elif path == "/api/compare":
                    query = parse_qs(urlsplit(self.path).query)
                    baseline = query.get("baseline", [""])[0]
                    current = query.get("current", [""])[0]
                    if not baseline or not current or baseline == current:
                        raise ValueError("Choose two different completed runs")
                    result = compare_reports(
                        workspace.report(baseline), workspace.report(current)
                    )
                    self.respond(
                        {
                            key: value
                            for key, value in result.items()
                            if key not in ("before", "after")
                        }
                    )
                elif path.startswith("/api/runs/"):
                    parts = path.split("/")
                    if len(parts) not in (4, 5):
                        raise KeyError("Not found")
                    report = workspace.report(parts[3])
                    if len(parts) == 4:
                        self.respond(report.model_dump(mode="json"))
                    else:
                        exports = {
                            "json": (
                                report.model_dump_json(indent=2),
                                "application/json",
                            ),
                            "html": (html(report), "text/html"),
                            "markdown": (markdown(report), "text/markdown"),
                            "sarif": (
                                json.dumps(sarif(report), indent=2),
                                "application/sarif+json",
                            ),
                        }
                        if parts[4] not in exports:
                            raise KeyError("Unknown export")
                        content, kind = exports[parts[4]]
                        # Download documents rather than render tool output under the workspace origin.
                        self.respond(
                            content,
                            content_type=kind
                            if kind != "application/json"
                            else "application/octet-stream",
                            attachment=f"codeproof-{parts[3]}.{ {'markdown': 'md'}.get(parts[4], parts[4]) }",
                        )
                elif path in ("/", "/app.css", "/app.js"):
                    filename = {
                        "/": "index.html",
                        "/app.css": "app.css",
                        "/app.js": "app.js",
                    }[path]
                    kind = {
                        "/": "text/html",
                        "/app.css": "text/css",
                        "/app.js": "text/javascript",
                    }[path]
                    self.respond(
                        (assets / filename).read_text(encoding="utf-8"),
                        content_type=kind,
                    )
                else:
                    self.respond({"error": "Not found"}, 404)
            except KeyError:
                self.respond({"error": "Report not found"}, 404)
            except RuntimeError as exc:
                self.respond({"error": str(exc)}, 409)
            except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
                self.respond({"error": str(exc)}, 400)

        def do_POST(self):
            if not self.valid_host() or not secrets.compare_digest(
                self.headers.get("X-CodeProof-Token", ""), workspace.token
            ):
                self.drain_request_body()
                self.respond({"error": "Invalid workspace session"}, 403)
                return
            origin = self.headers.get("Origin")
            if origin and origin not in (
                "http://" + self.headers.get("Host", ""),
                "https://" + self.headers.get("Host", ""),
            ):
                self.drain_request_body()
                self.respond({"error": "Origin is not allowed"}, 403)
                return
            if self.path not in (
                "/api/scan",
                "/api/command",
                "/api/repository/local",
                "/api/repository/github",
                "/api/repository/browse",
                "/api/repository/preview",
                "/api/retention",
                "/api/aggregate",
                "/api/bundles",
                "/api/bundles/verify",
            ):
                self.drain_request_body()
                self.respond({"error": "Not found"}, 404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    raise ValueError("Request must contain 1–65536 bytes")
                body = self.rfile.read(length)
                if self.path == "/api/command":
                    result = run_advice_command(
                        workspace, CommandRequest.model_validate_json(body)
                    )
                    self.respond(result)
                elif self.path == "/api/repository/local":
                    request = LocalRepositoryRequest.model_validate_json(body)
                    self.respond(workspace.use_local_path(request.path))
                elif self.path == "/api/repository/github":
                    request = GitHubRepositoryRequest.model_validate_json(body)
                    self.respond(workspace.clone_from_github(request.url))
                elif self.path == "/api/repository/browse":
                    request = BrowseRequest.model_validate_json(body)
                    self.respond(workspace.browse_repository(request.path))
                elif self.path == "/api/repository/preview":
                    request = RepositoryPreviewRequest.model_validate_json(body)
                    self.respond(workspace.preview_repository(request))
                elif self.path == "/api/retention":
                    request = RetentionRequest.model_validate_json(body)
                    self.respond(workspace.set_retention(request.retention))
                elif self.path == "/api/aggregate":
                    request = AggregateRequest.model_validate_json(body)
                    self.respond(workspace.start_aggregate(request), 202)
                elif self.path == "/api/bundles":
                    request = BundleCreateRequest.model_validate_json(body)
                    self.respond(workspace.create_bundle(request))
                elif self.path == "/api/bundles/verify":
                    request = BundleRequest.model_validate_json(body)
                    self.respond(workspace.verify_bundle(request))
                else:
                    request = ScanRequest.model_validate_json(body)
                    self.respond({"id": workspace.start(request)}, 202)
            except RuntimeError as exc:
                self.respond({"error": str(exc)}, 409)
            except KeyError:
                self.respond({"error": "Report not found"}, 404)
            except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
                self.respond({"error": str(exc)}, 400)

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server
