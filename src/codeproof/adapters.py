"""Tool boundaries: normalize findings and contain process failures."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

# Only coverage.xml is parsed, and DTD/entity declarations are rejected first.
import xml.etree.ElementTree as ET  # nosec B405
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from .config import (
    contained_config_file,
    normalize_severity,
    semgrep_local_config,
    semgrep_uses_network,
)
from .files import python_files
from .models import CheckResult, Finding, Status
from .process import run_bounded

# coverage.xml is machine-written but may be committed by third parties, so
# it is treated as untrusted input: bounded size, no DTD/entity expansion.
MAX_COVERAGE_XML_BYTES = 64 * 1024 * 1024


def _mapping(value: Any) -> dict[str, Any]:
    """Coerce hostile JSON shapes into a mapping without raising."""
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    """Coerce hostile JSON shapes into a list without raising."""
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    """Coerce a JSON scalar to text; findings never crash on null or objects."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return str(value)
    except Exception:
        return ""


def _line(value: Any) -> int | None:
    """Accept integer line numbers only; booleans are not source locations."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _rule(value: Any) -> str | None:
    return _text(value) or None


_MAX_TOOL_TEXT = 300
_MAX_TOOL_PATH = 500
_MAX_TOOL_CODE = 60
_MAX_TOOL_DIAGNOSTICS = 200
_MAX_SOURCE_LOCATION = 1_000_000

_MYPY_DIAGNOSTIC = re.compile(
    r"^(?P<path>.+?):(?P<line>\d+)(?::(?P<column>\d+))?:\s*"
    r"(?P<severity>error|warning|note):\s*(?P<message>.*?)"
    r"(?:\s+\[(?P<code>[^\]]{1,60})\])?$",
    re.MULTILINE,
)
_PYTEST_FAILURE = re.compile(r"^(?P<kind>FAILED|ERROR)\s+(.+?)(?:\s+-\s+(.*))?$")
_PYTEST_LOCATION = re.compile(r"^(.+?):(\d+):\s*(.*)$")
# ruff format output differs across versions: older releases print
# "Would reformat: <path>"; newer ones print an "unformatted:" header followed
# by a " --> <path>:<line>:<col>" location. Both shapes are accepted.
_FORMAT_WOULD = re.compile(r"^Would reformat:\s*(.+?)\s*$")
_FORMAT_LOCATION = re.compile(r"^\s*-->\s*(.+?):(\d+)(?::(\d+))?\s*$")


def _bounded_text(value: Any, limit: int = _MAX_TOOL_TEXT) -> str:
    """Trim hostile tool text without changing its type or raising."""
    return _text(value).strip()[:limit]


def _location(value: Any) -> int | None:
    """Accept a bounded, positive source line or column number."""
    parsed = _line(value)
    return (
        parsed if parsed is not None and 1 <= parsed <= _MAX_SOURCE_LOCATION else None
    )


def _same_test_path(left: str | None, right: str | None) -> bool:
    """Compare pytest node paths with short traceback paths across platforms."""
    if not left or not right:
        return False
    first = left.replace("\\", "/").removeprefix("./").rstrip("/")
    second = right.replace("\\", "/").removeprefix("./").rstrip("/")
    return (
        first == second or first.endswith("/" + second) or second.endswith("/" + first)
    )


def _parse_mypy(output: str) -> tuple[list[Finding], dict[str, Any]]:
    """Parse mypy text while preserving the existing finding contract."""
    findings: list[Finding] = []
    diagnostics: list[dict[str, Any]] = []
    for match in _MYPY_DIAGNOSTIC.finditer(output):
        path, line, column, severity, message, code = match.groups()
        source_line = _location(int(line))
        if source_line is None:
            continue
        level = normalize_severity(severity)
        clean_message = _bounded_text(message) or "diagnostic"
        clean_path = _bounded_text(path, _MAX_TOOL_PATH) or None
        clean_code = _bounded_text(code, _MAX_TOOL_CODE) if code else None
        findings.append(
            Finding(
                level=level,
                message=clean_message,
                path=clean_path,
                line=source_line,
                rule=clean_code,
            )
        )
        if len(diagnostics) >= _MAX_TOOL_DIAGNOSTICS:
            continue
        detail: dict[str, Any] = {
            "path": clean_path,
            "line": source_line,
            "severity": severity.lower(),
            "level": level,
            "message": clean_message,
        }
        if column:
            detail["column"] = _location(int(column))
        if clean_code:
            detail["code"] = clean_code
        diagnostics.append(detail)
    return findings, {"mypy_diagnostics": diagnostics} if diagnostics else {}


def _parse_pytest(output: str) -> tuple[list[Finding], dict[str, Any]]:
    """Parse pytest failures with node identity and short-traceback locations."""
    findings: list[Finding] = []
    failed: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    locations: list[dict[str, Any]] = []
    used: set[int] = set()

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if len(locations) < _MAX_TOOL_DIAGNOSTICS:
            location = _PYTEST_LOCATION.match(line)
            if location:
                location_path = _bounded_text(location.group(1), _MAX_TOOL_PATH)
                location_line = _location(int(location.group(2)))
                if location_path and location_line is not None:
                    locations.append(
                        {
                            "path": location_path,
                            "line": location_line,
                            "reason": _bounded_text(location.group(3)),
                        }
                    )
        failure = _PYTEST_FAILURE.match(line)
        if not failure:
            continue
        kind, raw_node, raw_reason = failure.groups()
        node = _bounded_text(raw_node, _MAX_TOOL_PATH)
        if not node:
            continue
        path = _bounded_text(node.split("::", 1)[0], _MAX_TOOL_PATH) or None
        reason = _bounded_text(raw_reason) or (
            "test failed" if kind == "FAILED" else "setup error"
        )
        source_line = None
        for index, candidate in enumerate(locations):
            if index in used or (path and not _same_test_path(candidate["path"], path)):
                continue
            used.add(index)
            source_line = candidate["line"]
            break
        detail = {
            "nodeid": node,
            "path": path,
            "line": source_line,
            "reason": reason,
        }
        if kind == "FAILED":
            findings.append(
                Finding(
                    level="error",
                    message=reason,
                    path=path,
                    line=source_line,
                    rule="pytest",
                )
            )
            if len(failed) < _MAX_TOOL_DIAGNOSTICS:
                failed.append(detail)
        elif len(errors) < _MAX_TOOL_DIAGNOSTICS:
            errors.append(detail)

    evidence: dict[str, Any] = {}
    if failed:
        evidence["pytest_failed_tests"] = failed
    if errors:
        evidence["pytest_error_tests"] = errors
    return findings, evidence


def _parse_format(output: str) -> tuple[list[Finding], dict[str, Any]]:
    """Parse `ruff format --check` output across supported ruff versions."""
    paths: list[str] = []
    seen: set[str] = set()

    def add(raw: str) -> None:
        text = _bounded_text(raw, _MAX_TOOL_PATH)
        if text and text not in seen and len(paths) < _MAX_TOOL_DIAGNOSTICS:
            seen.add(text)
            paths.append(text)

    pending_header = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith("unformatted:"):
            pending_header = True
            continue
        would = _FORMAT_WOULD.match(line)
        if would:
            add(would.group(1))
            pending_header = False
            continue
        if pending_header:
            location = _FORMAT_LOCATION.match(raw_line)
            if location:
                add(location.group(1))
                pending_header = False
    findings = [
        Finding(
            level="warning",
            message="File would be reformatted (run `ruff format` to fix)",
            path=path,
            rule="format",
        )
        for path in paths
    ]
    evidence = {"unformatted_files": paths} if paths else {}
    return findings, evidence


def _baseline_hashes(data: Any) -> set[tuple[str, str]]:
    """Extract ``(path, hashed_secret)`` pairs from a detect-secrets baseline.

    Hashes are used only transiently for subtraction here; they are never
    copied into findings or evidence.
    """
    hashes: set[tuple[str, str]] = set()
    if not isinstance(data, dict):
        return hashes
    results = data.get("results")
    if not isinstance(results, dict):
        return hashes
    for path, items in results.items():
        if not isinstance(items, list):
            continue
        key = str(path).replace("\\", "/").removeprefix("./")
        for item in items:
            if isinstance(item, dict) and item.get("hashed_secret"):
                hashes.add((key, str(item["hashed_secret"])))
    return hashes


def parse_findings_with_evidence(
    name: str, output: str, baseline_hashes: set[tuple[str, str]] | None = None
) -> tuple[list[Finding], dict[str, Any]]:
    """Return findings plus bounded, additive details for text-based tools."""
    if name == "mypy":
        return _parse_mypy(output)
    if name == "pytest":
        return _parse_pytest(output)
    if name == "format":
        return _parse_format(output)
    try:
        data = json.loads(output)
        if name == "ruff" and isinstance(data, list):
            parsed = []
            for item in data:
                if not isinstance(item, dict):
                    continue
                entry = _mapping(item)
                location = _mapping(entry.get("location"))
                parsed.append(
                    Finding(
                        level="warning",
                        message=_text(entry.get("message")),
                        path=_rule(entry.get("filename")),
                        line=_line(location.get("row")),
                        rule=_rule(entry.get("code")),
                    )
                )
            return parsed, {}
        if name == "bandit" and isinstance(data, dict):
            parsed = []
            for item in _list(data.get("results")):
                entry = _mapping(item)
                parsed.append(
                    Finding(
                        level=normalize_severity(_text(entry.get("issue_severity"))),
                        message=_text(entry.get("issue_text")),
                        path=_rule(entry.get("filename")),
                        line=_line(entry.get("line_number")),
                        rule=_rule(entry.get("test_id")),
                    )
                )
            return parsed, {}
        if name == "semgrep" and isinstance(data, dict):
            parsed = []
            for item in _list(data.get("results")):
                entry = _mapping(item)
                extra = _mapping(entry.get("extra"))
                start = _mapping(entry.get("start"))
                parsed.append(
                    Finding(
                        level=normalize_severity(_text(extra.get("severity"))),
                        message=_text(extra.get("message")),
                        path=_rule(entry.get("path")),
                        line=_line(start.get("line")),
                        rule=_rule(entry.get("check_id")),
                    )
                )
            return parsed, {}
        if name == "secrets" and isinstance(data, dict):
            parsed = []
            subtracted = 0
            for path in sorted(_mapping(data.get("results"))):
                for item in _list(_mapping(data.get("results")).get(path)):
                    entry = _mapping(item)
                    if baseline_hashes is not None:
                        key = (
                            str(entry.get("filename") or path)
                            .replace("\\", "/")
                            .removeprefix("./")
                        )
                        if (
                            key,
                            str(entry.get("hashed_secret") or ""),
                        ) in baseline_hashes:
                            subtracted += 1
                            continue
                    secret_type = _bounded_text(entry.get("type"), _MAX_TOOL_CODE)
                    parsed.append(
                        Finding(
                            level="high",
                            message=(
                                f"Possible secret detected ({secret_type or 'unknown type'}); "
                                "rotate the credential if it is real"
                            ),
                            path=_bounded_text(
                                entry.get("filename") or path, _MAX_TOOL_PATH
                            )
                            or None,
                            line=_location(entry.get("line_number")),
                            rule=secret_type or None,
                        )
                    )
            evidence: dict[str, Any] = {"scanner": "detect-secrets"}
            if parsed:
                evidence["secrets_found"] = len(parsed)
            if baseline_hashes is not None:
                evidence["baseline_entries"] = len(baseline_hashes)
                evidence["suppressed_by_baseline"] = subtracted
            return parsed, evidence
        if name == "pip-audit" and isinstance(data, dict):
            parsed = []
            for item in _list(data.get("dependencies")):
                dependency = _mapping(item)
                package = _text(dependency.get("name"))
                version = _text(dependency.get("version"))
                for issue in _list(dependency.get("vulns")):
                    vuln = _mapping(issue)
                    identifier = _text(vuln.get("id"))
                    description = (
                        _text(vuln.get("description")) or identifier or "advisory"
                    )
                    parsed.append(
                        Finding(
                            level=normalize_severity(_text(vuln.get("severity"))),
                            message=f"{package} {version}: {description}",
                            rule=identifier or None,
                            path="requirements.txt",
                        )
                    )
            return parsed, {}
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        ValidationError,
        RecursionError,
    ):
        pass
    return [], {}


def parse_findings(name: str, output: str) -> list[Finding]:
    """Retain raw evidence if a tool emits text or an unfamiliar JSON schema."""
    return parse_findings_with_evidence(name, output)[0]


LOCKFILES = ("requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock")


def _requirement_line(name: str, version: str) -> str | None:
    """Render a pinned requirement from common lockfile version formats."""
    name = name.strip()
    version = version.strip().strip("\"'")
    if not name or not version or version.startswith(("git+", "file:", "-e")):
        return None
    if len(name) > 200 or len(version) > 100:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in name + version):
        return None
    while version and version[0] in "=<>!~":
        version = version[1:].strip()
    if not version or any(char in version for char in (">", "<", "~", "!", "*", " ")):
        return None
    return f"{name}=={version.removeprefix('v')}"


def _audit_manifest(root: Path) -> tuple[Path, str] | None:
    """Find a supported manifest and, for lockfiles, materialize pinned requirements.

    Only files inside the repository are read. No package tooling is executed and
    the ambient environment is never audited as a fallback.
    """
    import re

    for filename in LOCKFILES:
        path = root / filename
        if not path.is_file():
            continue
        if filename == "requirements.txt":
            return path, filename
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        lines: list[str] = []
        if filename == "Pipfile.lock":
            try:
                data = json.loads(text)
                for name, spec in data.get("default", {}).items():
                    version = spec.get("version", "") if isinstance(spec, dict) else ""
                    line = _requirement_line(name, version)
                    if line:
                        lines.append(line)
            except (ValueError, TypeError, AttributeError):
                pass
        else:
            # poetry.lock and uv.lock are TOML. A small block reader avoids a
            # hard dependency on tomllib for Python 3.10 while staying read-only.
            for block in re.split(r"\n\s*\[\[package\]\]", "\n" + text):
                if "editable" in block:
                    continue
                name = re.search(r'^\s*name\s*=\s*["\']([^"\']+)', block, re.MULTILINE)
                version = re.search(
                    r'^\s*version\s*=\s*["\']([^"\']+)', block, re.MULTILINE
                )
                if not name or not version:
                    continue
                line = _requirement_line(name.group(1), version.group(1))
                if line:
                    lines.append(line)
        if not lines:
            continue
        destination = root / ".codeproof" / "audit" / "requirements.txt"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("\n".join(sorted(set(lines))) + "\n", encoding="utf-8")
        return destination, filename
    return None


def audit_manifest(root: Path) -> tuple[Path, str] | None:
    """Public wrapper used by SBOM generation (see sbom.py)."""
    return _audit_manifest(root)


def run(
    name: str,
    root: Path,
    cfg: str | None,
    timeout: int,
    sources: list[str],
    tests: list[str],
    max_output_bytes: int = 2_000_000,
) -> CheckResult:
    if name == "syntax":
        return syntax(root, sources)
    if name == "imports":
        return imports(root, sources, timeout)
    if name == "coverage":
        return coverage(root, sources, cfg, tests, timeout, max_output_bytes)
    src = [x for x in sources if (root / x).exists()] or ["."]
    commands = {
        "ruff": ["ruff", "check", *src, "--output-format", "json"],
        "format": ["ruff", "format", "--check", *src],
        "mypy": ["mypy", *src, "--no-error-summary"],
        "pytest": [
            "pytest",
            *([x for x in tests if (root / x).exists()] or ["."]),
            "-q",
            "--tb=line",
        ],
        "bandit": ["bandit", "-r", *src, "-f", "json", "-q"],
        "secrets": ["detect-secrets", "scan", "--all-files"],
        "semgrep": [
            "semgrep",
            "scan",
            "--config",
            cfg or "auto",
            "--json",
            "--error",
            *src,
        ],
        "pip-audit": [
            "pip-audit",
            "-r",
            "requirements.txt",
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ],
    }
    cmd = commands.get(name)
    if not cmd:
        return CheckResult(name=name, status=Status.skipped, summary="unknown adapter")
    # Per-check config files (`checks.<tool>.config`): honored for the tools
    # that accept one, validated as contained local files first, and never
    # silently ignored. pip-audit has no config-file option, so setting one
    # is an explicit unavailable result rather than a silent no-op.
    config_evidence: dict[str, str] = {}
    config_flags = {
        "ruff": "--config",
        "format": "--config",
        "mypy": "--config-file",
        "pytest": "-c",
        "bandit": "-c",
    }
    # Secrets config names a known-secrets baseline file. The tool's own
    # --baseline mode rewrites that file and absorbs new findings, so we
    # never pass it: we scan plainly and subtract baseline entries here.
    secrets_baseline: set[tuple[str, str]] | None = None
    if name == "secrets" and cfg:
        resolved_baseline = contained_config_file(root, cfg)
        if resolved_baseline is None:
            return CheckResult(
                name=name,
                status=Status.unavailable,
                command=cmd,
                summary=(
                    "secrets baseline must be a contained local file inside "
                    f"the repository: {cfg[:120]}"
                ),
            )
        try:
            baseline_data = json.loads(resolved_baseline.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            return CheckResult(
                name=name,
                status=Status.unavailable,
                command=cmd,
                summary=(f"secrets baseline could not be parsed as JSON: {cfg[:120]}"),
            )
        secrets_baseline = _baseline_hashes(baseline_data)
        baseline_relative = resolved_baseline.relative_to(root.resolve()).as_posix()
        config_evidence = {"config": baseline_relative}
        # The baseline's own hashed values look like secrets to a plain
        # scan; exclude the file itself (its entries are subtracted above).
        cmd = [*cmd, "--exclude-files", re.escape(baseline_relative)]
    if name == "pip-audit" and cfg:
        return CheckResult(
            name=name,
            status=Status.unavailable,
            command=cmd,
            summary=(
                "pip-audit does not accept a CodeProof config file; "
                "remove checks.pip-audit.config"
            ),
        )
    if name in config_flags and cfg:
        resolved_config = contained_config_file(root, cfg)
        display = [*cmd, config_flags[name], cfg[:500]]
        if resolved_config is None:
            return CheckResult(
                name=name,
                status=Status.unavailable,
                command=display,
                summary=(
                    f"{name} config must be a contained local file inside "
                    f"the repository: {cfg[:120]}"
                ),
            )
        relative_config = resolved_config.relative_to(root.resolve()).as_posix()
        cmd = [*cmd, config_flags[name], relative_config]
        config_evidence = {"config": relative_config}
    if name == "semgrep":
        local_rules = semgrep_local_config(root, cfg)
        if local_rules is not None:
            cmd[3] = local_rules.relative_to(root.resolve()).as_posix()
        elif not semgrep_uses_network(cfg):
            cmd[3] = "invalid"
            return CheckResult(
                name=name,
                status=Status.unavailable,
                command=cmd,
                summary=(
                    "Semgrep config must be a contained local rule file/directory "
                    "or a remote rule reference"
                ),
            )
    audit_evidence: dict[str, str] = {}
    if name == "pip-audit":
        manifest = _audit_manifest(root)
        if manifest is None:
            return CheckResult(
                name=name,
                status=Status.unavailable,
                summary=(
                    "Requires requirements.txt, poetry.lock, Pipfile.lock or uv.lock "
                    "at the project root; no environment audit performed"
                ),
            )
        requirements, manifest_name = manifest
        cmd = [
            "pip-audit",
            "-r",
            str(requirements.relative_to(root)),
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ]
        audit_evidence = {"manifest": manifest_name}
    if not shutil.which(cmd[0]):
        return CheckResult(
            name=name,
            status=Status.unavailable,
            command=cmd,
            summary=(
                f"{cmd[0]} is not installed; install codeproof-ai["
                f"{'audit' if name == 'pip-audit' else 'secrets' if name == 'secrets' else 'checkers'}]"
            ),
        )
    started = time.perf_counter()
    try:
        cp = run_bounded(
            cmd,
            cwd=root,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            env={**os.environ, "NO_COLOR": "1"},
        )
        findings, detail = parse_findings_with_evidence(
            name, cp.stdout or "", secrets_baseline
        )
        if name == "pip-audit" and audit_evidence:
            for finding in findings:
                finding.path = audit_evidence["manifest"]
        evidence: dict[str, Any] = {**audit_evidence, **config_evidence, **detail}
        if cp.truncated:
            evidence["output_truncated"] = True
        if name == "pytest":
            passed_m = re.search(r"(\d+)\s+passed", cp.stdout or "")
            failed_m = re.search(r"(\d+)\s+failed", cp.stdout or "")
            evidence = {
                **evidence,
                "tests_passed": int(passed_m.group(1)) if passed_m else 0,
                "tests_failed": int(failed_m.group(1)) if failed_m else len(findings),
            }
        if name == "mypy":
            evidence = {**evidence, "findings": len(findings)}
        summary = (
            f"{len(findings)} findings"
            if findings
            else (
                "passed"
                if cp.returncode == 0
                else "Check failed; expand output for details"
            )
        )
        if cp.truncated:
            summary += f" (output limited to {max_output_bytes} bytes)"
        # detect-secrets exits 0 even when it finds secrets, so findings
        # themselves fail this check (every other JSON tool exits != 0).
        failed = cp.returncode != 0 or (name == "secrets" and bool(findings))
        return CheckResult(
            name=name,
            status=Status.failed if failed else Status.passed,
            command=cmd,
            duration_seconds=round(time.perf_counter() - started, 3),
            exit_code=cp.returncode,
            summary=summary,
            findings=findings,
            evidence=evidence,
            raw_output=((cp.stdout or "") + ("\n" + cp.stderr if cp.stderr else ""))[
                -50000:
            ],
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return CheckResult(
            name=name,
            status=Status.error,
            command=cmd,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary=f"timed out after {timeout}s"
            if isinstance(exc, subprocess.TimeoutExpired)
            else str(exc),
        )


def syntax(root: Path, sources: list[str]) -> CheckResult:
    started = time.perf_counter()
    findings: list[Finding] = []
    count = 0
    for path, _ in python_files(root, sources):
        count += 1
        try:
            compile(path.read_bytes(), str(path), "exec")
        except (SyntaxError, UnicodeError, OSError) as exc:
            findings.append(
                Finding(
                    level="error",
                    message=str(exc),
                    path=str(path.relative_to(root)),
                    line=getattr(exc, "lineno", None),
                    rule="syntax",
                )
            )
    return CheckResult(
        name="syntax",
        status=Status.failed
        if findings
        else (Status.passed if count else Status.skipped),
        duration_seconds=round(time.perf_counter() - started, 3),
        summary=f"{count} files compiled; {len(findings)} errors",
        findings=findings,
        evidence={"files_checked": count},
    )


# One interpreter per module made `imports` dominate scan time: every module
# paid interpreter startup plus a fresh import of the same dependencies.
# Modules now import in batches inside one interpreter. Outcomes travel
# through an append-only side file (NUL-separated, detail hex-encoded), not
# stdout, so noisy modules cannot destroy the protocol and a hard
# interpreter crash still leaves flushed results readable. The driver imports
# nothing but sys up front, so a project module named json, traceback, etc.
# is not silently shadowed by the driver itself; a module already present in
# sys.modules is reported PRELOADED instead of trusted as a success. A batch
# is only a fast pre-filter: every failure, preloaded or crash suspect is
# re-verified alone in a pristine interpreter, so a batch neighbour can
# neither cause nor hide a module's failure.
IMPORT_BATCH = 64
IMPORT_PRELOADED = "PRELOADED"
IMPORT_DRIVER = """\
import sys
initial = set(sys.modules)
results_path, base = sys.argv[1], sys.argv[2]
sys.path.insert(0, base)
handle = open(results_path, "a", encoding="utf-8", errors="replace")
def emit(index, ok, detail=""):
    handle.write("%d\\0%d\\0%s\\n" % (index, 1 if ok else 0, detail.encode("utf-8").hex()))
    handle.flush()
for index in range(3, len(sys.argv)):
    name = sys.argv[index]
    if name in sys.modules:
        if name in initial:
            # The driver or interpreter itself supplied this name: the
            # project module never ran and must be re-verified alone.
            emit(index - 3, False, "PRELOADED")
        else:
            # Imported earlier in this batch: it genuinely executed here.
            emit(index - 3, True)
        continue
    try:
        __import__(name)
    except SystemExit as exc:
        # Match the old subprocess semantics: exit 0 (or None) is success.
        if exc.code is None or exc.code == 0:
            emit(index - 3, True)
        else:
            emit(index - 3, False, "SystemExit: %r" % (exc.code,))
    except BaseException:
        import traceback
        emit(index - 3, False, traceback.format_exc()[-800:])
    else:
        emit(index - 3, True)
"""


def _import_batch(
    root: Path,
    base: Path,
    modules: list[str],
    timeout: float,
    max_output_bytes: int,
) -> tuple[list[tuple[bool, str] | None], str | None]:
    """Import ``modules`` in one interpreter.

    Returns ``(outcomes, crashed)``: ``outcomes[i]`` is ``(ok, detail)`` when
    module *i* flushed a result and ``None`` when it never ran (the
    interpreter crashed first); ``crashed`` names the first module that
    never ran.
    """
    handle, raw = tempfile.mkstemp(prefix="codeproof-imports-", suffix=".jsonl")
    os.close(handle)
    results_path = Path(raw)
    try:
        run_bounded(
            [
                sys.executable,
                "-c",
                IMPORT_DRIVER,
                str(results_path),
                str(base),
                *modules,
            ],
            cwd=root,
            timeout=timeout,
            max_output_bytes=min(max_output_bytes, 8192),
        )
        try:
            lines = results_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except OSError:
            lines = []
    finally:
        try:
            results_path.unlink()
        except OSError:
            pass
    outcomes: list[tuple[bool, str] | None] = [None for _ in modules]
    for line in lines[: len(modules)]:
        parts = line.split("\0")
        if len(parts) != 3:
            continue
        try:
            index = int(parts[0])
            ok = parts[1] == "1"
            detail = bytes.fromhex(parts[2]).decode("utf-8", errors="replace")
        except ValueError:
            continue
        if not 0 <= index < len(modules):
            continue
        outcomes[index] = (ok, detail[-800:])
    crashed = next(
        (modules[index] for index, outcome in enumerate(outcomes) if outcome is None),
        None,
    )
    return outcomes, crashed


def imports(
    root: Path,
    sources: list[str],
    timeout: int,
    max_output_bytes: int = 2_000_000,
) -> CheckResult:
    started = time.perf_counter()
    findings: list[Finding] = []
    count = 0
    grouped: dict[Path, list[tuple[Path, str]]] = {}
    for path, base in python_files(root, sources):
        if path.name == "__init__.py":
            continue
        module = ".".join(path.relative_to(base).with_suffix("").parts)
        grouped.setdefault(base, []).append((path, module))
        count += 1

    def remaining() -> float:
        return timeout - (time.perf_counter() - started)

    def timed_out() -> CheckResult:
        return CheckResult(
            name="imports",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            findings=findings,
            summary=f"timed out after {timeout}s",
        )

    def record(path: Path, module: str, ok: bool, detail: str, crashed: bool) -> None:
        if ok:
            return
        if crashed:
            message = f"importing {module} crashed the interpreter"
        else:
            message = detail or "failed"
        findings.append(
            Finding(
                level="error",
                message=message[-800:],
                path=str(path.relative_to(root)),
                rule="import",
            )
        )

    for base, entries in grouped.items():
        pending = entries
        while pending:
            if remaining() <= 0:
                return timed_out()
            batch, pending = pending[:IMPORT_BATCH], pending[IMPORT_BATCH:]
            try:
                outcomes, crashed = _import_batch(
                    root,
                    base,
                    [module for _, module in batch],
                    remaining(),
                    max_output_bytes,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                if isinstance(exc, subprocess.TimeoutExpired):
                    return timed_out()
                return CheckResult(
                    name="imports",
                    status=Status.error,
                    duration_seconds=round(time.perf_counter() - started, 3),
                    findings=findings,
                    summary=str(exc),
                )
            crash_index = (
                next(
                    index
                    for index, (path, module) in enumerate(batch)
                    if module == crashed
                )
                if crashed is not None
                else None
            )
            last_attempted = crash_index if crash_index is not None else len(batch) - 1
            suspects: list[tuple[Path, str]] = []
            for index, (path, module) in enumerate(batch):
                if index > last_attempted:
                    break
                outcome = outcomes[index]
                if outcome is None or outcome[0] is False:
                    suspects.append((path, module))
            if crash_index is not None:
                # Modules after the crash were never attempted: queue them.
                pending = batch[crash_index + 1 :] + pending
            for path, module in suspects:
                if remaining() <= 0:
                    return timed_out()
                try:
                    verified, verified_crash = _import_batch(
                        root, base, [module], remaining(), max_output_bytes
                    )
                except (subprocess.TimeoutExpired, OSError) as exc:
                    if isinstance(exc, subprocess.TimeoutExpired):
                        return timed_out()
                    return CheckResult(
                        name="imports",
                        status=Status.error,
                        duration_seconds=round(time.perf_counter() - started, 3),
                        findings=findings,
                        summary=str(exc),
                    )
                outcome = verified[0]
                if outcome is not None and outcome[0]:
                    continue
                if outcome is not None and outcome[1] == IMPORT_PRELOADED:
                    # Nothing else ran in this pristine interpreter, so the
                    # name can never resolve to the project module (a
                    # builtin/stdlib name); the old per-module run agreed.
                    continue
                ok, detail = outcome if outcome is not None else (False, "")
                record(path, module, ok, detail, outcome is None)
    return CheckResult(
        name="imports",
        status=Status.failed
        if findings
        else (Status.passed if count else Status.skipped),
        duration_seconds=round(time.perf_counter() - started, 3),
        summary=f"{count} modules checked; {len(findings)} failed",
        findings=findings,
        evidence={"modules_checked": count},
    )


def _coverage_threshold(cfg: str | None) -> tuple[float, bool] | None:
    """Parse coverage config: ``[<threshold>]`` or ``run[:<threshold>]``.

    Returns ``(threshold, generate)`` or None when the value is neither a
    number nor the ``run`` form — an explicit unavailable beats silently
    falling back to a default the policy never asked for.
    """
    if not cfg or not cfg.strip():
        return 70.0, False
    text = cfg.strip()
    generate = False
    if text == "run":
        return 70.0, True
    if text.startswith("run:"):
        generate = True
        text = text[4:].strip()
        if not text:
            return 70.0, True
    try:
        return float(text), generate
    except ValueError:
        return None


def coverage(
    root: Path,
    sources: list[str],
    cfg: str | None,
    tests: list[str] | None = None,
    timeout: int = 300,
    max_output_bytes: int = 2_000_000,
) -> CheckResult:
    """Ingest coverage.xml, optionally generating it first (`run:` config).

    Generation executes the test suite via ``coverage run -m pytest`` and
    overwrites ``coverage.xml`` at the root; the workspace classes this
    check as code-executing for exactly that reason. A non-zero generation
    exit fails the check even when a (partial) report was produced, so
    partial coverage can never masquerade as a pass.
    """
    started = time.perf_counter()
    parsed = _coverage_threshold(cfg)
    if parsed is None:
        return CheckResult(
            name="coverage",
            status=Status.unavailable,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary=(
                "Coverage config must be a threshold or run[:threshold]: "
                f"{(cfg or '')[:120]}"
            ),
        )
    threshold, generate = parsed
    generation_evidence: dict[str, Any] = {}
    generation_output = ""
    if generate:
        if not shutil.which("coverage"):
            return CheckResult(
                name="coverage",
                status=Status.unavailable,
                duration_seconds=round(time.perf_counter() - started, 3),
                summary="coverage is not installed; install codeproof-ai[checkers]",
            )
        test_args = [x for x in (tests or []) if (root / x).exists()] or ["."]
        gen_cmd = ["coverage", "run", "-m", "pytest", *test_args, "-q"]
        try:
            gen = run_bounded(
                gen_cmd,
                cwd=root,
                timeout=timeout,
                max_output_bytes=max_output_bytes,
                env={**os.environ, "NO_COLOR": "1"},
            )
        except subprocess.TimeoutExpired:
            return CheckResult(
                name="coverage",
                status=Status.error,
                duration_seconds=round(time.perf_counter() - started, 3),
                summary=f"Coverage generation timed out after {timeout}s",
            )
        except OSError as exc:
            return CheckResult(
                name="coverage",
                status=Status.error,
                duration_seconds=round(time.perf_counter() - started, 3),
                summary=f"Coverage generation failed to start: {exc}",
            )
        generation_evidence = {
            "generated": True,
            "generation_exit_code": gen.returncode,
            "generation_command": gen_cmd,
        }
        if gen.truncated:
            generation_evidence["generation_output_truncated"] = True
        generation_output = (gen.stdout or "") + (
            "\n" + gen.stderr if gen.stderr else ""
        )
        # `coverage run` writes a data file, not XML: convert even when the
        # test run failed, so partial coverage is ingested (and the check
        # still fails on the generation exit code below).
        try:
            xml_run = run_bounded(
                ["coverage", "xml", "-o", "coverage.xml"],
                cwd=root,
                timeout=timeout,
                max_output_bytes=max_output_bytes,
                env={**os.environ, "NO_COLOR": "1"},
            )
            generation_evidence["generation_xml_exit_code"] = xml_run.returncode
            generation_output += (xml_run.stdout or "") + (
                "\n" + xml_run.stderr if xml_run.stderr else ""
            )
        except (subprocess.TimeoutExpired, OSError):
            generation_evidence["generation_xml_exit_code"] = -1
    candidates = [root / "coverage.xml"]
    for src in sources:
        candidates.append(root / src / "coverage.xml")
    path = next((p for p in candidates if p.is_file()), None)
    if path is None:
        if generate:
            return CheckResult(
                name="coverage",
                status=Status.error,
                duration_seconds=round(time.perf_counter() - started, 3),
                summary=(
                    f"Coverage generation (exit {generation_evidence.get('generation_exit_code')}) "
                    "did not produce coverage.xml"
                ),
                evidence=generation_evidence,
                raw_output=generation_output[-50000:] or None,
            )
        return CheckResult(
            name="coverage",
            status=Status.unavailable,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary="Requires coverage.xml at the project root",
        )
    try:
        # Bounded read: the cap is a memory bound, not just a post-hoc check.
        with path.open("rb") as handle:
            xml_bytes = handle.read(MAX_COVERAGE_XML_BYTES + 1)
    except OSError as exc:
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary=f"Could not read coverage.xml: {exc}",
        )
    if len(xml_bytes) > MAX_COVERAGE_XML_BYTES:
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary=f"coverage.xml exceeds the {MAX_COVERAGE_XML_BYTES}-byte limit",
        )
    # Expat auto-detects UTF-16/UTF-32/EBCDIC, so a byte search for the DTD
    # marker is not enough (UTF-16 interleaves NULs). Require UTF-8 - the only
    # encoding coverage.py writes - reject NULs (present in every UTF-16/32
    # ASCII document), and only then look for DTD/entity declarations.
    try:
        xml_text = xml_bytes.decode("utf-8-sig")
    except UnicodeError:
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary="coverage.xml is not UTF-8; refusing to parse",
        )
    if "\x00" in xml_text:
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary="coverage.xml contains NUL bytes; refusing to parse",
        )
    if re.search(r"<!(?:doctype|entity)", xml_text, re.IGNORECASE):
        # ElementTree expands internal entities, so a crafted file could
        # exhaust memory ("billion laughs"). coverage.py never writes these.
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary="coverage.xml contains a DTD or entity declaration; refusing",
        )
    try:
        # Only UTF-8 without NULs reaches here, and DTD/entities are rejected,
        # so expansion attacks are off the table.
        root_el = ET.fromstring(xml_bytes)  # nosec B314
    except ET.ParseError as exc:
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary=f"Could not parse coverage.xml: {exc}",
        )
    try:
        line_rate = float(root_el.get("line-rate", "0"))
        branch_rate = float(root_el.get("branch-rate", "0"))
    except ValueError:
        line_rate = 0.0
        branch_rate = 0.0
    lines_valid = int(root_el.get("lines-valid", "0") or 0)
    lines_covered = int(root_el.get("lines-covered", "0") or 0)
    findings = []
    for cls in root_el.iter("class"):
        filename = cls.get("filename")
        try:
            cls_line_rate = float(cls.get("line-rate", "1"))
        except ValueError:
            cls_line_rate = 1.0
        if cls_line_rate * 100 < threshold and filename:
            findings.append(
                Finding(
                    level="warning",
                    message=f"Line coverage {cls_line_rate * 100:.1f}% is below {threshold:g}%",
                    path=filename,
                    rule="coverage",
                )
            )
    findings = findings[:20]
    passed = line_rate * 100 >= threshold
    summary = f"Line coverage {line_rate * 100:.1f}%, branch coverage {branch_rate * 100:.1f}%"
    if generate:
        generation_exit = generation_evidence.get("generation_exit_code")
        summary += f"; generated via coverage run (exit {generation_exit})"
        if generation_exit != 0:
            # Partial coverage from a crashed/interrupted test run must not
            # pass on the strength of whatever lines happened to execute.
            passed = False
    return CheckResult(
        name="coverage",
        status=Status.passed if passed else Status.failed,
        duration_seconds=round(time.perf_counter() - started, 3),
        summary=summary,
        findings=findings,
        evidence={
            "line_rate": line_rate,
            "branch_rate": branch_rate,
            "lines_covered": lines_covered,
            "lines_valid": lines_valid,
            "threshold": threshold,
            "files_below_threshold": len(findings),
            **generation_evidence,
        },
        raw_output=generation_output[-50000:] or None,
    )
