"""Tool boundaries: normalize findings and contain process failures."""

import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from .config import normalize_severity
from .files import python_files
from .models import CheckResult, Finding, Status
from .process import run_bounded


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


def parse_findings(name: str, output: str) -> list[Finding]:
    """Retain raw evidence if a tool emits text or an unfamiliar JSON schema."""
    import re

    if name == "mypy":
        findings = []
        for match in re.finditer(
            r"^(.+?):(\d+)(?::\d+)?:\s*(error|warning|note):\s*(.*?)(?:\s+\[([^\]]+)\])?$",
            output,
            re.MULTILINE,
        ):
            path, line, severity, message, code = match.groups()
            findings.append(
                Finding(
                    level=normalize_severity(severity),
                    message=message,
                    path=path,
                    line=int(line),
                    rule=code,
                )
            )
        return findings
    if name == "pytest":
        findings = []
        for line in output.splitlines():
            failure = re.match(r"^FAILED\s+(.+?)(?:\s+-\s+(.*))?$", line.strip())
            if failure:
                node, reason = failure.groups()
                findings.append(
                    Finding(
                        level="error",
                        message=reason or "test failed",
                        path=node.split("::")[0],
                        rule="pytest",
                    )
                )
        return findings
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
            return parsed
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
            return parsed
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
            return parsed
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
            return parsed
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        ValidationError,
        RecursionError,
    ):
        pass
    return []


LOCKFILES = ("requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock")


def _requirement_line(name: str, version: str) -> str | None:
    """Render a pinned requirement from common lockfile version formats."""
    name = name.strip()
    version = version.strip().strip("\"'")
    if not name or not version or version.startswith(("git+", "file:", "-e")):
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
        return coverage(root, sources, cfg)
    src = [x for x in sources if (root / x).exists()] or ["."]
    commands = {
        "ruff": ["ruff", "check", *src, "--output-format", "json"],
        "mypy": ["mypy", *src, "--no-error-summary"],
        "pytest": [
            "pytest",
            *([x for x in tests if (root / x).exists()] or ["."]),
            "-q",
        ],
        "bandit": ["bandit", "-r", *src, "-f", "json", "-q"],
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
            summary=f"{cmd[0]} is not installed; install codeproof-ai[{'audit' if name == 'pip-audit' else 'checkers'}]",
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
        findings = parse_findings(name, cp.stdout or "")
        if name == "pip-audit" and audit_evidence:
            for finding in findings:
                finding.path = audit_evidence["manifest"]
        evidence: dict[str, Any] = dict(audit_evidence)
        if cp.truncated:
            evidence["output_truncated"] = True
        if name == "pytest":
            import re as _re

            passed_m = _re.search(r"(\d+)\s+passed", cp.stdout or "")
            failed_m = _re.search(r"(\d+)\s+failed", cp.stdout or "")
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
        return CheckResult(
            name=name,
            status=Status.passed if cp.returncode == 0 else Status.failed,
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


def imports(
    root: Path,
    sources: list[str],
    timeout: int,
    max_output_bytes: int = 2_000_000,
) -> CheckResult:
    started = time.perf_counter()
    findings: list[Finding] = []
    count = 0
    for path, base in python_files(root, sources):
        if path.name == "__init__.py":
            continue
        remaining = timeout - (time.perf_counter() - started)
        if remaining <= 0:
            return CheckResult(
                name="imports",
                status=Status.error,
                summary=f"timed out after {timeout}s",
                findings=findings,
            )
        module = ".".join(path.relative_to(base).with_suffix("").parts)
        count += 1
        try:
            cp = run_bounded(
                [
                    sys.executable,
                    "-c",
                    f"import sys;sys.path.insert(0,{str(base)!r});__import__({module!r})",
                ],
                cwd=root,
                timeout=remaining,
                max_output_bytes=min(max_output_bytes, 8192),
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return CheckResult(
                name="imports",
                status=Status.error,
                duration_seconds=round(time.perf_counter() - started, 3),
                findings=findings,
                summary=f"timed out after {timeout}s"
                if isinstance(exc, subprocess.TimeoutExpired)
                else str(exc),
            )
        if cp.returncode:
            findings.append(
                Finding(
                    level="error",
                    message=(
                        (cp.stdout or "") + ("\n" + cp.stderr if cp.stderr else "")
                    )[-800:]
                    or "failed",
                    path=str(path.relative_to(root)),
                    rule="import",
                )
            )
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


def coverage(root: Path, sources: list[str], cfg: str | None) -> CheckResult:
    started = time.perf_counter()
    candidates = [root / "coverage.xml"]
    for src in sources:
        candidates.append(root / src / "coverage.xml")
    path = next((p for p in candidates if p.is_file()), None)
    if path is None:
        return CheckResult(
            name="coverage",
            status=Status.unavailable,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary="Requires coverage.xml at the project root",
        )
    try:
        tree = ET.parse(path)
    except (ET.ParseError, OSError) as exc:
        return CheckResult(
            name="coverage",
            status=Status.error,
            duration_seconds=round(time.perf_counter() - started, 3),
            summary=f"Could not parse coverage.xml: {exc}",
        )
    root_el = tree.getroot()
    try:
        line_rate = float(root_el.get("line-rate", "0"))
        branch_rate = float(root_el.get("branch-rate", "0"))
    except ValueError:
        line_rate = 0.0
        branch_rate = 0.0
    lines_valid = int(root_el.get("lines-valid", "0") or 0)
    lines_covered = int(root_el.get("lines-covered", "0") or 0)
    threshold = 70.0
    if cfg:
        try:
            threshold = float(cfg)
        except ValueError:
            pass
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
    return CheckResult(
        name="coverage",
        status=Status.passed if passed else Status.failed,
        duration_seconds=round(time.perf_counter() - started, 3),
        summary=f"Line coverage {line_rate * 100:.1f}%, branch coverage {branch_rate * 100:.1f}%",
        findings=findings,
        evidence={
            "line_rate": line_rate,
            "branch_rate": branch_rate,
            "lines_covered": lines_covered,
            "lines_valid": lines_valid,
            "threshold": threshold,
            "files_below_threshold": len(findings),
        },
    )
