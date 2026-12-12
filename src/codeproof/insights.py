"""Deterministic, evidence-cited fix guidance from a saved report.

This module is intentionally conservative. It does not use a model, a network
service or repository code execution. It explains reported findings, suggests
review steps, and produces a diff draft only for a tiny allowlist of mechanical
patterns. CodeProof never writes the draft to disk.
"""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path
from typing import Any

from .advice import _arg, _command
from .config import SEVERITY_RANK, normalize_severity
from .models import CheckResult, Finding, ScanReport, Status

SCHEMA_VERSION = "1.0"
MAX_FILE_BYTES = 512_000
_IMPORT_LINE = re.compile(
    r"^(?:import\s+[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*"
    r"|from\s+[A-Za-z_][\w.]*\s+import\s+[A-Za-z_]\w*)\s*$"
)


def _short(value: Any, limit: int = 240) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _citation(result: CheckResult, finding: Finding | None = None) -> str:
    """Cite the saved check output; never rewrite the tool's message."""
    if finding is not None:
        location = finding.path or "no file"
        if finding.line:
            location += f":{finding.line}"
        label = finding.rule or normalize_severity(finding.level)
        return f"{result.name} · {label} · {location}: {_short(finding.message)}"
    summary = result.summary or "no summary recorded"
    return f"{result.name} · {result.status.value} · summary: {_short(summary)}"


def _why(tool: str, rule: str) -> str:
    rule = rule.upper()
    if tool == "ruff" and rule == "F401":
        return (
            "Unused imports add noise and can hide dependency problems. "
            "Removing one is mechanical, but confirm the symbol is not needed elsewhere."
        )
    if tool == "ruff":
        return (
            "Ruff found a lint violation; the cited line is the place to inspect first."
        )
    if tool == "mypy":
        return (
            "A type inconsistency is a release risk because callers and tools cannot "
            "rely on the declared contract."
        )
    if tool == "pytest":
        return "A test did not pass; the saved output is the starting point for reproduction."
    if tool in {"bandit", "semgrep"}:
        return "A security pattern was reported; review the context before accepting or suppressing it."
    if tool == "pip-audit":
        return "A dependency advisory was reported; transitive impact needs a maintainer decision."
    if tool == "syntax":
        return (
            "Python cannot parse this source, so downstream checks cannot evaluate it."
        )
    return "The check reported this finding; it stays in the report until fixed or explicitly accepted."


def _steps(result: CheckResult, finding: Finding | None) -> list[str]:
    tool = result.name
    rule = str(finding.rule if finding and finding.rule else "").upper()
    command = _command(result, finding)
    if tool == "ruff" and rule == "F401":
        return [
            f"Search this file for the imported symbol before removing it: {command}",
            "Delete the flagged import line if the symbol is truly unused, or use it.",
            f"Rerun `{command}` to confirm the finding is gone.",
        ]
    if tool == "ruff":
        return [
            f"Open the cited line and apply the rule's suggested change: {command}",
            f"Rerun `{command}` before accepting the change.",
        ]
    if tool == "mypy":
        return [
            f"Reproduce with `{command}`.",
            "Correct the annotation or the value at the cited line, not just the error text.",
            f"Rerun `{command}` and check nearby call sites.",
        ]
    if tool == "pytest":
        return [
            f"Reproduce with `{command}`.",
            "Read the cited assertion or traceback, then change the code or the expectation with a reviewable reason.",
            f"Rerun `{command}` before updating the baseline.",
        ]
    if tool in {"bandit", "semgrep"}:
        return [
            f"Inspect the cited pattern with `{command}`.",
            "Use a safer API where possible; any suppression needs a written justification.",
            f"Rerun `{command}` after the change.",
        ]
    if tool == "pip-audit":
        return [
            "Identify the advisory and affected pinned version in the cited output.",
            "Upgrade the lockfile entry to a fixed version, then review transitive impacts.",
            f"Rerun `{command}` with network approval in an isolated runner.",
        ]
    if tool == "syntax":
        return [
            "Open the cited file at the reported line and correct the parse error.",
            f"Rerun `{command}` before broader checks.",
        ]
    return [
        f"Reproduce the finding with `{command}`.",
        "Decide whether to fix, justify or accept the cited evidence.",
        f"Rerun `{command}` after any change.",
    ]


def _source_file(root: Path, raw_path: str | None) -> Path | None:
    """Resolve a report path inside root without following symlinks or escaping."""
    if not raw_path:
        return None
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return None
    base = root.resolve()
    original = base / candidate
    if original.is_symlink():
        return None
    target = original.resolve()
    if target != base and base not in target.parents:
        return None
    if not target.is_file():
        return None
    try:
        if target.stat().st_size > MAX_FILE_BYTES:
            return None
        return target
    except OSError:
        return None


def _fix_draft(
    root: Path | None, result: CheckResult, finding: Finding | None
) -> dict[str, Any] | None:
    """Generate a diff for one narrow, mechanical pattern; never apply it."""
    if root is None or finding is None:
        return None
    if result.name != "ruff" or str(finding.rule or "").upper() != "F401":
        return None
    target = _source_file(root, finding.path)
    if target is None or not finding.line or finding.line < 1:
        return None
    try:
        lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
    except (OSError, UnicodeError):
        return None
    if finding.line > len(lines):
        return None
    original = lines[finding.line - 1]
    if not _IMPORT_LINE.match(original.rstrip("\r\n")):
        return None
    updated = lines[: finding.line - 1] + lines[finding.line :]
    relative = target.relative_to(root.resolve()).as_posix()
    diff = "".join(
        difflib.unified_diff(
            lines,
            updated,
            fromfile=f"a/{relative}",
            tofile=f"b/{relative}",
            n=2,
        )
    )
    if not diff:
        return None
    return {
        "kind": "remove_unused_import",
        "path": relative,
        "line": finding.line,
        "original": original.rstrip("\r\n"),
        "diff": diff,
        "applied": False,
        "warning": "Review and apply manually; CodeProof does not write source files.",
    }


def _suppression_draft(
    result: CheckResult, finding: Finding | None
) -> dict[str, Any] | None:
    """Draft a policy suppression entry for review; never writes policy.

    Offered only when no mechanical fix draft exists and the finding is
    not already suppressed. The snippet targets the exact file so a human
    can review scope before adding it to .codeproof.yml.
    """
    if finding is None or finding.suppressed or not finding.path:
        return None
    path = finding.path.replace("\\", "/")
    if path.startswith(("/", "~")) or ".." in Path(path).parts:
        return None
    lines = ["suppressions:", f"  - tool: {result.name}"]
    if finding.rule:
        lines.append(f"    rule: {json.dumps(finding.rule)}")
    lines.append(f"    path: {json.dumps(path)}")
    return {
        "kind": "suppression_policy",
        "path": path,
        "line": finding.line or 1,
        "original": "",
        "diff": "\n".join(lines) + "\n",
        "applied": False,
        "warning": (
            "Draft only: review scope and justification, then add this to "
            ".codeproof.yml yourself; CodeProof does not write policy files. "
            "Suppressed findings stay visible but cannot block the severity gate."
        ),
    }


def _insight(
    result: CheckResult, finding: Finding | None, root: Path | None
) -> dict[str, Any]:
    rule = str(finding.rule if finding and finding.rule else "")
    severity = normalize_severity(finding.level) if finding else "info"
    citations = [_citation(result, finding)]
    if result.summary:
        summary_citation = f"{result.name} summary: {_short(result.summary)}"
        if summary_citation not in citations:
            citations.append(summary_citation)
    draft = _fix_draft(root, result, finding) or _suppression_draft(result, finding)
    return {
        "tool": result.name,
        "rule": rule,
        "status": result.status.value,
        "severity": severity,
        "title": (
            f"{result.name}: {rule or severity} "
            f"at {_arg(finding.path) if finding else 'check output'}"
        ),
        "why": _why(result.name, rule),
        "steps": _steps(result, finding),
        "citations": citations[:3],
        "fix_draft": draft,
        "confidence": "pattern-based; review required",
    }


def _rank(entry: tuple[CheckResult, Finding | None]) -> tuple[float, float, float, str]:
    result, finding = entry
    level = normalize_severity(finding.level) if finding else "info"
    return (
        -SEVERITY_RANK.get(level, 2),
        -int(result.required),
        -result.weight,
        result.name,
    )


def insights_for(
    report: ScanReport, root: Path | None = None, limit: int = 12
) -> dict[str, Any]:
    """Build evidence-cited guidance. Purely read-only and deterministic."""
    if not 1 <= limit <= 20:
        raise ValueError("limit must be between 1 and 20")
    entries: list[tuple[CheckResult, Finding | None]] = []
    for result in report.results:
        for finding in result.findings:
            entries.append((result, finding))
        if result.status != Status.passed and not result.findings:
            entries.append((result, None))
    entries.sort(key=_rank)
    insights = [_insight(result, finding, root) for result, finding in entries[:limit]]
    drafts = sum(1 for item in insights if item["fix_draft"] is not None)
    return {
        "schema_version": SCHEMA_VERSION,
        "source": f"schema {report.schema_version} report from CodeProof {report.codeproof_version}",
        "note": (
            "Deterministic guidance from saved evidence. No model, network call or "
            "code execution was used; review every suggestion before applying it."
        ),
        "counts": {
            "findings": sum(len(result.findings) for result in report.results),
            "insights": len(insights),
            "fix_drafts": drafts,
        },
        "limitations": [
            "Diff drafts are generated only for a small allowlist of mechanical patterns.",
            "CodeProof never writes source files; apply any draft yourself after review.",
        ],
        "insights": insights,
    }
