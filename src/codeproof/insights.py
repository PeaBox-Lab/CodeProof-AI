"""Deterministic, evidence-cited fix guidance from a saved report.

This module is intentionally conservative. It does not use a model, a network
service or repository code execution. It explains reported findings, suggests
review steps, and produces a diff draft only for a tiny allowlist of mechanical
patterns. CodeProof never writes the draft to disk.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .advice import _arg, _command
from .config import SEVERITY_RANK, normalize_severity
from .models import CheckResult, Finding, ScanReport, Status
from .process import run_bounded

SCHEMA_VERSION = "1.0"
MAX_FILE_BYTES = 512_000
# Ruff F401 messages name the bound symbol: "`os` imported but unused".
_UNUSED_NAME = re.compile(r"`([^`]+)` imported but unused")
_PLAIN_IMPORT = re.compile(
    r"^import\s+(?P<name>[A-Za-z_][\w.]*)(?:\s+as\s+(?P<alias>[A-Za-z_]\w*))?$"
)
_FROM_IMPORT = re.compile(r"^from\s+(?P<mod>[A-Za-z_][\w.]*)\s+import\s+(?P<names>.+)$")
_IMPORT_ITEM = re.compile(
    r"^(?P<name>[A-Za-z_][\w.]*)(?:\s+as\s+(?P<alias>[A-Za-z_]\w*))?$"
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
    """Resolve a report path inside root without following symlinks or escaping.

    Ruff's JSON output carries absolute filenames, so absolute paths are
    accepted when they resolve inside the root; relative paths keep the
    stricter no-symlink rule. Anything resolving outside is rejected.
    """
    if not raw_path:
        return None
    candidate = Path(raw_path)
    base = root.resolve()
    try:
        if candidate.is_absolute():
            target = candidate.resolve()
        else:
            original = base / candidate
            if original.is_symlink():
                return None
            target = original.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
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


def _import_rewrite(
    original: str, reported_name: str | None
) -> tuple[str | None, str, str] | None:
    """Map one import line to ``(updated_line_or_None, bound_name, detail)``.

    ``updated_line`` None means delete the whole line. Returns None when
    the line is outside the mechanical allowlist (multi-line imports,
    trailing comments, comma imports, unparsable items) or when the
    reported unused name does not match the parsed bound name.
    """
    line = original.strip()
    plain = _PLAIN_IMPORT.match(line)
    if plain:
        bound = plain.group("alias") or plain.group("name").split(".")[0]
        if reported_name and reported_name != bound:
            return None
        return None, bound, f"removed unused import `{bound}`"
    from_match = _FROM_IMPORT.match(line)
    if not from_match:
        return None
    names_text = from_match.group("names").strip()
    if names_text.startswith("("):
        if not names_text.endswith(")"):
            return None  # multi-line parenthesized import: out of scope
        names_text = names_text[1:-1].strip()
    elif "(" in names_text or ")" in names_text:
        return None
    items: list[tuple[str, str]] = []  # (original item text, bound name)
    for raw_item in names_text.split(","):
        item_text = raw_item.strip()
        if not item_text:
            continue
        item = _IMPORT_ITEM.match(item_text)
        if not item:
            return None
        items.append((item_text, item.group("alias") or item.group("name")))
    if not items:
        return None
    if len(items) == 1:
        if reported_name and reported_name != items[0][1]:
            return None
        return None, items[0][1], f"removed unused import `{items[0][1]}`"
    if not reported_name:
        return None  # multi-name removal needs the reported symbol
    remaining = [text for text, bound in items if bound != reported_name]
    if len(remaining) == len(items):
        return None
    if not remaining:
        return None, reported_name, f"removed unused import `{reported_name}`"
    rewritten = f"from {from_match.group('mod')} import {', '.join(remaining)}"
    return rewritten, reported_name, f"removed `{reported_name}` from multi-name import"


# Rules whose Ruff fix is classified *safe* by Ruff itself: applied by a
# plain `ruff check --fix` on a temp copy, never with `--unsafe-fixes`.
# RET504/SIM105 look similar but are unsafe-only and stay excluded.
# RUF100 is safe in a full Ruff run but is excluded here: drafts run Ruff
# with `--select <rule>`, and with only RUF100 selected every noqa looks
# unused (a needed directive gets stripped), which a full-context run does
# not do. Verified by probing before allowlisting.
SAFE_RUFF_FIX_RULES = frozenset(
    {
        "F541",
        "W605",
        "E713",
        "E714",
        "RET505",
        "RET506",
        "UP032",
        "UP034",
        "UP039",
        "PIE790",
        "F632",
        "UP008",
    }
)


def _line_ending(line: str) -> str:
    return line[len(line.rstrip("\r\n")) :]


# Above this many lines a mixed-ending file is aligned by content matching
# (linear) instead of difflib: SequenceMatcher is quadratic in the worst case
# and autojunk does not save it (repeats just under its 1% threshold evade
# it - 10k adversarial lines took 11s), so the guard is the real bound.
# Measured worst case just below it: ~0.1s.
MAX_ENDING_ALIGNMENT_LINES = 2_000


def _preserve_endings_by_content(
    original_lines: list[str], fixed_lines: list[str], dominant: str
) -> str:
    """Linear fallback for huge mixed-ending files.

    Greedy content matching (FIFO per content) instead of an alignment;
    exact when line content is unique, which is the norm.
    """
    available: dict[str, list[str]] = {}
    for line in original_lines:
        available.setdefault(line.rstrip("\r\n"), []).append(_line_ending(line))
    cursor: dict[str, int] = {}
    result: list[str] = []
    last = len(fixed_lines) - 1
    for j, line in enumerate(fixed_lines):
        content = line.rstrip("\r\n")
        own = _line_ending(line)
        endings = available.get(content)
        position = cursor.get(content, 0)
        if endings is not None and position < len(endings):
            # Content matches: keep that occurrence's original ending,
            # even when the fixed line has none (same as the matcher path).
            ending = endings[position]
            cursor[content] = position + 1
        elif own:
            # Unmatched line: Ruff's own ending is normalized, so the
            # file's dominant ending is the better guess.
            ending = dominant or own
        else:
            ending = ""
        if not ending and j < last:
            ending = dominant or own
        result.append(content + ending)
    return "".join(result)


def _preserve_line_endings(original: str, fixed: str) -> str:
    """Re-attach the original file's per-line endings to Ruff's output.

    Ruff normalizes line endings on the temp copy, so writing its output
    verbatim would rewrite untouched lines of a mixed-ending file. Equal
    lines keep their original bytes; changed lines reuse the ending of the
    line they replace, and inserted lines use the file's dominant ending.
    Uniform-ending files (the common case) take a linear path; mixed
    endings align lines only below MAX_ENDING_ALIGNMENT_LINES and fall back
    to linear content matching above it.
    """
    original_lines = original.splitlines(keepends=True)
    fixed_lines = fixed.splitlines(keepends=True)
    distinct = {_line_ending(line) for line in original_lines} - {""}
    if len(distinct) <= 1:
        ending = next(iter(distinct), "")
        if not ending:
            return fixed
        return "".join(
            line.rstrip("\r\n") + ending if _line_ending(line) else line
            for line in fixed_lines
        )
    crlf = original.count("\r\n")
    lf = original.count("\n") - crlf
    dominant = "\r\n" if crlf >= lf else "\n"
    if max(len(original_lines), len(fixed_lines)) > MAX_ENDING_ALIGNMENT_LINES:
        return _preserve_endings_by_content(original_lines, fixed_lines, dominant)
    matcher = difflib.SequenceMatcher(
        None,
        [line.rstrip("\r\n") for line in original_lines],
        [line.rstrip("\r\n") for line in fixed_lines],
    )
    result: list[str] = []
    last = len(fixed_lines) - 1
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for i, j in zip(range(i1, i2), range(j1, j2), strict=True):
                content = original_lines[i].rstrip("\r\n")
                ending = _line_ending(original_lines[i])
                if not ending and j < last:
                    # The original last line lost its newline; it is no
                    # longer last after the fix, so keep the fixed one.
                    ending = _line_ending(fixed_lines[j]) or dominant
                result.append(content + ending)
            continue
        for offset, j in enumerate(range(j1, j2)):
            line = fixed_lines[j]
            content = line.rstrip("\r\n")
            own = _line_ending(line)
            if not own:
                ending = ""
            elif i1 + offset < i2:
                ending = _line_ending(original_lines[i1 + offset]) or own
            else:
                ending = dominant or own
            result.append(content + ending)
    return "".join(result)


# Above this many lines the display diff becomes a bounded positional
# preview instead of difflib's exact diff: SequenceMatcher is quadratic in
# the worst case (a whole-file change), and the diff is display-only - the
# draft applies replacement_text, never the diff.
MAX_DIFF_ALIGNMENT_LINES = 10_000
MAX_PREVIEW_LINES = 60


def _preview_diff(
    original_lines: list[str], fixed_lines: list[str], relative: str
) -> str:
    """Bounded, positional diff preview for very large files.

    Aligns by position (common prefix and suffix trimmed) instead of by
    content, so it never runs the quadratic matcher; the body is capped at
    MAX_PREVIEW_LINES lines and marked truncated when it was cut. This is
    not a patch - below MAX_DIFF_ALIGNMENT_LINES the exact diff is used.
    """
    common = min(len(original_lines), len(fixed_lines))
    prefix = 0
    while prefix < common and original_lines[prefix] == fixed_lines[prefix]:
        prefix += 1
    suffix = 0
    while (
        suffix < common - prefix
        and original_lines[len(original_lines) - 1 - suffix]
        == fixed_lines[len(fixed_lines) - 1 - suffix]
    ):
        suffix += 1
    removed = original_lines[prefix : len(original_lines) - suffix]
    added = fixed_lines[prefix : len(fixed_lines) - suffix]
    if not removed and not added:
        return ""
    old_start = prefix + 1 if removed else prefix
    new_start = prefix + 1 if added else prefix
    old_range = f"{old_start}" if len(removed) == 1 else f"{old_start},{len(removed)}"
    new_range = f"{new_start}" if len(added) == 1 else f"{new_start},{len(added)}"
    out = [
        f"--- a/{relative}\n",
        f"+++ b/{relative}\n",
        f"@@ -{old_range} +{new_range} @@\n",
    ]
    shown = 0
    for marker, lines in (("-", removed), ("+", added)):
        for index, line in enumerate(lines):
            if shown >= MAX_PREVIEW_LINES:
                break
            out.append(marker + line)
            if not line.endswith("\n"):
                # splitlines() also splits on form feeds, so only the last
                # line of the file can genuinely be missing its newline.
                out.append("\n")
                if suffix == 0 and index == len(lines) - 1:
                    out.append("\\ No newline at end of file\n")
            shown += 1
    if shown < len(removed) + len(added):
        out.append(
            f"... preview truncated: {len(removed)} removed, {len(added)} added\n"
        )
    return "".join(out)


def _unified_diff(original_text: str, fixed_text: str, relative: str) -> str:
    """Exact unified diff, with a bounded preview for very large files.

    Below MAX_DIFF_ALIGNMENT_LINES the output is byte-identical to
    difflib.unified_diff(..., n=2). Above it a positional, capped preview
    is shown instead: SequenceMatcher is quadratic in the worst case and
    the diff is display-only.
    """
    original_lines = original_text.splitlines(keepends=True)
    fixed_lines = fixed_text.splitlines(keepends=True)
    if max(len(original_lines), len(fixed_lines)) > MAX_DIFF_ALIGNMENT_LINES:
        return _preview_diff(original_lines, fixed_lines, relative)
    return "".join(
        difflib.unified_diff(
            original_lines,
            fixed_lines,
            fromfile=f"a/{relative}",
            tofile=f"b/{relative}",
            n=2,
        )
    )


def _ruff_fix_draft(
    root: Path, result: CheckResult, finding: Finding, rule: str
) -> dict[str, Any] | None:
    """Draft a fix produced by Ruff itself on a temp copy of the file.

    The repository file is never touched during generation: the original
    bytes are copied to a temp tree (mirroring the root Ruff config when
    present so the fix matches in-repo behavior for the common layout),
    `ruff check --select <rule> --fix` runs there, and the resulting diff
    plus a whole-file SHA-256 become the draft. Application re-checks
    the hash, so any drift fails closed. Nested per-directory configs
    are not mirrored — a documented limitation of the temp-copy approach.
    Only rules with Ruff-classified safe fixes are allowlisted here.
    """
    target = _source_file(root, finding.path)
    if target is None or not shutil.which("ruff"):
        return None
    try:
        original_bytes = target.read_bytes()
    except OSError:
        return None
    relative = target.relative_to(root.resolve()).as_posix()
    try:
        with tempfile.TemporaryDirectory(prefix="codeproof-fix-") as tmp:
            tmp_root = Path(tmp)
            tmp_file = tmp_root / relative
            tmp_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file.write_bytes(original_bytes)
            for name in ("ruff.toml", ".ruff.toml", "pyproject.toml"):
                config = root.resolve() / name
                if config.is_file() and not config.is_symlink():
                    try:
                        (tmp_root / name).write_bytes(config.read_bytes())
                    except OSError:
                        pass
            try:
                run_bounded(
                    ["ruff", "check", "--select", rule, "--fix", str(tmp_file)],
                    cwd=tmp_root,
                    timeout=30,
                    max_output_bytes=1_000_000,
                    env={**os.environ, "NO_COLOR": "1"},
                )
            except (OSError, subprocess.TimeoutExpired):
                return None
            fixed_bytes = tmp_file.read_bytes()
    except OSError:
        return None
    if len(fixed_bytes) > MAX_FILE_BYTES:
        return None
    # Ruff may normalize CRLF line endings while fixing; a difference in
    # endings alone is not a fixable change.
    if fixed_bytes.replace(b"\r\n", b"\n") == original_bytes.replace(b"\r\n", b"\n"):
        return None
    try:
        original_text = original_bytes.decode("utf-8")
        fixed_text = fixed_bytes.decode("utf-8")
    except UnicodeError:
        return None
    fixed_text = _preserve_line_endings(original_text, fixed_text)
    diff = _unified_diff(original_text, fixed_text, relative)
    if not diff:
        return None
    line_no = int(finding.line or 1)
    original_lines = original_text.splitlines()
    first_line = (
        original_lines[line_no - 1] if 1 <= line_no <= len(original_lines) else ""
    )
    if rule == "I001":
        kind, detail = "sort_imports", "sorted import block (ruff I001)"
    else:
        kind, detail = "ruff_safe_fix", f"applied ruff safe fix ({rule})"
    return {
        "kind": kind,
        "rule": rule,
        "path": relative,
        "line": line_no,
        "original": first_line,
        "updated_line": None,
        "bound_name": "",
        "detail": detail,
        "diff": diff,
        "applied": False,
        "warning": "Review and apply manually; CodeProof does not write source files.",
        "expected_sha256": hashlib.sha256(original_bytes).hexdigest(),
        "replacement_text": fixed_text,
        "replacement_crlf": False,
    }


def _fix_draft(
    root: Path | None, result: CheckResult, finding: Finding | None
) -> dict[str, Any] | None:
    """Generate a diff for one narrow, mechanical pattern; never apply it.

    Allowlist: (a) single physical line unused-import removal for
    plain/aliased/multi-name from-imports where the symbol Ruff reported
    is removed (draft carries the replacement line or None for deletion);
    (b) I001 import sorting and SAFE_RUFF_FIX_RULES, via Ruff itself on a
    temp copy (whole-file drafts guarded by SHA-256). `codeproof fix`
    applies exactly what was previewed, with drift checks against the
    original line/file.
    """
    if root is None or finding is None:
        return None
    rule = str(finding.rule or "").upper()
    if result.name != "ruff" or rule not in {"F401", "I001"} | SAFE_RUFF_FIX_RULES:
        return None
    if rule != "F401":
        return _ruff_fix_draft(root, result, finding, rule)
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
    name_match = _UNUSED_NAME.search(finding.message or "")
    rewrite = _import_rewrite(
        original.rstrip("\r\n"), name_match.group(1) if name_match else None
    )
    if rewrite is None:
        return None
    updated_line, bound_name, detail = rewrite
    if updated_line is None:
        updated = lines[: finding.line - 1] + lines[finding.line :]
    else:
        newline = "\n" if original.endswith("\n") else ""
        updated = (
            lines[: finding.line - 1] + [updated_line + newline] + lines[finding.line :]
        )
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
        "rule": "F401",
        "path": relative,
        "line": finding.line,
        "original": original.rstrip("\r\n"),
        "updated_line": updated_line,
        "bound_name": bound_name,
        "detail": detail,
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
