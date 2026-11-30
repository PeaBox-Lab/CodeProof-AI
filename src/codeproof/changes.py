"""Local git change sets and finding scoping.

Nothing here sends data anywhere. ``git diff`` is read from the working tree,
and untracked files are treated as fully changed because they have no diff.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .models import ChangeReport, ScanReport, ScopedFinding
from .process import run_bounded

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class ChangeSet:
    base: str | None
    staged: bool
    # None means the whole file counts (deletion-only hunk or untracked file).
    files: dict[str, set[int] | None] = field(default_factory=dict)
    available: bool = True
    error: str | None = None


def _relative(path: str) -> str:
    return path.replace("\\", "/").removeprefix("./")


def git_changes(
    root: Path, base: str | None = "HEAD", staged: bool = False
) -> ChangeSet:
    """Read changed paths and new-side line numbers from a local git repo."""
    changes = ChangeSet(base=base, staged=staged)
    if not shutil.which("git"):
        changes.available = False
        changes.error = "git is not installed"
        return changes

    cmd = ["git", "diff", "--no-color", "--unified=0"]
    if staged:
        cmd.append("--cached")
    if base:
        cmd.append(base)
    cmd.append("--")
    try:
        diff = run_bounded(cmd, cwd=root, timeout=30, max_output_bytes=4_000_000)
    except (OSError, subprocess.TimeoutExpired) as exc:
        changes.available = False
        changes.error = str(exc)
        return changes
    if diff.returncode != 0:
        changes.available = False
        changes.error = (diff.stderr or diff.stdout or "git diff failed").strip()[:300]
        return changes

    current: str | None = None
    for line in diff.stdout.splitlines():
        if line.startswith("+++ "):
            value = line[4:].split("\t", 1)[0].strip()
            current = (
                None if value == "/dev/null" else _relative(value.removeprefix("b/"))
            )
            if current:
                changes.files.setdefault(current, set())
            continue
        if line.startswith("@@") and current:
            match = _HUNK.match(line)
            if not match:
                continue
            start = int(match.group(1))
            count = int(match.group(2) or 1)
            if count == 0:
                changes.files[current] = None
            else:
                lines = changes.files.get(current)
                if lines is not None:
                    lines.update(range(start, start + count))

    try:
        untracked = run_bounded(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=root,
            timeout=15,
            max_output_bytes=1_000_000,
        )
        if untracked.returncode == 0:
            for name in untracked.stdout.splitlines():
                path = _relative(name.strip())
                if path:
                    changes.files[path] = None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return changes


def _finding_path(path: str | None, target: str) -> str | None:
    if not path:
        return None
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(Path(target).resolve()).as_posix()
        except (OSError, ValueError):
            return None
    return _relative(path)


def scope_report(
    report: ScanReport, changes: ChangeSet, *, whole_files: bool = False
) -> ChangeReport:
    """Return findings that touch the changed files and lines."""
    limitations = [
        "Scoped to local git changes; the source score and policy describe the "
        "full repository, not the changed subset.",
        "Findings without a file location cannot be scoped and are excluded.",
    ]
    if not changes.available:
        limitations.append(f"Git change set unavailable: {changes.error}")
        return ChangeReport(
            project=report.project,
            base=changes.base,
            staged=changes.staged,
            limitations=limitations,
        )
    if not whole_files:
        limitations.append(
            "Untracked files and deletion-only hunks count as fully changed."
        )

    scoped: list[ScopedFinding] = []
    total = 0
    for check in report.results:
        for finding in check.findings:
            total += 1
            path = _finding_path(finding.path, report.target)
            if path is None or path not in changes.files:
                continue
            lines = changes.files[path]
            if not whole_files and lines is not None and finding.line is not None:
                if finding.line not in lines:
                    continue
            scoped.append(
                ScopedFinding(
                    tool=check.name,
                    level=finding.level,
                    rule=finding.rule,
                    path=path,
                    line=finding.line,
                    message=finding.message,
                )
            )
    scoped.sort(
        key=lambda item: (
            item.tool,
            item.path or "",
            item.line or 0,
            item.rule or "",
            item.message,
        )
    )
    touched = sorted({item.path for item in scoped if item.path})
    return ChangeReport(
        project=report.project,
        base=changes.base,
        staged=changes.staged,
        files_changed=sorted(changes.files),
        findings=scoped,
        summary={
            "files_changed": len(changes.files),
            "findings_total": total,
            "findings_scoped": len(scoped),
            "files_with_findings": touched,
            "scope": "whole-files" if whole_files else "changed-lines",
        },
        limitations=limitations,
    )
