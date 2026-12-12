"""Watch mode: re-run a scan when source or test files change.

Polling is deliberate — no filesystem watcher dependency, so behavior is the
same on Windows, Linux and macOS. Snapshots reuse the traversal exclusions
from :mod:`codeproof.files`/`codeproof.cache`, are bounded in file count, and
compare ``(size, mtime_ns)`` pairs, so a scan never consumes unbounded memory
on very large trees. Watch mode reports evidence only; it never edits files
and its exit state is not a policy gate (use ``codeproof scan`` for that).
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .files import EXCLUDED
from .models import ScanReport

MAX_WATCH_FILES = 50_000


def snapshot(root: Path, paths: list[str]) -> tuple[dict[str, tuple[int, int]], bool]:
    """Return ``{relative_posix_path: (size, mtime_ns)}`` plus a truncation flag."""
    base_root = root.resolve()
    files: dict[str, tuple[int, int]] = {}
    truncated = False
    seen: set[Path] = set()
    for relative in paths:
        base = root / relative
        candidates: list[Path] = []
        if base.is_file():
            candidates = [base]
        elif base.is_dir():
            for directory, folders, names in os.walk(base, followlinks=False):
                folders[:] = sorted(
                    name
                    for name in folders
                    if name not in EXCLUDED
                    and not (Path(directory) / name).is_symlink()
                )
                for name in sorted(names):
                    candidate = Path(directory) / name
                    if not candidate.is_symlink():
                        candidates.append(candidate)
        for candidate in candidates:
            if len(files) >= MAX_WATCH_FILES:
                truncated = True
                return files, truncated
            try:
                resolved = candidate.resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            if resolved in seen or not resolved.is_relative_to(base_root):
                continue
            seen.add(resolved)
            try:
                stat = candidate.stat()
            except OSError:
                continue
            key = resolved.relative_to(base_root).as_posix()
            files[key] = (stat.st_size, stat.st_mtime_ns)
    return files, truncated


def changed_files(
    before: dict[str, tuple[int, int]], after: dict[str, tuple[int, int]]
) -> list[str]:
    """Sorted relative paths that were added, removed, or modified."""
    changed = [
        path for path in set(before) | set(after) if before.get(path) != after.get(path)
    ]
    return sorted(changed)


def watch(
    root: Path,
    paths: list[str],
    scan_once: Callable[[], ScanReport],
    *,
    interval: float = 1.0,
    debounce: float = 0.5,
    max_runs: int = 0,
    sleep: Callable[[float], Any] = time.sleep,
    on_run: Callable[[ScanReport, int], Any] | None = None,
    on_change: Callable[[list[str]], Any] | None = None,
) -> dict[str, Any]:
    """Scan immediately, then re-scan after debounced file changes.

    Runs until :func:`time.sleep` raises ``KeyboardInterrupt`` (normal stop),
    or forever when ``max_runs`` is 0. Returns a small summary dict; the last
    report itself is delivered through ``on_run``.
    """
    runs = 0
    last: ScanReport | None = None
    current, _ = snapshot(root, paths)
    while max_runs <= 0 or runs < max_runs:
        last = scan_once()
        runs += 1
        if on_run is not None:
            on_run(last, runs)
        if max_runs > 0 and runs >= max_runs:
            break
        # Wait for the first change, then keep waiting until the tree is
        # stable for one debounce window so a burst of saves scans once.
        changed: list[str] = []
        while True:
            sleep(interval)
            latest, _ = snapshot(root, paths)
            if latest == current:
                continue
            changed = changed_files(current, latest)
            current = latest
            if debounce <= 0:
                break
            settled = False
            while not settled:
                sleep(debounce)
                latest, _ = snapshot(root, paths)
                if latest == current:
                    settled = True
                else:
                    changed = changed_files(current, latest)
                    current = latest
            break
        if on_change is not None:
            on_change(changed)
    return {
        "runs": runs,
        "last_score": last.score if last else None,
        "last_passed": last.policy_passed if last else None,
    }
