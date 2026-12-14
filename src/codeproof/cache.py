"""Content-addressed cache for deterministic check results.

A result is reused only when every local input that can affect it is unchanged:
source and test files, the policy, lockfiles, tool version, Python version,
CodeProof version and the check's own configuration. Network-backed checks
(``pip-audit`` and ``semgrep``) are never cached because their inputs can
change without any file or version changing.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from pathlib import Path

from . import __version__
from .adapters import LOCKFILES
from .config import (
    CheckConfig,
    Config,
    contained_config_file,
    semgrep_local_config,
)
from .files import EXCLUDED
from .models import CheckResult

# Coverage is deliberately not cacheable: ingest is a single cheap XML
# parse, and generation mode must always run fresh (it executes tests and
# rewrites coverage.xml). Secrets scans whole-tree file sets the workspace
# fingerprint does not fully cover, so they always run fresh too.
CACHEABLE = frozenset(
    {"syntax", "imports", "ruff", "format", "mypy", "pytest", "bandit"}
)
MAX_HASH_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 200


def cache_dir(root: Path) -> Path:
    return root / ".codeproof" / "cache"


def _hash_file(path: Path, relative: str) -> str:
    digest = hashlib.sha256()
    digest.update(relative.encode("utf-8", errors="replace"))
    try:
        size = path.stat().st_size
        digest.update(str(size).encode())
        with path.open("rb") as handle:
            if size <= MAX_HASH_BYTES:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            else:
                half = MAX_HASH_BYTES // 2
                digest.update(handle.read(half))
                handle.seek(-half, os.SEEK_END)
                digest.update(handle.read(half))
    except OSError:
        digest.update(b"<unreadable>")
    return digest.hexdigest()


ROOT_TOOL_CONFIGS = (
    "pyproject.toml",
    "ruff.toml",
    ".ruff.toml",
    "mypy.ini",
    "setup.cfg",
    "pytest.ini",
    "tox.ini",
    ".bandit.yaml",
    "bandit.yaml",
)

# Checks whose results depend only on source files (+ tool configs), never
# on tests or lockfiles. Their cache keys use the sources-scoped
# fingerprint, so a test-only edit does not invalidate them. (Full
# per-file result caching remains unsound for imports/mypy/pytest, whose
# results depend on cross-file semantics, and pointless for syntax,
# which compiles in-process.)
SOURCE_SCOPE_CHECKS = frozenset(
    {"syntax", "imports", "ruff", "format", "mypy", "bandit"}
)


def _collect_tree_files(
    root: Path, relative_paths: list[str], files: set[Path]
) -> None:
    for rel in relative_paths:
        base = root / rel
        if base.is_file():
            files.add(base)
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
                        files.add(candidate)


def _collect_policy_config_files(
    root: Path, cfg: Config, files: set[Path], *, include_semgrep: bool
) -> None:
    # Tool configuration influences results even when it lives outside the
    # source paths: conventional root configs (which the tools read by
    # default) and any contained file a check explicitly references.
    for name in ROOT_TOOL_CONFIGS:
        candidate = root / name
        if candidate.is_file() and not candidate.is_symlink():
            files.add(candidate)
    for check_name, check in cfg.checks.items():
        if not check.enabled or not check.config:
            continue
        if check_name == "semgrep":
            if not include_semgrep:
                continue
            local = semgrep_local_config(root, check.config)
            if local is not None and local.is_dir():
                # Directory walk with the shared exclusions (contained path
                # was already validated by semgrep_local_config).
                for directory, folders, names in os.walk(local, followlinks=False):
                    folders[:] = sorted(
                        name
                        for name in folders
                        if name not in EXCLUDED
                        and not (Path(directory) / name).is_symlink()
                    )
                    for name in sorted(names):
                        candidate = Path(directory) / name
                        if candidate.is_file() and not candidate.is_symlink():
                            files.add(candidate)
            elif local is not None:
                files.add(local)
        else:
            local = contained_config_file(root, check.config)
            if local is not None:
                files.add(local)


def _digest_files(root: Path, files: set[Path]) -> str:
    def sort_key(item: Path) -> str:
        try:
            return str(item.relative_to(root))
        except ValueError:
            return str(item)

    digest = hashlib.sha256()
    for path in sorted(files, key=sort_key):
        relative = sort_key(path)
        digest.update(relative.encode("utf-8", errors="replace"))
        digest.update(_hash_file(path, relative).encode())
    return digest.hexdigest()


def workspace_fingerprint(root: Path, cfg: Config) -> str:
    """Hash all policy-relevant local inputs, independent of file mtimes."""
    files: set[Path] = set()
    _collect_tree_files(root, [*cfg.source_paths, *cfg.test_paths], files)
    for name in (".codeproof.yml", *LOCKFILES, "coverage.xml"):
        candidate = root / name
        if candidate.is_file():
            files.add(candidate)
    _collect_policy_config_files(root, cfg, files, include_semgrep=True)
    return _digest_files(root, files)


def scoped_fingerprint(root: Path, cfg: Config, scope: str) -> str:
    """Hash only the inputs a check scope can depend on.

    ``sources`` covers source trees plus tool configurations (the inputs
    of SOURCE_SCOPE_CHECKS); any other scope falls back to the full
    workspace fingerprint.
    """
    if scope != "sources":
        return workspace_fingerprint(root, cfg)
    files: set[Path] = set()
    _collect_tree_files(root, cfg.source_paths, files)
    _collect_policy_config_files(root, cfg, files, include_semgrep=False)
    return _digest_files(root, files)


def result_key(
    root: Path,
    cfg: Config,
    name: str,
    check: CheckConfig,
    tool_version: str | None,
    workspace_hash: str,
) -> str:
    payload = {
        "codeproof": __version__,
        "python": sys.version.split()[0],
        "tool": name,
        "tool_version": tool_version,
        "check_config": check.config,
        "timeout": cfg.timeout_seconds,
        "max_output_bytes": cfg.max_output_bytes,
        "workspace": workspace_hash,
    }
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def load_result(root: Path, key: str) -> CheckResult | None:
    path = cache_dir(root) / f"{key}.json"
    try:
        return CheckResult.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None


def save_result(root: Path, key: str, result: CheckResult) -> None:
    directory = cache_dir(root)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        # Unique per process/thread: parallel scans (check workers,
        # parallel aggregates) must not share one temp path for equal keys.
        temporary = directory / f"{key}.{os.getpid()}.{threading.get_ident()}.tmp"
        temporary.write_text(result.model_dump_json(), encoding="utf-8")
        temporary.replace(directory / f"{key}.json")
        # Keep disk usage bounded across long-lived repositories.
        entries = sorted(
            directory.glob("*.json"), key=lambda item: item.stat().st_mtime
        )
        for stale in entries[:-MAX_ENTRIES]:
            try:
                stale.unlink()
            except OSError:
                pass  # a concurrent prune may have removed it first
    except OSError:
        pass  # cache writes are best-effort; a failed save only loses reuse


def clear(root: Path) -> int:
    directory = cache_dir(root)
    if not directory.is_dir():
        return 0
    removed = 0
    for path in directory.glob("*.json"):
        try:
            path.unlink()
            removed += 1
        except OSError:
            pass  # partial clear is acceptable; caller reports actual count
    for path in directory.glob("*.tmp"):
        try:
            path.unlink()
        except OSError:
            pass  # temp files from in-flight saves may vanish concurrently
    return removed


def stats(root: Path) -> dict[str, int]:
    directory = cache_dir(root)
    entries = list(directory.glob("*.json")) if directory.is_dir() else []
    return {
        "entries": len(entries),
        "bytes": sum(entry.stat().st_size for entry in entries),
    }
