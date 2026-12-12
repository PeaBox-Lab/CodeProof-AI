"""Managed Git pre-commit hook installation.

``codeproof hook install`` writes a clearly delimited block into
``.git/hooks/pre-commit``. It never overwrites an unmanaged hook: if a hook
already exists without the CodeProof block, installation refuses and returns
the block as a snippet to paste manually. Re-installing replaces only the
managed block; uninstalling removes only that block (and the file, when
nothing else remains).
"""

from __future__ import annotations

import shutil
from pathlib import Path

from .config import PRESETS

BEGIN_MARKER = "# >>> codeproof >>>"
END_MARKER = "# <<< codeproof <<<"
MAX_HOOK_BYTES = 1_048_576
_SHEBANGS = {"#!/bin/sh", "#!/usr/bin/env sh", "#!/bin/bash", "#!/usr/bin/env bash"}


class HookConflict(ValueError):
    """An unmanaged pre-commit hook already exists."""


def block(preset: str = "fast") -> str:
    """Return the managed hook block for a preset (no trailing blank lines)."""
    if preset not in PRESETS:
        raise ValueError(f"Unknown preset: {preset}. Choose from: {', '.join(PRESETS)}")
    return "\n".join(
        [
            BEGIN_MARKER,
            "# Managed by `codeproof hook install`. Change with reinstall,",
            "# remove with `codeproof hook uninstall`. Runs the same policy",
            "# as `codeproof scan`; a failing policy blocks the commit.",
            'cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || exit 1',
            f"codeproof scan . --preset {preset} --format json --no-next --quiet",
            END_MARKER,
        ]
    )


def snippet(preset: str = "fast") -> str:
    """The block to paste into an existing hook that CodeProof must not manage."""
    return block(preset)


def find_hook(root: Path) -> Path | None:
    """Locate ``.git/hooks/pre-commit`` walking up from ``root``, or None."""
    current = root.resolve()
    for _ in range(64):
        git_marker = current / ".git"
        if git_marker.is_dir():
            return git_marker / "hooks" / "pre-commit"
        if git_marker.is_file():
            try:
                text = git_marker.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
            for line in text.splitlines():
                if line.startswith("gitdir:"):
                    git_dir = Path(line.split(":", 1)[1].strip())
                    if not git_dir.is_absolute():
                        git_dir = current / git_dir
                    return git_dir / "hooks" / "pre-commit"
            return None
        if current.parent == current:
            return None
        current = current.parent
    return None


def _read_hook(path: Path) -> str:
    if path.stat().st_size > MAX_HOOK_BYTES:
        raise ValueError(f"Hook file is too large to manage safely: {path}")
    return path.read_text(encoding="utf-8", errors="replace")


def _split_block(text: str) -> tuple[str, str, bool]:
    """Return (before, after, found) around the managed block."""
    lines = text.splitlines()
    begin = next(
        (i for i, line in enumerate(lines) if line.strip() == BEGIN_MARKER), None
    )
    end = next((i for i, line in enumerate(lines) if line.strip() == END_MARKER), None)
    if begin is None or end is None or end < begin:
        return text, "", False
    before = "\n".join(lines[:begin]).rstrip("\n")
    after = "\n".join(lines[end + 1 :])
    return before, after, True


def _make_executable(path: Path) -> None:
    try:
        mode = path.stat().st_mode
        path.chmod(mode | 0o755)
    except OSError:
        pass  # Windows filesystems may not honor POSIX modes; git-bash still runs it.


def hook_status(root: Path) -> dict[str, object]:
    """Report whether a managed, unmanaged, or no pre-commit hook exists."""
    hook = find_hook(root)
    if hook is None:
        return {"path": None, "state": "no-git"}
    if not hook.is_file():
        return {"path": str(hook), "state": "not-installed"}
    text = _read_hook(hook)
    _, _, managed = _split_block(text)
    if managed:
        return {"path": str(hook), "state": "installed"}
    meaningful = [
        line
        for line in text.splitlines()
        if line.strip() and line.strip() not in _SHEBANGS
    ]
    state = "unmanaged" if meaningful else "not-installed"
    return {"path": str(hook), "state": state}


def install_hook(root: Path, preset: str = "fast") -> dict[str, object]:
    """Create or update the managed block. Refuses to touch unmanaged hooks."""
    managed_block = block(preset)  # validates the preset first
    hook = find_hook(root)
    if hook is None:
        raise ValueError(
            f"No .git repository found at or above {root.resolve()}; "
            "run `git init` first or install from inside a clone"
        )
    action = "created"
    if hook.is_file():
        text = _read_hook(hook)
        before, after, found = _split_block(text)
        if not found:
            meaningful = [
                line
                for line in text.splitlines()
                if line.strip() and line.strip() not in _SHEBANGS
            ]
            if meaningful:
                raise HookConflict(
                    f"A pre-commit hook already exists without a CodeProof block: {hook}. "
                    "CodeProof will not overwrite it. Paste this snippet manually, "
                    "or uninstall your hook and retry:"
                )
            prefix = "#!/bin/sh\n"
            suffix = ""
        else:
            action = "updated"
            prefix = (before + "\n") if before.strip() else "#!/bin/sh\n"
            if prefix.splitlines()[0].strip() not in _SHEBANGS:
                prefix = "#!/bin/sh\n" + prefix
            suffix = ("\n" + after.lstrip("\n")) if after.strip() else "\n"
    else:
        prefix = "#!/bin/sh\n"
        suffix = "\n"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(prefix + managed_block + suffix, encoding="utf-8")
    _make_executable(hook)
    warnings = []
    if shutil.which("codeproof") is None:
        warnings.append(
            "codeproof is not on PATH in this shell; commits will fail until "
            "it is installed (pip install 'codeproof-ai[checkers]')"
        )
    return {
        "path": str(hook),
        "state": "installed",
        "action": action,
        "warnings": warnings,
    }


def uninstall_hook(root: Path) -> dict[str, object]:
    """Remove only the managed block; delete the file if nothing else remains."""
    hook = find_hook(root)
    if hook is None:
        raise ValueError(f"No .git repository found at or above {root.resolve()}")
    if not hook.is_file():
        return {"path": str(hook), "state": "not-installed", "action": "none"}
    text = _read_hook(hook)
    before, after, found = _split_block(text)
    if not found:
        return {"path": str(hook), "state": "not-installed", "action": "none"}
    remainder = "\n".join(part for part in (before, after) if part.strip()).strip()
    meaningful = [
        line
        for line in remainder.splitlines()
        if line.strip() and line.strip() not in _SHEBANGS
    ]
    if meaningful:
        hook.write_text(remainder + "\n", encoding="utf-8")
        _make_executable(hook)
        return {"path": str(hook), "state": "not-installed", "action": "block-removed"}
    try:
        hook.unlink()
    except OSError as exc:
        raise ValueError(f"Cannot remove hook {hook}: {exc}") from exc
    return {"path": str(hook), "state": "not-installed", "action": "file-removed"}
