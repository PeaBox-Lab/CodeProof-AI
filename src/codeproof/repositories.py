"""Bounded repository selection helpers for the local workspace.

Local paths are only accepted when they resolve inside an allowed root, and
GitHub URLs are parsed into a small, verified argv for ``git clone``. No caller
supplied string is ever passed to a shell.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from subprocess import TimeoutExpired
from typing import Any
from urllib.parse import urlsplit

from .config import load
from .process import run_bounded

MAX_INPUT_CHARS = 500
MAX_CLONE_SECONDS = 180
MAX_CLONE_OUTPUT = 8_000
MAX_BROWSE_ENTRIES = 200
MAX_PREVIEW_FILES = 5_000
SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
}

_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_BRANCH = re.compile(r"^[A-Za-z0-9_./-]{1,120}$")


@dataclass(frozen=True)
class GitHubSpec:
    owner: str
    repo: str
    branch: str | None
    clone_url: str

    @property
    def destination_name(self) -> str:
        suffix = f"-{self.branch.replace('/', '-')}" if self.branch else ""
        return f"{self.owner}--{self.repo}{suffix}"


@dataclass(frozen=True)
class GitHubClone:
    spec: GitHubSpec
    path: Path
    output: str
    truncated: bool


def _clean_input(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    text = value.strip()
    if not text or len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"{label} must be 1–{MAX_INPUT_CHARS} characters")
    if any(char in text for char in "\0\r\n"):
        raise ValueError(f"{label} contains invalid characters")
    return text


def parse_github_url(value: object) -> GitHubSpec:
    """Accept only HTTPS github.com repository roots and optional branch trees."""
    text = _clean_input(value, "GitHub URL")
    if text.startswith(("git@", "git://", "ssh://", "http://")):
        raise ValueError("Use an HTTPS GitHub URL, not SSH or plain HTTP")
    if "://" not in text:
        text = "https://" + text.lstrip("/")
    parsed = urlsplit(text)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or host not in {"github.com", "www.github.com"}
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Enter a public HTTPS URL on github.com")
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        raise ValueError("The URL must include an owner and repository name")
    owner, raw_repo = parts[0], parts[1]
    repo = raw_repo[:-4] if raw_repo.lower().endswith(".git") else raw_repo
    if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo):
        raise ValueError("The GitHub owner or repository name is invalid")
    if repo in {".", ".."}:
        raise ValueError("The GitHub repository name is invalid")
    branch: str | None = None
    if len(parts) >= 4 and parts[2] == "tree":
        branch = "/".join(parts[3:])
        if (
            not _BRANCH.fullmatch(branch)
            or ".." in branch
            or "//" in branch
            or branch.startswith("/")
            or branch.endswith("/")
        ):
            raise ValueError("The GitHub branch name is invalid")
    elif len(parts) != 2:
        raise ValueError("Use a repository root URL or a /tree/<branch> link")
    return GitHubSpec(
        owner=owner,
        repo=repo,
        branch=branch,
        clone_url=f"https://github.com/{owner}/{repo}.git",
    )


def resolve_local_path(
    value: object,
    allowed_roots: list[Path] | tuple[Path, ...],
    base: Path | None = None,
) -> Path:
    """Resolve a local path strictly and constrain it to configured roots.

    Relative paths are resolved from ``base`` (the active repository) when it is
    supplied, not from the server process's incidental working directory.
    """
    text = _clean_input(value, "Folder path")
    candidate = Path(text).expanduser()
    if not candidate.is_absolute() and base is not None:
        candidate = base / candidate
    try:
        target = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(
            "That folder does not exist. Use Browse to choose a folder inside an allowed root."
        ) from exc
    if not target.is_dir():
        raise ValueError("That path is not a folder")
    if not any(target == root or root in target.parents for root in allowed_roots):
        roots = ", ".join(str(root) for root in allowed_roots)
        raise ValueError(f"Choose a folder inside an allowed root: {roots}")
    return target


def _next_destination(clone_root: Path, spec: GitHubSpec) -> Path:
    clone_root.mkdir(parents=True, exist_ok=True)
    base = clone_root / spec.destination_name
    target = base
    for index in range(2, 51):
        if not target.exists():
            return target
        target = clone_root / f"{spec.destination_name}-{index}"
    raise ValueError("Too many clones with this name; choose a local folder instead")


def _inside_roots(path: Path, roots: list[Path] | tuple[Path, ...]) -> bool:
    return any(path == root or root in path.parents for root in roots)


def browse_directory(
    value: object,
    allowed_roots: list[Path] | tuple[Path, ...],
    base: Path | None = None,
) -> dict[str, Any]:
    """List subfolders inside the allowed roots for the in-app folder browser."""
    target = resolve_local_path(value, allowed_roots, base)
    children: list[dict[str, str]] = []
    try:
        entries = sorted(target.iterdir(), key=lambda item: item.name.casefold())
    except OSError as exc:
        raise ValueError(f"Could not list that folder: {exc}") from exc
    for child in entries:
        if child.name.startswith(".") or child.name in SKIP_DIRS or child.is_symlink():
            continue
        try:
            if not child.is_dir():
                continue
            resolved = child.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if not _inside_roots(resolved, allowed_roots):
            continue
        children.append({"name": child.name, "path": str(resolved)})
        if len(children) >= MAX_BROWSE_ENTRIES:
            break
    parent = target.parent if _inside_roots(target.parent, allowed_roots) else None
    return {
        "path": str(target),
        "parent": str(parent) if parent else None,
        "children": children,
        "truncated": len(children) >= MAX_BROWSE_ENTRIES,
    }


def _git_metadata(root: Path) -> dict[str, str] | None:
    """Read branch and short commit without running repository code."""
    git = shutil.which("git")
    if not git:
        return None
    info: dict[str, str] = {}
    commands = {
        "branch": ["rev-parse", "--abbrev-ref", "HEAD"],
        "commit": ["rev-parse", "--short", "HEAD"],
    }
    for key, args in commands.items():
        try:
            completed = run_bounded(
                [git, *args],
                cwd=root,
                timeout=5,
                max_output_bytes=2_000,
            )
        except (TimeoutExpired, OSError):
            continue
        if completed.returncode == 0:
            value = completed.stdout.strip().splitlines()
            if value and value[0]:
                info[key] = value[0][:120]
    return info or None


def _count_python_files(root: Path, paths: list[str]) -> tuple[int, bool]:
    total = 0
    for raw in paths:
        try:
            start = (root / raw).resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if not _inside_roots(start, (root,)) or not start.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(start):
            dirnames[:] = [
                name
                for name in dirnames
                if name not in SKIP_DIRS and not (Path(dirpath) / name).is_symlink()
            ]
            for name in filenames:
                if name.endswith(".py"):
                    total += 1
                    if total >= MAX_PREVIEW_FILES:
                        return total, True
    return total, False


def preview_local_path(
    value: object,
    allowed_roots: list[Path] | tuple[Path, ...],
    base: Path | None = None,
) -> dict[str, Any]:
    """Read safe, bounded facts from a local repository before switching to it."""
    target = resolve_local_path(value, allowed_roots, base)
    cfg = load(target)
    source, source_truncated = _count_python_files(target, cfg.source_paths)
    tests, tests_truncated = _count_python_files(target, cfg.test_paths)
    policy_file = target / ".codeproof.yml"
    return {
        "kind": "local",
        "name": target.name,
        "path": str(target),
        "git": _git_metadata(target),
        "policy": {
            "version": cfg.version,
            "fail_under": cfg.fail_under,
            "severity_gate": cfg.severity_gate,
            "cache_enabled": cfg.cache_enabled,
            "required_tools": list(cfg.required_tools),
            "enabled_checks": sorted(
                name for name, check in cfg.checks.items() if check.enabled
            ),
        },
        "files": {
            "source": source,
            "tests": tests,
            "truncated": source_truncated or tests_truncated,
        },
        "policy_file": str(policy_file) if policy_file.is_file() else None,
    }


def preview_github_url(value: object, clone_root: Path) -> dict[str, Any]:
    """Parse a GitHub link into a preview; this does not contact the network."""
    spec = parse_github_url(value)
    return {
        "kind": "github",
        "name": f"{spec.owner}/{spec.repo}",
        "branch": spec.branch,
        "clone_url": spec.clone_url,
        "destination": str(clone_root / spec.destination_name),
        "requires_network": True,
    }


def clone_github_repository(value: object, clone_root: Path) -> GitHubClone:
    """Clone a public HTTPS GitHub repository with bounded output and timeout."""
    spec = parse_github_url(value)
    git = shutil.which("git")
    if not git:
        raise ValueError("git is not installed on PATH")
    destination = _next_destination(clone_root, spec)
    argv = [git, "clone", "--depth", "1", "--single-branch"]
    if spec.branch:
        argv.extend(["--branch", spec.branch])
    argv.extend(["--", spec.clone_url, str(destination)])
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    try:
        completed = run_bounded(
            argv,
            cwd=clone_root,
            env=env,
            timeout=MAX_CLONE_SECONDS,
            max_output_bytes=MAX_CLONE_OUTPUT,
        )
    except subprocess.TimeoutExpired as exc:
        shutil.rmtree(destination, ignore_errors=True)
        raise ValueError(
            f"Git clone timed out after {MAX_CLONE_SECONDS} seconds"
        ) from exc
    except OSError as exc:
        shutil.rmtree(destination, ignore_errors=True)
        raise ValueError(f"Could not start git clone: {exc}") from exc
    output = (completed.stderr or completed.stdout).strip()[-MAX_CLONE_OUTPUT:]
    if completed.returncode != 0:
        shutil.rmtree(destination, ignore_errors=True)
        lowered = output.lower()
        if "not found" in lowered or "could not read username" in lowered:
            raise ValueError(
                "GitHub repository not found or private. Check the URL; CodeProof cannot supply credentials."
            )
        if "could not resolve host" in lowered or "timed out" in lowered:
            raise ValueError(
                "Could not reach GitHub. Check the network, then try again."
            )
        raise ValueError(output or "Git clone failed")
    if not destination.is_dir() or not (destination / ".git").exists():
        shutil.rmtree(destination, ignore_errors=True)
        raise ValueError("Git clone did not produce a repository")
    return GitHubClone(spec, destination, output, completed.truncated)
