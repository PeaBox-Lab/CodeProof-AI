"""Scan provenance helpers (split from core.py in v1.19).

Grade mapping, git revision, tool-version probes and the bounded
execution-context digests. core.py imports these names back into its own
namespace, so existing patch targets (``codeproof.core._tool_version``,
``codeproof.core._execution_context``) keep working unchanged.
"""

import hashlib
import json
import platform
import subprocess
from pathlib import Path
from typing import Any

from .config import Config, contained_config_file, semgrep_local_config, tool_executable
from .process import run_bounded


def grade(x: float) -> str:
    return (
        "A"
        if x >= 90
        else "B"
        if x >= 80
        else "C"
        if x >= 70
        else "D"
        if x >= 60
        else "F"
    )


def _git_revision(root: Path) -> str | None:
    try:
        cp = run_bounded(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=root,
            timeout=2,
            max_output_bytes=4096,
        )
        if cp.returncode == 0:
            value = (cp.stdout or "").strip()
            return value or None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _tool_version(name: str) -> str | None:
    import shutil

    if name in {"syntax", "imports"}:
        return None
    executable = tool_executable(name)
    path = shutil.which(executable)
    if not path:
        return None
    try:
        cp = run_bounded(
            [executable, "--version"],
            timeout=2,
            max_output_bytes=4096,
        )
        output = (cp.stdout or cp.stderr or "").strip()
        if output:
            return output.splitlines()[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


MAX_RULE_FILE_BYTES = 1_048_576
_POLICY_CONTEXT_KEYS = (
    "fail_under",
    "suppressions",
    "severity_gate",
    "required_tools",
    "source_paths",
    "test_paths",
    "timeout_seconds",
    "max_output_bytes",
    "plugins",
    "checks",
)


def _context_digest(payload: Any) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _file_digest(path: Path) -> str | None:
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            return None
        with resolved.open("rb") as handle:
            return hashlib.sha256(handle.read(MAX_RULE_FILE_BYTES)).hexdigest()[:16]
    except (OSError, RuntimeError, ValueError):
        return None


def _execution_context(
    root: Path, cfg: Config, baseline_sha256: str | None = None
) -> dict[str, Any]:
    """Collect bounded, non-sensitive facts that affect how checks ran."""
    data = cfg.model_dump(mode="json")
    policy = {key: data[key] for key in _POLICY_CONTEXT_KEYS if key in data}
    context: dict[str, Any] = {
        "python_version": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}".strip(),
        "rule_digests": {"policy": _context_digest(policy)},
    }
    # Every check with a config gets a digest: the contained file's content
    # when it resolves locally, otherwise a digest of the bounded config
    # string (remote Semgrep references, invalid local paths). A changed
    # config file therefore surfaces in `compare` as rules_changed.
    for tool in ("ruff", "format", "mypy", "pytest", "bandit", "semgrep", "secrets"):
        check = cfg.checks.get(tool)
        if not (check and check.enabled and check.config):
            continue
        config = check.config[:500]
        if tool == "semgrep":
            local = semgrep_local_config(root, check.config)
        else:
            local = contained_config_file(root, check.config)
        digest = _file_digest(local) if local is not None else None
        context["rule_digests"][tool] = digest or _context_digest({"config": config})
    if baseline_sha256:
        # A changed baseline changes which findings can block, so comparison
        # should surface it alongside rule/policy changes.
        context["rule_digests"]["baseline"] = baseline_sha256[:16]
    return context
