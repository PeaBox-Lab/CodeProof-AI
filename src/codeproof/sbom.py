"""SBOM generation from lockfiles via pip-audit's CycloneDX output.

An SBOM describes what a repository depends on; it cannot be reconstructed
honestly from a saved report (findings only name vulnerable packages), so
generation reuses the same lockfile materialization as the `pip-audit`
check (`adapters.audit_manifest`) and asks pip-audit for its native
CycloneDX JSON. Generation is not a gate: pip-audit exits non-zero when it
finds vulnerabilities but still emits the SBOM, and this module reports the
component inventory without treating vulnerabilities as a generation
failure. Network use matches the dependency-audit check.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .adapters import audit_manifest
from .process import run_bounded


def generate_sbom(
    root: Path, timeout: int = 300, max_output_bytes: int = 2_000_000
) -> dict[str, Any]:
    """Return ``{"sbom": <parsed CycloneDX>, "components": n, "manifest": name}``.

    Raises ValueError with a user-facing reason when no supported lockfile
    exists, pip-audit is unavailable, generation fails, or the output is
    not a CycloneDX document.
    """
    manifest = audit_manifest(root)
    if manifest is None:
        raise ValueError(
            "Requires requirements.txt, poetry.lock, Pipfile.lock or uv.lock "
            "at the project root; no environment inventory performed"
        )
    requirements, manifest_name = manifest
    if not shutil.which("pip-audit"):
        raise ValueError(
            "pip-audit is not installed; install codeproof-ai[audit] to generate an SBOM"
        )
    try:
        relative = requirements.relative_to(root)
    except ValueError:
        relative = requirements
    cmd = [
        "pip-audit",
        "-r",
        str(relative),
        "--format",
        "cyclonedx-json",
        "--progress-spinner",
        "off",
    ]
    try:
        cp = run_bounded(
            cmd, cwd=root, timeout=timeout, max_output_bytes=max_output_bytes
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"SBOM generation timed out after {timeout}s") from exc
    except OSError as exc:
        raise ValueError(f"SBOM generation failed to start: {exc}") from exc
    output = (cp.stdout or "").strip()
    if not output:
        detail = (cp.stderr or "pip-audit produced no output").strip()[-300:]
        raise ValueError(f"SBOM generation failed (exit {cp.returncode}): {detail}")
    try:
        parsed = json.loads(output)
    except ValueError as exc:
        raise ValueError(f"pip-audit did not return JSON SBOM output: {exc}") from exc
    if not isinstance(parsed, dict) or parsed.get("bomFormat") != "CycloneDX":
        raise ValueError("pip-audit output is not a CycloneDX document")
    components = parsed.get("components")
    count = len(components) if isinstance(components, list) else 0
    return {
        "sbom": parsed,
        "components": count,
        "manifest": manifest_name,
        "truncated": bool(cp.truncated),
    }
