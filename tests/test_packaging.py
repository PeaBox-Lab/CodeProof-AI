"""Wheel packaging smoke test; the script is the CI-authoritative check."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_built_wheel_contains_viewer_templates_and_metadata():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_packaging.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "packaging smoke" in result.stdout
