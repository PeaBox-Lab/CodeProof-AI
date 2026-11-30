"""SARIF schema contract; the script is the CI-authoritative check."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_emitted_sarif_validates_against_vendored_schema():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_sarif.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SARIF 2.1.0 schema validated offline" in result.stdout
