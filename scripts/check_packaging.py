"""Build a wheel and verify the runtime assets survive packaging.

This is a CI/packaging smoke test, not an installation test. It checks that the
wheel contains the viewer template, web assets and extension API, and that its
console-script metadata matches the package version.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_ASSETS = {
    "codeproof/advice.py",
    "codeproof/baseline.py",
    "codeproof/hooks.py",
    "codeproof/watch.py",
    "codeproof/desktop.py",
    "codeproof/report_template.html",
    "codeproof/schemas/sarif-2.1.0.json",
    "codeproof/templates.py",
    "codeproof/evidence.py",
    "codeproof/extensions.py",
    "codeproof/fix.py",
    "codeproof/i18n.py",
    "codeproof/insights.py",
    "codeproof/monorepo.py",
    "codeproof/policy_packs.py",
    "codeproof/repositories.py",
    "codeproof/sbom.py",
    "codeproof/web/app.css",
    "codeproof/web/app.js",
    "codeproof/web/index.html",
}


def _package_version() -> str:
    text = (ROOT / "src" / "codeproof" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)', text)
    if not match:
        raise RuntimeError("Cannot read codeproof.__version__")
    return match.group(1)


def main() -> int:
    version = _package_version()
    with tempfile.TemporaryDirectory(prefix="codeproof-wheel-") as tmp:
        destination = Path(tmp)
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "build",
                "--wheel",
                "--no-isolation",
                "--outdir",
                str(destination),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            print("Wheel build failed:")
            print((completed.stdout + completed.stderr)[-4000:])
            return 1
        wheels = sorted(destination.glob("*.whl"))
        if len(wheels) != 1:
            print(f"Expected one wheel, found {len(wheels)}")
            return 1
        with zipfile.ZipFile(wheels[0]) as archive:
            names = set(archive.namelist())
            missing = sorted(REQUIRED_ASSETS - names)
            if missing:
                print("Wheel is missing required assets: " + ", ".join(missing))
                return 1
            metadata = [
                name
                for name in names
                if name.endswith(".dist-info/METADATA")
                and Path(name).parent.name.startswith("codeproof_ai-")
            ]
            entries = [
                name for name in names if name.endswith(".dist-info/entry_points.txt")
            ]
            if len(metadata) != 1 or len(entries) != 1:
                print("Wheel metadata is incomplete")
                return 1
            metadata_text = archive.read(metadata[0]).decode("utf-8")
            if f"Version: {version}" not in metadata_text:
                print(f"Wheel metadata does not declare version {version}")
                return 1
            if "License-Expression: Apache-2.0" not in metadata_text:
                print("Wheel metadata does not declare License-Expression: Apache-2.0")
                return 1
            notice = f"{Path(metadata[0]).parent.name}/licenses/NOTICE"
            if notice not in names or "Copyright 2026 Rajesh Kumar" not in archive.read(
                notice
            ).decode("utf-8"):
                print("Wheel is missing the Apache-2.0 NOTICE attribution")
                return 1
            entry_text = archive.read(entries[0]).decode("utf-8")
            normalized = re.sub(r"\s*=\s*", "=", entry_text)
            if (
                "[console_scripts]" not in entry_text
                or "codeproof=codeproof.cli:app" not in normalized
            ):
                print("Wheel entry_points.txt does not define the codeproof CLI")
                return 1
    print("packaging smoke: wheel assets, version and CLI entry point verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
