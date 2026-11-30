"""CI check: static viewer is self-contained and agrees with the CLI engine.

Creates two temporary reports, exports one HTML viewer with an embedded
baseline, verifies the embedded data through the CLI, and checks that the
artifact references no external assets.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import write

FORBIDDEN = (
    "<script src=",
    "<link ",
    'src="http',
    "src='http",
    'href="http',
    "href='http",
    "@import",
    "url(http",
)


def report(root: Path, score: float, line: int, level: str) -> ScanReport:
    return ScanReport(
        project="viewer-check",
        target=str(root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=score,
        grade="A" if score >= 90 else "B",
        policy_passed=score >= 70,
        fail_under=70,
        source_revision="abc123",
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(
                        level=level,
                        message="issue in a sample file",
                        path="src/app.py",
                        line=line,
                        rule="R1",
                    )
                ],
            )
        ],
    )


def main() -> int:
    runner = CliRunner()
    with tempfile.TemporaryDirectory(prefix="codeproof-viewer-") as directory:
        root = Path(directory)
        baseline = report(root, 90, 3, "warning")
        current = report(root, 80, 12, "error")
        baseline.execution_context = {
            "python_version": "3.11.0",
            "platform": "Linux x86_64",
            "rule_digests": {"policy": "abc12345"},
        }
        current.execution_context = {
            "python_version": "3.12.0",
            "platform": "Windows AMD64",
            "rule_digests": {"policy": "def67890"},
        }
        current.tool_versions = {"ruff": "ruff 0.9.0"}
        old_path = root / "baseline.json"
        new_path = root / "current.json"
        old_path.write_text(baseline.model_dump_json(), encoding="utf-8")
        new_path.write_text(current.model_dump_json(), encoding="utf-8")
        write(current, root / "out", "html", baseline)
        viewer = root / "out" / "codeproof-report.html"
        text = viewer.read_text(encoding="utf-8")

        external = [token for token in FORBIDDEN if token.lower() in text.lower()]
        if external:
            print(f"FAIL: viewer references external assets: {external}")
            return 1
        if 'id="codeproof-data"' not in text:
            print("FAIL: viewer has no embedded data")
            return 1
        payload = json.loads(
            text.split('<script type="application/json" id="codeproof-data">', 1)[
                1
            ].split("</script>", 1)[0]
        )
        if payload["comparison"]["changed"][0]["changes"]["line"]["after"] != 12:
            print("FAIL: embedded comparison did not detect the moved finding")
            return 1
        comparison = payload["comparison"]
        if not all(
            comparison[key]
            for key in ("environment_changed", "rules_changed", "tool_versions_changed")
        ):
            print("FAIL: embedded comparison missed changed execution conditions")
            return 1
        if "Python or platform conditions differ" not in text:
            print("FAIL: viewer does not surface execution-condition notices")
            return 1
        if payload.get("advice", {}).get("schema_version") != "1.0":
            print("FAIL: viewer has no versioned next-action plan")
            return 1
        if "What to do next" not in text:
            print("FAIL: viewer does not show next actions")
            return 1

        result = runner.invoke(
            app,
            [
                "verify-viewer",
                str(viewer),
                "--report",
                str(new_path),
                "--baseline",
                str(old_path),
            ],
        )
        if result.exit_code != 0:
            print(f"FAIL: verify-viewer rejected the artifact: {result.output}")
            return 1

        # A tampered artifact must be rejected, not silently accepted.
        tampered = root / "tampered.html"
        tampered.write_text(
            text.replace('"score_delta":-10', '"score_delta":99', 1), encoding="utf-8"
        )
        negative = runner.invoke(
            app,
            [
                "verify-viewer",
                str(tampered),
                "--report",
                str(new_path),
                "--baseline",
                str(old_path),
            ],
        )
        if negative.exit_code != 1:
            print("FAIL: verify-viewer accepted a tampered artifact")
            return 1

    print("PASS: self-contained viewer verified; comparison matches the CLI engine")
    return 0


if __name__ == "__main__":
    sys.exit(main())
