"""CI check: emitted SARIF validates against the vendored 2.1.0 schema.

The schema is the canonical SARIF 2.1.0 JSON Schema from
https://json.schemastore.org/sarif-2.1.0.json, vendored as a package data asset so
CI, tests and packaged wheels validate offline. Validation is performed only by
this check and its pytest wrapper; the core runtime has no `jsonschema`
dependency, but the optional `checkers` and `dev` extras install it for this
check.
"""

from __future__ import annotations

import json
import sys
import tempfile
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft7Validator

from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import sarif, write


def _report(root: Path) -> ScanReport:
    """Cover every level, path containment branch and region branch."""
    findings = [
        Finding(level="error", message="error", path="src/a b.py", line=3, rule="E1"),
        Finding(level="high", message="high", path="src/high.py", line=2),
        Finding(level="critical", message="critical", path="src/critical.py", line=1),
        Finding(level="info", message="info", path="src/info.py", line=1),
        Finding(level="low", message="low", path="src/low.py", line=1),
        Finding(level="warning", message="warning", path="src/warning.py", line=1),
        Finding(level="unknown", message="unknown", path="src/unknown.py", line=1),
        Finding(level="error", message="traversal", path="../secret.py", line=1),
        Finding(level="error", message="outside", path="/outside.py", line=1),
        Finding(level="error", message="no path", line=1),
        Finding(level="error", message="bad line", path="src/bad.py", line=-1),
    ]
    return ScanReport(
        project="sarif-check",
        target=str(root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=100,
        grade="A",
        policy_passed=True,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=findings[:6],
            ),
            CheckResult(
                name="mypy",
                status=Status.failed,
                findings=findings[6:],
            ),
        ],
    )


def _errors(schema: dict[str, object], payload: object) -> list[str]:
    return sorted(
        error.message for error in Draft7Validator(schema).iter_errors(payload)
    )


def main() -> int:
    schema = json.loads(
        files("codeproof")
        .joinpath("schemas/sarif-2.1.0.json")
        .read_text(encoding="utf-8")
    )
    Draft7Validator.check_schema(schema)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        report = _report(root)
        payload = sarif(report)
        problems = _errors(schema, payload)

        written = write(report, root / "reports", "sarif")
        saved = json.loads(written[0].read_text(encoding="utf-8"))
        problems.extend(f"written artifact: {item}" for item in _errors(schema, saved))

    # Guard against a vacuous pass with an intentionally incomplete run object.
    invalid = {"version": "2.1.0", "runs": [{"tool": {}}]}
    if not _errors(schema, invalid):
        problems.append("negative control did not fail: validator is not checking runs")

    if problems:
        for problem in problems:
            print(f"FAIL: {problem}")
        print(f"SARIF schema check failed with {len(problems)} finding(s).")
        return 1

    results = payload["runs"][0]["results"]
    print(
        "PASS: SARIF 2.1.0 schema validated offline; "
        f"checked {len(results)} results and the written artifact"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
