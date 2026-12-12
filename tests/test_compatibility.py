"""Stability contracts: supported toolchain, legacy inputs and hostile output."""

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from packaging.version import Version
from typer.testing import CliRunner

from codeproof.adapters import parse_findings, parse_findings_with_evidence, run
from codeproof.cli import app
from codeproof.config import CheckConfig, Config, load, migrate_policy
from codeproof.core import scan
from codeproof.extensions import AdapterContext, CommandAdapter, registry
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import html, migrate_report, report_from_json, sarif

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()
PYTHON_VERSIONS = ("3.10", "3.11", "3.12", "3.13")
PINS = {}


def _pins() -> dict[str, str]:
    if not PINS:
        for line in (ROOT / "requirements" / "ci.txt").read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, version = line.split("==", 1)
            PINS[name.lower()] = version
    return PINS


@pytest.mark.parametrize("version", PYTHON_VERSIONS)
def test_supported_python_versions_are_in_both_matrices(version):
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    weekly = (ROOT / ".github" / "workflows" / "compatibility.yml").read_text()
    assert f'"{version}"' in ci
    assert f'"{version}"' in weekly


@pytest.mark.parametrize(
    ("package", "floor", "ceiling"),
    [
        ("typer", "0.12", "1"),
        ("rich", "13.7", "15"),
        ("pydantic", "2.7", "3"),
        ("PyYAML", "6", "7"),
        ("pytest", "8", "10"),
        ("ruff", "0.6", "1"),
        ("mypy", "1.11", "2"),
        ("bandit", "1.7", "2"),
        ("semgrep", "1.80", "2"),
        ("pip-audit", "2.7", "3"),
    ],
)
def test_pinned_checkers_stay_inside_supported_ranges(package, floor, ceiling):
    pinned = Version(_pins()[package.lower()])
    assert Version(floor) <= pinned < Version(ceiling)


def test_ci_and_action_use_the_constraint_file():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    action = (ROOT / "action.yml").read_text()
    assert "-c requirements/ci.txt" in ci
    assert "/requirements/ci.txt" in action


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
def test_ruff_integration_on_a_fixture(tmp_path):
    (tmp_path / "bad.py").write_text("import os\n")
    result = run("ruff", tmp_path, None, 30, ["."], ["tests"])
    assert result.status in (Status.passed, Status.failed)
    assert result.command and result.command[0] == "ruff"
    assert any(item.rule == "F401" for item in result.findings)


@pytest.mark.skipif(shutil.which("mypy") is None, reason="mypy is not installed")
def test_mypy_integration_on_a_fixture(tmp_path):
    (tmp_path / "bad.py").write_text("def f(x: int) -> str:\n    return x\n")
    result = run("mypy", tmp_path, None, 60, ["."], ["tests"])
    assert result.status in (Status.passed, Status.failed)
    assert result.command and result.command[0] == "mypy"
    assert result.findings


@pytest.mark.skipif(shutil.which("pytest") is None, reason="pytest is not installed")
def test_pytest_integration_keeps_real_counts(tmp_path):
    (tmp_path / "test_compat_fixture.py").write_text(
        "def test_ok():\n    assert True\n\n\ndef test_bad():\n    assert False\n"
    )
    result = run("pytest", tmp_path, None, 60, [], ["."])
    assert result.status == Status.failed
    assert result.evidence["tests_passed"] >= 1
    assert result.evidence["tests_failed"] >= 1
    assert result.findings
    assert result.evidence["pytest_failed_tests"]
    assert any(item["line"] for item in result.evidence["pytest_failed_tests"])


@pytest.mark.skipif(shutil.which("bandit") is None, reason="bandit is not installed")
def test_bandit_integration_produces_evidence(tmp_path):
    (tmp_path / "bad.py").write_text('password = "hardcoded-secret"\n')
    result = run("bandit", tmp_path, None, 60, ["."], ["tests"])
    assert result.status in (Status.passed, Status.failed)
    assert result.command and result.command[0] == "bandit"
    assert result.raw_output


CHECKER_OUTPUT_FIXTURES = [
    ("ruff", "0.6", [{"message": "unused", "location": {"row": 2}, "code": "F401"}]),
    (
        "ruff",
        "0.17",
        [
            {
                "message": "unused",
                "filename": "a.py",
                "location": {"row": 3},
                "code": "F401",
            }
        ],
    ),
    ("mypy", "1.11", "a.py:2: error: bad [return-value]"),
    ("mypy", "1.20", "a.py:2:3: warning: odd [misc]"),
    ("pytest", "8.4", "FAILED tests/test_a.py::test_b - AssertionError"),
    (
        "bandit",
        "1.7",
        {
            "results": [
                {"issue_text": "weak", "test_id": "B324", "issue_severity": "LOW"}
            ]
        },
    ),
    (
        "bandit",
        "1.9",
        {
            "results": [
                {"issue_text": "weak", "test_id": "B324", "issue_severity": "HIGH"}
            ]
        },
    ),
    (
        "semgrep",
        "1.80",
        {
            "results": [
                {"check_id": "S1", "extra": {"message": "bad", "severity": "WARNING"}}
            ]
        },
    ),
    (
        "semgrep",
        "1.184",
        {
            "results": [
                {
                    "check_id": "S1",
                    "path": "a.py",
                    "start": {"line": 4},
                    "extra": {"message": "bad", "severity": "ERROR"},
                }
            ]
        },
    ),
    (
        "pip-audit",
        "2.7",
        {
            "dependencies": [
                {"name": "demo", "version": "1", "vulns": [{"id": "CVE-1"}]}
            ]
        },
    ),
    (
        "pip-audit",
        "2.10",
        {
            "dependencies": [
                {
                    "name": "demo",
                    "version": "1",
                    "vulns": [{"id": "CVE-2", "severity": "CRITICAL"}],
                }
            ]
        },
    ),
]


@pytest.mark.parametrize(("name", "_version", "payload"), CHECKER_OUTPUT_FIXTURES)
def test_checker_version_output_fixtures_normalize(name, _version, payload):
    output = payload if isinstance(payload, str) else json.dumps(payload)
    findings = parse_findings(name, output)
    assert findings
    assert all(isinstance(item.message, str) for item in findings)


def test_pytest_normalization_records_node_identity_and_line():
    output = "\n".join(
        [
            "test_compat_fixture.py:5: AssertionError",
            "FAILED test_compat_fixture.py::test_b - AssertionError",
            "ERROR test_compat_fixture.py::test_setup - boom",
        ]
    )
    findings, evidence = parse_findings_with_evidence("pytest", output)
    assert len(findings) == 1
    assert findings[0].path == "test_compat_fixture.py"
    assert findings[0].line == 5
    assert findings[0].rule == "pytest"
    assert evidence["pytest_failed_tests"] == [
        {
            "nodeid": "test_compat_fixture.py::test_b",
            "path": "test_compat_fixture.py",
            "line": 5,
            "reason": "AssertionError",
        }
    ]
    assert (
        evidence["pytest_error_tests"][0]["nodeid"]
        == "test_compat_fixture.py::test_setup"
    )


def test_mypy_normalization_records_column_code_and_raw_severity():
    output = "\n".join(
        [
            "a.py:2:3: error: bad [return-value]",
            "b.py:7:4: note: hint [misc]",
            "c.py:9: warning: odd",
        ]
    )
    findings, evidence = parse_findings_with_evidence("mypy", output)
    assert [item.level for item in findings] == ["error", "info", "warning"]
    assert [item.line for item in findings] == [2, 7, 9]
    assert findings[0].rule == "return-value"
    assert evidence["mypy_diagnostics"] == [
        {
            "path": "a.py",
            "line": 2,
            "severity": "error",
            "level": "error",
            "message": "bad",
            "column": 3,
            "code": "return-value",
        },
        {
            "path": "b.py",
            "line": 7,
            "severity": "note",
            "level": "info",
            "message": "hint",
            "column": 4,
            "code": "misc",
        },
        {
            "path": "c.py",
            "line": 9,
            "severity": "warning",
            "level": "warning",
            "message": "odd",
        },
    ]


def test_richer_normalization_bounds_hostile_fields_and_keeps_finding_shape():
    long = "x" * 5000
    findings, evidence = parse_findings_with_evidence(
        "mypy", f"{long}:12:4: error: {long} [{long}]\n"
    )
    assert findings[0].path and len(findings[0].path) <= 500
    assert len(findings[0].message) <= 300
    detail = evidence["mypy_diagnostics"][0]
    assert len(detail["message"]) <= 300
    assert len(detail["path"]) <= 500
    assert "code" not in detail

    pytest_findings, pytest_evidence = parse_findings_with_evidence(
        "pytest", f"FAILED {long} - {long}\n"
    )
    assert len(pytest_findings[0].message) <= 300
    assert len(pytest_evidence["pytest_failed_tests"][0]["nodeid"]) <= 500
    assert parse_findings("pytest", "FAILED tests/test_a.py::test_b - AssertionError")[
        0
    ].model_dump() == {
        "level": "error",
        "message": "AssertionError",
        "path": "tests/test_a.py",
        "line": None,
        "rule": "pytest",
        "baseline_state": None,
        "suppressed": False,
    }


HOSTILE_TOOL_OUTPUT = [
    ("ruff", '[{"message":null,"filename":42,"location":null,"code":null}]'),
    ("ruff", '{"message":"wrong top-level shape"}'),
    ("ruff", "not JSON at all"),
    (
        "bandit",
        '{"results":[{"issue_text":"x","issue_severity":{"bad":1},"line_number":true}]}',
    ),
    ("bandit", '{"results":"not a list"}'),
    ("semgrep", '{"results":[{"extra":null,"check_id":[]}]}'),
    (
        "pip-audit",
        '{"dependencies":[{"name":null,"vulns":[{"id":null,"description":[]}]}]}',
    ),
    ("mypy", "a.py:not-a-line: error: broken"),
    ("pytest", "FAILED \x00tests/test_a.py::test_b - <script>alert(1)</script>"),
]


@pytest.mark.parametrize(("name", "output"), HOSTILE_TOOL_OUTPUT)
def test_hostile_tool_output_is_contained(name, output):
    findings = parse_findings(name, output)
    assert isinstance(findings, list)
    for finding in findings:
        assert isinstance(finding.message, str)
        assert finding.path is None or isinstance(finding.path, str)
        assert finding.rule is None or isinstance(finding.rule, str)
        assert finding.line is None or isinstance(finding.line, int)


def test_deeply_nested_json_does_not_crash_the_adapter():
    assert parse_findings("ruff", "[" * 2000 + "]" * 2000) == []


def test_legacy_policy_loads_without_silent_gate_changes(tmp_path):
    (tmp_path / ".codeproof.yml").write_text(
        "fail_under: 60\nrequired_tools: [ruff]\nchecks:\n  ruff: {weight: 22}\n"
    )
    cfg = load(tmp_path)
    assert cfg.fail_under == 60
    assert cfg.required_tools == ["ruff"]
    assert cfg.checks["ruff"].weight == 22
    assert cfg.jobs == 1
    assert cfg.cache_enabled is False
    assert cfg.max_output_bytes == 2_000_000
    assert cfg.plugins == []
    assert cfg.checks["ruff"].max_findings is None


def test_policy_migration_preserves_plugins_and_source(tmp_path):
    legacy = {"plugins": ["license"], "checks": {"ruff": {"weight": 22}}}
    original = json.loads(json.dumps(legacy))
    migrated = migrate_policy(legacy)
    assert legacy == original
    assert migrated["plugins"] == ["license"]
    assert migrated["checks"]["ruff"]["max_findings"] is None
    assert all(
        key in migrated
        for key in ("version", "severity_gate", "cache_enabled", "max_output_bytes")
    )


def test_report_schema_migration_is_additive_only():
    report = ScanReport(
        project="demo",
        target="/tmp/demo",
        generated_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version="test",
        score=88,
        grade="B",
        policy_passed=True,
        fail_under=70,
        results=[],
    )
    data = json.loads(report.model_dump_json())
    data["schema_version"] = "1.0"
    for key in ("severity_gate", "severity_blocked", "blocking_findings"):
        data.pop(key, None)
    migrated = migrate_report(data)
    assert migrated["score"] == 88
    assert migrated["policy_passed"] is True
    assert report_from_json(data).schema_version == "1.1"
    data["schema_version"] = "9.9"
    with pytest.raises(ValueError, match="Unsupported report schema"):
        report_from_json(data)


class RaisingAdapter:
    name = "raising-check"
    purpose = "Hostile adapter"
    description = "Raises from every entry point"
    install_extra = None
    cacheable = False
    network = False
    executes_code = False

    def run(self, context):
        raise RuntimeError("<script>adapter failed</script>")

    def version(self):
        raise RuntimeError("version failed")

    def available(self):
        raise RuntimeError("availability failed")


def test_broken_plugin_becomes_error_evidence(tmp_path):
    cfg = Config(
        plugins=["raising-check"],
        checks={"raising-check": CheckConfig(weight=10)},
        required_tools=[],
    )
    with registry.temporary(RaisingAdapter()):
        report = scan(tmp_path, cfg)
        info = next(item for item in registry.info() if item.name == "raising-check")
    result = report.results[0]
    assert result.status == Status.error
    assert "Adapter failed" in result.summary
    assert result.evidence["adapter_error"] is True
    assert info.available is False
    assert "<script>adapter failed</script>" not in html(report)


def test_plugin_parse_failure_keeps_raw_evidence(tmp_path):
    def broken_parse(output, context):
        raise ValueError("bad parser")

    adapter = CommandAdapter(
        name="bad-parse",
        purpose="Hostile parser",
        executable=sys.executable,
        command=lambda context: [sys.executable, "-c", "print('{\"bad\":1}')"],
        parse=broken_parse,
    )
    result = adapter.run(AdapterContext(root=tmp_path))
    assert result.findings == []
    assert "bad parser" in result.evidence["parse_error"]
    assert result.raw_output


def test_hostile_report_payload_is_escaped_in_exports():
    report = ScanReport(
        project="<script>project</script>",
        target="/tmp/demo",
        generated_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version="test",
        score=0,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[Finding(message="</script><img src=x onerror=alert(1)>")],
                raw_output="</script><img src=x onerror=alert(1)>",
            )
        ],
    )
    page = html(report)
    assert "<script>project</script>" not in page
    assert "<img src=x onerror" not in page
    assert "&lt;img src=x onerror" in page
    assert "\\u003c/script\\u003e" in page
    assert sarif(report)["runs"][0]["results"]


def test_invalid_report_json_exits_two(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": "1.1",
                "project": "demo",
                "target": "/tmp/demo",
                "generated_at": "2026-01-01T00:00:00+00:00",
                "codeproof_version": "test",
                "score": 10,
                "grade": "F",
                "policy_passed": False,
                "fail_under": 70,
                "results": [{"name": "ruff", "status": "passed", "summary": 7}],
            }
        )
    )
    result = runner.invoke(app, ["export", str(path), "--format", "json"])
    assert result.exit_code == 2
    assert "Cannot read report" in result.output
