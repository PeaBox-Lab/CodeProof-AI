import json

import pytest
from typer.testing import CliRunner

from codeproof.adapters import parse_findings
from codeproof.cli import app
from codeproof.config import migrate_policy
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import html, migrate_report, report_from_json

runner = CliRunner()


def report_with(message="<script>alert(1)</script>%0A"):
    return ScanReport(
        project="demo",
        target="/tmp/demo",
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=90,
        grade="A",
        policy_passed=True,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(level="error", message=message, path="app.py", line=1)
                ],
            )
        ],
    )


def test_severity_taxonomy_is_normalized():
    bandit = parse_findings(
        "bandit",
        json.dumps(
            {
                "results": [
                    {
                        "issue_text": "unsafe",
                        "test_id": "B1",
                        "issue_severity": "HIGH",
                    }
                ]
            }
        ),
    )
    assert bandit[0].level == "high"

    semgrep = parse_findings(
        "semgrep",
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "S1",
                        "path": "a.py",
                        "extra": {"message": "unsafe", "severity": "ERROR"},
                    },
                    {
                        "check_id": "S2",
                        "path": "b.py",
                        "extra": {"message": "odd", "severity": "mystery"},
                    },
                ]
            }
        ),
    )
    assert [item.level for item in semgrep] == ["error", "warning"]

    audit = parse_findings(
        "pip-audit",
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "demo",
                        "version": "1",
                        "vulns": [{"id": "CVE-1", "severity": "CRITICAL"}],
                    }
                ]
            }
        ),
    )
    assert audit[0].level == "critical"


def test_report_schema_contract_and_migration():
    original = report_with("safe")
    data = json.loads(original.model_dump_json())
    data["schema_version"] = "1.0"
    for key in ("severity_gate", "severity_blocked", "blocking_findings"):
        data.pop(key, None)
    migrated = migrate_report(data)
    assert migrated["schema_version"] == "1.1"
    assert {
        "severity_gate",
        "severity_blocked",
        "blocking_findings",
        "source_revision",
        "tool_versions",
        "execution_context",
        "policy",
    } <= set(migrated)
    assert report_from_json(data).schema_version == "1.1"

    data["schema_version"] = "9.9"
    with pytest.raises(ValueError, match="Unsupported report schema"):
        report_from_json(data)


def test_hostile_execution_context_is_bounded_and_escaped():
    data = json.loads(report_with().model_dump_json())
    data["execution_context"] = {
        "python_version": "9" * 500,
        "platform": "<script>alert(1)</script>",
        "rule_digests": {
            "ruff": "A" * 200,
            "bad/name": "deadbeef",
            "semgrep": "not-a-digest",
        },
    }
    report = report_from_json(data)
    context = report.execution_context
    assert context["python_version"] == "9" * 120
    assert context["platform"] == "<script>alert(1)</script>"
    assert context["rule_digests"] == {"ruff": "a" * 64}
    page = html(report)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_hostile_report_text_is_escaped_in_exports(tmp_path):
    report = report_with()
    page = html(report)
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;alert(1)" in page
    path = tmp_path / "report.json"
    path.write_text(report.model_dump_json())
    result = runner.invoke(app, ["annotate", str(path)])
    assert result.exit_code == 0
    assert "::error file=app.py::" in result.output
    assert "line=" not in result.output
    assert "%25" in result.output


def test_policy_migration_and_effective_policy_cli(tmp_path):
    legacy = {"fail_under": 60, "checks": {"ruff": {"weight": 22}}}
    migrated = migrate_policy(legacy)
    assert migrated["version"] == 1
    assert migrated["severity_gate"] == "off"
    assert migrated["checks"]["ruff"]["max_findings"] is None
    assert "severity_gate" not in legacy

    (tmp_path / ".codeproof.yml").write_text(
        "fail_under: 60\nchecks:\n  ruff: {weight: 22}\n"
    )
    result = runner.invoke(app, ["policy", str(tmp_path), "--migrate", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["severity_gate"] == "off"
    assert data["checks"]["ruff"]["weight"] == 22

    preset = runner.invoke(app, ["policy", str(tmp_path), "--preset", "fast"])
    assert preset.exit_code == 0
    assert "required_tools:" in preset.output
    assert "- ruff" in preset.output
