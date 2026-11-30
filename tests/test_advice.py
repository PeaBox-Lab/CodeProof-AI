import json

from typer.testing import CliRunner

from codeproof.advice import actions_for
from codeproof.cli import app
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import html, markdown

runner = CliRunner()


def sample_report(policy_passed: bool = False) -> ScanReport:
    return ScanReport(
        project="advice-demo",
        target=".",
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="C",
        policy_passed=policy_passed,
        fail_under=80,
        severity_gate="high",
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                weight=20,
                summary="1 finding",
                findings=[
                    Finding(
                        level="high",
                        message="risky pattern",
                        path="src/a; touch pwn.py",
                        line=4,
                        rule="S1",
                    )
                ],
            ),
            CheckResult(
                name="mypy",
                status=Status.failed,
                required=True,
                weight=30,
                summary="type errors",
            ),
            CheckResult(
                name="pytest",
                status=Status.unavailable,
                required=True,
                weight=40,
                summary="pytest is not installed",
            ),
            CheckResult(
                name="coverage",
                status=Status.unavailable,
                weight=10,
                summary="coverage.xml missing",
            ),
        ],
    )


def test_actions_are_prioritized_evidence_and_safe_commands():
    plan = actions_for(sample_report())
    assert plan["schema_version"] == "1.0"
    assert plan["counts"]["severity_blockers"] == 1
    assert plan["counts"]["required_blockers"] == 2
    assert plan["generated_at"] == "2026-01-01T00:00:00+00:00"
    assert plan["actions"][0]["priority"] == "block"
    assert "1 finding" in plan["actions"][0]["title"]
    titles = [action["title"] for action in plan["actions"]]
    assert any("mypy" in title for title in titles)
    assert any("pytest" in title for title in titles)
    assert any("coverage" in title for title in titles)
    commands = " ".join(
        command for action in plan["actions"] for command in action["commands"]
    )
    assert "; touch" not in commands and ";" not in commands
    assert "Derived from saved evidence" in plan["note"]


def test_passed_report_offers_review_not_false_blockers():
    report = sample_report(policy_passed=True)
    report.results[0].findings[0].level = "low"
    plan = actions_for(report)
    assert plan["counts"]["severity_blockers"] == 0
    assert plan["headline"].startswith("Configured gates passed")
    assert any(action["priority"] == "review" for action in plan["actions"])


def test_cli_next_reports_and_invalid_input(tmp_path):
    report_path = tmp_path / "codeproof-report.json"
    report_path.write_text(sample_report().model_dump_json(), encoding="utf-8")
    result = runner.invoke(app, ["next", str(report_path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["counts"]["actions"] == len(payload["actions"])
    plain = runner.invoke(app, ["next", str(report_path), "--limit", "2"])
    assert plain.exit_code == 0 and "Why:" in plain.output
    assert "3." not in plain.output
    assert runner.invoke(app, ["next", str(report_path), "--limit", "0"]).exit_code == 2
    assert runner.invoke(app, ["next", str(tmp_path / "missing.json")]).exit_code == 2


def test_scan_shows_next_summary_unless_disabled(tmp_path):
    (tmp_path / "app.py").write_text("x = 1", encoding="utf-8")
    (tmp_path / ".codeproof.yml").write_text(
        'required_tools: []\nsource_paths: ["."]', encoding="utf-8"
    )
    shown = runner.invoke(app, ["scan", str(tmp_path), "--checks", "syntax"])
    assert shown.exit_code == 0, shown.output
    assert "Next:" in shown.output and "Full plan" in shown.output
    hidden = runner.invoke(
        app, ["scan", str(tmp_path), "--checks", "syntax", "--no-next"]
    )
    assert hidden.exit_code == 0 and "Next:" not in hidden.output


def test_markdown_and_viewer_include_action_plan():
    report = sample_report()
    document = markdown(report)
    viewer = html(report)
    assert "## What to do next" in document
    assert "Resolve 1 finding" in document
    assert "What to do next" in viewer
    assert "Resolve 1 finding" in viewer
    assert "@@next@@" not in viewer
    assert "codeproof-viewer-data" in viewer
