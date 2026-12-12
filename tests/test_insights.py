import json

from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.insights import insights_for
from codeproof.models import CheckResult, Finding, ScanReport, Status

runner = CliRunner()


def sample_report(path: str = "src/app.py", line: int = 1) -> ScanReport:
    return ScanReport(
        project="insight-demo",
        target=".",
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="C",
        policy_passed=False,
        fail_under=80,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                weight=20,
                summary="1 finding",
                findings=[
                    Finding(
                        level="warning",
                        message="'os' imported but unused",
                        path=path,
                        line=line,
                        rule="F401",
                    )
                ],
            )
        ],
    )


def test_insight_cites_evidence_and_drafts_only_a_safe_import(tmp_path):
    (tmp_path / "src").mkdir()
    source = tmp_path / "src/app.py"
    source.write_text("import os\n\nprint('x')\n", encoding="utf-8")
    before = source.read_text(encoding="utf-8")
    plan = insights_for(sample_report(), tmp_path)
    assert plan["schema_version"] == "1.0"
    assert plan["counts"]["fix_drafts"] == 1
    insight = plan["insights"][0]
    assert insight["tool"] == "ruff" and insight["rule"] == "F401"
    assert any(
        "F401" in item and "src/app.py:1" in item for item in insight["citations"]
    )
    assert len(insight["steps"]) >= 2
    assert "No model" in plan["note"]
    draft = insight["fix_draft"]
    assert draft["kind"] == "remove_unused_import"
    assert "-import os" in draft["diff"]
    assert draft["applied"] is False
    assert source.read_text(encoding="utf-8") == before


def test_unsafe_or_unknown_patterns_do_not_produce_fix_drafts(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.py").write_text("import os\nprint('x')\n", encoding="utf-8")
    # Traversal paths produce no draft of any kind.
    assert (
        insights_for(sample_report(path="../secret.py"), tmp_path)["insights"][0][
            "fix_draft"
        ]
        is None
    )
    # Unknown/non-mechanical patterns produce no fix diff, but since v1.20
    # they offer a review-only suppression-policy draft instead.
    draft = insights_for(sample_report(line=2), tmp_path)["insights"][0]["fix_draft"]
    assert draft is not None and draft["kind"] == "suppression_policy"
    report = sample_report()
    report.results[0].findings[0].rule = "E999"
    draft = insights_for(report, tmp_path)["insights"][0]["fix_draft"]
    assert draft is not None and draft["kind"] == "suppression_policy"
    # Suppression drafts are pure text from the report path; they do not
    # need a readable source file, unlike mechanical fix drafts.
    draft = insights_for(sample_report(), None)["insights"][0]["fix_draft"]
    assert draft is not None and draft["kind"] == "suppression_policy"
    link = tmp_path / "src/link.py"
    try:
        link.symlink_to(tmp_path / "src/app.py")
    except OSError:
        pass
    else:
        draft = insights_for(sample_report(path="src/link.py"), tmp_path)["insights"][
            0
        ]["fix_draft"]
        assert draft is not None and draft["kind"] == "suppression_policy"


def test_status_only_results_still_get_cited_guidance():
    report = sample_report()
    report.results = [
        CheckResult(
            name="pytest",
            status=Status.unavailable,
            required=True,
            weight=40,
            summary="pytest is not installed",
        )
    ]
    plan = insights_for(report)
    assert plan["counts"]["findings"] == 0
    insight = plan["insights"][0]
    assert "pytest · unavailable" in insight["citations"][0]
    assert insight["fix_draft"] is None
    assert any("Reproduce" in step or "Identify" in step for step in insight["steps"])


def test_cli_insights_read_only_and_input_validation(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.py").write_text("import os\nprint('x')\n", encoding="utf-8")
    report_path = tmp_path / "codeproof-report.json"
    report_path.write_text(sample_report().model_dump_json(), encoding="utf-8")
    result = runner.invoke(
        app, ["insights", str(report_path), "--root", str(tmp_path), "--json"]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["counts"]["fix_drafts"] == 1
    plain = runner.invoke(app, ["insights", str(report_path), "--root", str(tmp_path)])
    assert plain.exit_code == 0
    assert "Evidence cited:" in plain.output and "not applied" in plain.output
    assert (
        runner.invoke(app, ["insights", str(report_path), "--limit", "0"]).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app, ["insights", str(report_path), "--root", str(tmp_path / "missing")]
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(app, ["insights", str(tmp_path / "missing.json")]).exit_code == 2
    )
    assert (tmp_path / "src/app.py").read_text(
        encoding="utf-8"
    ) == "import os\nprint('x')\n"
