import json

from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.config import Config
from codeproof.core import scan
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import html, markdown, write

runner = CliRunner()


def test_report_escapes_untrusted_evidence(tmp_path):
    report = scan(tmp_path, Config(required_tools=[]))
    report.project = "<script>alert(1)</script>@@cards@@"
    report.results = [
        CheckResult(
            name="ruff",
            status=Status.failed,
            summary="a | b\nnext",
            raw_output="<img src=x onerror=alert(1)>",
            findings=[Finding(message="<script>bad</script>", path="a.py", line=2)],
        )
    ]
    page = html(report)
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;alert(1)" in page
    assert "@@cards@@" in page
    assert "<img src=x" not in page
    assert "a \\| b<br>next" in markdown(report)
    assert len(write(report, tmp_path / "reports", "all")) == 3
    assert (
        json.loads((tmp_path / "reports/codeproof-report.json").read_text())[
            "schema_version"
        ]
        == "1.1"
    )


def test_markdown_baseline_comparison_is_bounded(tmp_path):
    # Build a report with a failing check
    report = scan(tmp_path, Config(required_tools=[]))
    # Baseline with no changes -> only the comparison header and identity method.
    baseline = ScanReport(
        project=report.project,
        target=str(report.target),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=report.score,
        grade="A",
        policy_passed=True,
        fail_under=70,
        source_revision=None,
        results=[],
    )
    baseline_text = markdown(report, baseline)
    assert "## Baseline comparison" in baseline_text
    assert "## Limitations" in baseline_text
    assert "full evidence remains in both reports" in baseline_text
    without_baseline = markdown(report)
    assert "## Baseline comparison" not in without_baseline
    assert "## Limitations" in without_baseline


def test_cli_invalid_policy_and_directory_have_no_traceback(tmp_path):
    (tmp_path / ".codeproof.yml").write_text("jobs: 0")
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2 and "Invalid policy" in result.output
    assert runner.invoke(app, ["scan", str(tmp_path / "missing")]).exit_code == 2
    assert runner.invoke(app, ["scan", str(tmp_path), "--jobs", "9"]).exit_code == 2


def test_cli_scan_and_required_gate_with_check_selection(tmp_path):
    (tmp_path / "app.py").write_text("x = 1")
    (tmp_path / ".codeproof.yml").write_text('required_tools: []\nsource_paths: ["."]')
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--checks", "syntax", "--jobs", "2"]
    )
    assert result.exit_code == 0, result.output
    report = json.loads(
        (tmp_path / ".codeproof/reports/codeproof-report.json").read_text()
    )
    assert report["score"] == 100
    (tmp_path / ".codeproof.yml").unlink()
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--checks", "syntax", "--fail-under", "0"]
    )
    assert result.exit_code == 1
    result = runner.invoke(app, ["scan", str(tmp_path), "--checks", "typo"])
    assert result.exit_code == 2


def test_init_force_can_replace_invalid_policy(tmp_path):
    (tmp_path / ".codeproof.yml").write_text("jobs: bad")
    assert runner.invoke(app, ["init", str(tmp_path)]).exit_code == 2
    assert runner.invoke(app, ["init", str(tmp_path), "--force"]).exit_code == 0
    assert runner.invoke(app, ["tools"]).exit_code == 0
    assert "syntax" in runner.invoke(app, ["doctor"]).output


def test_doctor_json_is_parseable_and_preserves_install_extras(monkeypatch):
    long_path = "C:\\tools\\" + "very-long-" * 18 + "ruff.exe"
    monkeypatch.setattr(
        "codeproof.cli.shutil.which",
        lambda name: long_path if name == "ruff" else None,
    )

    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    rows = json.loads(result.output)
    assert isinstance(rows, list)
    assert f'"path": {json.dumps(long_path)}' in result.output

    by_tool = {row["tool"]: row for row in rows}
    assert set(by_tool["ruff"]) == {
        "tool",
        "purpose",
        "available",
        "path",
        "install",
    }
    assert by_tool["ruff"]["available"] is True
    assert by_tool["ruff"]["path"] == long_path
    assert by_tool["ruff"]["install"] is None
    assert by_tool["semgrep"]["install"] == "pip install 'codeproof-ai[checkers]'"
    assert by_tool["pip-audit"]["install"] == "pip install 'codeproof-ai[audit]'"
    assert by_tool["syntax"]["available"] is True
    assert by_tool["syntax"]["path"] is None
    assert by_tool["syntax"]["install"] is None


def test_legacy_path_option(tmp_path):
    assert runner.invoke(app, ["init", "--path", str(tmp_path)]).exit_code == 0
    assert runner.invoke(app, ["inventory", "--path", str(tmp_path)]).exit_code == 0
    assert (
        runner.invoke(
            app, ["scan", "--path", str(tmp_path), "--checks", "syntax"]
        ).exit_code
        == 1
    )
