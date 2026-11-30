import json

from typer.testing import CliRunner

from codeproof.adapters import _audit_manifest, run
from codeproof.cli import app
from codeproof.config import DEFAULT, CheckConfig, Config, load, preset_config
from codeproof.core import scan
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.process import BoundedRun
from codeproof.reporting import migrate_report, report_from_json

runner = CliRunner()


def sample_report(root, score=95, message="issue"):
    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=score,
        grade="A" if score >= 90 else "B",
        policy_passed=score >= 70,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(
                        level="critical",
                        message=message,
                        path="app.py",
                        line=3,
                        rule="R1",
                    )
                ],
            )
        ],
    )


def test_presets_are_run_ready_and_isolated():
    fast = preset_config("fast")
    assert fast.required_tools == ["ruff"]
    assert {name for name, check in fast.checks.items() if check.enabled} == {
        "syntax",
        "ruff",
        "mypy",
    }
    strict = preset_config("strict", DEFAULT)
    assert strict.fail_under == 85
    assert strict.severity_gate == "high"
    assert "coverage" not in DEFAULT.checks or not DEFAULT.checks["coverage"].enabled


def test_severity_gate_blocks_policy(monkeypatch, tmp_path):
    def passing(name, *args):
        return CheckResult(
            name=name,
            status=Status.passed,
            findings=[Finding(level="high", message="unsafe", path="app.py")],
        )

    monkeypatch.setattr("codeproof.core.run", passing)
    cfg = Config(
        required_tools=[],
        checks={"ruff": CheckConfig(weight=100)},
        severity_gate="high",
    )
    report = scan(tmp_path, cfg)
    assert report.score == 100
    assert report.severity_blocked
    assert not report.policy_passed
    assert "ruff" in report.blocking_findings[0]


def test_schema_migration_and_validation(tmp_path):
    original = sample_report(tmp_path)
    old = json.loads(original.model_dump_json())
    old["schema_version"] = "1.0"
    for key in ("severity_gate", "severity_blocked", "blocking_findings"):
        old.pop(key, None)
    migrated = migrate_report(old)
    assert migrated["schema_version"] == "1.1"
    assert report_from_json(old).severity_gate == "off"
    assert all(
        key in migrated for key in ("source_revision", "tool_versions", "policy")
    )


def test_init_and_quickstart_preset_cli(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text("x = 1")
    assert (
        runner.invoke(app, ["init", str(tmp_path), "--preset", "fast"]).exit_code == 0
    )
    assert load(tmp_path).required_tools == ["ruff"]

    captured = {}

    def fake_scan(root, cfg):
        captured["cfg"] = cfg
        return sample_report(root)

    monkeypatch.setattr("codeproof.cli.execute", fake_scan)
    result = runner.invoke(
        app, ["quickstart", str(tmp_path), "--preset", "fast", "--format", "json"]
    )
    assert result.exit_code == 0, result.output
    assert captured["cfg"].required_tools == ["ruff"]
    assert (tmp_path / ".codeproof/reports/codeproof-report.json").is_file()


def test_export_compare_and_annotate_cli(tmp_path):
    before = sample_report(tmp_path, score=80, message="old")
    after = sample_report(tmp_path, score=90, message="new")
    before_path = tmp_path / "before.json"
    after_path = tmp_path / "after.json"
    before_path.write_text(before.model_dump_json())
    after_path.write_text(after.model_dump_json())

    assert (
        runner.invoke(
            app,
            [
                "export",
                str(before_path),
                "--format",
                "sarif",
                "--output",
                str(tmp_path / "out"),
            ],
        ).exit_code
        == 0
    )
    assert (tmp_path / "out/codeproof-report.sarif").is_file()

    compared = runner.invoke(app, ["compare", str(before_path), str(after_path)])
    assert compared.exit_code == 0
    assert "Score change: +10.00" in compared.output

    summary = tmp_path / "summary.md"
    annotated = runner.invoke(
        app, ["annotate", str(after_path), "--summary", str(summary)]
    )
    assert annotated.exit_code == 0
    assert "::error file=app.py,line=3::new" in annotated.output
    assert "Annotations: 1" in summary.read_text()


def test_serve_and_desktop_expose_retention_option():
    serve = runner.invoke(app, ["serve", "--help"])
    assert serve.exit_code == 0, serve.output
    assert "--retention" in serve.output
    desktop = runner.invoke(app, ["desktop", "--help"])
    assert desktop.exit_code == 0, desktop.output
    assert "--retention" in desktop.output


def test_compare_reports_execution_conditions_in_cli(tmp_path):
    before = sample_report(tmp_path, score=80, message="old")
    after = sample_report(tmp_path, score=80, message="old")
    before.execution_context = {"python_version": "3.11.0", "platform": "Linux x86_64"}
    after.execution_context = {"python_version": "3.12.0", "platform": "Windows AMD64"}
    after.tool_versions = {"ruff": "ruff 0.9.0"}
    before_path = tmp_path / "before.json"
    after_path = tmp_path / "after.json"
    before_path.write_text(before.model_dump_json())
    after_path.write_text(after.model_dump_json())

    compared = runner.invoke(app, ["compare", str(before_path), str(after_path)])
    assert compared.exit_code == 0
    assert "Python or platform conditions differ" in compared.output
    assert "Checker versions differ" in compared.output

    machine = runner.invoke(
        app, ["compare", str(before_path), str(after_path), "--json"]
    )
    assert machine.exit_code == 0
    payload = json.loads(machine.output)
    assert payload["environment_changed"] is True
    assert payload["tool_versions_changed"] is True
    assert payload["score_delta"] == 0


def test_lockfile_manifests_and_audit_evidence(monkeypatch, tmp_path):
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "demo"\nversion = "1.2.3"\n'
    )
    manifest = _audit_manifest(tmp_path)
    assert manifest is not None
    assert manifest[1] == "poetry.lock"
    assert "demo==1.2.3" in manifest[0].read_text()

    (tmp_path / "Pipfile.lock").write_text(
        json.dumps({"default": {"other": {"version": "==2.0"}}})
    )
    (tmp_path / "poetry.lock").unlink()
    pipfile_manifest = _audit_manifest(tmp_path)
    assert pipfile_manifest is not None
    assert pipfile_manifest[1] == "Pipfile.lock"
    assert "other==2.0" in pipfile_manifest[0].read_text()
    monkeypatch.setattr("shutil.which", lambda name: "/bin/pip-audit")
    payload = json.dumps(
        {"dependencies": [{"name": "demo", "version": "1", "vulns": [{"id": "CVE-1"}]}]}
    )
    monkeypatch.setattr(
        "codeproof.adapters.run_bounded",
        lambda *a, **k: BoundedRun(payload, "", 1),
    )
    result = run("pip-audit", tmp_path, None, 5, ["."], ["tests"])
    assert result.evidence["manifest"] in {"poetry.lock", "Pipfile.lock"}
    assert result.findings[0].path == result.evidence["manifest"]
