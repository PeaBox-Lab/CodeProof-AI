import json

import yaml
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.config import Config
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import html, write
from codeproof.templates import TEMPLATES, policy_diff, template_config, template_yaml

runner = CliRunner()


def sample(root, score=90, line=3, level="warning"):
    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=score,
        grade="A",
        policy_passed=True,
        fail_under=70,
        source_revision="abc123",
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(
                        level=level,
                        message="<script>alert(1)</script> moving",
                        path="src/app.py",
                        line=line,
                        rule="R1",
                    )
                ],
            )
        ],
    )


def embedded(page):
    text = page.split('<script type="application/json" id="codeproof-data">', 1)[1]
    return json.loads(text.split("</script>", 1)[0])


def test_templates_are_parseable_and_carry_rationale():
    assert set(TEMPLATES) == {"starter", "team", "release", "security"}
    for name in TEMPLATES:
        page = template_yaml(name)
        assert "# Rationale:" in page
        assert "# Review before adopting:" in page
        loaded = Config.model_validate(yaml.safe_load(page))
        assert loaded == template_config(name)
        assert loaded.fail_under >= 70
    assert template_config("starter").required_tools == ["ruff"]


def test_policy_diff_is_actionable():
    local = template_config("team")
    local.fail_under = 55
    local.severity_gate = "off"
    local.required_tools = ["ruff"]
    local.checks["pytest"].enabled = False
    result = policy_diff("team", local)
    assert not result["equivalent"]
    impacts = " ".join(item["impact"] for item in result["changes"])
    assert "lower threshold" in impacts
    assert "weaker gate" in impacts
    assert "removed required gate" in impacts
    assert "no evidence" in impacts
    assert "pytest" in result["review_prompts"][0] or result["review_prompts"]
    assert policy_diff("team", template_config("team"))["equivalent"]


def test_cli_templates_and_reviewed_diff(tmp_path):
    listed = runner.invoke(app, ["templates", "--json"])
    assert listed.exit_code == 0, listed.output
    assert [item["name"] for item in json.loads(listed.output)] == list(TEMPLATES)

    preview = runner.invoke(app, ["policy", "--template", "team"])
    assert preview.exit_code == 0, preview.output
    assert "# Rationale:" in preview.output
    body = preview.output.split("# Weights are relative;", 1)[1].split("\n", 1)[1]
    assert yaml.safe_load(body)

    (tmp_path / ".codeproof.yml").write_text("fail_under: 55\nrequired_tools: []\n")
    compared = runner.invoke(
        app, ["policy", str(tmp_path), "--diff-template", "team", "--json"]
    )
    assert compared.exit_code == 0, compared.output
    result = json.loads(compared.output)
    assert not result["equivalent"]
    assert any(item["field"] == "fail_under" for item in result["changes"])

    invalid = runner.invoke(app, ["policy", "--template", "nope"])
    assert invalid.exit_code == 2
    both = runner.invoke(
        app, ["policy", "--template", "team", "--diff-template", "team"]
    )
    assert both.exit_code == 2


def test_static_viewer_is_self_contained_and_verifiable(tmp_path):
    before, after = sample(tmp_path), sample(tmp_path, score=80, line=12, level="error")
    old_path, new_path = tmp_path / "old.json", tmp_path / "new.json"
    old_path.write_text(before.model_dump_json())
    new_path.write_text(after.model_dump_json())
    write(after, tmp_path / "out", "html", before)
    viewer = tmp_path / "out" / "codeproof-report.html"
    page = viewer.read_text(encoding="utf-8")

    assert "<script src=" not in page
    assert "<link " not in page
    assert "http://" not in page and "https://" not in page
    assert "&lt;script&gt;alert(1)" in page
    assert "<script>alert(1)" not in page
    data = embedded(page)
    assert data["kind"] == "codeproof-viewer-data"
    assert data["comparison"]["changed"][0]["changes"]["line"] == {
        "before": 3,
        "after": 12,
    }

    ok = runner.invoke(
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
    assert ok.exit_code == 0, ok.output

    tampered = tmp_path / "tampered.html"
    tampered.write_text(
        page.replace('"score_delta":-10', '"score_delta":99', 1), encoding="utf-8"
    )
    bad = runner.invoke(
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
    assert bad.exit_code == 1
    assert "MISMATCH" in bad.output

    plain = tmp_path / "plain.html"
    plain.write_text("<html><body>no data</body></html>")
    assert runner.invoke(app, ["verify-viewer", str(plain)]).exit_code == 2


def test_viewer_without_baseline_has_no_comparison(tmp_path):
    page = html(sample(tmp_path))
    assert embedded(page)["comparison"] is None
    assert 'id="comparison-section" class="comparison-body" hidden' in page
