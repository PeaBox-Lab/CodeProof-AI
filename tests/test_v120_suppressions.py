"""v1.20 suppressions: policy entries, gate semantics, expiry, drafts."""

import json

import pytest
from typer.testing import CliRunner

from codeproof.advice import actions_for
from codeproof.cli import app
from codeproof.config import Config, Suppression, load, migrate_policy
from codeproof.core import scan
from codeproof.insights import insights_for
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import markdown, report_from_json, sarif

runner = CliRunner()


def _cfg(suppressions, **overrides):
    data = {
        "required_tools": [],
        "fail_under": 0,
        "severity_gate": "high",
        "source_paths": ["src"],
        "test_paths": ["tests"],
        "checks": {"syntax": {"weight": 10}},
        "suppressions": suppressions,
    }
    data.update(overrides)
    return Config.model_validate(data)


def _repo(tmp_path, files):
    source = tmp_path / "src"
    source.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (tmp_path / "tests").mkdir(exist_ok=True)
    return tmp_path


def _norm(path):
    return str(path).replace("\\", "/")


def test_suppression_model_validation():
    ok = Suppression(
        tool="ruff",
        rule="F401",
        path="src/legacy",
        reason="third-party",
        expires="2030-01-01",
    )
    assert ok.path == "src/legacy"
    with pytest.raises(ValueError):
        Suppression(tool="Not A Tool")
    with pytest.raises(ValueError):
        Suppression(tool="ruff", expires="01/01/2030")
    with pytest.raises(ValueError):
        Suppression(tool="ruff", expires="2030-13-01")
    with pytest.raises(ValueError):
        Suppression(tool="ruff", path="../outside.py")
    with pytest.raises(ValueError):
        Suppression(tool="ruff", path="/etc/passwd")
    with pytest.raises(ValueError):
        Suppression(tool="ruff", reason="x" * 201)
    with pytest.raises(ValueError):
        _cfg([{"tool": "unknown-tool"}])
    with pytest.raises(ValueError):
        _cfg([{"tool": "ruff"}] * 201)
    assert migrate_policy({})["suppressions"] == []


def test_suppressed_finding_cannot_block_but_stays_visible(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n", "worse.py": "def also(:\n"})
    cfg = _cfg([{"tool": "syntax", "path": "src/bad.py", "reason": "generated"}])
    report = scan(root, cfg)
    assert report.policy_passed is False  # worse.py still blocks
    states = {_norm(f.path): f.suppressed for r in report.results for f in r.findings}
    assert states == {"src/bad.py": True, "src/worse.py": False}
    assert all("bad.py" not in item for item in report.blocking_findings)
    assert report.suppressions["applied"] == 1
    assert report.suppressions["rules"][0]["reason"] == "generated"
    assert any("Suppressions active" in note for note in report.limitations)
    # Score is untouched by suppressions.
    plain = scan(root, _cfg([]))
    assert report.score == plain.score

    only = _cfg(
        [
            {"tool": "syntax", "path": "src/bad.py"},
            {"tool": "syntax", "path": "src/worse.py"},
        ]
    )
    assert scan(root, only).policy_passed is True


def test_suppression_rule_and_directory_prefix_matching(tmp_path):
    root = _repo(
        tmp_path,
        {
            "legacy/a.py": "def broken(:\n",
            "legacy/b.py": "def broken(:\n",
            "keep.py": "def broken(:\n",
        },
    )
    cfg = _cfg(
        [
            {"tool": "syntax", "path": "src/legacy"},
            {"tool": "syntax", "rule": "other-rule", "path": "src/keep.py"},
        ]
    )
    report = scan(root, cfg)
    states = {_norm(f.path): f.suppressed for r in report.results for f in r.findings}
    assert states["src/legacy/a.py"] is True
    assert states["src/legacy/b.py"] is True
    assert states["src/keep.py"] is False  # rule does not match
    assert report.suppressions["applied"] == 2
    assert report.suppressions["rules"][1]["matches"] == 0


def test_expired_suppression_stops_applying_and_is_surfaced(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    cfg = _cfg([{"tool": "syntax", "path": "src/bad.py", "expires": "2000-01-01"}])
    report = scan(root, cfg)
    assert report.policy_passed is False
    assert report.suppressions["applied"] == 0
    assert report.suppressions["expired"] == 1
    assert report.suppressions["rules"][0]["matches"] == 1
    assert report.results[0].findings[0].suppressed is False

    plan = actions_for(report)
    titles = [action["title"] for action in plan["actions"]]
    assert any("expired suppression" in title for title in titles)


def test_suppressions_from_policy_file_and_cli_validation(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    (root / ".codeproof.yml").write_text(
        "required_tools: []\nfail_under: 0\nseverity_gate: high\n"
        "source_paths: [src]\ntest_paths: [tests]\n"
        "checks:\n  syntax: {weight: 10}\n"
        "suppressions:\n  - tool: syntax\n    path: src/bad.py\n    reason: accepted legacy\n"
    )
    cfg = load(root)
    assert cfg.suppressions[0].reason == "accepted legacy"
    result = runner.invoke(app, ["scan", str(root), "--checks", "syntax", "--no-next"])
    assert result.exit_code == 0, result.output

    (root / ".codeproof.yml").write_text(
        "suppressions:\n  - tool: syntax\n    expires: yesterday\n"
    )
    result = runner.invoke(app, ["scan", str(root), "--no-next"])
    assert result.exit_code == 2
    assert "Traceback" not in result.output


def test_suppression_marking_survives_cache(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    plain = scan(root, _cfg([]), cache=True)
    assert plain.results[0].findings[0].suppressed is False
    cfg = _cfg([{"tool": "syntax", "path": "src/bad.py"}])
    cached = scan(root, cfg, cache=True)
    assert cached.results[0].findings[0].suppressed is True
    assert cached.policy_passed is True


def test_suppressions_in_reports_sarif_and_markdown(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n", "worse.py": "def also(:\n"})
    report = scan(root, _cfg([{"tool": "syntax", "path": "src/bad.py", "reason": "r"}]))
    rendered = markdown(report)
    assert "(suppressed)" in rendered
    assert "Suppressions: 1 applied" in rendered
    by_path = {}
    for item in sarif(report)["runs"][0]["results"]:
        location = item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        by_path[location] = item.get("properties")
    assert by_path["src/bad.py"] == {"suppressed": True}
    assert by_path["src/worse.py"] is None


def test_old_reports_without_suppression_fields_load():
    report = ScanReport(
        project="demo",
        target=".",
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="old",
        score=10,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(level="warning", message="m", path="a.py", rule="F401")
                ],
            )
        ],
    )
    payload = json.loads(report.model_dump_json())
    payload.pop("suppressions", None)
    payload["results"][0]["findings"][0].pop("suppressed", None)
    loaded = report_from_json(payload)
    assert loaded.suppressions is None
    assert loaded.results[0].findings[0].suppressed is False


def test_advice_blockers_exclude_suppressed_and_baselined():
    report = ScanReport(
        project="demo",
        target=".",
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=100,
        grade="A",
        policy_passed=True,
        fail_under=70,
        severity_gate="high",
        results=[
            CheckResult(
                name="bandit",
                status=Status.failed,
                findings=[
                    Finding(
                        level="high",
                        message="a",
                        path="a.py",
                        rule="B1",
                        suppressed=True,
                    ),
                    Finding(
                        level="high",
                        message="b",
                        path="b.py",
                        rule="B2",
                        baseline_state="existing",
                    ),
                    Finding(level="high", message="c", path="c.py", rule="B3"),
                ],
            )
        ],
    )
    plan = actions_for(report)
    blockers = [a for a in plan["actions"] if a["priority"] == "block"]
    assert len(blockers) == 1
    assert "1 finding(s)" in blockers[0]["title"]
    assert plan["counts"]["severity_blockers"] == 1


def test_insights_draft_suppression_without_writing_policy(tmp_path):
    root = _repo(tmp_path, {"app.py": "x = 1\n"})
    report = ScanReport(
        project="demo",
        target=str(root),
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="mypy",
                status=Status.failed,
                findings=[
                    Finding(
                        level="error",
                        message="Incompatible types",
                        path="src/app.py",
                        line=1,
                        rule="assignment",
                    )
                ],
            )
        ],
    )
    payload = insights_for(report, root)
    draft = payload["insights"][0]["fix_draft"]
    assert draft is not None and draft["kind"] == "suppression_policy"
    assert draft["applied"] is False
    assert "suppressions:" in draft["diff"]
    assert "tool: mypy" in draft["diff"]
    assert not (root / ".codeproof.yml").exists()

    # Already-suppressed findings get no suppression draft.
    report.results[0].findings[0].suppressed = True
    payload = insights_for(report, root)
    assert payload["insights"][0]["fix_draft"] is None


def test_suppressions_change_policy_digest(tmp_path):
    root = _repo(tmp_path, {"a.py": "x = 1\n"})
    plain = scan(root, _cfg([]))
    with_suppression = scan(root, _cfg([{"tool": "syntax", "path": "src/a.py"}]))
    assert (
        plain.execution_context["rule_digests"]["policy"]
        != with_suppression.execution_context["rule_digests"]["policy"]
    )
