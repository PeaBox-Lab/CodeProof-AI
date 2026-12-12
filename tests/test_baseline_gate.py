"""Baseline ratchet: existing findings cannot block, new findings still do."""

import json

import pytest
from typer.testing import CliRunner

from codeproof import baseline as baseline_mod
from codeproof.cli import app
from codeproof.config import Config, load
from codeproof.core import scan
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import report_from_json, write

runner = CliRunner()


def _repo(tmp_path, files):
    source = tmp_path / "src"
    source.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (source / name).write_text(text)
    return tmp_path


def _cfg(**overrides):
    data = {
        "required_tools": [],
        "fail_under": 0,
        "severity_gate": "high",
        "source_paths": ["src"],
        "test_paths": ["tests"],
        "checks": {"syntax": {"weight": 10}},
    }
    data.update(overrides)
    return Config.model_validate(data)


def _save(tmp_path, report):
    return write(report, tmp_path / "reports", "json")[0]


def test_baseline_create_verify_roundtrip_and_tamper(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    report = scan(root, _cfg())
    doc = baseline_mod.create(report)
    assert len(doc.entries) == 1
    assert doc.entries[0].tool == "syntax"

    path = tmp_path / ".codeproof-baseline.json"
    path.write_text(baseline_mod.to_json(doc))
    loaded = baseline_mod.read(path)
    assert loaded.baseline_sha256 == doc.baseline_sha256

    tampered = json.loads(path.read_text())
    tampered["entries"][0]["identity"] = "0" * 16
    with pytest.raises(ValueError, match="checksum mismatch"):
        baseline_mod.parse(tampered)

    # Duplicate identities are structurally invalid even with a fresh checksum.
    body = baseline_mod._body(doc)
    body = dict(body, entries=[body["entries"][0], body["entries"][0]])
    with pytest.raises(ValueError, match="duplicate"):
        baseline_mod.Baseline(
            schema_version="1.0",
            kind="codeproof-baseline",
            created_at=doc.created_at,
            codeproof_version=doc.codeproof_version,
            source_revision=None,
            entries=body["entries"],
            baseline_sha256=baseline_mod.baseline_checksum(body),
        )


def test_baseline_blocks_only_new_findings(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    cfg = _cfg()
    first = scan(root, cfg)
    assert first.policy_passed is False
    assert first.blocking_findings

    baseline_path = tmp_path / ".codeproof-baseline.json"
    baseline_path.write_text(baseline_mod.to_json(baseline_mod.create(first)))

    second = scan(
        root, cfg, baseline=(baseline_mod.read(baseline_path), baseline_path.name)
    )
    # Same evidence, same score: baselined findings stay visible but the
    # severity gate no longer blocks on them.
    assert second.score == first.score
    assert second.policy_passed is True
    assert second.blocking_findings == []
    assert second.baseline["existing"] == 1
    assert second.baseline["new"] == 0
    states = [f.baseline_state for r in second.results for f in r.findings]
    assert states == ["existing"]
    assert any("Baseline" in note for note in second.limitations)
    assert second.execution_context["rule_digests"]["baseline"]

    # A new broken file is a NEW finding and blocks again.
    (root / "src" / "worse.py").write_text("def also_broken(:\n")
    third = scan(
        root, cfg, baseline=(baseline_mod.read(baseline_path), baseline_path.name)
    )
    assert third.policy_passed is False
    assert third.baseline["new"] == 1
    assert third.baseline["existing"] == 1
    kinds = {
        str(f.path).replace("\\", "/"): f.baseline_state
        for r in third.results
        for f in r.findings
    }
    assert kinds["src/worse.py"] == "new"
    assert any("worse.py" in item for item in third.blocking_findings)
    assert not any("bad.py" in item for item in third.blocking_findings)


def test_baseline_occurrence_suffixes_match_compare_identity(tmp_path):
    finding = Finding(level="error", message="same problem", path="a.py", rule="x")
    report = ScanReport(
        project="demo",
        target=".",
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=0,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="syntax",
                status=Status.failed,
                findings=[finding.model_copy(deep=True), finding.model_copy(deep=True)],
            )
        ],
    )
    doc = baseline_mod.create(report)
    assert len(doc.entries) == 2
    suffixes = sorted(entry.identity.rsplit("#", 1)[-1] for entry in doc.entries)
    assert suffixes == ["0", "1"] or doc.entries[0].identity != doc.entries[1].identity


def test_baseline_from_policy_and_missing_file(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    (root / ".codeproof.yml").write_text(
        "fail_under: 0\nseverity_gate: high\nrequired_tools: []\n"
        "source_paths: [src]\ntest_paths: [tests]\nbaseline: .codeproof-baseline.json\n"
        "checks:\n  syntax: {weight: 10}\n"
    )
    cfg = load(root)
    with pytest.raises(ValueError, match="baseline"):
        scan(root, cfg)

    first = scan(root, _cfg())
    baseline_path = root / ".codeproof-baseline.json"
    baseline_path.write_text(baseline_mod.to_json(baseline_mod.create(first)))
    # Partial policies overlay the defaults; scope this run to syntax so the
    # assertion targets baseline semantics, not the default check set.
    result = runner.invoke(app, ["scan", str(root), "--checks", "syntax", "--no-next"])
    assert result.exit_code == 0, result.output
    saved = json.loads((root / ".codeproof/reports/codeproof-report.json").read_text())
    assert saved["baseline"]["existing"] == 1


def test_baseline_cli_lifecycle_and_mutual_exclusion(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n", "ok.py": "x = 1\n"})
    cfg = _cfg()
    report_path = _save(tmp_path, scan(root, cfg))
    baseline_path = tmp_path / "base.json"

    result = runner.invoke(
        app, ["baseline", "create", str(report_path), "--output", str(baseline_path)]
    )
    assert result.exit_code == 0, result.output
    assert baseline_path.is_file()
    result = runner.invoke(
        app, ["baseline", "create", str(report_path), "--output", str(baseline_path)]
    )
    assert result.exit_code == 2  # refuses to overwrite without --force

    result = runner.invoke(app, ["baseline", "verify", str(baseline_path)])
    assert result.exit_code == 0 and "PASS" in result.output
    result = runner.invoke(app, ["baseline", "inspect", str(baseline_path)])
    assert result.exit_code == 0 and "Entries:" in result.output

    result = runner.invoke(
        app,
        [
            "scan",
            str(root),
            "--checks",
            "syntax",
            "--baseline",
            str(baseline_path),
            "--no-next",
        ],
    )
    assert result.exit_code in (0, 1)
    saved = json.loads((root / ".codeproof/reports/codeproof-report.json").read_text())
    assert saved["baseline"]["existing"] >= 1

    missing = runner.invoke(
        app, ["scan", str(root), "--baseline", str(tmp_path / "nope.json"), "--no-next"]
    )
    assert missing.exit_code == 2
    assert "Traceback" not in missing.output

    pack = tmp_path / "pack.json"
    both = runner.invoke(
        app,
        ["scan", str(root), "--pack", str(pack), "--baseline", str(baseline_path)],
    )
    assert both.exit_code == 2


def test_baseline_marking_survives_cache(tmp_path):
    root = _repo(tmp_path, {"bad.py": "def broken(:\n"})
    cfg = _cfg()
    first = scan(root, cfg, cache=True)
    assert all(f.baseline_state is None for r in first.results for f in r.findings)
    baseline_path = tmp_path / ".codeproof-baseline.json"
    baseline_path.write_text(baseline_mod.to_json(baseline_mod.create(first)))

    second = scan(
        root,
        cfg,
        cache=True,
        baseline=(baseline_mod.read(baseline_path), baseline_path.name),
    )
    assert [f.baseline_state for r in second.results for f in r.findings] == [
        "existing"
    ]
    assert second.policy_passed is True


def test_reports_without_baseline_fields_still_load():
    report = ScanReport(
        project="demo",
        target=".",
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="old",
        score=10,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[],
    )
    payload = json.loads(report.model_dump_json())
    payload.pop("baseline", None)
    for result in payload.get("results", []):
        result.pop("baseline_state", None)
    loaded = report_from_json(payload)
    assert loaded.baseline is None
    legacy = dict(payload, schema_version="1.0")
    for key in ("severity_gate", "severity_blocked", "blocking_findings", "baseline"):
        legacy.pop(key, None)
    assert report_from_json(legacy).baseline is None
