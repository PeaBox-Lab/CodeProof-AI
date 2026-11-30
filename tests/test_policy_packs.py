import json

import pytest
from typer.testing import CliRunner

from codeproof import __version__
from codeproof.cli import app
from codeproof.config import DEFAULT, CheckConfig
from codeproof.policy_packs import (
    MAX_PACK_BYTES,
    create,
    parse,
    policy_checksum,
    provenance,
    to_json,
)

runner = CliRunner()


def syntax_policy():
    config = DEFAULT.model_copy(deep=True)
    for check in config.checks.values():
        check.enabled = False
    config.checks["syntax"] = CheckConfig(enabled=True, weight=100)
    config.required_tools = []
    config.source_paths = ["."]
    config.fail_under = 100
    return config


def test_pack_records_deterministic_provenance_and_rejects_tampering(tmp_path):
    config = syntax_policy()
    pack = create(config, "team", "1.2.3", "Reviewed CI policy")
    assert pack.schema_version == "1.0"
    assert pack.codeproof_version == __version__
    assert pack.policy_sha256 == policy_checksum(pack.policy)
    document = json.loads(to_json(pack))
    assert parse(to_json(pack)).policy_sha256 == pack.policy_sha256
    document["policy"]["fail_under"] = 10
    with pytest.raises(ValueError, match="checksum mismatch"):
        parse(document)
    document = json.loads(to_json(pack))
    document["schema_version"] = "9.9"
    with pytest.raises(ValueError):
        parse(document)
    with pytest.raises(ValueError, match="exceeds"):
        parse(b"x" * (MAX_PACK_BYTES + 1))
    assert provenance(pack, tmp_path / "team.json")["signature"] == (
        "none; checksum integrity only"
    )


def test_cli_pack_create_inspect_and_verify(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    policy = root / ".codeproof.yml"
    policy.write_text(
        "fail_under: 81\nrequired_tools: []\n",
        encoding="utf-8",
    )
    destination = tmp_path / "packs/team.json"
    created = runner.invoke(
        app,
        [
            "pack",
            "create",
            str(root),
            "--output",
            str(destination),
            "--name",
            "team",
            "--version",
            "1.2.3",
            "--description",
            "Audited policy",
        ],
    )
    assert created.exit_code == 0, created.output
    assert "checksum only, not a signature" in created.output
    assert (
        runner.invoke(
            app,
            ["pack", "create", str(root), "--output", str(destination)],
        ).exit_code
        == 2
    )
    inspected = runner.invoke(app, ["pack", "inspect", str(destination), "--json"])
    assert inspected.exit_code == 0, inspected.output
    payload = json.loads(inspected.stdout)
    assert payload["name"] == "team" and payload["policy"]["fail_under"] == 81
    verified = runner.invoke(app, ["pack", "verify", str(destination)])
    assert verified.exit_code == 0 and "PASS" in verified.output

    tampered = json.loads(destination.read_text(encoding="utf-8"))
    tampered["policy"]["fail_under"] = 10
    destination.write_text(json.dumps(tampered), encoding="utf-8")
    failed = runner.invoke(app, ["pack", "verify", str(destination)])
    assert failed.exit_code == 2
    assert "checksum mismatch" in failed.output


def test_policy_and_scan_can_use_a_verified_pack(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "tests").mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    target = tmp_path / "team.json"
    target.write_text(
        to_json(create(syntax_policy(), "team", "1.0.0")), encoding="utf-8"
    )

    rendered = tmp_path / "effective.json"
    shown = runner.invoke(
        app,
        [
            "policy",
            str(root),
            "--pack",
            str(target),
            "--json",
            "--output",
            str(rendered),
        ],
    )
    assert shown.exit_code == 0, shown.output
    assert json.loads(rendered.read_text(encoding="utf-8"))["fail_under"] == 100
    assert (
        runner.invoke(
            app, ["policy", str(root), "--pack", str(target), "--preset", "fast"]
        ).exit_code
        == 2
    )

    scanned = runner.invoke(
        app,
        [
            "scan",
            str(root),
            "--pack",
            str(target),
            "--format",
            "json",
            "--no-next",
        ],
    )
    assert scanned.exit_code == 0, scanned.output
    report = json.loads(
        (root / ".codeproof/reports/codeproof-report.json").read_text(encoding="utf-8")
    )
    assert report["policy_pack"]["name"] == "team"
    assert report["policy_pack"]["verified"] is True
    assert any("checksum only" in item for item in report["limitations"])
    assert (
        runner.invoke(
            app,
            ["scan", str(root), "--pack", str(target), "--checks", "syntax"],
        ).exit_code
        == 2
    )
