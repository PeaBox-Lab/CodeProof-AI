import base64
import json

import pytest
from typer.testing import CliRunner

from codeproof import __version__
from codeproof.cli import app
from codeproof.evidence import (
    MAX_ARTIFACT_BYTES,
    MAX_BUNDLE_BYTES,
    add_artifact,
    create,
    is_valid_name,
    parse,
    parse_artifact_spec,
    provenance,
    to_json,
)
from codeproof.models import ScanReport

runner = CliRunner()


def sample_report() -> ScanReport:
    return ScanReport(
        project="team",
        target=".",
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version=__version__,
        score=85.0,
        grade="B",
        policy_passed=True,
        fail_under=80,
        results=[],
    )


def write_report(path):
    path.write_text(sample_report().model_dump_json(indent=2), encoding="utf-8")
    return path


def test_bundle_names_and_artifact_specs_are_bounded():
    assert parse_artifact_spec("notes.txt") == ("evidence", "notes.txt")
    assert parse_artifact_spec(" policy:.codeproof.yml ") == (
        "policy",
        ".codeproof.yml",
    )
    for value in (
        "",
        ":",
        "role:",
        ":path",
        "role:path:extra",
        "Role:path",
        "x" * 301,
        "artifact\npath",
    ):
        with pytest.raises(ValueError):
            parse_artifact_spec(value)
    assert is_valid_name("review_1")
    assert not is_valid_name("../evil")
    assert not is_valid_name("bad name")
    assert not is_valid_name(7)


def test_bundle_records_deterministic_checksums_and_detects_tampering(tmp_path):
    report = sample_report()
    bundle = create(report, "review", "Release evidence")
    assert bundle.schema_version == "1.0"
    assert bundle.kind == "codeproof-evidence-bundle"
    assert len(bundle.report_sha256) == 64
    assert len(bundle.bundle_sha256) == 64
    assert parse(to_json(bundle)).bundle_sha256 == bundle.bundle_sha256

    metadata = provenance(bundle, tmp_path / "bundle.json")
    assert metadata["verified"] is True
    assert metadata["signature"] == "none; checksum integrity only"
    assert metadata["artifacts"] == []

    document = json.loads(to_json(bundle))
    document["report"]["score"] = 10
    with pytest.raises(ValueError, match="checksum mismatch"):
        parse(document)

    document = json.loads(to_json(bundle))
    document["schema_version"] = "9.9"
    with pytest.raises(ValueError):
        parse(document)
    with pytest.raises(ValueError, match="exceeds"):
        parse(b"x" * (MAX_BUNDLE_BYTES + 1))


def test_artifacts_are_embedded_bounded_and_verified(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "notes.txt").write_text("reviewed locally\n", encoding="utf-8")
    (root / "outside.txt").write_text("secret\n", encoding="utf-8")
    artifact = add_artifact(root, "notes.txt", "evidence", "text/plain")
    assert artifact.path == "notes.txt"
    assert artifact.size == len((root / "notes.txt").read_bytes())
    bundle = create(sample_report(), "review", artifacts=[artifact])
    roundtrip = parse(to_json(bundle))
    assert roundtrip.artifacts[0].sha256 == artifact.sha256

    document = json.loads(to_json(bundle))
    document["artifacts"][0]["content_base64"] = base64.b64encode(
        b"tampered!" * 2
    ).decode("ascii")
    with pytest.raises(ValueError, match="artifact checksum mismatch"):
        parse(document)

    document = json.loads(to_json(bundle))
    document["bundle_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="bundle checksum mismatch"):
        parse(document)

    with pytest.raises(ValueError, match="stay inside"):
        add_artifact(root, "../outside.txt")
    with pytest.raises(ValueError, match="does not exist"):
        add_artifact(root, "missing.txt")
    with pytest.raises(ValueError, match="at most 200"):
        add_artifact(root, "a" * 201)
    (root / "huge.bin").write_bytes(b"x" * (MAX_ARTIFACT_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        add_artifact(root, "huge.bin")

    link = root / "link.txt"
    try:
        link.symlink_to(root / "notes.txt")
    except (OSError, NotImplementedError):
        pass
    else:
        with pytest.raises(ValueError, match="symlink"):
            add_artifact(root, "link.txt")


def test_cli_bundle_create_inspect_and_verify(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    report = write_report(root / "report.json")
    (root / "coverage.xml").write_text("<coverage></coverage>\n", encoding="utf-8")
    destination = tmp_path / "bundles/review.json"
    created = runner.invoke(
        app,
        [
            "bundle",
            "create",
            str(report),
            "--output",
            str(destination),
            "--root",
            str(root),
            "--artifact",
            "coverage:coverage.xml",
            "--name",
            "review",
            "--description",
            "Release evidence",
        ],
    )
    assert created.exit_code == 0, created.output
    assert "not a signature" in created.output
    assert (
        runner.invoke(
            app,
            ["bundle", "create", str(report), "--output", str(destination)],
        ).exit_code
        == 2
    )

    inspected = runner.invoke(app, ["bundle", "inspect", str(destination), "--json"])
    assert inspected.exit_code == 0, inspected.output
    payload = json.loads(inspected.stdout)
    assert payload["name"] == "review"
    assert payload["artifacts"][0]["role"] == "coverage"

    table = runner.invoke(app, ["bundle", "inspect", str(destination)])
    assert table.exit_code == 0, table.output
    assert "Release evidence" in table.output and "coverage.xml" in table.output

    verified = runner.invoke(app, ["bundle", "verify", str(destination)])
    assert verified.exit_code == 0 and "PASS" in verified.output

    tampered = json.loads(destination.read_text(encoding="utf-8"))
    tampered["report"]["score"] = 10
    destination.write_text(json.dumps(tampered), encoding="utf-8")
    failed = runner.invoke(app, ["bundle", "verify", str(destination)])
    assert failed.exit_code == 2
    assert "checksum mismatch" in failed.output

    bad_role = runner.invoke(
        app,
        [
            "bundle",
            "create",
            str(report),
            "--root",
            str(root),
            "--artifact",
            ":coverage.xml",
            "--output",
            str(tmp_path / "bad.json"),
        ],
    )
    assert bad_role.exit_code == 2
