"""v1.18 workflows: coverage generation, secrets scan, SBOM export."""

import json
import shutil

import pytest
from typer.testing import CliRunner

from codeproof import adapters
from codeproof.adapters import _coverage_threshold
from codeproof.cli import app
from codeproof.config import PRESETS, TOOL_INFO, tool_executable
from codeproof.extensions import registry
from codeproof.models import Status
from codeproof.process import BoundedRun

runner = CliRunner()
needs_coverage = pytest.mark.skipif(
    shutil.which("coverage") is None, reason="coverage.py not installed"
)
needs_secrets = pytest.mark.skipif(
    shutil.which("detect-secrets") is None, reason="detect-secrets not installed"
)

_COVERAGE_XML = """<?xml version="1.0" encoding="utf-8"?>
<coverage version="7.0" line-rate="1.0" branch-rate="0.5" lines-valid="2" lines-covered="2">
  <packages><package name="src"><classes>
    <class name="a.py" filename="src/a.py" line-rate="1.0" branch-rate="0">
      <lines><line number="1" hits="1"/><line number="2" hits="1"/></lines>
    </class>
  </classes></package></packages>
</coverage>
"""


# ------------------------------------------------------------------ coverage


def test_coverage_threshold_grammar():
    assert _coverage_threshold(None) == (70.0, False)
    assert _coverage_threshold("80") == (80.0, False)
    assert _coverage_threshold("run") == (70.0, True)
    assert _coverage_threshold("run:80") == (80.0, True)
    assert _coverage_threshold("run:") == (70.0, True)
    assert _coverage_threshold("banana") is None
    assert _coverage_threshold("run:banana") is None


def _coverage_repo(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    (tmp_path / "coverage.xml").write_text(_COVERAGE_XML)
    return tmp_path


def test_coverage_ingest_legacy_threshold_still_works(tmp_path):
    root = _coverage_repo(tmp_path)
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.passed
    assert result.evidence["threshold"] == 50.0
    assert "generated" not in result.evidence


def test_coverage_invalid_config_is_unavailable(tmp_path):
    root = _coverage_repo(tmp_path)
    result = adapters.run("coverage", root, "banana", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.unavailable


def test_coverage_refuses_dtd_entity_xml(tmp_path):
    # ElementTree expands internal entities: a crafted coverage.xml could
    # exhaust memory ("billion laughs"). DTD/entity files are refused.
    root = _coverage_repo(tmp_path)
    (tmp_path / "coverage.xml").write_text(
        '<?xml version="1.0"?>\n'
        "<!DOCTYPE coverage [\n"
        '  <!ENTITY a "aaaa">\n'
        "]>\n"
        '<coverage line-rate="&a;"></coverage>\n'
    )
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.error
    assert "DTD or entity declaration" in result.summary


def test_coverage_rejects_oversized_xml(tmp_path, monkeypatch):
    root = _coverage_repo(tmp_path)
    monkeypatch.setattr(adapters, "MAX_COVERAGE_XML_BYTES", 10)
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.error
    assert "10-byte limit" in result.summary


def test_coverage_refuses_utf16_entity_xml(tmp_path):
    # Expat auto-detects UTF-16, so a byte search for "<!DOCTYPE" would miss
    # this; the UTF-8/NUL checks refuse it before parsing.
    root = _coverage_repo(tmp_path)
    payload = (
        '<?xml version="1.0" encoding="utf-16"?>\n'
        "<!DOCTYPE coverage [\n"
        '  <!ENTITY a "aaaa">\n'
        "]>\n"
        '<coverage line-rate="&a;"></coverage>\n'
    )
    (tmp_path / "coverage.xml").write_bytes(payload.encode("utf-16"))
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.error
    assert "not UTF-8" in result.summary


def test_coverage_refuses_utf16_without_bom(tmp_path):
    # Without a BOM the bytes happen to be valid UTF-8 (ASCII + NULs), so
    # the NUL check is what stops Expat's auto-detected UTF-16 parse.
    root = _coverage_repo(tmp_path)
    payload = (
        "<!DOCTYPE coverage [\n"
        '  <!ENTITY a "aaaa">\n'
        "]>\n"
        '<coverage line-rate="&a;"></coverage>\n'
    )
    (tmp_path / "coverage.xml").write_bytes(payload.encode("utf-16-le"))
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.error
    assert "NUL bytes" in result.summary


def test_coverage_accepts_utf8_with_bom(tmp_path):
    root = _coverage_repo(tmp_path)
    (tmp_path / "coverage.xml").write_bytes(
        b"\xef\xbb\xbf" + _COVERAGE_XML.encode("utf-8")
    )
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.passed


def test_coverage_malformed_xml_is_an_error(tmp_path):
    root = _coverage_repo(tmp_path)
    (tmp_path / "coverage.xml").write_text("<coverage")
    result = adapters.run("coverage", root, "50", 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.error
    assert "Could not parse coverage.xml" in result.summary


def _fake_generation(monkeypatch, generation_exit):
    calls = []

    def fake_bounded(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == "xml":
            cwd = kwargs.get("cwd")
            (cwd / "coverage.xml").write_text(_COVERAGE_XML)
            return BoundedRun("", "", 0)
        return BoundedRun("1 passed", "", generation_exit)

    monkeypatch.setattr("codeproof.adapters.run_bounded", fake_bounded)
    return calls


def test_coverage_generation_runs_and_ingests(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    calls = _fake_generation(monkeypatch, generation_exit=0)
    result = adapters.run(
        "coverage", tmp_path, "run:50", 30, ["src"], ["tests"], 100_000
    )
    assert result.status == Status.passed
    assert result.evidence["generated"] is True
    assert result.evidence["generation_exit_code"] == 0
    assert result.evidence["generation_xml_exit_code"] == 0
    assert calls[0][:4] == ["coverage", "run", "-m", "pytest"]
    assert calls[1][:2] == ["coverage", "xml"]


def test_coverage_generation_failure_never_passes(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    _fake_generation(monkeypatch, generation_exit=1)
    result = adapters.run(
        "coverage", tmp_path, "run:50", 30, ["src"], ["tests"], 100_000
    )
    # coverage.xml says 100%, but the test run failed: partial coverage from
    # a crashed run must not pass.
    assert result.status == Status.failed
    assert "exit 1" in result.summary


def test_coverage_generation_without_xml_is_error(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(
        "codeproof.adapters.run_bounded", lambda cmd, **kw: BoundedRun("", "", 0)
    )
    result = adapters.run(
        "coverage", tmp_path, "run:50", 30, ["src"], ["tests"], 100_000
    )
    assert result.status == Status.error
    assert "did not produce" in result.summary


def test_coverage_generation_requires_executable(monkeypatch, tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    real_which = shutil.which
    monkeypatch.setattr(
        "shutil.which", lambda name: None if name == "coverage" else real_which(name)
    )
    result = adapters.run(
        "coverage", tmp_path, "run:50", 30, ["src"], ["tests"], 100_000
    )
    assert result.status == Status.unavailable
    assert "codeproof-ai[checkers]" in result.summary


@needs_coverage
def test_coverage_generation_real_run(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    tests = tmp_path / "tests"
    tests.mkdir()
    (source / "a.py").write_text("def add(a, b):\n    return a + b\n")
    (tests / "test_a.py").write_text(
        "import sys\nfrom pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).parent.parent))\n"
        "from src.a import add\ndef test_add():\n    assert add(1, 2) == 3\n"
    )
    result = adapters.run(
        "coverage", tmp_path, "run:50", 180, ["src"], ["tests"], 200_000
    )
    assert result.status == Status.passed, result.summary
    assert result.evidence["generated"] is True
    assert (tmp_path / "coverage.xml").is_file()


# ------------------------------------------------------------------- secrets


def test_secrets_registered_with_detect_secrets_executable():
    assert TOOL_INFO["secrets"][2] == "secrets"
    assert tool_executable("secrets") == "detect-secrets"
    assert "secrets" in PRESETS["security"]["weights"]
    adapter = registry.get("secrets")
    assert adapter is not None
    assert adapter.executes_code is False
    assert adapter.network is False
    assert adapter.cacheable is False


def test_coverage_flags_reflect_generation_semantics():
    adapter = registry.get("coverage")
    assert adapter is not None
    assert adapter.executes_code is True  # run: mode executes the test suite
    assert adapter.cacheable is False  # generation must always run fresh


def test_secrets_parser_redacts_values():
    payload = json.dumps(
        {
            "version": "1.5.0",
            "results": {
                "src/app.py": [
                    {
                        "type": "AWS Access Key",
                        "filename": "src/app.py",
                        "hashed_secret": "25910f981e85ca04baf359199dd0bd4a3ae738b6",
                        "is_verified": False,
                        "line_number": 3,
                    }
                ]
            },
        }
    )
    findings, evidence = adapters.parse_findings_with_evidence("secrets", payload)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.level == "high"
    assert finding.path == "src/app.py" and finding.line == 3
    assert finding.rule == "AWS Access Key"
    assert "AKIA" not in finding.message
    assert evidence["secrets_found"] == 1
    assert evidence["scanner"] == "detect-secrets"


def test_secrets_config_outside_repo_is_unavailable(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(
        "codeproof.adapters.run_bounded", lambda *a, **k: called.append(a)
    )
    result = adapters.run(
        "secrets", tmp_path, "../outside.baseline", 30, ["src"], ["tests"], 100_000
    )
    assert result.status == Status.unavailable
    assert "contained local file" in result.summary
    assert called == []


@needs_secrets
def test_secrets_real_scan_fails_with_redacted_findings(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "leak.py").write_text('KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    result = adapters.run("secrets", tmp_path, None, 180, ["src"], ["tests"], 200_000)
    assert result.status == Status.failed
    assert result.findings
    assert "AKIAIOS" not in result.model_dump_json()


@needs_secrets
def test_secrets_clean_tree_passes(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "ok.py").write_text("x = 1\n")
    result = adapters.run("secrets", tmp_path, None, 180, ["src"], ["tests"], 200_000)
    assert result.status == Status.passed
    assert result.findings == []


# ---------------------------------------------------------------------- sbom


def _fake_pip_audit(monkeypatch, stdout, returncode=1):
    def fake_bounded(cmd, **kwargs):
        assert cmd[0] == "pip-audit" and "cyclonedx-json" in cmd
        return BoundedRun(stdout, "", returncode)

    monkeypatch.setattr("codeproof.sbom.run_bounded", fake_bounded)


_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "version": 1,
    "components": [{"type": "library", "name": "PyYAML", "version": "6.0.3"}],
}


def test_sbom_generation_counts_components_despite_vuln_exit(monkeypatch, tmp_path):
    from codeproof.sbom import generate_sbom

    (tmp_path / "requirements.txt").write_text("PyYAML==6.0.3\n")
    _fake_pip_audit(monkeypatch, json.dumps(_SBOM), returncode=1)
    result = generate_sbom(tmp_path)
    assert result["components"] == 1
    assert result["manifest"] == "requirements.txt"
    assert result["sbom"]["bomFormat"] == "CycloneDX"


def test_sbom_generation_rejects_missing_manifest_and_bad_output(monkeypatch, tmp_path):
    from codeproof.sbom import generate_sbom

    with pytest.raises(ValueError, match="Requires requirements.txt"):
        generate_sbom(tmp_path)
    (tmp_path / "requirements.txt").write_text("PyYAML==6.0.3\n")
    _fake_pip_audit(monkeypatch, "not json", returncode=0)
    with pytest.raises(ValueError, match="did not return JSON"):
        generate_sbom(tmp_path)
    _fake_pip_audit(monkeypatch, json.dumps({"hello": "world"}), returncode=0)
    with pytest.raises(ValueError, match="not a CycloneDX"):
        generate_sbom(tmp_path)


def test_sbom_cli_writes_file(monkeypatch, tmp_path):
    (tmp_path / "requirements.txt").write_text("PyYAML==6.0.3\n")
    _fake_pip_audit(monkeypatch, json.dumps(_SBOM), returncode=0)
    result = runner.invoke(app, ["sbom", str(tmp_path)])
    assert result.exit_code == 0, result.output
    written = tmp_path / ".codeproof/reports/codeproof-sbom.cyclonedx.json"
    assert json.loads(written.read_text())["bomFormat"] == "CycloneDX"
    assert (
        "1 component(s)" in result.output.replace("\n", " ")
        or "1 component(s)" in result.output
    )


def test_sbom_cli_without_lockfile_exits_2(tmp_path):
    result = runner.invoke(app, ["sbom", str(tmp_path)])
    assert result.exit_code == 2
    assert "Traceback" not in result.output
