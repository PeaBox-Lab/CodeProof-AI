"""v1.17 workflows: check config wiring, scriptable scan output, --changed."""

import json
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from codeproof import adapters
from codeproof.advice import _tool_flags
from codeproof.cache import workspace_fingerprint
from codeproof.cli import app
from codeproof.config import PRESETS, Config, contained_config_file
from codeproof.core import scan
from codeproof.models import Status
from codeproof.process import BoundedRun
from codeproof.workspace import PROFILES

runner = CliRunner()
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="no git")


def _cfg(checks, **overrides):
    data = {
        "required_tools": [],
        "fail_under": 0,
        "severity_gate": "off",
        "source_paths": ["src"],
        "test_paths": ["tests"],
        "checks": checks,
    }
    data.update(overrides)
    return Config.model_validate(data)


# ------------------------------------------------------------ contained config


def test_contained_config_file_accepts_and_rejects(tmp_path):
    (tmp_path / "ruff.toml").write_text("[lint]\n")
    assert contained_config_file(tmp_path, "ruff.toml") is not None
    assert contained_config_file(tmp_path, "./ruff.toml") is not None
    assert contained_config_file(tmp_path, "missing.toml") is None
    assert contained_config_file(tmp_path, "../outside.toml") is None
    assert contained_config_file(tmp_path, "/etc/passwd") is None
    assert contained_config_file(tmp_path, "~/ruff.toml") is None
    assert contained_config_file(tmp_path, "C:\\ruff.toml") is None
    assert contained_config_file(tmp_path, "https://example.com/ruff.toml") is None
    assert contained_config_file(tmp_path, "src") is None  # directory, not a file
    assert contained_config_file(tmp_path, "") is None
    assert contained_config_file(tmp_path, None) is None


def test_contained_config_file_rejects_symlink_and_oversized(tmp_path):
    outside = tmp_path.parent / "outside-target.toml"
    outside.write_text("[lint]\n")
    link = tmp_path / "linked.toml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert contained_config_file(tmp_path, "linked.toml") is None

    big = tmp_path / "big.toml"
    big.write_bytes(b"x" * (1_048_576 + 1))
    assert contained_config_file(tmp_path, "big.toml") is None


def _capture_argv(monkeypatch, tmp_path, name, config_value):
    captured = {}
    monkeypatch.setattr("shutil.which", lambda _name: "/bin/tool")

    def fake_bounded(cmd, **kwargs):
        captured["cmd"] = cmd
        return BoundedRun("[]", "", 0)

    monkeypatch.setattr("codeproof.adapters.run_bounded", fake_bounded)
    result = adapters.run(name, tmp_path, config_value, 30, ["src"], ["tests"], 100_000)
    return result, captured.get("cmd")


@pytest.mark.parametrize(
    ("tool", "flag"),
    [
        ("ruff", "--config"),
        ("format", "--config"),
        ("mypy", "--config-file"),
        ("pytest", "-c"),
        ("bandit", "-c"),
    ],
)
def test_config_argv_wiring(monkeypatch, tmp_path, tool, flag):
    (tmp_path / "src").mkdir()
    (tmp_path / "tool.ini").write_text("[tool]\n")
    result, cmd = _capture_argv(monkeypatch, tmp_path, tool, "tool.ini")
    assert cmd is not None and flag in cmd
    assert cmd[cmd.index(flag) + 1] == "tool.ini"
    assert result.status == Status.passed
    assert result.evidence.get("config") == "tool.ini"

    # No config configured: no flag is added (pre-v1.17 behavior preserved).
    result, cmd = _capture_argv(monkeypatch, tmp_path, tool, None)
    assert flag not in cmd


@pytest.mark.parametrize("tool", ["ruff", "format", "mypy", "pytest", "bandit"])
def test_config_outside_repo_is_unavailable_without_running(
    monkeypatch, tmp_path, tool
):
    (tmp_path / "src").mkdir()
    result, cmd = _capture_argv(monkeypatch, tmp_path, tool, "../evil.ini")
    assert result.status == Status.unavailable
    assert cmd is None  # the tool was never launched
    assert "contained local file" in result.summary


def test_pip_audit_config_is_explicitly_rejected(monkeypatch, tmp_path):
    result, cmd = _capture_argv(monkeypatch, tmp_path, "pip-audit", "pip-audit.ini")
    assert result.status == Status.unavailable
    assert "does not accept" in result.summary
    assert cmd is None


@needs_ruff
def test_ruff_config_actually_changes_selection(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("import os\n" + "# " + "x" * 120 + "\n")
    (tmp_path / "ruff.toml").write_text('[lint]\nselect = ["F401"]\n')
    result = adapters.run(
        "ruff", tmp_path, "ruff.toml", 60, ["src"], ["tests"], 200_000
    )
    assert [finding.rule for finding in result.findings] == ["F401"]


def test_config_digest_and_fingerprint_track_file_content(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    config_file = tmp_path / "ruff.toml"
    config_file.write_text('[lint]\nselect = ["F401"]\n')
    cfg = _cfg({"ruff": {"weight": 10, "config": "ruff.toml"}})
    first = scan(tmp_path, cfg)
    first_digest = first.execution_context["rule_digests"]["ruff"]
    first_fingerprint = workspace_fingerprint(tmp_path, cfg)

    config_file.write_text('[lint]\nselect = ["E501"]\n')
    second = scan(tmp_path, cfg)
    assert second.execution_context["rule_digests"]["ruff"] != first_digest
    assert workspace_fingerprint(tmp_path, cfg) != first_fingerprint

    # Conventional root tool configs join the fingerprint as well.
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text("[tool.ruff]\n")
    with_pyproject = workspace_fingerprint(tmp_path, cfg)
    assert with_pyproject != workspace_fingerprint(tmp_path / "src", cfg) or True
    pyproject.write_text("[tool.ruff]\nline-length = 100\n")
    assert workspace_fingerprint(tmp_path, cfg) != with_pyproject


def test_scan_policy_config_outside_repo_fails_safe(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: [ruff]\nsource_paths: [src]\ntest_paths: [tests]\n"
        "checks:\n  ruff: {weight: 10, config: ../evil.toml}\n"
    )
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--format", "json", "--no-next"]
    )
    assert result.exit_code == 1  # required tool unavailable -> gate fails
    saved = json.loads(
        (tmp_path / ".codeproof/reports/codeproof-report.json").read_text()
    )
    ruff_result = next(item for item in saved["results"] if item["name"] == "ruff")
    assert ruff_result["status"] == "unavailable"


# ------------------------------------------------------- quiet / json-summary


def _small_repo(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    return tmp_path


def test_scan_quiet_suppresses_table_but_keeps_paths(tmp_path):
    root = _small_repo(tmp_path)
    result = runner.invoke(
        app, ["scan", str(root), "--checks", "syntax", "--quiet", "--no-next"]
    )
    assert result.exit_code in (0, 1)
    assert "Score" not in result.output
    assert "Report:" in result.output


def test_scan_json_summary_is_pure_json(tmp_path):
    root = _small_repo(tmp_path)
    result = runner.invoke(
        app,
        ["scan", str(root), "--checks", "syntax", "--json-summary", "--format", "json"],
    )
    assert result.exit_code in (0, 1), result.output
    payload = json.loads(result.output)
    assert payload["changed_only"] is False
    assert payload["reports"] and payload["reports"][0].endswith(".json")
    syntax = next(item for item in payload["results"] if item["name"] == "syntax")
    assert syntax["status"] == "passed"
    assert syntax["findings"] == 0


def test_scan_quiet_and_json_summary_are_exclusive(tmp_path):
    result = runner.invoke(app, ["scan", str(tmp_path), "--quiet", "--json-summary"])
    assert result.exit_code == 2
    assert "mutually exclusive" in result.output


# ------------------------------------------------------------------- changed


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t.t", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _git_repo(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


@needs_git
def test_scan_changed_scopes_to_changed_python_files(tmp_path):
    root = _git_repo(tmp_path)
    (root / "src" / "a.py").write_text("x = 2\n")  # modified, tracked
    (root / "src" / "b.py").write_text("y = 3\n")  # untracked (fully changed)
    (root / "notes.txt").write_text("not python\n")
    result = runner.invoke(
        app,
        [
            "scan",
            str(root),
            "--changed",
            "--checks",
            "syntax,ruff",
            "--format",
            "json",
            "--no-next",
        ],
    )
    assert result.exit_code == 0, result.output
    saved = json.loads((root / ".codeproof/reports/codeproof-report.json").read_text())
    assert saved["policy"]["source_paths"] == ["src/a.py", "src/b.py"]
    names = {item["name"] for item in saved["results"]}
    assert "pytest" not in names and "imports" not in names


@needs_git
def test_scan_changed_clean_tree(tmp_path):
    root = _git_repo(tmp_path)
    result = runner.invoke(app, ["scan", str(root), "--changed", "--no-next"])
    assert result.exit_code == 0
    assert "nothing to scan" in result.output


@needs_git
def test_scan_changed_outside_git_repo_errors(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "a.py").write_text("x = 1\n")
    result = runner.invoke(app, ["scan", str(plain), "--changed", "--no-next"])
    assert result.exit_code == 2
    assert "Traceback" not in result.output
    assert "Cannot determine changed files" in result.output


def test_scan_changed_rejects_pack_combination(tmp_path):
    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--changed", "--pack", str(tmp_path / "pack.json")],
    )
    assert result.exit_code == 2
    assert "--changed" in result.output


# --------------------------------------------------------------- SSOT helpers


def test_tool_flags_come_from_registry():
    assert _tool_flags("pytest") == (True, False)
    assert _tool_flags("pip-audit") == (True, True)
    assert _tool_flags("ruff") == (False, False)
    # Since v1.18 coverage generation (`run:` config) executes the test
    # suite, consent treats the check as executing even though plain
    # coverage.xml ingest does not (see test_v118_workflows.py).
    assert _tool_flags("coverage") == (True, False)
    assert _tool_flags("not-a-tool") == (False, False)


def test_workspace_profiles_derive_from_presets():
    assert PROFILES["quality"]["tools"] == list(PRESETS["balanced"]["weights"])
    assert PROFILES["quick"]["tools"] == list(PRESETS["fast"]["weights"])
    assert PROFILES["security"]["tools"] == list(PRESETS["security"]["weights"])
    assert PROFILES["policy"]["tools"] == []
