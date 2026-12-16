import subprocess

from codeproof.adapters import imports, parse_findings, run, syntax
from codeproof.config import semgrep_local_config
from codeproof.process import BoundedRun


def test_syntax_does_not_execute_or_write_bytecode(tmp_path):
    (tmp_path / "valid.py").write_text('raise RuntimeError("must not execute")\n')
    result = syntax(tmp_path, ["."])
    assert result.status == "passed"
    assert not (tmp_path / "__pycache__").exists()
    (tmp_path / "bad.py").write_text("def broken(:\n")
    result = syntax(tmp_path, ["."])
    assert result.status == "failed"
    assert result.findings[0].path == "bad.py"
    assert result.findings[0].line == 1


def test_traversal_prunes_environments_and_duplicates(tmp_path):
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "bad.py").write_text("def broken(:")
    (tmp_path / "ok.py").write_text("x = 1")
    result = syntax(tmp_path, [".", "."])
    assert result.status == "passed"
    assert result.evidence["files_checked"] == 1
    assert syntax(tmp_path, ["absent"]).status == "skipped"


def test_import_timeout_is_a_result(monkeypatch, tmp_path):
    (tmp_path / "slow.py").write_text("")

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 1)

    monkeypatch.setattr("codeproof.adapters.run_bounded", timeout)
    assert imports(tmp_path, ["."], 1).status == "error"


def test_imports_batches_and_reports_only_broken_modules(tmp_path):
    (tmp_path / "good.py").write_text("value = 1\n")
    (tmp_path / "worse.py").write_text("raise RuntimeError('boom')\n")
    result = imports(tmp_path, ["."], 60)
    assert result.status == "failed"
    assert result.evidence["modules_checked"] == 2
    assert [finding.path for finding in result.findings] == ["worse.py"]
    assert "boom" in result.findings[0].message
    assert result.findings[0].rule == "import"


def test_imports_survives_interpreter_crash_and_checks_the_rest(tmp_path):
    (tmp_path / "a_ok.py").write_text("value = 1\n")
    (tmp_path / "b_crash.py").write_text("import os\nos._exit(3)\n")
    (tmp_path / "c_broken.py").write_text("raise ImportError('after crash')\n")
    result = imports(tmp_path, ["."], 60)
    assert result.status == "failed"
    assert result.evidence["modules_checked"] == 3
    by_path = {finding.path: finding.message for finding in result.findings}
    assert set(by_path) == {"b_crash.py", "c_broken.py"}
    assert "crashed the interpreter" in by_path["b_crash.py"]
    assert "after crash" in by_path["c_broken.py"]


def test_imports_reverifies_a_failure_caused_by_a_batch_neighbour(tmp_path):
    # First module poisons the shared interpreter state; the second only
    # fails because of it. Re-verification alone must clear the second.
    (tmp_path / "a_poison.py").write_text(
        "import builtins\nbuiltins.__dict__['poisoned'] = True\n"
    )
    (tmp_path / "b_victim.py").write_text(
        "if getattr(__builtins__, 'poisoned', False):\n"
        "    raise RuntimeError('contaminated')\n"
    )
    result = imports(tmp_path, ["."], 60)
    assert result.status == "passed"
    assert result.findings == []


def test_imports_does_not_trust_a_preloaded_name(tmp_path):
    # 'json' used to be imported by the driver itself, so a project module
    # named json was silently reported ok without ever executing.
    (tmp_path / "json.py").write_text("raise RuntimeError('shadowed json')\n")
    result = imports(tmp_path, ["."], 60)
    assert result.status == "failed"
    assert [finding.path for finding in result.findings] == ["json.py"]
    assert "shadowed json" in result.findings[0].message


def test_imports_reverifies_a_module_preloaded_by_a_neighbour(tmp_path):
    # helper is imported by a_first before its own turn: it is re-verified
    # alone instead of being trusted or falsely reported.
    (tmp_path / "a_first.py").write_text("import helper\n")
    (tmp_path / "helper.py").write_text("value = 1\n")
    result = imports(tmp_path, ["."], 60)
    assert result.status == "passed"
    assert result.findings == []


def test_imports_system_exit_matches_subprocess_semantics(tmp_path):
    # The old per-module subprocess treated exit code 0 as success.
    (tmp_path / "exits_zero.py").write_text("import sys\nsys.exit(0)\n")
    (tmp_path / "exits_two.py").write_text("import sys\nsys.exit(2)\n")
    result = imports(tmp_path, ["."], 60)
    assert result.status == "failed"
    assert [finding.path for finding in result.findings] == ["exits_two.py"]


def test_subprocess_timeout_and_launch_failure(monkeypatch, tmp_path):
    monkeypatch.setattr("shutil.which", lambda name: "/bin/tool")
    for error in (subprocess.TimeoutExpired("ruff", 1), OSError("cannot start")):

        def fail(*args, error=error, **kwargs):
            raise error

        monkeypatch.setattr("codeproof.adapters.run_bounded", fail)
        assert run("ruff", tmp_path, None, 1, ["."], ["tests"]).status == "error"


def test_findings_parsed_before_raw_truncation_and_stderr(monkeypatch, tmp_path):
    monkeypatch.setattr("shutil.which", lambda name: "/bin/ruff")
    payload = (
        '[{"message":"unused","filename":"app.py","location":{"row":3},"code":"F401"}]'
    )
    monkeypatch.setattr(
        "codeproof.adapters.run_bounded",
        lambda *a, **k: BoundedRun(payload, "diagnostic", 1),
    )
    result = run("ruff", tmp_path, None, 1, ["."], ["tests"])
    assert result.findings[0].rule == "F401"
    assert result.findings[0].line == 3
    assert "diagnostic" in result.raw_output


def _capture_semgrep(monkeypatch):
    captured: dict[str, object] = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = list(argv)
        captured["cwd"] = kwargs["cwd"]
        return BoundedRun('{"results": []}', "", 0)

    monkeypatch.setattr("shutil.which", lambda name: "/bin/semgrep")
    monkeypatch.setattr("codeproof.adapters.run_bounded", fake_run)
    return captured


def test_semgrep_local_rules_are_contained_and_recorded(monkeypatch, tmp_path):
    (tmp_path / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    (tmp_path / "rules.d").mkdir()
    (tmp_path / "rules.d" / "extra.yml").write_text("rules: []\n", encoding="utf-8")
    captured = _capture_semgrep(monkeypatch)

    result = run("semgrep", tmp_path, "rules.yml", 5, ["."], ["tests"])
    assert result.status == "passed"
    assert captured["argv"] == [
        "semgrep",
        "scan",
        "--config",
        "rules.yml",
        "--json",
        "--error",
        ".",
    ]
    assert captured["cwd"] == tmp_path
    assert result.command == captured["argv"]

    result = run("semgrep", tmp_path, "rules.d", 5, ["."], ["tests"])
    assert captured["argv"][3] == "rules.d"
    assert result.status == "passed"


def test_semgrep_remote_rules_keep_offline_argv_evidence(monkeypatch, tmp_path):
    captured = _capture_semgrep(monkeypatch)
    result = run("semgrep", tmp_path, "p/python", 5, ["."], ["tests"])
    assert captured["argv"][:4] == ["semgrep", "scan", "--config", "p/python"]
    assert result.command == captured["argv"]
    assert result.status == "passed"


def test_semgrep_rejects_outside_traversal_and_symlink_configs(monkeypatch, tmp_path):
    outside = tmp_path.parent / "codeproof-outside-rules.yml"
    outside.write_text("rules: []\n", encoding="utf-8")
    captured = _capture_semgrep(monkeypatch)
    configs = [str(outside), "../codeproof-outside-rules.yml"]
    link = tmp_path / "linked.yml"
    try:
        link.symlink_to(outside)
    except OSError:
        pass
    else:
        assert semgrep_local_config(tmp_path, "linked.yml") is None
        configs.append("linked.yml")

    for config in configs:
        captured.clear()
        result = run("semgrep", tmp_path, config, 5, ["."], ["tests"])
        assert result.status == "unavailable"
        assert "contained local" in result.summary
        assert "argv" not in captured
        assert result.command[3] == "invalid"


def test_supported_json_schemas():
    assert (
        parse_findings(
            "bandit",
            '{"results":[{"issue_text":"unsafe","test_id":"B1","line_number":4}]}',
        )[0].rule
        == "B1"
    )
    assert (
        parse_findings(
            "semgrep", '{"results":[{"extra":{"message":"unsafe"},"check_id":"S1"}]}'
        )[0].rule
        == "S1"
    )
    assert (
        parse_findings(
            "pip-audit",
            '{"dependencies":[{"name":"demo","version":"1","vulns":[{"id":"CVE-TEST"}]}]}',
        )[0].rule
        == "CVE-TEST"
    )
    assert parse_findings("ruff", "invalid output") == []


def test_dependency_audit_does_not_fall_back_to_environment(tmp_path):
    result = run("pip-audit", tmp_path, None, 1, ["."], ["tests"])
    assert result.status == "unavailable"
    assert "requirements.txt" in result.summary
