import importlib.util
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.config import CheckConfig, Config, load
from codeproof.core import scan
from codeproof.extensions import (
    EXTENSION_API_VERSION,
    AdapterContext,
    CommandAdapter,
    PythonAdapter,
    ThreadPoolRunner,
    get_runner,
    registry,
    set_runner,
)
from codeproof.models import CheckResult, Finding, Status
from codeproof.process import BoundedRun

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def test_plugins_cli_publishes_the_contract():
    result = runner.invoke(app, ["plugins", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["api_version"] == EXTENSION_API_VERSION
    assert payload["entry_point_group"] == "codeproof.adapters"
    assert any(item["name"] == "ruff" for item in payload["adapters"])


def test_registry_exposes_builtins_and_rejects_unsafe_names():
    assert {"syntax", "ruff", "pytest"} <= registry.builtin_names()
    assert registry.get("ruff").cacheable
    assert not registry.get("semgrep").cacheable
    assert registry.get("pip-audit").network
    assert registry.get("pytest").executes_code
    with pytest.raises(ValueError, match="Unknown adapter"):
        registry.require("never-registered")
    with pytest.raises(ValueError, match="Invalid adapter name"):
        CommandAdapter(name="Bad Name", purpose="x")
    cfg = Config(plugins=["demo"], checks={"demo": CheckConfig()}, required_tools=[])
    assert cfg.plugins == ["demo"]
    assert cfg.checks["demo"].enabled
    with pytest.raises(ValueError, match="Unknown tools"):
        Config(checks={"demo": CheckConfig()}, required_tools=[])
    with pytest.raises(ValueError, match="Invalid plugin name"):
        Config(plugins=["Bad Name"])


def test_command_adapter_bounds_output_and_preserves_findings(monkeypatch, tmp_path):
    adapter = CommandAdapter(
        name="custom",
        purpose="Custom",
        description="Example",
        executable="custom-tool",
        parse=lambda output, context: [
            Finding(level="warning", message=line, path="src/a.py", rule="custom")
            for line in output.splitlines()
            if line
        ],
    )
    monkeypatch.setattr("shutil.which", lambda name: "/bin/custom-tool")
    monkeypatch.setattr(
        "codeproof.process.run_bounded",
        lambda *args, **kwargs: BoundedRun(
            "one issue\n", "noise", 1, truncated=True, bytes_seen=99
        ),
    )
    context = AdapterContext(root=tmp_path, sources=("src",), max_output_bytes=1024)
    result = adapter.run(context)
    assert result.status == Status.failed
    assert result.exit_code == 1
    assert result.findings[0].message == "one issue"
    assert result.evidence["output_truncated"] is True
    assert "output limited" in result.summary
    assert result.command == ["custom-tool", "src"]

    monkeypatch.setattr("shutil.which", lambda name: None)
    missing = adapter.run(context)
    assert missing.status == Status.unavailable
    assert not adapter.available()


def test_plugin_adapter_runs_through_scan(tmp_path):
    name = "unit-plugin"
    adapter = PythonAdapter(
        name=name,
        purpose="Unit",
        description="Test adapter",
        runner=lambda context: CheckResult(
            name=name,
            status=Status.passed,
            summary="plugin passed",
            evidence={"api": EXTENSION_API_VERSION},
        ),
    )
    with registry.temporary(adapter):
        cfg = Config(
            required_tools=[],
            plugins=[name],
            checks={name: CheckConfig(weight=100)},
        )
        report = scan(tmp_path, cfg, jobs=2)
    assert len(report.results) == 1
    assert report.results[0].name == name
    assert report.results[0].evidence["api"] == EXTENSION_API_VERSION
    assert report.policy_passed


def test_adapter_result_name_must_match_policy_check(tmp_path):
    name = "mismatched-plugin"
    adapter = PythonAdapter(
        name=name,
        purpose="Unit",
        runner=lambda context: CheckResult(name="other", status=Status.passed),
    )
    with registry.temporary(adapter):
        cfg = Config(
            required_tools=[],
            plugins=[name],
            checks={name: CheckConfig(weight=10)},
        )
        with pytest.raises(ValueError, match="evidence must match"):
            scan(tmp_path, cfg)


def test_policy_only_loads_named_plugins(tmp_path):
    (tmp_path / ".codeproof.yml").write_text(
        "plugins: [missing-plugin-test]\nrequired_tools: []\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="not installed"):
        load(tmp_path)


def test_runner_can_be_replaced_without_changing_reports(monkeypatch, tmp_path):
    observed = {}

    class RecordingRunner:
        name = "recording"

        def run(self, items, execute, jobs):
            observed["jobs"] = jobs
            observed["names"] = [name for name, _ in items]
            return [execute(item) for item in items]

    monkeypatch.setattr(
        "codeproof.core.run",
        lambda name, *args: CheckResult(name=name, status=Status.passed),
    )
    previous = get_runner()
    try:
        set_runner(RecordingRunner())
        cfg = Config(
            required_tools=[],
            checks={"syntax": CheckConfig(weight=100), "ruff": CheckConfig(weight=1)},
        )
        report = scan(tmp_path, cfg, jobs=4)
        assert observed == {"jobs": 4, "names": ["syntax", "ruff"]}
        assert [result.name for result in report.results] == ["syntax", "ruff"]
        assert report.policy_passed
    finally:
        set_runner(previous)


def load_example(name):
    path = ROOT / "examples" / "plugins" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_example_adapters_follow_the_published_contract(tmp_path):
    vulture = load_example("codeproof_vulture")
    context = AdapterContext(root=tmp_path, sources=("src",))
    assert vulture.adapter.name == "vulture"
    assert vulture.adapter.build_command(context)[:2] == ["vulture", "--min-confidence"]
    parsed = vulture.parse_vulture(
        "src/a.py:3: unused variable 'x' (unused-variable)\n", context
    )
    assert parsed[0].line == 3
    assert parsed[0].rule == "unused-variable"

    license_mod = load_example("codeproof_license")
    assert isinstance(license_mod.adapter, PythonAdapter)
    missing = license_mod.check_license(context)
    assert missing.status == Status.failed
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    present = license_mod.check_license(context)
    assert present.status == Status.passed
    assert present.evidence["recognized"] == ["MIT License"]


def test_serial_and_thread_pool_runners_preserve_order():
    names = ["a", "b", "c"]

    def execute(name):
        return CheckResult(name=name, status=Status.passed)

    assert [
        result.name for result in ThreadPoolRunner().run(names, execute, 4)
    ] == names
    with registry.temporary(
        PythonAdapter(
            name="runner-plugin", purpose="x", runner=lambda context: execute("x")
        )
    ):
        assert "runner-plugin" in registry.plugin_names()
