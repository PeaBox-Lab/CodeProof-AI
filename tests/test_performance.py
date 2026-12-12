import json
import subprocess
import sys
import time
from pathlib import Path

from typer.testing import CliRunner

from codeproof import process
from codeproof.cache import CACHEABLE, cache_dir, clear, stats
from codeproof.cli import app
from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.models import CheckResult, ScanReport, Status
from codeproof.process import BoundedRun, _TailBuffer, run_bounded
from codeproof.reporting import html as render_html
from codeproof.reporting import markdown, sarif
from scripts import benchmark

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def fake_run(name, root, cfg, timeout, sources, tests, max_output_bytes):
    return CheckResult(name=name, status=Status.passed, summary="fresh")


def sample(root):
    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=100,
        grade="A",
        policy_passed=True,
        fail_under=70,
        results=[],
    )


def test_tail_buffer_keeps_a_bounded_tail():
    buffer = _TailBuffer(10)
    for _ in range(100):
        buffer.feed("abcdefghij")
    assert buffer.total == 1000
    assert buffer.truncated
    assert len(buffer.text()) <= 10
    assert buffer.text().endswith("abcdefghij")


def test_run_bounded_caps_output_and_records_truncation():
    result = run_bounded(
        [sys.executable, "-c", "print('x' * 200000)"],
        timeout=30,
        max_output_bytes=1024,
    )
    assert result.returncode == 0
    assert result.truncated
    assert len(result.stdout) <= 1024
    assert result.bytes_seen >= 200000


def test_run_bounded_timeout_terminates_the_process_tree(tmp_path):
    marker = tmp_path / "child-ran.txt"
    code = f"import time; time.sleep(3); open({str(marker)!r}, 'w').write('done')"
    try:
        run_bounded([sys.executable, "-c", code], timeout=1, max_output_bytes=1024)
    except subprocess.TimeoutExpired as exc:
        assert exc.output is not None
    else:
        raise AssertionError("expected a timeout")
    time.sleep(0.2)
    assert not marker.exists(), "child survived the timeout"


class _FakeProc:
    pid = 4242

    def __init__(self):
        self.killed = False

    def poll(self):
        return None

    def kill(self):
        self.killed = True


def test_kill_tree_contract_on_windows(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(process.sys, "platform", "win32")
    monkeypatch.setattr(process.subprocess, "run", fake_run)
    proc = _FakeProc()
    process.kill_tree(proc)

    assert calls[0][0] == ["taskkill", "/PID", "4242", "/T", "/F"]
    assert calls[0][1]["check"] is False
    assert proc.killed is False


def test_kill_tree_contract_on_posix(monkeypatch):
    calls = []
    monkeypatch.setattr(process.sys, "platform", "linux")
    monkeypatch.setattr(process.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(process.os, "getpgid", lambda pid: 777, raising=False)
    monkeypatch.setattr(
        process.os,
        "killpg",
        lambda pgid, signal_number: calls.append((pgid, signal_number)),
        raising=False,
    )
    proc = _FakeProc()
    proc.pid = 777  # a new-session leader's pid is its process-group id
    process.kill_tree(proc)

    assert calls == [(777, 9)]
    assert proc.killed is False


def test_kill_tree_falls_back_to_direct_child(monkeypatch):
    def blocked(*args, **kwargs):
        raise OSError("cancellation blocked")

    monkeypatch.setattr(process.sys, "platform", "win32")
    monkeypatch.setattr(process.subprocess, "run", blocked)
    proc = _FakeProc()
    process.kill_tree(proc)
    assert proc.killed is True


def test_scale_artifact_records_bounded_observations():
    data = json.loads(
        (ROOT / "docs/performance-scale.json").read_text(encoding="utf-8")
    )
    assert data["files"] >= 1000
    assert data["runs"] >= 2
    assert set(data["metrics"]) >= {
        "discovery_seconds",
        "fingerprint_seconds",
        "scan_seconds",
    }
    assert data["cancellation"]["attempts"] >= 2
    for observation in data["cancellation"]["observations"]:
        assert set(observation) == {
            "timed_out",
            "parent_survived",
            "grandchild_survived",
        }
    assert any("not a load test" in item for item in data["limits"])


def test_performance_artifact_records_measurement_completeness():
    data = json.loads((ROOT / "docs/performance.json").read_text(encoding="utf-8"))
    assert set(data["fixtures"]) == set(benchmark.FIXTURES)
    for label in benchmark.FIXTURES:
        assert data["fixtures"][label]["peak_traced_bytes"] > 0
    assert "tracemalloc" in data["memory"]["method"]
    assert set(data["memory"]["fixtures"]) == set(benchmark.FIXTURES)
    assert set(data["report_sizes_bytes"]) == {"json", "markdown", "html", "sarif"}
    assert all(size > 0 for size in data["report_sizes_bytes"].values())
    assert data["adapter_behavior"]["errors"] == data["adapter_behavior"]["results"]
    assert data["adapter_behavior"]["rate"] == 1.0
    for scenario in data["policy_decisions"].values():
        assert scenario["policy_passed"] is scenario["expected_pass"]
    assert any("tracemalloc" in item for item in data["limits"])


def test_peak_traced_bytes_records_python_heap_only():
    holder: list[bytearray] = []
    peak = benchmark.peak_traced_bytes(lambda: holder.append(bytearray(64 * 1024)))
    assert peak >= 64 * 1024
    assert len(holder) == 1


def test_report_sizes_use_existing_renderers(tmp_path):
    report = sample(tmp_path)
    assert benchmark.report_sizes(report) == {
        "json": len(report.model_dump_json(indent=2).encode("utf-8")),
        "markdown": len(markdown(report).encode("utf-8")),
        "html": len(render_html(report).encode("utf-8")),
        "sarif": len(json.dumps(sarif(report), indent=2).encode("utf-8")),
    }


def test_forced_adapter_errors_are_bounded_evidence(tmp_path):
    benchmark.make_fixture(tmp_path, 2)
    cfg = Config(
        required_tools=[],
        source_paths=["src"],
        checks={
            "syntax": CheckConfig(weight=100),
            "ruff": CheckConfig(weight=1),
        },
    )
    observed = benchmark.forced_adapter_errors(tmp_path, cfg, rounds=2)
    assert observed["rounds"] == 2
    assert observed["results"] == 4
    assert observed["errors"] == 4
    assert observed["rate"] == 1.0


def test_policy_decisions_for_missing_optional_and_required_tools(tmp_path):
    benchmark.make_fixture(tmp_path, 2)
    observed = benchmark.policy_decisions(tmp_path)
    optional = observed["optional_unavailable"]
    required = observed["required_unavailable"]
    assert optional["expected_pass"] is True
    assert optional["policy_passed"] is True
    assert optional["excluded_optional"] == ["ruff"]
    assert required["expected_pass"] is False
    assert required["policy_passed"] is False
    assert required["excluded_optional"] == []


def test_safe_defaults_and_network_checks_are_not_cacheable():
    cfg = Config()
    assert cfg.cache_enabled is False
    assert cfg.max_output_bytes == 2_000_000
    assert "semgrep" not in CACHEABLE
    assert "pip-audit" not in CACHEABLE


def test_cache_reuses_results_and_invalidates_on_source_change(monkeypatch, tmp_path):
    (tmp_path / "app.py").write_text("x = 1")
    monkeypatch.setattr("codeproof.core.run", fake_run)
    monkeypatch.setattr("codeproof.core._tool_version", lambda name: None)
    cfg = Config(
        required_tools=[],
        source_paths=["."],
        checks={"syntax": CheckConfig()},
        cache_enabled=True,
    )

    first = scan(tmp_path, cfg)
    assert not first.results[0].evidence.get("cached")
    assert stats(tmp_path)["entries"] == 1
    assert cache_dir(tmp_path).is_dir()

    second = scan(tmp_path, cfg)
    assert second.results[0].evidence.get("cached")
    assert any("Reused cached results" in item for item in second.limitations)

    (tmp_path / "app.py").write_text("x = 2")
    third = scan(tmp_path, cfg)
    assert not third.results[0].evidence.get("cached")
    assert clear(tmp_path) >= 1
    assert stats(tmp_path)["entries"] == 0

    explicit = scan(tmp_path, cfg, cache=False)
    assert not explicit.results[0].evidence.get("cached")


def test_scan_cache_flag_and_cache_command(monkeypatch, tmp_path):
    seen = {}

    def fake_scan(
        root,
        cfg,
        fail_under=None,
        jobs=None,
        cache=None,
        policy_pack=None,
        baseline=None,
    ):
        seen["cache"] = cache
        return sample(root)

    monkeypatch.setattr("codeproof.cli.execute", fake_scan)
    result = runner.invoke(app, ["scan", str(tmp_path), "--cache", "--format", "json"])
    assert result.exit_code == 0, result.output
    assert seen["cache"] is True

    listed = runner.invoke(app, ["cache", str(tmp_path)])
    assert listed.exit_code == 0
    assert "Cache: 0 result(s)" in listed.output

    cleared = runner.invoke(app, ["cache", str(tmp_path), "--clear"])
    assert cleared.exit_code == 0
    assert "Cleared 0 cached result(s)" in cleared.output


def test_tail_buffer_keeps_tail_of_a_single_oversized_chunk():
    # Regression: a chunk larger than the limit used to be discarded whole,
    # which could empty small-limit buffers (version probes, git output).
    buffer = _TailBuffer(4096)
    buffer.feed("x" * 8192)
    assert buffer.text() == "x" * 4096
    assert buffer.truncated is True

    buffer = _TailBuffer(5)
    buffer.feed("ab")
    buffer.feed("c" * 10)
    assert buffer.text() == "ccccc"

    exact = _TailBuffer(4)
    exact.feed("abcd")
    assert exact.text() == "abcd"
    assert exact.truncated is False


def test_bounded_output_is_recorded_in_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr("shutil.which", lambda name: "/bin/ruff")
    monkeypatch.setattr(
        "codeproof.adapters.run_bounded",
        lambda *a, **k: BoundedRun("[]", "noise", 0, truncated=True, bytes_seen=99),
    )
    from codeproof.adapters import run

    result = run("ruff", tmp_path, None, 1, ["."], ["tests"], 1024)
    assert result.evidence["output_truncated"] is True
    assert "output limited" in result.summary
