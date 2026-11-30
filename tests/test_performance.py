import subprocess
import sys
import time

from typer.testing import CliRunner

from codeproof.cache import CACHEABLE, cache_dir, clear, stats
from codeproof.cli import app
from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.models import CheckResult, ScanReport, Status
from codeproof.process import BoundedRun, _TailBuffer, run_bounded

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

    def fake_scan(root, cfg, fail_under=None, jobs=None, cache=None, policy_pack=None):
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
