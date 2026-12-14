"""v2.4 scale: scoped cache fingerprints and live scan progress."""

import shutil
import threading

import pytest

from codeproof.cache import scoped_fingerprint, workspace_fingerprint
from codeproof.config import Config
from codeproof.core import scan
from codeproof.workspace import ScanRequest, Workspace

needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")


def _cfg(checks=None):
    return Config.model_validate(
        {
            "required_tools": [],
            "fail_under": 0,
            "source_paths": ["src"],
            "test_paths": ["tests"],
            "checks": checks
            or {
                "syntax": {"weight": 10},
                "ruff": {"weight": 10},
                "pytest": {"weight": 10},
            },
        }
    )


def _repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    (tmp_path / "tests" / "test_a.py").write_text("def test_ok():\n    assert True\n")
    return tmp_path


def test_scoped_fingerprint_ignores_test_and_lockfile_changes(tmp_path):
    root = _repo(tmp_path)
    cfg = _cfg()
    sources_before = scoped_fingerprint(root, cfg, "sources")
    full_before = workspace_fingerprint(root, cfg)

    (root / "tests" / "test_a.py").write_text("def test_ok():\n    assert 1 == 1\n")
    (root / "requirements.txt").write_text("PyYAML==6.0.3\n")
    assert scoped_fingerprint(root, cfg, "sources") == sources_before
    assert workspace_fingerprint(root, cfg) != full_before

    (root / "src" / "a.py").write_text("x = 2\n")
    assert scoped_fingerprint(root, cfg, "sources") != sources_before


@needs_ruff
def test_test_only_edit_keeps_source_checks_cached(tmp_path):
    root = _repo(tmp_path)
    cfg = _cfg()
    first = scan(root, cfg, cache=True)
    assert all(not result.evidence.get("cached") for result in first.results)
    (root / "tests" / "test_a.py").write_text(
        "def test_ok():\n    # changed comment\n    assert True\n"
    )
    second = scan(root, cfg, cache=True)
    by_name = {result.name: result for result in second.results}
    assert by_name["syntax"].evidence.get("cached") is True
    assert by_name["ruff"].evidence.get("cached") is True
    assert not by_name["pytest"].evidence.get("cached")

    (root / "src" / "a.py").write_text("x = 2\n")
    third = scan(root, cfg, cache=True)
    third_by_name = {result.name: result for result in third.results}
    assert not third_by_name["syntax"].evidence.get("cached")


def test_progress_callback_reports_each_check(tmp_path):
    root = _repo(tmp_path)
    events = []
    cfg = _cfg({"syntax": {"weight": 10}, "ruff": {"weight": 10}})
    if shutil.which("ruff") is None:
        cfg = _cfg({"syntax": {"weight": 10}})
    report = scan(
        root, cfg, jobs=1, progress=lambda name, status: events.append((name, status))
    )
    assert report.results
    assert [name for name, _status in events] == [
        result.name for result in report.results
    ]
    assert all(
        status in {"passed", "failed", "unavailable", "skipped", "error"}
        for _name, status in events
    )


def test_progress_callback_failure_never_breaks_scan(tmp_path):
    root = _repo(tmp_path)
    cfg = _cfg({"syntax": {"weight": 10}})

    def broken(name, status):
        raise RuntimeError("progress sink exploded")

    report = scan(root, cfg, progress=broken)
    assert report.results[0].name == "syntax"


def test_workspace_history_exposes_live_progress(tmp_path, monkeypatch):
    root = _repo(tmp_path)
    workspace = Workspace(root)
    release = threading.Event()
    from codeproof.models import ScanReport

    def slow_scan(scan_root, cfg, **kwargs):
        progress = kwargs.get("progress")
        if progress is not None:
            progress("ruff", "passed")
        release.wait(timeout=10)
        return ScanReport(
            project=scan_root.name,
            target=str(scan_root),
            generated_at="2026-12-12T00:00:00+00:00",
            codeproof_version="test",
            score=100,
            grade="A",
            policy_passed=True,
            fail_under=70,
            results=[],
        )

    monkeypatch.setattr("codeproof.workspace.scan", slow_scan)
    run_id = workspace.start(
        ScanRequest(profile="policy", allow_execution=True, allow_network=True)
    )
    try:
        for _ in range(200):
            summaries = workspace.history()
            running = [item for item in summaries if item["id"] == run_id]
            if running and running[0].get("progress"):
                break
            threading.Event().wait(0.05)
        assert running and running[0]["status"] == "running"
        assert running[0]["progress"] == [{"name": "ruff", "status": "passed"}]
    finally:
        release.set()
    for _ in range(200):
        if not workspace.active:
            break
        threading.Event().wait(0.05)
    finished = [item for item in workspace.history() if item["id"] == run_id]
    assert finished and finished[0]["status"] == "complete"
    assert "progress" not in finished[0]
