"""v2.5 workspace changed-only scans: scoping, consent order, HTTP flow."""

import json
import shutil
import subprocess
import threading
from http.client import HTTPConnection

import pytest

from codeproof.config import Config, load
from codeproof.models import ScanReport
from codeproof.workspace import (
    ScanRequest,
    Workspace,
    _apply_changed_scope,
    make_server,
)

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="no git")


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t.t", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


_POLICY = (
    "required_tools: [pytest]\nfail_under: 0\nsource_paths: [src]\ntest_paths: [tests]\n"
    "checks:\n"
    "  syntax: {weight: 10}\n"
    "  pytest: {weight: 10}\n"
    "  imports: {enabled: false}\n"
    "  ruff: {enabled: false}\n"
    "  mypy: {enabled: false}\n"
    "  bandit: {enabled: false}\n"
    "  semgrep: {enabled: false}\n"
)


@pytest.fixture
def git_repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    (tmp_path / "src" / "gone.py").write_text("y = 1\n")
    (tmp_path / ".codeproof.yml").write_text(_POLICY)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def _dirty(repo):
    (repo / "src" / "a.py").write_text("x = 2\n")  # modified tracked
    (repo / "src" / "c.py").write_text("z = 3\n")  # untracked
    (repo / "src" / "gone.py").unlink()  # deleted
    (repo / "notes.txt").write_text("not python\n")


@needs_git
def test_changed_scope_collects_existing_python_files(git_repo):
    _dirty(git_repo)
    cfg = load(git_repo)
    scoped = _apply_changed_scope(cfg, git_repo, "HEAD", False)
    assert scoped == ["src/a.py", "src/c.py"]
    assert cfg.source_paths == scoped
    assert cfg.checks["pytest"].enabled is False
    assert cfg.required_tools == []


@needs_git
def test_changed_scope_staged_uses_index(git_repo):
    (git_repo / "src" / "a.py").write_text("x = 2\n")
    _git(git_repo, "add", "src/a.py")
    (git_repo / "src" / "a.py").write_text("x = 3\n")  # unstaged further edit
    cfg = load(git_repo)
    scoped = _apply_changed_scope(cfg, git_repo, "HEAD", True)
    assert scoped == ["src/a.py"]


@needs_git
def test_changed_scope_rejects_bad_inputs(git_repo):
    cfg = load(git_repo)
    with pytest.raises(ValueError, match="No changed Python files"):
        _apply_changed_scope(cfg, git_repo, "HEAD", False)
    with pytest.raises(ValueError, match="Invalid git revision"):
        _apply_changed_scope(cfg, git_repo, "--output=/tmp/evil", False)
    with pytest.raises(ValueError, match="Invalid git revision"):
        _apply_changed_scope(cfg, git_repo, "", False)


def test_changed_scope_outside_git_repo():
    import tempfile
    from pathlib import Path

    plain = Path(tempfile.mkdtemp()) / "plain"
    plain.mkdir()
    cfg = Config.model_validate({"checks": {"syntax": {"weight": 1}}})
    with pytest.raises(ValueError, match="Cannot determine changed files"):
        _apply_changed_scope(cfg, plain, "HEAD", False)


@needs_git
def test_start_changed_only_scopes_before_consent(git_repo, monkeypatch):
    """Post-scope capabilities: pytest disabled => no execution consent needed."""
    _dirty(git_repo)
    captured = {}

    def fake_scan(root, cfg, **kwargs):
        captured["root"] = root
        captured["cfg"] = cfg
        return ScanReport(
            project=root.name,
            target=str(root),
            generated_at="2026-12-12T00:00:00+00:00",
            codeproof_version="test",
            score=100,
            grade="A",
            policy_passed=True,
            fail_under=0,
            results=[],
        )

    monkeypatch.setattr("codeproof.workspace.scan", fake_scan)
    workspace = Workspace(git_repo)
    # No allow_execution: after scoping, the only executing check (pytest)
    # is disabled, so consent must not be demanded.
    run_id = workspace.start(ScanRequest(profile="policy", changed_only=True))
    for _ in range(200):
        if not workspace.active:
            break
        threading.Event().wait(0.02)
    assert captured["cfg"].source_paths == ["src/a.py", "src/c.py"]
    assert run_id


@needs_git
def test_http_changed_only_scan_end_to_end(git_repo):
    _dirty(git_repo)
    workspace = Workspace(git_repo)
    server = make_server(workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def request(method, path, payload=None, headers=None):
        connection = HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            connection.request(
                method,
                path,
                body=json.dumps(payload) if payload is not None else None,
                headers={"Content-Type": "application/json", **(headers or {})},
            )
            response = connection.getresponse()
            return response.status, json.loads(response.read().decode("utf-8"))
        finally:
            connection.close()

    token = {"X-CodeProof-Token": workspace.token}
    try:
        status, body = request(
            "POST",
            "/api/scan",
            {"profile": "policy", "changed_only": True},
            headers=token,
        )
        assert status == 202, body
        run_id = body["id"]
        report = None
        for _ in range(100):
            status, payload = request("GET", f"/api/runs/{run_id}")
            if status == 200 and payload.get("policy"):
                report = payload
                break
            threading.Event().wait(0.1)
        assert report is not None
        assert report["policy"]["source_paths"] == ["src/a.py", "src/c.py"]
        names = {item["name"] for item in report["results"]}
        assert "pytest" not in names
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
