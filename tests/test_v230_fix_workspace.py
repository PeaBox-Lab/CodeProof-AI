"""v2.3 workspace fix-apply: consent, serialization, targeted drafts, auth."""

import json
import shutil
import subprocess
import threading
from http.client import HTTPConnection

import pytest

from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.workspace import Workspace, make_server

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="no git")
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t.t", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    (tmp_path / ".gitignore").write_text(".codeproof/\n")
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text(
        "import os\nimport sys\nfrom collections import OrderedDict, defaultdict\nprint(os)\n"
    )
    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: []\nsource_paths: [src]\ntest_paths: [tests]\n"
        "checks:\n  ruff: {weight: 100}\n"
    )
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def _seed_run(workspace, root):
    report = ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(
                        level="warning",
                        message="`sys` imported but unused",
                        path="src/a.py",
                        line=2,
                        rule="F401",
                    ),
                    Finding(
                        level="warning",
                        message="`defaultdict` imported but unused",
                        path="src/a.py",
                        line=3,
                        rule="F401",
                    ),
                ],
            )
        ],
    )
    with workspace.connect() as db:
        db.execute(
            "INSERT INTO runs(id,created,status,profile,report,error,score,passed,findings) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                "run-fix-1",
                "2026-12-12T00:00:00+00:00",
                "complete",
                "policy",
                report.model_dump_json(),
                None,
                50,
                0,
                2,
            ),
        )
    return "run-fix-1"


@needs_git
def test_workspace_apply_fix_targeted_draft(repo):
    workspace = Workspace(repo)
    run_id = _seed_run(workspace, repo)
    result = workspace.apply_fix(
        run_id,
        consent=True,
        only=("src/a.py", 2, "sys"),
    )
    assert result["success"] is True
    assert [entry["path"] for entry in result["applied"]] == ["src/a.py"]
    # Only the targeted draft applied: the multi-name import is untouched.
    assert (repo / "src" / "a.py").read_text() == (
        "import os\nfrom collections import OrderedDict, defaultdict\nprint(os)\n"
    )
    receipt = json.loads((repo / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["kind"] == "codeproof-fix-receipt"
    assert len(receipt["applied"]) == 1


@needs_git
def test_workspace_apply_fix_requires_consent_and_clean_tree(repo):
    workspace = Workspace(repo)
    run_id = _seed_run(workspace, repo)
    target = repo / "src" / "a.py"
    before = target.read_text()
    with pytest.raises(ValueError, match="consent"):
        workspace.apply_fix(run_id, consent=False)
    assert target.read_text() == before

    target.write_text(before + "# dirty\n")
    with pytest.raises(ValueError, match="dirty git tree"):
        workspace.apply_fix(run_id, consent=True)
    assert target.read_text() == before + "# dirty\n"

    result = workspace.apply_fix(run_id, consent=True, allow_dirty=True)
    assert result["success"] is True
    receipt = json.loads((repo / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["allow_dirty"] is True


@needs_git
def test_workspace_apply_fix_serialized_against_active_scan(repo):
    workspace = Workspace(repo)
    run_id = _seed_run(workspace, repo)
    workspace.active = "someone-else"
    try:
        with pytest.raises(RuntimeError):
            workspace.apply_fix(run_id, consent=True, allow_dirty=True)
    finally:
        workspace.active = None


@needs_git
def test_workspace_apply_fix_unknown_draft_and_run(repo):
    workspace = Workspace(repo)
    run_id = _seed_run(workspace, repo)
    with pytest.raises(KeyError):
        workspace.apply_fix("missing-run", consent=True, allow_dirty=True)
    with pytest.raises(ValueError, match="not found in this run"):
        workspace.apply_fix(
            run_id, consent=True, allow_dirty=True, only=("src/a.py", 9, "nope")
        )


@needs_git
@needs_ruff
def test_fix_endpoint_requires_token_and_consent(repo):
    workspace = Workspace(repo)
    run_id = _seed_run(workspace, repo)
    server = make_server(workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def post(path, payload, headers=None):
        connection = HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            connection.request(
                "POST",
                path,
                body=json.dumps(payload),
                headers={"Content-Type": "application/json", **(headers or {})},
            )
            response = connection.getresponse()
            return response.status, json.loads(response.read().decode("utf-8"))
        finally:
            connection.close()

    try:
        status, _ = post("/api/fix", {"run": run_id, "consent": True})
        assert status == 403  # no token
        status, body = post(
            "/api/fix",
            {"run": run_id, "consent": False},
            headers={"X-CodeProof-Token": workspace.token},
        )
        assert status == 400
        assert "consent" in body["error"]
        status, body = post(
            "/api/fix",
            {
                "run": run_id,
                "consent": True,
                "path": "src/a.py",
                "line": 2,
                "bound_name": "sys",
            },
            headers={"X-CodeProof-Token": workspace.token},
        )
        assert status == 200, body
        assert body["success"] is True
        assert (repo / "src" / "a.py").read_text().count("import sys") == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
