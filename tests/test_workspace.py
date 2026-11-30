import json
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.process import BoundedRun
from codeproof.reporting import sarif, write
from codeproof.repositories import GitHubClone, GitHubSpec
from codeproof.workspace import (
    CommandRequest,
    ScanRequest,
    Workspace,
    _resolved_argv,
    make_server,
    run_advice_command,
    select_command,
    selected_policy,
)


def wait_for(workspace):
    end = time.monotonic() + 5
    while workspace.active and time.monotonic() < end:
        time.sleep(0.01)
    assert not workspace.active


@pytest.fixture
def root(tmp_path):
    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: []\nsource_paths: [src]\nchecks:\n  mypy: {enabled: false}\n  ruff: {enabled: false}\n  pytest: {enabled: false}\n"
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/app.py").write_text("x = 1")
    return tmp_path


def test_policy_profiles_preserve_required_disabled_tools(tmp_path):
    (tmp_path / ".codeproof.yml").write_text("checks:\n  pytest: {enabled: false}")
    cfg = selected_policy(tmp_path, ScanRequest(profile="quick"))
    assert "pytest" in cfg.required_tools
    assert not cfg.checks["pytest"].enabled
    assert cfg.checks["syntax"].enabled
    assert cfg.checks["ruff"].weight == 15


def test_durable_run_and_restart(root):
    workspace = Workspace(root)
    id_ = workspace.start(ScanRequest(profile="quick"))
    wait_for(workspace)
    assert workspace.history()[0]["score"] == 100
    assert workspace.report(id_).policy_passed
    restored = Workspace(root)
    assert restored.report(id_).results[0].name == "syntax"
    with restored.connect() as db:
        db.execute(
            "INSERT INTO runs(id,created,status,profile) VALUES('interrupted','9999','running','quick')"
        )
    assert Workspace(root).history()[0]["status"] == "interrupted"


def test_single_scan_admission_and_errors(root, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow(*args):
        started.set()
        release.wait(5)
        raise ValueError("scan failed")

    monkeypatch.setattr("codeproof.workspace.scan", slow)
    workspace = Workspace(root)
    workspace.start(ScanRequest(profile="quick"))
    assert started.wait(1)
    with pytest.raises(RuntimeError, match="already running"):
        workspace.start(ScanRequest(profile="quick"))
    release.set()
    wait_for(workspace)
    assert workspace.history()[0]["status"] == "error"
    assert workspace.history()[0]["error"] == "scan failed"


def test_history_retention(root):
    workspace = Workspace(root)
    with workspace.connect() as db:
        db.executemany(
            "INSERT INTO runs(id,created,status,profile) VALUES(?,?,?,?)",
            [(str(i), f"2000-{i:03}", "error", "quick") for i in range(60)],
        )
    workspace.start(ScanRequest(profile="quick"))
    wait_for(workspace)
    with workspace.connect() as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 50
    assert len(workspace.history()) == 50


def test_execution_and_network_opt_ins(tmp_path):
    workspace = Workspace(tmp_path)
    with pytest.raises(ValueError, match="executes"):
        workspace.start(ScanRequest(profile="quality"))
    with pytest.raises(ValueError, match="network"):
        workspace.start(ScanRequest(profile="security", allow_execution=True))
    with pytest.raises(ValueError):
        ScanRequest.model_validate({"profile": "quick", "root": "/tmp"})
    # Remote Semgrep registry configurations also require network opt-in.
    (tmp_path / ".codeproof.yml").write_text("checks:\n  semgrep: {config: p/python}")
    assert workspace.metadata()["profiles"]["security"]["network"]


@pytest.fixture
def api_server(root):
    workspace = Workspace(root)
    server = make_server(workspace, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield workspace, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join()


def call(base, path, payload=None, headers=None):
    request = Request(
        base + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers=headers or {},
    )
    try:
        with urlopen(request, timeout=5) as response:
            return response.status, response.read(), response.headers
    except HTTPError as response:
        return response.code, response.read(), response.headers


def test_http_host_token_origin_and_validation(api_server):
    workspace, base = api_server
    assert call(base, "/api/workspace", headers={"Host": "attacker.test"})[0] == 403
    assert call(base, "/api/scan", {"profile": "quick"})[0] == 403
    headers = {"X-CodeProof-Token": workspace.token, "Origin": "https://attacker.test"}
    assert call(base, "/api/scan", {"profile": "quick"}, headers)[0] == 403
    headers.pop("Origin")
    assert call(base, "/api/scan", {"jobs": 9}, headers)[0] == 400
    assert call(base, "/api/scan", {"root": "/etc"}, headers)[0] == 400
    assert call(base, "/../pyproject.toml")[0] == 404
    assert call(base, "/api/runs/missing")[0] == 404


def test_http_run_exports_and_assets(api_server):
    workspace, base = api_server
    status, data, _ = call(
        base, "/api/scan", {"profile": "quick"}, {"X-CodeProof-Token": workspace.token}
    )
    assert status == 202
    id_ = json.loads(data)["id"]
    wait_for(workspace)
    assert json.loads(call(base, f"/api/runs/{id_}")[1])["score"] == 100
    for format_ in ("json", "html", "markdown", "sarif"):
        status, data, headers = call(base, f"/api/runs/{id_}/{format_}")
        assert status == 200 and data
        assert "attachment" in headers["Content-Disposition"]
    for asset in ("/", "/app.js", "/app.css"):
        status, data, headers = call(base, asset)
        assert status == 200 and data
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["Cache-Control"] == "no-store"


def test_http_advice_endpoint(api_server):
    workspace, base = api_server
    assert call(base, "/api/advice")[0] == 404
    status, data, _ = call(
        base, "/api/scan", {"profile": "quick"}, {"X-CodeProof-Token": workspace.token}
    )
    assert status == 202
    id_ = json.loads(data)["id"]
    wait_for(workspace)
    status, data, _ = call(base, "/api/advice")
    assert status == 200
    plan = json.loads(data)
    assert plan["schema_version"] == "1.0" and plan["generated_at"]
    assert isinstance(plan["actions"], list)
    assert json.loads(call(base, f"/api/advice?run={id_}")[1])["headline"]
    assert call(base, "/api/advice?run=missing")[0] == 404


def test_http_insights_endpoint(api_server):
    workspace, base = api_server
    assert call(base, "/api/insights")[0] == 404
    report = ScanReport(
        project="workspace-insights",
        target=str(workspace.root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="C",
        policy_passed=False,
        fail_under=80,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(
                        level="warning",
                        message="'os' imported but unused",
                        path="src/app.py",
                        line=1,
                        rule="F401",
                    )
                ],
            )
        ],
    )
    with workspace.connect() as db:
        db.execute(
            "INSERT INTO runs(id,created,status,profile,report,score,passed,findings) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                "insight-run",
                "9999",
                "complete",
                "quality",
                report.model_dump_json(),
                50,
                0,
                1,
            ),
        )
    status, data, _ = call(base, "/api/insights?run=insight-run")
    assert status == 200
    payload = json.loads(data)
    assert payload["schema_version"] == "1.0"
    assert payload["insights"][0]["citations"]
    assert call(base, "/api/insights?run=missing")[0] == 404


def test_sarif_locations_rules_and_all_compatibility(tmp_path):
    report = scan(
        tmp_path,
        Config(required_tools=[], checks={"syntax": CheckConfig(enabled=False)}),
    )
    report.results = [
        CheckResult(
            name="ruff",
            status=Status.failed,
            findings=[
                Finding(
                    message="first",
                    rule="F401",
                    path=str(tmp_path / "src/a b.py"),
                    line=3,
                ),
                Finding(message="second", rule="F401", path="../secret.py"),
                Finding(message="third", path="/outside.py", line=-1),
            ],
        )
    ]
    data = sarif(report)
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert (
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "src/a%20b.py"
    )
    assert "locations" not in run["results"][1]
    assert "locations" not in run["results"][2]
    assert len(write(report, tmp_path / "reports", "all")) == 3
    assert len(write(report, tmp_path / "reports", "sarif")) == 1


def saved_command_report(workspace):
    report = ScanReport(
        project="command-demo",
        target=str(workspace.root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="C",
        policy_passed=False,
        fail_under=80,
        severity_gate="off",
        results=[
            CheckResult(
                name="syntax",
                status=Status.failed,
                weight=20,
                summary="compile error",
                findings=[
                    Finding(
                        level="warning",
                        message="bad syntax",
                        path="src/app.py",
                        line=1,
                    )
                ],
            )
        ],
    )
    with workspace.connect() as db:
        db.execute(
            "INSERT INTO runs(id,created,status,profile,report,score,passed,findings) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                "command-run",
                "9999",
                "complete",
                "quality",
                report.model_dump_json(),
                50,
                0,
                1,
            ),
        )
    return report


def test_local_command_selection_is_recomputed_and_allowlisted(root):
    workspace = Workspace(root)
    saved_command_report(workspace)
    spec = select_command(workspace, "command-run", 0, 0)
    assert spec["command"] == "python -m py_compile src/app.py"
    assert spec["argv"] == ["python", "-m", "py_compile", "src/app.py"]
    assert not spec["execution"] and not spec["network"] and not spec["install"]
    with pytest.raises(KeyError):
        select_command(workspace, "missing", 0, 0)
    with pytest.raises(ValueError, match="Action"):
        select_command(workspace, "command-run", 99, 0)
    with pytest.raises(ValueError, match="Command"):
        select_command(workspace, "command-run", 0, 99)
    with pytest.raises(ValueError, match="allowlist"):
        _resolved_argv(["rm", "-rf", "/"])
    with pytest.raises(ValueError, match="python -m"):
        _resolved_argv(["python", "-c", "print(1)"])


def test_local_command_runs_with_bounded_capture(root, monkeypatch):
    workspace = Workspace(root)
    saved_command_report(workspace)
    seen = {}

    def fake_run_bounded(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return BoundedRun(stdout="ok\n", stderr="", returncode=0, truncated=False)

    monkeypatch.setattr("codeproof.workspace.run_bounded", fake_run_bounded)
    result = run_advice_command(
        workspace, CommandRequest(run="command-run", action=0, command=0)
    )
    assert seen["argv"] == [sys.executable, "-m", "py_compile", "src/app.py"]
    assert seen["kwargs"]["cwd"] == workspace.root
    assert seen["kwargs"]["timeout"] == 60
    assert result["exit_code"] == 0 and result["stdout"] == "ok\n"
    assert result["cwd"] == str(workspace.root)


def test_http_command_endpoint_requires_token_and_valid_indices(
    api_server, monkeypatch
):
    workspace, base = api_server
    saved_command_report(workspace)
    payload = {"run": "command-run", "action": 0, "command": 0}
    headers = {"X-CodeProof-Token": workspace.token}
    assert call(base, "/api/command", payload)[0] == 403
    assert (
        call(
            base,
            "/api/command",
            payload,
            {**headers, "Origin": "https://attacker.test"},
        )[0]
        == 403
    )
    assert (
        call(base, "/api/command", {**payload, "argv": ["rm", "-rf", "/"]}, headers)[0]
        == 400
    )
    assert call(base, "/api/command", {**payload, "run": "missing"}, headers)[0] == 404
    assert call(base, "/api/command", {**payload, "action": 99}, headers)[0] == 400
    monkeypatch.setattr(
        "codeproof.workspace.run_bounded",
        lambda argv, **kwargs: BoundedRun(stdout="done", stderr="", returncode=0),
    )
    status, data, _ = call(base, "/api/command", payload, headers)
    assert status == 200 and json.loads(data)["stdout"] == "done"


def test_http_advice_includes_full_commands(api_server):
    workspace, base = api_server
    saved_command_report(workspace)
    plan = json.loads(call(base, "/api/advice?run=command-run")[1])
    spec = plan["actions"][0]["command_details"][0]
    assert spec["command"] == "python -m py_compile src/app.py"
    assert spec["full_command"].startswith("cd ")
    assert spec["full_command"].endswith("python -m py_compile src/app.py")


def switchable_repo(path, name):
    path.mkdir(parents=True, exist_ok=True)
    (path / ".codeproof.yml").write_text(
        "required_tools: []\nsource_paths: [src]\nchecks:\n  syntax: {enabled: true}\n"
    )
    (path / "src").mkdir(exist_ok=True)
    (path / "src" / "app.py").write_text(f"# {name}\n")
    return path


def test_local_repository_switch_uses_separate_history(root):
    workspace = Workspace(root, allowed_roots=[root])
    workspace.start(ScanRequest(profile="quick"))
    wait_for(workspace)
    assert len(workspace.history()) == 1
    other = switchable_repo(root / "second", "second")
    metadata = workspace.use_local_path(str(other))
    assert metadata["target"] == str(other.resolve())
    assert workspace.root == other.resolve()
    assert workspace.history() == []
    assert str(root.resolve()) in metadata["repository_roots"]
    outside = switchable_repo(root.parent / "outside", "outside")
    with pytest.raises(ValueError, match="allowed root"):
        workspace.use_local_path(str(outside))


def test_github_repository_switch_is_bounded(root, monkeypatch):
    workspace = Workspace(root)
    destination = switchable_repo(root.parent / "clones" / "owner--repo", "clone")
    spec = GitHubSpec("owner", "repo", None, "https://github.com/owner/repo.git")
    seen = {}

    def fake_clone(value, clone_root):
        seen["value"] = value
        seen["clone_root"] = clone_root
        return GitHubClone(spec, destination, "cloned", False)

    monkeypatch.setattr("codeproof.workspace.clone_github_repository", fake_clone)
    result = workspace.clone_from_github("https://github.com/owner/repo")
    assert seen == {
        "value": "https://github.com/owner/repo",
        "clone_root": workspace.clone_root,
    }
    assert result["target"] == str(destination.resolve())
    assert result["clone"]["url"] == spec.clone_url
    assert result["clone"]["output"] == "cloned"
    assert workspace.history() == []


def test_repository_switch_is_blocked_while_scan_runs(root, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow(*args):
        started.set()
        release.wait(5)
        raise ValueError("stopped")

    monkeypatch.setattr("codeproof.workspace.scan", slow)
    workspace = Workspace(root)
    workspace.start(ScanRequest(profile="quick"))
    assert started.wait(1)
    other = switchable_repo(root / "busy", "busy")
    with pytest.raises(RuntimeError, match="current scan"):
        workspace.use_local_path(str(other))
    release.set()
    wait_for(workspace)


def test_repository_switch_is_blocked_while_local_command_runs(root, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow_run(*args, **kwargs):
        started.set()
        release.wait(5)
        return BoundedRun(stdout="ok\n", stderr="", returncode=0)

    monkeypatch.setattr("codeproof.workspace.run_bounded", slow_run)
    workspace = Workspace(root)
    saved_command_report(workspace)
    outcome = {}

    def invoke():
        try:
            run_advice_command(
                workspace, CommandRequest(run="command-run", action=0, command=0)
            )
        except Exception as exc:  # captured for a deterministic assertion
            outcome["error"] = exc

    thread = threading.Thread(target=invoke)
    thread.start()
    assert started.wait(1)
    other = switchable_repo(root / "busy-command", "busy-command")
    with pytest.raises(RuntimeError, match="local command"):
        workspace.use_local_path(str(other))
    release.set()
    thread.join(2)
    assert not thread.is_alive()
    assert "error" not in outcome


def test_http_repository_endpoints_require_token_consent_and_valid_paths(api_server):
    workspace, base = api_server
    other = switchable_repo(workspace.root / "http-switch", "http")
    payload = {"path": str(other)}
    headers = {"X-CodeProof-Token": workspace.token}
    assert call(base, "/api/repository/local", payload)[0] == 403
    assert (
        call(
            base,
            "/api/repository/local",
            payload,
            {**headers, "Origin": "https://attacker.test"},
        )[0]
        == 403
    )
    assert (
        call(base, "/api/repository/local", {**payload, "extra": 1}, headers)[0] == 400
    )
    assert (
        call(base, "/api/repository/local", {"path": "missing-folder"}, headers)[0]
        == 400
    )
    status, data, _ = call(base, "/api/repository/local", payload, headers)
    assert status == 200
    assert json.loads(data)["target"] == str(other.resolve())
    assert json.loads(call(base, "/api/runs")[1]) == []
    github = {"url": "https://github.com/owner/repo"}
    assert call(base, "/api/repository/github", github, headers)[0] == 400
    assert (
        call(
            base,
            "/api/repository/github",
            {**github, "allow_network": True, "argv": ["rm"]},
            headers,
        )[0]
        == 400
    )
