import json
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
import yaml

from codeproof.config import DEFAULT, CheckConfig, Config
from codeproof.core import scan
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.process import BoundedRun
from codeproof.reporting import sarif, write
from codeproof.repositories import GitHubClone, GitHubSpec
from codeproof.workspace import (
    AggregateRequest,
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

    def slow(*args, **kwargs):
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


def test_configured_retention_and_immediate_pruning(root):
    workspace = Workspace(root, retention=5)
    assert workspace.metadata()["retention"] == 5
    assert workspace.metadata()["retention_max"] == 500
    with workspace.connect() as db:
        db.executemany(
            "INSERT INTO runs(id,created,status,profile) VALUES(?,?,?,?)",
            [(str(i), f"2000-{i:03}", "error", "quick") for i in range(60)],
        )
    result = workspace.set_retention(3)
    assert result == {"retention": 3, "pruned": 57}
    assert len(workspace.history()) == 3
    with workspace.connect() as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 3
    workspace.start(ScanRequest(profile="quick"))
    wait_for(workspace)
    assert len(workspace.history()) == 3
    for invalid in (0, 501, -1, True, 1.5, "3"):
        with pytest.raises(ValueError, match="retention must be between"):
            workspace.set_retention(invalid)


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


def test_local_semgrep_rules_do_not_require_network_consent(tmp_path):
    (tmp_path / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: [semgrep]\nchecks:\n  semgrep: {config: rules.yml}\n",
        encoding="utf-8",
    )
    workspace = Workspace(tmp_path)
    profiles = workspace.metadata()["profiles"]
    assert profiles["quick"]["network"] is False
    assert "semgrep" in profiles["quick"]["tools"]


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


def test_http_retention_is_token_origin_guarded_and_bounded(api_server):
    workspace, base = api_server
    with workspace.connect() as db:
        db.executemany(
            "INSERT INTO runs(id,created,status,profile) VALUES(?,?,?,?)",
            [(str(i), f"2000-{i:03}", "error", "quick") for i in range(10)],
        )
    payload = {"retention": 3}
    headers = {"X-CodeProof-Token": workspace.token}
    assert call(base, "/api/retention", payload)[0] == 403
    assert (
        call(
            base,
            "/api/retention",
            payload,
            {"X-CodeProof-Token": workspace.token, "Origin": "https://attacker.test"},
        )[0]
        == 403
    )
    for invalid in (0, 501, -1, 1.5, "3", True, {"retention": 3, "extra": 1}):
        status, data, _ = call(base, "/api/retention", invalid, headers)
        assert status == 400, (invalid, data)
    status, data, _ = call(base, "/api/retention", payload, headers)
    assert status == 200
    assert json.loads(data) == {"retention": 3, "pruned": 7}
    assert json.loads(call(base, "/api/workspace")[1])["retention"] == 3
    with workspace.connect() as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone()[0] == 3


def test_http_bundles_are_token_guarded_and_checksum_checked(api_server):
    workspace, base = api_server
    status, data, _ = call(
        base, "/api/scan", {"profile": "quick"}, {"X-CodeProof-Token": workspace.token}
    )
    assert status == 202
    run = json.loads(data)["id"]
    wait_for(workspace)
    assert json.loads(call(base, "/api/bundles")[1]) == []

    payload = {
        "run": run,
        "name": "review",
        "description": "Release evidence",
        "artifacts": ["policy:.codeproof.yml"],
    }
    headers = {"X-CodeProof-Token": workspace.token}
    assert call(base, "/api/bundles", payload)[0] == 403
    assert (
        call(
            base,
            "/api/bundles",
            payload,
            {"X-CodeProof-Token": workspace.token, "Origin": "https://attacker.test"},
        )[0]
        == 403
    )
    invalid = (
        {**payload, "name": "../evil"},
        {**payload, "name": "bad name"},
        {**payload, "artifacts": ["../secret"]},
        {**payload, "artifacts": ["x"] * 21},
        {**payload, "artifacts": ["x" * 301]},
        {**payload, "extra": 1},
    )
    for request in invalid:
        status, data, _ = call(base, "/api/bundles", request, headers)
        assert status == 400, (request, data)

    status, data, _ = call(base, "/api/bundles", payload, headers)
    assert status == 200
    metadata = json.loads(data)
    assert metadata["name"] == "review"
    assert metadata["verified"] is True
    assert metadata["artifacts"][0]["path"] == ".codeproof.yml"
    assert metadata["report"]["score"] == 100
    assert metadata["signature"] == "none; checksum integrity only"
    assert call(base, "/api/bundles", payload, headers)[0] == 400

    assert len(json.loads(call(base, "/api/bundles")[1])) == 1
    status, data, _ = call(base, "/api/bundles/review")
    assert status == 200 and json.loads(data)["name"] == "review"
    status, data, asset_headers = call(base, "/api/bundles/review/download")
    assert status == 200
    assert "attachment" in asset_headers["Content-Disposition"]
    assert json.loads(data)["kind"] == "codeproof-evidence-bundle"

    status, data, _ = call(base, "/api/bundles/verify", {"name": "review"}, headers)
    assert status == 200 and json.loads(data)["verified"] is True
    assert call(base, "/api/bundles/verify", {"name": "../evil"}, headers)[0] == 400
    assert call(base, "/api/bundles/verify", {"name": "review"})[0] == 403

    path = workspace.root / ".codeproof" / "bundles" / "review.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["description"] = "tampered"
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    status, data, _ = call(base, "/api/bundles/verify", {"name": "review"}, headers)
    assert status == 400 and b"checksum" in data
    assert call(base, "/api/bundles/review")[0] == 400
    records = json.loads(call(base, "/api/bundles")[1])
    assert records[0]["verified"] is False
    assert records[0]["error"]


def test_http_compare_surfaces_execution_condition_notices(api_server):
    workspace, base = api_server
    before = ScanReport(
        project="comparison",
        target=str(workspace.root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=80,
        grade="B",
        policy_passed=True,
        fail_under=70,
        results=[],
        execution_context={
            "python_version": "3.11.0",
            "platform": "Linux x86_64",
            "rule_digests": {"policy": "abcdef12"},
        },
    )
    after = before.model_copy(
        update={
            "generated_at": "2026-02-01T00:00:00+00:00",
            "execution_context": {
                "python_version": "3.12.0",
                "platform": "Windows AMD64",
                "rule_digests": {"policy": "12345678"},
            },
            "tool_versions": {"ruff": "ruff 0.9.0"},
        }
    )
    timestamp_only = before.model_copy(
        update={"generated_at": "2026-03-01T00:00:00+00:00"}
    )
    with workspace.connect() as db:
        db.executemany(
            "INSERT INTO runs(id,created,status,profile,report,score,passed,findings) "
            "VALUES(?,?,?,?,?,?,?,?)",
            [
                (id_, "9999", "complete", "quality", report.model_dump_json(), 80, 1, 0)
                for id_, report in (
                    ("before", before),
                    ("after", after),
                    ("timestamp", timestamp_only),
                )
            ],
        )

    status, data, _ = call(base, "/api/compare?baseline=before&current=after")
    assert status == 200
    payload = json.loads(data)
    assert payload["environment_changed"] is True
    assert payload["rules_changed"] is True
    assert payload["tool_versions_changed"] is True
    assert "before" not in payload and "after" not in payload

    status, data, _ = call(base, "/api/compare?baseline=before&current=timestamp")
    assert status == 200
    unchanged = json.loads(data)
    assert not unchanged["environment_changed"]
    assert not unchanged["rules_changed"]
    assert not unchanged["tool_versions_changed"]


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

    def slow(*args, **kwargs):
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


def test_http_browse_and_preview_endpoints(api_server):
    workspace, base = api_server
    headers = {"X-CodeProof-Token": workspace.token}
    child = switchable_repo(workspace.root / "preview-child", "child")

    assert call(base, "/api/repository/browse", {"path": str(workspace.root)})[0] == 403
    assert (
        call(
            base,
            "/api/repository/browse",
            {"path": str(workspace.root)},
            {**headers, "Origin": "https://attacker.test"},
        )[0]
        == 403
    )
    assert (
        call(
            base,
            "/api/repository/browse",
            {"path": str(workspace.root), "extra": 1},
            headers,
        )[0]
        == 400
    )
    status, data, _ = call(
        base, "/api/repository/browse", {"path": str(workspace.root)}, headers
    )
    assert status == 200
    payload = json.loads(data)
    assert payload["path"] == str(workspace.root.resolve())
    assert any(item["name"] == "preview-child" for item in payload["children"])

    status, data, _ = call(
        base, "/api/repository/preview", {"kind": "local", "path": str(child)}, headers
    )
    assert status == 200
    payload = json.loads(data)
    assert payload["name"] == "preview-child"
    assert payload["policy"]["fail_under"] == 70
    assert payload["files"]["source"] == 1

    status, data, _ = call(
        base,
        "/api/repository/preview",
        {"kind": "github", "url": "https://github.com/owner/repo/tree/main"},
        headers,
    )
    assert status == 200
    payload = json.loads(data)
    assert payload["branch"] == "main"
    assert payload["destination"].endswith("owner--repo-main")

    assert call(base, "/api/repository/preview", {"kind": "github"}, headers)[0] == 400
    assert (
        call(base, "/api/repository/preview", {"kind": "local", "url": "x"}, headers)[0]
        == 400
    )
    meta = json.loads(call(base, "/api/workspace")[1])
    assert meta["repository"]["name"] == workspace.root.name


def mono_repo(tmp_path):
    root = tmp_path / "mono"
    for name in ("api", "worker"):
        project = root / "services" / name
        project.mkdir(parents=True)
        (project / "tests").mkdir()
        config = DEFAULT.model_copy(deep=True)
        for check in config.checks.values():
            check.enabled = False
        config.checks["syntax"] = CheckConfig(enabled=True, weight=100)
        config.required_tools = []
        config.source_paths = ["."]
        config.test_paths = ["tests"]
        config.fail_under = 100
        (project / ".codeproof.yml").write_text(
            yaml.safe_dump(config.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        (project / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / ".codeproof-workspace.yml").write_text(
        """version: 1
projects:
  - name: api
    path: services/api
  - name: worker
    path: services/worker
""",
        encoding="utf-8",
    )
    return root


def wait_for_aggregate(workspace):
    end = time.monotonic() + 5
    while workspace.active_aggregate and time.monotonic() < end:
        time.sleep(0.01)
    assert not workspace.active_aggregate


@pytest.fixture
def mono_server(tmp_path):
    root = mono_repo(tmp_path)
    workspace = Workspace(root)
    server = make_server(workspace, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield workspace, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join()


def test_http_projects_and_aggregate_use_same_engine_and_guards(mono_server):
    workspace, base = mono_server
    assert call(base, "/api/projects", headers={"Host": "attacker.test"})[0] == 403
    status, data, _ = call(base, "/api/projects")
    assert status == 200
    overview = json.loads(data)
    assert overview["source"] == "manifest"
    assert [item["name"] for item in overview["projects"]] == ["api", "worker"]
    assert all(
        not item["execution"] and not item["network"] for item in overview["projects"]
    )

    payload = {"projects": ["api"], "jobs": 1}
    headers = {"X-CodeProof-Token": workspace.token}
    assert call(base, "/api/aggregate", payload)[0] == 403
    assert (
        call(
            base,
            "/api/aggregate",
            payload,
            {**headers, "Origin": "https://attacker.test"},
        )[0]
        == 403
    )
    for invalid in (
        {"projects": ["missing"]},
        {"projects": ["api", "api"]},
        {**payload, "jobs": 9},
        {**payload, "extra": 1},
        {"projects": ["x" * 65]},
    ):
        status, data, _ = call(base, "/api/aggregate", invalid, headers)
        assert status == 400, (invalid, data)

    status, data, _ = call(base, "/api/aggregate", payload, headers)
    assert status == 202 and json.loads(data)["id"]
    wait_for_aggregate(workspace)
    status, data, _ = call(base, "/api/aggregate")
    assert status == 200
    job = json.loads(data)
    assert job["status"] == "complete"
    assert job["report"]["policy_passed"] is True
    assert [item["name"] for item in job["report"]["projects"]] == ["api"]
    assert job["formats"] == ["json", "markdown", "html", "sarif"]

    for fmt in ("json", "markdown", "html"):
        status, data, asset_headers = call(
            base, f"/api/aggregate/download?format={fmt}"
        )
        assert status == 200 and data
        assert "codeproof-workspace-report" in asset_headers["Content-Disposition"]
    assert call(base, "/api/aggregate/download?format=exe")[0] == 400

    restored = Workspace(workspace.root)
    assert restored.aggregate_status()["status"] == "complete"


def test_aggregate_requires_consent_and_excludes_scan(tmp_path, monkeypatch):
    root = mono_repo(tmp_path)
    workspace = Workspace(root)
    monkeypatch.setattr(
        "codeproof.monorepo.capabilities", lambda cfg, base: (["pytest"], True, True)
    )
    with pytest.raises(ValueError, match="execute"):
        workspace.start_aggregate(AggregateRequest())
    with pytest.raises(ValueError, match="network"):
        workspace.start_aggregate(AggregateRequest(allow_execution=True))

    started, release = threading.Event(), threading.Event()

    def slow(*args, **kwargs):
        started.set()
        release.wait(5)
        raise ValueError("scan failed")

    monkeypatch.setattr("codeproof.workspace.scan", slow)
    workspace.start(
        ScanRequest(profile="quick", allow_execution=True, allow_network=True)
    )
    assert started.wait(1)
    with pytest.raises(RuntimeError, match="already running"):
        workspace.start_aggregate(
            AggregateRequest(allow_execution=True, allow_network=True)
        )
    release.set()
    wait_for(workspace)
