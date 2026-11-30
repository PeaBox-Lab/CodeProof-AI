import json
import threading
import time
from http.client import HTTPConnection

from typer.testing import CliRunner

from codeproof.changes import ChangeSet, git_changes, scope_report
from codeproof.cli import app
from codeproof.config import DEFAULT
from codeproof.core import _execution_context
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.process import BoundedRun
from codeproof.reporting import compare_reports, finding_identity
from codeproof.workspace import ScanRequest, Workspace, make_server

runner = CliRunner()

DIFF = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1,0 +2,1 @@
+new = 1
diff --git a/src/deleted.py b/src/deleted.py
--- a/src/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x = 1
-y = 2
"""

UNTRACKED = "src/new.py\n"


def make_report(root):
    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-01-01T00:00:00+00:00",
        codeproof_version="test",
        score=80,
        grade="B",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(message="unused", path="src/app.py", line=2, rule="F401"),
                    Finding(message="unused", path="src/app.py", line=9, rule="F401"),
                    Finding(message="new issue", path="src/new.py", line=1, rule="E1"),
                    Finding(
                        message="old issue", path="src/other.py", line=1, rule="E2"
                    ),
                    Finding(message="global issue"),
                ],
            )
        ],
    )


def test_git_changes_parses_hunks_and_untracked_files(monkeypatch, tmp_path):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if command[1] == "diff":
            return BoundedRun(DIFF, "", 0)
        return BoundedRun(UNTRACKED, "", 0)

    monkeypatch.setattr("codeproof.changes.shutil.which", lambda name: "/usr/bin/git")
    monkeypatch.setattr("codeproof.changes.run_bounded", fake_run)

    changes = git_changes(tmp_path, base="HEAD~1")
    assert changes.available
    assert changes.files == {"src/app.py": {2}, "src/new.py": None}
    assert "HEAD~1" in commands[0]
    assert "--cached" not in commands[0]

    git_changes(tmp_path, staged=True)
    assert "--cached" in commands[2]


def test_git_changes_reports_unavailable_git(monkeypatch, tmp_path):
    monkeypatch.setattr("codeproof.changes.shutil.which", lambda name: None)
    changes = git_changes(tmp_path)
    assert not changes.available
    assert "git" in changes.error
    scoped = scope_report(make_report(tmp_path), changes)
    assert scoped.findings == []
    assert any("unavailable" in item.lower() for item in scoped.limitations)


def test_scope_report_changed_lines_and_whole_files(tmp_path):
    changes = ChangeSet(
        base="HEAD", staged=False, files={"src/app.py": {2}, "src/new.py": None}
    )
    report = make_report(tmp_path)

    lines = scope_report(report, changes)
    assert [item.path for item in lines.findings] == ["src/app.py", "src/new.py"]
    assert lines.summary["findings_scoped"] == 2
    assert lines.summary["scope"] == "changed-lines"

    whole = scope_report(report, changes, whole_files=True)
    assert whole.summary["findings_scoped"] == 3
    assert whole.summary["scope"] == "whole-files"


def test_stable_identity_groups_moved_findings(tmp_path):
    before = make_report(tmp_path)
    after = make_report(tmp_path)
    first, second = before.results[0].findings[0], after.results[0].findings[0]
    second.line = 20
    second.level = "error"
    second.message = "  Unused  "
    assert finding_identity("ruff", first) == finding_identity("ruff", second)

    result = compare_reports(before, after)
    assert not result["added"] and not result["resolved"]
    assert len(result["changed"]) == 1
    assert result["changed"][0]["changes"]["line"] == {"before": 2, "after": 20}
    assert result["changed"][0]["changes"]["level"] == {
        "before": "info",
        "after": "error",
    }
    assert result["identity_method"] == "tool+rule+path+normalized-message"


def test_comparison_detects_execution_condition_changes(tmp_path):
    before = make_report(tmp_path)
    after = make_report(tmp_path)
    plain = compare_reports(before, after)
    assert not plain["configuration_changed"]
    assert not plain["source_revision_changed"]
    assert not plain["tool_versions_changed"]
    assert not plain["environment_changed"]
    assert not plain["rules_changed"]

    after.execution_context = {
        "python_version": "3.12.0",
        "platform": "Windows AMD64",
        "rule_digests": {"policy": "abcdef12"},
    }
    after.tool_versions = {"ruff": "ruff 0.9.0"}
    changed = compare_reports(before, after)
    assert changed["score_delta"] == 0
    assert changed["environment_changed"] is True
    assert changed["rules_changed"] is True
    assert changed["tool_versions_changed"] is True

    same_conditions = make_report(tmp_path)
    same_conditions.execution_context = dict(after.execution_context)
    same_conditions.tool_versions = dict(after.tool_versions)
    same_conditions.generated_at = "2026-02-02T00:00:00+00:00"
    timestamp_only = compare_reports(same_conditions, after)
    assert not timestamp_only["environment_changed"]
    assert not timestamp_only["rules_changed"]
    assert not timestamp_only["tool_versions_changed"]


def test_execution_context_hashes_policy_and_local_rules(tmp_path):
    cfg = DEFAULT.model_copy(deep=True)
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    cfg.checks["semgrep"].config = "rules.yml"

    first = _execution_context(tmp_path, cfg)
    assert first["python_version"]
    assert first["platform"]
    assert len(first["rule_digests"]["policy"]) == 16
    assert len(first["rule_digests"]["semgrep"]) == 16
    assert str(tmp_path) not in json.dumps(first)

    rules.write_text("rules: [changed]\n", encoding="utf-8")
    second = _execution_context(tmp_path, cfg)
    assert second["rule_digests"]["semgrep"] != first["rule_digests"]["semgrep"]

    cfg.checks["semgrep"].config = "auto"
    third = _execution_context(tmp_path, cfg)
    assert third["rule_digests"]["semgrep"] != second["rule_digests"]["semgrep"]

    cfg.checks["semgrep"].config = str(tmp_path.parent / "outside.yml")
    fourth = _execution_context(tmp_path, cfg)
    assert fourth["rule_digests"]["semgrep"] != first["rule_digests"]["semgrep"]
    assert str(tmp_path.parent) not in json.dumps(fourth)


def test_cli_changed_and_history_exports(tmp_path, monkeypatch):
    report = make_report(tmp_path)
    saved = tmp_path / ".codeproof" / "reports"
    saved.mkdir(parents=True)
    (saved / "codeproof-report.json").write_text(report.model_dump_json())
    monkeypatch.setattr(
        "codeproof.cli.git_changes",
        lambda *a, **k: ChangeSet(
            base="HEAD", staged=False, files={"src/app.py": {2}, "src/new.py": None}
        ),
    )
    result = runner.invoke(app, ["changed", str(tmp_path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["findings_scoped"] == 2
    assert payload["schema_version"] == "1.0"

    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: []\nsource_paths: [src]\nchecks:\n  mypy: {enabled: false}\n  ruff: {enabled: false}\n  pytest: {enabled: false}\n"
    )
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src/app.py").write_text("x = 1")
    workspace = Workspace(tmp_path)
    id_ = workspace.start(ScanRequest(profile="quick"))
    end = time.monotonic() + 5
    while workspace.active and time.monotonic() < end:
        time.sleep(0.01)
    assert not workspace.active

    csv_result = runner.invoke(app, ["history", str(tmp_path), "--format", "csv"])
    assert csv_result.exit_code == 0, csv_result.output
    assert (
        "id,created,status,profile,score,policy_passed,findings,error"
        in csv_result.output
    )
    assert id_ in csv_result.output

    destination = tmp_path / "history.json"
    full = runner.invoke(
        app,
        [
            "history",
            str(tmp_path),
            "--format",
            "json",
            "--full",
            "--output",
            str(destination),
        ],
    )
    assert full.exit_code == 0, full.output
    assert json.loads(destination.read_text())[0]["report"]["schema_version"] == "1.1"


def test_workspace_change_and_compare_endpoints(tmp_path, monkeypatch):
    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: []\nchecks:\n  mypy: {enabled: false}\n  ruff: {enabled: false}\n  pytest: {enabled: false}\n  bandit: {enabled: false}\n  semgrep: {enabled: false}\n  pip-audit: {enabled: false}\n  imports: {enabled: false}\n"
    )
    monkeypatch.setattr("codeproof.changes.shutil.which", lambda name: "/usr/bin/git")
    monkeypatch.setattr(
        "codeproof.changes.run_bounded",
        lambda *a, **k: (
            BoundedRun(DIFF, "", 0) if a[0][1] == "diff" else BoundedRun("", "", 0)
        ),
    )
    workspace = Workspace(tmp_path)
    id_ = workspace.start(ScanRequest(profile="quick"))
    end = time.monotonic() + 5
    while workspace.active and time.monotonic() < end:
        time.sleep(0.01)
    assert not workspace.active
    server = make_server(workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def get(path):
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    status, changes = get(f"/api/changes?run={id_}&base=HEAD")
    assert status == 200
    assert changes["summary"]["findings_scoped"] == 0

    status, error = get("/api/compare?baseline=same&current=same")
    assert status == 400 and "two different" in error["error"]
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
