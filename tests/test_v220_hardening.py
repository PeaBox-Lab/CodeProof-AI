"""v2.2: workspace scan race fix, loopback warning, secrets baselines, UI."""

import json
import shutil
import subprocess
import threading

import pytest
from typer.testing import CliRunner

from codeproof import adapters
from codeproof.cli import _nonloopback_warning, app
from codeproof.core import scan as core_scan
from codeproof.models import Status
from codeproof.workspace import Workspace

runner = CliRunner()
needs_secrets = pytest.mark.skipif(
    shutil.which("detect-secrets") is None, reason="detect-secrets not installed"
)


def _repo(tmp_path, name, *, broken=False):
    root = tmp_path / name
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.py").write_text("def broken(:\n" if broken else "x = 1\n")
    (root / ".codeproof.yml").write_text(
        "required_tools: []\nfail_under: 0\nsource_paths: [src]\ntest_paths: [tests]\n"
        "checks:\n  syntax: {weight: 100}\n"
        "  imports: {enabled: false}\n  ruff: {enabled: false}\n"
        "  mypy: {enabled: false}\n  pytest: {enabled: false}\n"
        "  bandit: {enabled: false}\n  semgrep: {enabled: false}\n"
    )
    return root


def test_scan_snapshots_root_before_policy_load(tmp_path, monkeypatch):
    """A repo switch during policy load must not pair A's policy with B."""
    repo_a = _repo(tmp_path, "repo-a")
    repo_b = _repo(tmp_path, "repo-b", broken=True)
    workspace = Workspace(repo_a)
    scanned_roots = []
    release = threading.Event()

    def slow_scan(root, cfg, **kwargs):
        scanned_roots.append(root)
        release.wait(timeout=10)
        return core_scan(root, cfg)

    monkeypatch.setattr("codeproof.workspace.scan", slow_scan)
    real_selected = None
    import codeproof.workspace as workspace_mod

    real_selected = workspace_mod.selected_policy

    def switching_policy(root, request):
        # Simulate a repository switch landing during policy resolution.
        workspace._apply_root(repo_b)
        return real_selected(repo_a, request)

    monkeypatch.setattr("codeproof.workspace.selected_policy", switching_policy)
    from codeproof.workspace import ScanRequest

    run_id = workspace.start(ScanRequest(profile="policy"))
    release.set()
    for _ in range(200):
        if not workspace.active:
            break
        threading.Event().wait(0.05)
    assert scanned_roots and scanned_roots[0] == repo_a
    # The run is recorded in A's history, not B's.
    assert [run["id"] for run in workspace.history()] == []
    from codeproof.workspace import read_history

    assert [run["id"] for run in read_history(repo_a)] == [run_id]
    assert read_history(repo_b) == []


def test_nonloopback_warning_only_for_exposed_binds():
    assert _nonloopback_warning("127.0.0.1") is None
    assert _nonloopback_warning("localhost") is None
    assert _nonloopback_warning("::1") is None
    warning = _nonloopback_warning("0.0.0.0")
    assert warning is not None and "not user authentication" in warning
    assert _nonloopback_warning("192.168.1.10") is not None


def test_serve_warns_on_nonloopback_bind(tmp_path, monkeypatch):
    import codeproof.workspace as workspace_mod

    captured = {}

    class FakeServer:
        def serve_forever(self):
            captured["served"] = True

        def server_close(self):
            pass

    monkeypatch.setattr(
        workspace_mod, "make_server", lambda *args, **kwargs: FakeServer()
    )
    _repo(tmp_path, "repo")
    result = runner.invoke(
        app, ["serve", str(tmp_path / "repo"), "--host", "0.0.0.0", "--port", "8799"]
    )
    assert result.exit_code == 0, result.output
    assert captured.get("served") is True
    assert "exposes the workspace beyond this machine" in result.output

    result = runner.invoke(
        app, ["serve", str(tmp_path / "repo"), "--host", "127.0.0.1", "--port", "8799"]
    )
    assert result.exit_code == 0, result.output
    assert "exposes the workspace" not in result.output


# ------------------------------------------------------------ secrets baseline


def _secrets_payload():
    return json.dumps(
        {
            "results": {
                "app.py": [
                    {
                        "type": "AWS Access Key",
                        "filename": "app.py",
                        "hashed_secret": "aaa111",
                        "line_number": 1,
                    },
                    {
                        "type": "Secret Keyword",
                        "filename": "app.py",
                        "hashed_secret": "bbb222",
                        "line_number": 2,
                    },
                ]
            }
        }
    )


def test_secrets_baseline_subtraction_unit():
    baseline = {("app.py", "aaa111")}
    findings, evidence = adapters.parse_findings_with_evidence(
        "secrets", _secrets_payload(), baseline
    )
    assert [finding.line for finding in findings] == [2]
    assert evidence["suppressed_by_baseline"] == 1
    assert evidence["baseline_entries"] == 1
    assert evidence["secrets_found"] == 1
    # Hashes never leak into findings or evidence.
    assert "aaa111" not in json.dumps([finding.model_dump() for finding in findings])
    assert "aaa111" not in json.dumps(evidence)


def test_secrets_malformed_baseline_is_unavailable(tmp_path):
    (tmp_path / "bad.baseline").write_text("not json")
    result = adapters.run(
        "secrets", tmp_path, "bad.baseline", 30, ["src"], ["tests"], 100_000
    )
    assert result.status == Status.unavailable
    assert "could not be parsed" in result.summary


@needs_secrets
def test_secrets_baseline_real_scan(tmp_path):
    exe = shutil.which("detect-secrets")
    (tmp_path / "app.py").write_text('KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    created = subprocess.run(
        [exe, "scan", "--all-files"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    baseline_path = tmp_path / ".secrets.baseline"
    baseline_path.write_text(created.stdout, encoding="utf-8")
    baseline_before = baseline_path.read_text(encoding="utf-8")

    result = adapters.run(
        "secrets", tmp_path, ".secrets.baseline", 180, ["src"], ["tests"], 2_000_000
    )
    assert result.status == Status.passed, result.summary
    assert result.evidence["suppressed_by_baseline"] == 1
    assert result.evidence["config"] == ".secrets.baseline"
    assert (
        baseline_path.read_text(encoding="utf-8") == baseline_before
    )  # never rewritten

    (tmp_path / "app.py").write_text(
        'KEY = "AKIAIOSFODNN7EXAMPLE"\nOTHER = "AKIAZZZZZZZZZZZZZZZZ"\n'
    )
    result = adapters.run(
        "secrets", tmp_path, ".secrets.baseline", 180, ["src"], ["tests"], 2_000_000
    )
    assert result.status == Status.failed
    assert [finding.path for finding in result.findings] == ["app.py"]


# ------------------------------------------------------------------ policy UI


def test_policy_suppressions_ui_hooks_present():
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "src" / "codeproof" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")
    assert 'id="policy-suppressions"' in html
    assert "policy.suppressionsTitle" in js
    assert "cfg.suppressions" in js
