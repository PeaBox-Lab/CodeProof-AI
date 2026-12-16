"""v2.7 ruff safe-fix drafts: F541/W605/E713/E714 via temp-copy Ruff fixes.

Same evidence bar as the I001 sort drafts (v2.6): generation happens on a
temp copy with Ruff-classified safe fixes only (never `--unsafe-fixes`),
application is whole-file SHA-256 drift-guarded, and Ruff re-verifies that
the drafted rule is gone. Unsafe-only rules (RET504, SIM105) get no draft.
"""

import json
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.fix import apply_drafts, collect_drafts
from codeproof.insights import _fix_draft, insights_for
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import write as write_report
from codeproof.workspace import Workspace

runner = CliRunner()
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="no git")

CASES = {
    "F541": ('x = f"hello"\nprint(x)\n', 1, 'x = "hello"'),
    "W605": ('x = "\\d+"\nprint(x)\n', 1, 'x = r"\\d+"'),
    "E713": ("values = [1]\nprint(not 1 in values)\n", 2, "print(1 not in values)"),
    "E714": (
        "value = object()\nprint(not value is None)\n",
        2,
        "print(value is not None)",
    ),
}


def _report(root, findings):
    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-12-16T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[CheckResult(name="ruff", status=Status.failed, findings=findings)],
    )


def _finding(rule, line, path="src/a.py"):
    return Finding(
        level="warning",
        message=f"synthetic {rule} finding",
        path=path,
        line=line,
        rule=rule,
    )


def _seed(tmp_path, content):
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    target = source / "a.py"
    target.write_text(content)
    return target


@needs_ruff
@pytest.mark.parametrize("rule", sorted(CASES))
def test_safe_fix_draft_generated_without_touching_repo(tmp_path, rule):
    content, line, expected_fragment = CASES[rule]
    target = _seed(tmp_path, content)
    finding = _finding(rule, line)
    draft = _fix_draft(
        tmp_path,
        CheckResult(name="ruff", status=Status.failed, findings=[finding]),
        finding,
    )
    assert draft is not None
    assert draft["kind"] == "ruff_safe_fix"
    assert draft["rule"] == rule
    assert draft["bound_name"] == ""
    assert draft["expected_sha256"]
    assert expected_fragment in draft["diff"]
    assert target.read_text() == content  # generation never writes the repo


@needs_ruff
@pytest.mark.parametrize("rule", sorted(CASES))
def test_safe_fix_apply_and_verify(tmp_path, rule):
    content, line, expected_fragment = CASES[rule]
    target = _seed(tmp_path, content)
    report = _report(tmp_path, [_finding(rule, line)])
    drafts = collect_drafts(report, tmp_path)
    assert len(drafts) == 1
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert outcome["verification"]["status"] == "passed"
    assert outcome["applied"][0]["rule_codes"] == [rule]
    assert outcome["applied"][0]["kind"] == "ruff_safe_fix"
    assert expected_fragment in target.read_text()


@needs_ruff
def test_unsafe_only_rules_get_no_draft(tmp_path):
    # RET504/SIM105 fixes exist but Ruff classifies them unsafe: the
    # allowlist must not draft them (we never pass --unsafe-fixes).
    content = "def f():\n    x = 1 + 2\n    return x\n"
    target = _seed(tmp_path, content)
    finding = _finding("RET504", 3)
    assert (
        _fix_draft(
            tmp_path,
            CheckResult(name="ruff", status=Status.failed, findings=[finding]),
            finding,
        )
        is None
    )
    assert target.read_text() == content


@needs_ruff
def test_safe_fix_none_when_content_already_fixed(tmp_path):
    _seed(tmp_path, 'x = "hello"\nprint(x)\n')
    finding = _finding("F541", 1)
    assert (
        _fix_draft(
            tmp_path,
            CheckResult(name="ruff", status=Status.failed, findings=[finding]),
            finding,
        )
        is None
    )


@needs_ruff
def test_safe_fix_drift_fails_closed(tmp_path):
    content, line, _ = CASES["F541"]
    target = _seed(tmp_path, content)
    drafts = collect_drafts(_report(tmp_path, [_finding("F541", line)]), tmp_path)
    assert len(drafts) == 1
    target.write_text(content + "# drifted\n")
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is False
    assert "drift" in outcome["failures"][0]["error"]
    assert target.read_text() == content + "# drifted\n"


@needs_ruff
def test_safe_fix_preserves_crlf(tmp_path):
    content, line, _ = CASES["F541"]
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    target = source_dir / "a.py"
    target.write_bytes(content.replace("\n", "\r\n").encode())
    drafts = collect_drafts(_report(tmp_path, [_finding("F541", line)]), tmp_path)
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    data = target.read_bytes()
    assert b"\r\n" in data and b"\r\r" not in data
    assert b'f"hello"' not in data


@needs_ruff
def test_whole_file_supersedes_real_unused_import_draft(tmp_path):
    content = 'import os\nimport sys\nx = f"hello"\nprint(x, os)\n'
    _seed(tmp_path, content)
    report = _report(
        tmp_path,
        [
            _finding("F541", 3),
            Finding(
                level="warning",
                message="`sys` imported but unused",
                path="src/a.py",
                line=2,
                rule="F401",
            ),
        ],
    )
    drafts = collect_drafts(report, tmp_path)
    assert [(d["kind"], d["path"]) for d in drafts] == [("ruff_safe_fix", "src/a.py")]


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t.t", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@needs_git
@needs_ruff
def test_cli_safe_fix_preview_and_apply(tmp_path):
    (tmp_path / ".gitignore").write_text(".codeproof/\n")
    content, line, _ = CASES["F541"]
    target = _seed(tmp_path, content)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    report_path = write_report(
        _report(tmp_path, [_finding("F541", line)]),
        tmp_path / ".codeproof" / "reports",
        "json",
    )[0]

    preview = runner.invoke(app, ["fix", str(report_path), "--root", str(tmp_path)])
    assert preview.exit_code == 0, preview.output
    assert "ruff_safe_fix" in preview.output or "ruff safe fix (F541)" in preview.output
    assert target.read_text() == content

    applied = runner.invoke(
        app, ["fix", str(report_path), "--root", str(tmp_path), "--apply"]
    )
    assert applied.exit_code == 0, applied.output
    assert target.read_text() == 'x = "hello"\nprint(x)\n'
    receipt = json.loads((tmp_path / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["applied"][0]["kind"] == "ruff_safe_fix"
    assert receipt["applied"][0]["rule_codes"] == ["F541"]
    assert receipt["verification"]["status"] == "passed"


@needs_ruff
def test_insights_exposes_safe_fix_draft(tmp_path):
    content, line, _ = CASES["E713"]
    _seed(tmp_path, content)
    payload = insights_for(_report(tmp_path, [_finding("E713", line)]), tmp_path)
    draft = payload["insights"][0]["fix_draft"]
    assert draft is not None and draft["kind"] == "ruff_safe_fix"
    assert draft["rule"] == "E713"
    assert payload["counts"]["fix_drafts"] == 1


@needs_git
@needs_ruff
def test_workspace_apply_fix_targets_safe_fix_draft(tmp_path):
    # The workspace apply path (POST /api/fix) must accept the new whole-file
    # kind through the same single-draft selector as F401/I001.
    (tmp_path / ".gitignore").write_text(".codeproof/\n")
    (tmp_path / ".codeproof.yml").write_text(
        "required_tools: []\nsource_paths: [src]\ntest_paths: [tests]\n"
        "checks:\n  ruff: {weight: 100}\n"
    )
    content, line, _ = CASES["F541"]
    _seed(tmp_path, content)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    workspace = Workspace(tmp_path)
    with workspace.connect() as db:
        db.execute(
            "INSERT INTO runs(id,created,status,profile,report,error,score,passed,findings) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                "run-safe-1",
                "2026-12-16T00:00:00+00:00",
                "complete",
                "policy",
                _report(tmp_path, [_finding("F541", line)]).model_dump_json(),
                None,
                50,
                0,
                1,
            ),
        )
    result = workspace.apply_fix(
        "run-safe-1", consent=True, only=("src/a.py", line, "")
    )
    assert result["success"] is True, result
    assert (tmp_path / "src" / "a.py").read_text() == 'x = "hello"\nprint(x)\n'
    receipt = json.loads((tmp_path / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["applied"][0]["kind"] == "ruff_safe_fix"
    assert receipt["applied"][0]["rule_codes"] == ["F541"]
    assert receipt["verification"]["status"] == "passed"
