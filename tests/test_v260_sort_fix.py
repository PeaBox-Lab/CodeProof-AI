"""v2.6 sort-imports drafts: temp-copy generation, supersession, drift."""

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

runner = CliRunner()
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="no git")

UNSORTED = "import sys\nimport os\nfrom collections import defaultdict, OrderedDict\nprint(os, sys)\n"


def _report(root, findings):
    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[CheckResult(name="ruff", status=Status.failed, findings=findings)],
    )


def _i001(path="src/a.py", line=1):
    return Finding(
        level="warning",
        message="Import block is un-sorted or un-formatted",
        path=path,
        line=line,
        rule="I001",
    )


@needs_ruff
def test_sort_draft_generated_without_touching_repo(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    target = source / "a.py"
    target.write_text(UNSORTED)
    draft = _fix_draft(
        tmp_path,
        CheckResult(name="ruff", status=Status.failed, findings=[_i001()]),
        _i001(),
    )
    assert draft is not None
    assert draft["kind"] == "sort_imports"
    assert draft["expected_sha256"]
    assert "+import os" in draft["diff"]
    assert target.read_text() == UNSORTED  # generation never writes the repo


@needs_ruff
def test_sort_draft_none_when_already_sorted(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    # Ruff's I001 fix also inserts the blank line after the import block;
    # this form is its canonical output, so no draft should be produced.
    (source / "a.py").write_text("import os\nimport sys\n\nprint(os, sys)\n")
    assert (
        _fix_draft(
            tmp_path,
            CheckResult(name="ruff", status=Status.failed, findings=[_i001()]),
            _i001(),
        )
        is None
    )


@needs_ruff
def test_sort_supersedes_same_file_unused_import_drafts(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text(UNSORTED)
    report = _report(
        tmp_path,
        [
            _i001(),
            Finding(
                level="warning",
                message="`defaultdict` imported but unused",
                path="src/a.py",
                line=3,
                rule="F401",
            ),
        ],
    )
    drafts = collect_drafts(report, tmp_path)
    assert [(d["kind"], d["path"]) for d in drafts] == [("sort_imports", "src/a.py")]


@needs_ruff
def test_sort_apply_and_drift(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    target = source / "a.py"
    target.write_text(UNSORTED)
    report = _report(tmp_path, [_i001()])
    drafts = collect_drafts(report, tmp_path)
    assert len(drafts) == 1
    # Drift between collection and application fails closed for the file.
    target.write_text(UNSORTED + "# drifted\n")
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is False
    assert "drift" in outcome["failures"][0]["error"]
    assert target.read_text() == UNSORTED + "# drifted\n"

    target.write_text(UNSORTED)
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert outcome["verification"]["status"] == "passed"
    assert target.read_text().startswith("import os\nimport sys\n")
    assert outcome["applied"][0]["rule_codes"] == ["I001"]


@needs_ruff
def test_sort_apply_preserves_crlf(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    target = source / "a.py"
    target.write_bytes(UNSORTED.replace("\n", "\r\n").encode())
    report = _report(tmp_path, [_i001()])
    drafts = collect_drafts(report, tmp_path)
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    data = target.read_bytes()
    assert b"\r\n" in data and b"\r\r" not in data
    assert data.startswith(b"import os\r\n")


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t.t", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@needs_git
@needs_ruff
def test_cli_sort_preview_and_apply(tmp_path):
    (tmp_path / ".gitignore").write_text(".codeproof/\n")
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text(UNSORTED)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    report_path = write_report(
        _report(tmp_path, [_i001()]), tmp_path / ".codeproof" / "reports", "json"
    )[0]

    preview = runner.invoke(app, ["fix", str(report_path), "--root", str(tmp_path)])
    assert preview.exit_code == 0, preview.output
    assert "sort_imports" in preview.output or "sorted import block" in preview.output
    assert (source / "a.py").read_text() == UNSORTED

    applied = runner.invoke(
        app, ["fix", str(report_path), "--root", str(tmp_path), "--apply"]
    )
    assert applied.exit_code == 0, applied.output
    assert (source / "a.py").read_text().startswith("import os\nimport sys\n")
    receipt = json.loads((tmp_path / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["applied"][0]["kind"] == "sort_imports"
    assert receipt["verification"]["status"] == "passed"


@needs_ruff
def test_insights_exposes_sort_draft(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text(UNSORTED)
    payload = insights_for(_report(tmp_path, [_i001()]), tmp_path)
    draft = payload["insights"][0]["fix_draft"]
    assert draft is not None and draft["kind"] == "sort_imports"
    assert payload["counts"]["fix_drafts"] == 1
