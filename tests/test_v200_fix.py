"""v2.0 reviewed fixes: draft allowlist, preview/apply, receipt, verification."""

import json
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.fix import apply_drafts, collect_drafts
from codeproof.insights import _fix_draft, _import_rewrite
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import write as write_report

runner = CliRunner()
needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="no git")


def _finding(message, path="src/a.py", line=1, rule="F401"):
    return Finding(level="warning", message=message, path=path, line=line, rule=rule)


def _draft_for(tmp_path, text, finding):
    source = tmp_path / "src"
    source.mkdir(parents=True, exist_ok=True)
    (source / "a.py").write_text(text, encoding="utf-8", newline="")
    result = CheckResult(name="ruff", status=Status.failed, findings=[finding])
    return _fix_draft(tmp_path, result, finding)


def test_import_rewrite_allowlist():
    # Whole-line removals.
    assert _import_rewrite("import os", "os") == (
        None,
        "os",
        "removed unused import `os`",
    )
    assert _import_rewrite("import os.path", "os")[0] is None
    assert _import_rewrite("import os as _os", "_os")[1] == "_os"
    assert (
        _import_rewrite("from collections import defaultdict", "defaultdict")[0] is None
    )
    # Reported name must match the bound name.
    assert _import_rewrite("import os", "sys") is None
    # Multi-name removals.
    updated, bound, _ = _import_rewrite(
        "from collections import OrderedDict, defaultdict", "defaultdict"
    )
    assert updated == "from collections import OrderedDict"
    assert bound == "defaultdict"
    updated, _, _ = _import_rewrite("from x import (a, b)", "a")
    assert updated == "from x import b"
    updated, _, _ = _import_rewrite("from x import a as aa, b", "aa")
    assert updated == "from x import b"
    # Multi-name without a reported name is refused.
    assert _import_rewrite("from x import a, b", None) is None
    # Out of scope: multiline, trailing comment, comma plain imports, unknown name.
    assert _import_rewrite("from x import (a,", "a") is None
    assert _import_rewrite("import os  # needed later", "os") is None
    assert _import_rewrite("import os, sys", "os") is None
    assert _import_rewrite("from x import a, b", "zzz") is None


def test_drafts_for_new_patterns(tmp_path):
    draft = _draft_for(
        tmp_path,
        "from collections import OrderedDict, defaultdict\n",
        _finding("`defaultdict` imported but unused"),
    )
    assert draft is not None
    assert draft["kind"] == "remove_unused_import"
    assert draft["updated_line"] == "from collections import OrderedDict"
    assert draft["bound_name"] == "defaultdict"
    assert "-from collections import OrderedDict, defaultdict" in draft["diff"]

    draft = _draft_for(
        tmp_path, "import os as _os\n", _finding("`_os` imported but unused")
    )
    assert draft is not None and draft["updated_line"] is None

    # Name mismatch between report and file: no draft (drift protection).
    draft = _draft_for(tmp_path, "import sys\n", _finding("`os` imported but unused"))
    assert draft is None

    # Ruff JSON carries absolute filenames: accepted when inside the root,
    # rejected when the absolute path escapes it.
    inside = _draft_for(
        tmp_path,
        "import sys\n",
        _finding("`sys` imported but unused", path=str(tmp_path / "src" / "a.py")),
    )
    assert inside is not None and inside["kind"] == "remove_unused_import"
    outside = _draft_for(
        tmp_path,
        "import sys\n",
        _finding(
            "`sys` imported but unused", path=str(tmp_path.parent / "elsewhere.py")
        ),
    )
    assert outside is None


def _report(root, findings):
    report = ScanReport(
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
    return write_report(report, root / ".codeproof" / "reports", "json")[0]


def _git(root, *args):
    subprocess.run(
        ["git", "-c", "user.email=t@t.t", "-c", "user.name=t", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def git_repo(tmp_path):
    root = tmp_path
    (root / ".gitignore").write_text(".codeproof/\n")
    source = root / "src"
    source.mkdir()
    (source / "a.py").write_text(
        "import os\nimport sys\nfrom collections import OrderedDict, defaultdict\nprint(os)\n"
    )
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    return root


def _findings():
    return [
        _finding("`sys` imported but unused", line=2),
        _finding("`defaultdict` imported but unused", line=3),
    ]


@needs_git
def test_fix_preview_writes_nothing(git_repo):
    report_path = _report(git_repo, _findings())
    before = (git_repo / "src" / "a.py").read_text()
    result = runner.invoke(app, ["fix", str(report_path), "--root", str(git_repo)])
    assert result.exit_code == 0, result.output
    assert "Preview (no files written)" in result.output
    assert (git_repo / "src" / "a.py").read_text() == before
    assert not (git_repo / ".codeproof" / "fix-receipt.json").exists()


@needs_git
@needs_ruff
def test_fix_apply_clean_tree_with_receipt(git_repo):
    report_path = _report(git_repo, _findings())
    result = runner.invoke(
        app, ["fix", str(report_path), "--root", str(git_repo), "--apply"]
    )
    assert result.exit_code == 0, result.output
    assert (git_repo / "src" / "a.py").read_text() == (
        "import os\nfrom collections import OrderedDict\nprint(os)\n"
    )
    receipt = json.loads((git_repo / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["kind"] == "codeproof-fix-receipt"
    assert len(receipt["applied"]) == 2
    assert receipt["failures"] == []
    assert receipt["verification"]["status"] == "passed"
    assert receipt["success"] is True
    for entry in receipt["applied"]:
        assert entry["sha256_before"] != entry["sha256_after"]
        assert entry["diff"]


@needs_git
def test_fix_refuses_dirty_tree_without_flag(git_repo):
    report_path = _report(git_repo, _findings())
    target = git_repo / "src" / "a.py"
    target.write_text(target.read_text() + "# dirty\n")
    before = target.read_text()
    result = runner.invoke(
        app, ["fix", str(report_path), "--root", str(git_repo), "--apply"]
    )
    assert result.exit_code == 2
    assert "dirty git tree" in result.output
    assert target.read_text() == before
    assert not (git_repo / ".codeproof" / "fix-receipt.json").exists()

    result = runner.invoke(
        app,
        ["fix", str(report_path), "--root", str(git_repo), "--apply", "--allow-dirty"],
    )
    assert result.exit_code in (0, 1)  # applied; verification depends on ruff
    receipt = json.loads((git_repo / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["allow_dirty"] is True


@needs_git
def test_fix_two_unused_names_same_line(tmp_path):
    root = tmp_path
    (root / ".gitignore").write_text(".codeproof/\n")
    source = root / "src"
    source.mkdir()
    (source / "a.py").write_text(
        "from collections import OrderedDict, defaultdict, Counter\nprint(OrderedDict)\n"
    )
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    report_path = _report(
        root,
        [
            _finding("`defaultdict` imported but unused", line=1),
            _finding("`Counter` imported but unused", line=1),
        ],
    )
    result = runner.invoke(
        app, ["fix", str(report_path), "--root", str(root), "--apply"]
    )
    assert result.exit_code == 0, result.output
    assert (root / "src" / "a.py").read_text() == (
        "from collections import OrderedDict\nprint(OrderedDict)\n"
    )


def test_apply_drafts_drift_fails_closed(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    target = source / "a.py"
    target.write_text("import os\nimport sys\nprint(os)\n")
    report = ScanReport(
        project="x",
        target=str(tmp_path),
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
                findings=[_finding("`sys` imported but unused", line=2)],
            )
        ],
    )
    drafts = collect_drafts(report, tmp_path)
    assert len(drafts) == 1
    # Simulate an edit landing between preview and apply.
    target.write_text("import os\nimport sys  # now used elsewhere\nprint(os)\n")
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is False
    assert len(outcome["failures"]) == 1
    assert "drift" in outcome["failures"][0]["error"]
    assert (
        target.read_text() == "import os\nimport sys  # now used elsewhere\nprint(os)\n"
    )


def test_apply_preserves_crlf_line_endings(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    target = source / "a.py"
    target.write_bytes(b"import os\r\nimport sys\r\nprint(os)\r\n")
    report = ScanReport(
        project="x",
        target=str(tmp_path),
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
                findings=[_finding("`sys` imported but unused", line=2)],
            )
        ],
    )
    drafts = collect_drafts(report, tmp_path)
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert target.read_bytes() == b"import os\r\nprint(os)\r\n"


@needs_git
@needs_ruff
def test_fix_verification_failure_exits_1(git_repo):
    target = git_repo / "src" / "b.py"
    target.write_text("import os\nprint(os)\n")
    _git(git_repo, "add", ".")
    _git(git_repo, "commit", "-qm", "add b")
    report_path = _report(
        git_repo, [_finding("`os` imported but unused", path="src/b.py", line=1)]
    )
    result = runner.invoke(
        app, ["fix", str(report_path), "--root", str(git_repo), "--apply"]
    )
    assert result.exit_code == 1, result.output
    receipt = json.loads((git_repo / ".codeproof" / "fix-receipt.json").read_text())
    assert receipt["verification"]["status"] == "failed"
    codes = [entry["code"] for entry in receipt["verification"]["new_errors"]]
    assert codes == ["F821"]
    assert receipt["success"] is False


@needs_git
def test_fix_with_no_drafts_is_noop(git_repo):
    report = ScanReport(
        project=git_repo.name,
        target=str(git_repo),
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=50,
        grade="F",
        policy_passed=False,
        fail_under=70,
        results=[
            CheckResult(
                name="mypy",
                status=Status.failed,
                findings=[
                    Finding(
                        level="error",
                        message="bad type",
                        path="src/a.py",
                        line=1,
                        rule="assignment",
                    )
                ],
            )
        ],
    )
    report_path = write_report(report, git_repo / ".codeproof" / "reports", "json")[0]
    result = runner.invoke(
        app, ["fix", str(report_path), "--root", str(git_repo), "--apply"]
    )
    assert result.exit_code == 0, result.output
    assert "No allowlisted fixes" in result.output
    assert not (git_repo / ".codeproof" / "fix-receipt.json").exists()
