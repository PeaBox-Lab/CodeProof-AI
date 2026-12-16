"""v2.8.2: whole-file fix drafts preserve each line's original ending.

Ruff normalizes line endings on the temp copy it fixes. Writing its output
verbatim (or normalizing the whole file to CRLF) would rewrite untouched
lines of a mixed-ending file, polluting the diff beyond the drafted fix.
"""

import shutil

import pytest

from codeproof.fix import apply_drafts, collect_drafts
from codeproof.insights import _fix_draft
from codeproof.models import CheckResult, Finding, ScanReport, Status

needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")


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


def _seed(tmp_path, data):
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    target = source / "a.py"
    target.write_bytes(data)
    return target


@needs_ruff
def test_mixed_endings_survive_a_whole_file_fix(tmp_path):
    # line 1 CRLF (the fixed line), line 2 LF (untouched).
    content = b'x = f"hello"\r\nprint(x)\n'
    target = _seed(tmp_path, content)
    finding = _finding("F541", 1)
    draft = _fix_draft(
        tmp_path,
        CheckResult(name="ruff", status=Status.failed, findings=[finding]),
        finding,
    )
    assert draft is not None
    assert draft["replacement_crlf"] is False
    assert draft["replacement_text"] == 'x = "hello"\r\nprint(x)\n'
    outcome = apply_drafts(tmp_path, [draft])
    assert outcome["success"] is True, outcome
    assert target.read_bytes() == b'x = "hello"\r\nprint(x)\n'


@needs_ruff
def test_mixed_endings_survive_a_deletion_fix(tmp_path):
    # PIE790 deletes the `pass` line; the CRLF return line must stay CRLF
    # and the LF body line must stay LF.
    content = b"def f():\n    pass\r\n    return 1\n"
    target = _seed(tmp_path, content)
    finding = _finding("PIE790", 2)
    drafts = collect_drafts(_report(tmp_path, [finding]), tmp_path)
    assert len(drafts) == 1
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert target.read_bytes() == b"def f():\n    return 1\n"


@needs_ruff
def test_pure_lf_file_stays_lf(tmp_path):
    content = b'x = f"hello"\nprint(x)\n'
    target = _seed(tmp_path, content)
    drafts = collect_drafts(_report(tmp_path, [_finding("F541", 1)]), tmp_path)
    assert len(drafts) == 1
    assert drafts[0]["replacement_crlf"] is False
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert target.read_bytes() == b'x = "hello"\nprint(x)\n'


@needs_ruff
def test_pure_crlf_file_stays_crlf(tmp_path):
    content = b'x = f"hello"\r\nprint(x)\r\n'
    target = _seed(tmp_path, content)
    drafts = collect_drafts(_report(tmp_path, [_finding("F541", 1)]), tmp_path)
    assert len(drafts) == 1
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert target.read_bytes() == b'x = "hello"\r\nprint(x)\r\n'
