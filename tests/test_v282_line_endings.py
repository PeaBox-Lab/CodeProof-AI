"""v2.8.2: whole-file fix drafts preserve each line's original ending.

Ruff normalizes line endings on the temp copy it fixes. Writing its output
verbatim (or normalizing the whole file to CRLF) would rewrite untouched
lines of a mixed-ending file, polluting the diff beyond the drafted fix.
"""

import difflib
import shutil

import pytest

from codeproof.fix import apply_drafts, collect_drafts
from codeproof.insights import _fix_draft, _preserve_line_endings, _unified_diff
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


def test_helper_keeps_newline_when_original_last_line_gains_one():
    # The original single line had no newline; after the fix it is no
    # longer last, so the newline from Ruff's output must be kept.
    assert _preserve_line_endings("a", "a\nb\n") == "a\nb\n"


def test_helper_uses_dominant_ending_when_original_last_line_had_none():
    assert _preserve_line_endings("a\r\nb", "a\nc\n") == "a\r\nc\r\n"
    assert _preserve_line_endings("a\nb", "a\nc\n") == "a\nc\n"


def test_helper_huge_mixed_file_uses_linear_fallback(monkeypatch):
    # Above the guard, endings come from FIFO content matching: matched
    # lines keep their own ending, a changed line takes the dominant one.
    monkeypatch.setattr("codeproof.insights.MAX_ENDING_ALIGNMENT_LINES", 2)
    assert _preserve_line_endings("a\r\nb\nc\r\n", "a\nb\nx\n") == "a\r\nb\nx\r\n"


_DIFF_CASES = [
    ("middle change", "a\nb\nc\nd\ne\nf\n", "a\nb\nC\nd\ne\nf\n"),
    ("insert at start", "a\nb\n", "x\na\nb\n"),
    ("delete at end", "a\nb\nc\n", "a\nb\n"),
    ("multiple hunks", "a\nb\nc\nd\ne\nf\ng\nh\n", "A\nb\nc\nd\ne\nf\nG\nh\n"),
    ("no trailing newline", "a\nb", "a\nc"),
    ("crlf", "a\r\nb\r\nc\r\n", "a\r\nB\r\nc\r\n"),
    ("first line", "a\nb\nc\n", "A\nb\nc\n"),
    ("last line", "a\nb\nc\n", "a\nb\nC\n"),
    (
        "far from the edges",
        "x\n" * 30 + "a\n" + "y\n" * 30,
        "x\n" * 30 + "A\n" + "y\n" * 30,
    ),
]


@pytest.mark.parametrize(
    "original,fixed",
    [(o, f) for _, o, f in _DIFF_CASES],
    ids=[c[0] for c in _DIFF_CASES],
)
def test_trimmed_diff_matches_the_full_diff(original, fixed):
    # The prefix/suffix trim is an optimization only: output must be
    # byte-identical to diffing the whole file.
    expected = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            fixed.splitlines(keepends=True),
            fromfile="a/src/a.py",
            tofile="b/src/a.py",
            n=2,
        )
    )
    assert _unified_diff(original, fixed, "src/a.py") == expected
