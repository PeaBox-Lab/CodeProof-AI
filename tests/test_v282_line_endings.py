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
    # A greedy prefix/suffix trim changed this hunk's header (validator
    # counterexample): keep the exact-diff guarantee pinned.
    ("repeated lines", "a\na\na\n", "b\na\na\na\na\n"),
]


@pytest.mark.parametrize(
    "original,fixed",
    [(o, f) for _, o, f in _DIFF_CASES],
    ids=[c[0] for c in _DIFF_CASES],
)
def test_under_the_guard_the_diff_is_the_full_diff(original, fixed):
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


def test_large_diff_becomes_a_bounded_preview(monkeypatch):
    monkeypatch.setattr("codeproof.insights.MAX_DIFF_ALIGNMENT_LINES", 4)
    monkeypatch.setattr("codeproof.insights.MAX_PREVIEW_LINES", 3)
    original = "same\n" + "old\n" * 6 + "tail\n"
    fixed = "same\n" + "new\n" * 6 + "tail\n"
    preview = _unified_diff(original, fixed, "src/a.py")
    lines = preview.splitlines()
    assert lines[0] == "--- a/src/a.py"
    assert lines[1] == "+++ b/src/a.py"
    assert lines[2] == "@@ -2,6 +2,6 @@"
    assert lines[3:6] == ["-old"] * 3
    assert lines[-1] == "... preview truncated: 6 removed, 6 added"
    # Bounded: the body never exceeds the preview cap.
    assert sum(1 for line in lines[2:] if line[:1] in "+-") <= 3


def test_large_preview_marks_a_missing_final_newline(monkeypatch):
    monkeypatch.setattr("codeproof.insights.MAX_DIFF_ALIGNMENT_LINES", 1)
    preview = _unified_diff("a\nb", "a\nc", "src/a.py")
    assert "-b\n\\ No newline at end of file" in preview
    assert "+c\n\\ No newline at end of file" in preview


def test_large_preview_omits_single_line_counts(monkeypatch):
    monkeypatch.setattr("codeproof.insights.MAX_DIFF_ALIGNMENT_LINES", 1)
    preview = _unified_diff("keep\nold\n", "keep\nnew\n", "src/a.py")
    assert preview.splitlines()[2] == "@@ -2 +2 @@"


def test_large_preview_only_marks_no_newline_at_eof(monkeypatch):
    monkeypatch.setattr("codeproof.insights.MAX_DIFF_ALIGNMENT_LINES", 1)
    # splitlines() splits on a form feed mid-file; that is not a missing
    # end-of-file newline.
    preview = _unified_diff("a\x0cb\n", "A\x0cB\n", "src/a.py")
    assert "-a\x0c" in preview
    assert "\\ No newline at end of file" not in preview


def test_large_preview_is_empty_when_nothing_changed(monkeypatch):
    monkeypatch.setattr("codeproof.insights.MAX_DIFF_ALIGNMENT_LINES", 1)
    assert _unified_diff("a\nb\n", "a\nb\n", "src/a.py") == ""


def test_fallback_agrees_with_the_matcher_on_a_dropped_final_newline(monkeypatch):
    # Mixed endings so the matcher path runs; the content-matched last line
    # keeps its original ending even though the fixed text has none.
    original, fixed = "x\r\ny\n", "x\ny"
    exact = _preserve_line_endings(original, fixed)
    assert exact == "x\r\ny\n"
    monkeypatch.setattr("codeproof.insights.MAX_ENDING_ALIGNMENT_LINES", 1)
    assert _preserve_line_endings(original, fixed) == exact
