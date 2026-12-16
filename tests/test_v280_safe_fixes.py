"""v2.8 second wave of Ruff safe-fix drafts.

Same evidence bar as v2.7: generation happens on a temp copy with
Ruff-classified safe fixes only (never `--unsafe-fixes`), application is
whole-file SHA-256 drift-guarded, and Ruff re-verifies on the fixed file.
RUF100 is deliberately *not* allowlisted: drafts run Ruff with
`--select <rule>`, and under that narrow selection every `noqa` looks
unused, so a needed `# noqa: F401` would be stripped. The full-context run
keeps it; the probing that established this is recorded in the allowlist
comment in `insights.py`.
"""

import shutil

import pytest

from codeproof.fix import apply_drafts, collect_drafts
from codeproof.insights import SAFE_RUFF_FIX_RULES, _fix_draft
from codeproof.models import CheckResult, Finding, ScanReport, Status

needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="no ruff")

# rule -> (original content, finding line, exact fixed content)
CASES = {
    "RET505": (
        "def f(x):\n    if x:\n        return 1\n    else:\n        return 2\n",
        4,
        "def f(x):\n    if x:\n        return 1\n    return 2\n",
    ),
    "RET506": (
        "def f(x):\n    if x:\n        raise ValueError()\n    else:\n        return 2\n",
        4,
        "def f(x):\n    if x:\n        raise ValueError()\n    return 2\n",
    ),
    "UP032": (
        'name = "x"\nprint("hello {}".format(name))\n',
        2,
        'name = "x"\nprint(f"hello {name}")\n',
    ),
    "UP034": ('print(("a"))\n', 1, 'print("a")\n'),
    "UP039": ("class A():pass\n", 1, "class A:pass\n"),
    "PIE790": ("def f():\n    pass\n    return 1\n", 2, "def f():\n    return 1\n"),
    "F632": ("x = 1\nprint(x is 1)\n", 2, "x = 1\nprint(x == 1)\n"),
    "UP008": (
        "class A(Exception):\n    def __init__(self):\n        super(A, self).__init__()\n",
        3,
        "class A(Exception):\n    def __init__(self):\n        super().__init__()\n",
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
def test_second_wave_generates_without_touching_repo(tmp_path, rule):
    content, line, _ = CASES[rule]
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
    assert draft["expected_sha256"]
    assert target.read_text() == content  # generation never writes the repo


@needs_ruff
@pytest.mark.parametrize("rule", sorted(CASES))
def test_second_wave_apply_verifies_and_matches(tmp_path, rule):
    content, line, fixed = CASES[rule]
    target = _seed(tmp_path, content)
    drafts = collect_drafts(_report(tmp_path, [_finding(rule, line)]), tmp_path)
    assert len(drafts) == 1
    outcome = apply_drafts(tmp_path, drafts)
    assert outcome["success"] is True, outcome
    assert outcome["verification"]["status"] == "passed"
    assert outcome["applied"][0]["rule_codes"] == [rule]
    assert target.read_text() == fixed


@needs_ruff
def test_ruf100_stays_out_of_the_allowlist(tmp_path):
    # Under `--select RUF100` alone Ruff strips this *needed* noqa (F401 is
    # not enabled in that run); the allowlist must not draft it. See the
    # comment in insights.py.
    content = "import os  # noqa: F401\n"
    target = _seed(tmp_path, content)
    finding = _finding("RUF100", 1)
    assert "RUF100" not in SAFE_RUFF_FIX_RULES
    assert (
        _fix_draft(
            tmp_path,
            CheckResult(name="ruff", status=Status.failed, findings=[finding]),
            finding,
        )
        is None
    )
    assert target.read_text() == content
