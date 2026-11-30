# Guided insights (deterministic, local-only)

`codeproof next` answers “what should I do?”. `codeproof insights` answers
“how might I start?” without pretending that a suggestion is a verified fix.

This feature is **not an AI model**. It does not call a service, load repository
code, or write files. It reads a saved report, explains the reported findings,
and produces a diff preview only for a narrow allowlist of mechanical patterns.
Every insight cites the saved check output it came from.

## Use it

```bash
codeproof insights .codeproof/reports/codeproof-report.json --root .
codeproof insights report.json --root . --json --limit 10
```

In the browser workspace, select a completed run and choose **Show fix
guidance**. Guidance stays hidden until that click, so it can be ignored
entirely. The local API is read-only: `GET /api/insights?run=ID`.

Exit codes follow the inspection contract: **0** on success, **2** for an
unreadable report, bad `--limit` or a missing root.

## JSON contract (schema 1.0)

```json
{
  "schema_version": "1.0",
  "source": "schema 1.1 report from CodeProof 1.1.0",
  "note": "Deterministic guidance from saved evidence. No model, network call or code execution was used; review every suggestion before applying it.",
  "counts": {"findings": 1, "insights": 1, "fix_drafts": 1},
  "limitations": [
    "Diff drafts are generated only for a small allowlist of mechanical patterns.",
    "CodeProof never writes source files; apply any draft yourself after review."
  ],
  "insights": [
    {
      "tool": "ruff",
      "rule": "F401",
      "status": "failed",
      "severity": "warning",
      "title": "ruff: F401 at src/app.py",
      "why": "Unused imports add noise and can hide dependency problems...",
      "steps": ["Search this file for the imported symbol...", "..."],
      "citations": ["ruff · F401 · src/app.py:1: 'os' imported but unused"],
      "fix_draft": {
        "kind": "remove_unused_import",
        "path": "src/app.py",
        "line": 1,
        "original": "import os",
        "diff": "--- a/src/app.py\n+++ b/src/app.py\n@@ -1,2 +1,1 @@\n-import os\n ...",
        "applied": false,
        "warning": "Review and apply manually; CodeProof does not write source files."
      },
      "confidence": "pattern-based; review required"
    }
  ]
}
```

Each insight has at least one `citations` entry copied from saved tool output.
When a failed or unavailable check has no findings, the check status and summary
are cited instead. Tool names, rules, paths and messages stay verbatim.

## Safe draft allowlist

A `fix_draft` is generated only when **all** of these hold:

- the tool is Ruff and the rule is `F401`;
- the report gives a relative path inside `--root`;
- the file is a regular file, not a symlink, and is at most 512 KB;
- the cited line exists and is exactly a single-name `import X` or
  `from X import Y` statement.

Everything else gets steps and citations but `fix_draft: null`. That covers
multi-name imports, aliases, syntax errors, type errors, test failures, security
findings and dependency advisories — those need human judgment.

Drafts are unified diffs with `applied: false`. They are suggestions to review
and apply yourself; CodeProof has no apply mode.

## Limits

- Insights describe the saved snapshot, not current working-tree contents.
- A path that resolves outside the repository is rejected for drafting.
- Rule-specific guidance covers common cases only; generic guidance falls back
  to reproduce, decide and rerun.
- This is not a correctness, security or compliance certification. A passing
  report still means only that the configured checks passed.

Additive fields may appear in later minor releases. Removing or changing an
existing field requires a major version.
