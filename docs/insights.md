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
- the cited line exists and is exactly a single-line import statement:
  `import X[.Y] [as Z]`, `from X import Y [as Z]`, or a single-line
  multi-name `from X import A, B` (parenthesized or not) where the symbol
  Ruff reported as unused is the one removed. The draft carries the bound
  name, the replacement line (`updated_line`, `null` to delete the line)
  and a human-readable `detail`.
- or the rule is `I001` (import sorting): the draft is produced by Ruff
  itself (`ruff check --select I001 --fix`) on a temporary copy of the
  file — the repository is never touched during generation — with the
  root Ruff config mirrored into the temp tree when present. The draft
  is whole-file (`expected_sha256` + `replacement_text`); nested
  per-directory configs are not mirrored, a documented limitation. One
  sort draft per file supersedes that file's unused-import drafts in the
  same fix run (re-run `fix` afterwards for removals).
- or the rule is one of the Ruff-classified safe fixes `F541`, `W605`,
  `E713`, `E714`, `RET505`, `RET506`, `UP032`, `UP034`, `UP039`, `PIE790`,
  `F632`, `UP008`: same temp-copy mechanism, restricted to fixes Ruff
  itself classifies as safe (a plain `--fix` applies them;
  `--unsafe-fixes` is never passed, so unsafe-only rules such as
  `RET504`/`SIM105` never draft). `RUF100` is safe in a full Ruff run but
  is excluded here: drafts run Ruff with only the drafted rule selected,
  and under that narrow selection every `noqa` looks unused (a needed
  `# noqa: F401` would be stripped), which a full-context run does not do.
  One whole-file draft per file supersedes that file's other drafts in
  the same fix run.

Everything else gets steps and citations but `fix_draft: null` (or a
suppression-policy draft, see below). That covers multi-line imports,
trailing comments, comma imports (`import os, sys`), syntax errors, type
errors, test failures, security findings and dependency advisories — those
need human judgment.

Drafts are unified diffs with `applied: false`. Insights themselves never
write files; the separate, explicit `codeproof fix` command (below) is the
only apply path.

## Applying drafts: `codeproof fix`

```bash
codeproof fix report.json --root .            # preview diffs, writes nothing
codeproof fix report.json --root . --apply    # apply on a clean git tree
```

`fix --apply` refuses on a dirty tree unless `--allow-dirty` is passed
(recorded in the receipt), re-checks each target line against the
previewed original (drift fails closed per file, other files still
apply), writes byte-exact (CRLF preserved), then re-runs Ruff on touched
files: the drafted finding must be gone and no new undefined-name error
may appear. Every run writes `.codeproof/fix-receipt.json` with applied
diffs, before/after SHA-256 hashes, failures and the verification
outcome. Exit codes: 0 applied+verified (or preview), 1
application/verification failure, 2 invalid input including dirty tree.

## Limits

- Insights describe the saved snapshot, not current working-tree contents.
- A path that resolves outside the repository is rejected for drafting.
- Rule-specific guidance covers common cases only; generic guidance falls back
  to reproduce, decide and rerun.
- This is not a correctness, security or compliance certification. A passing
  report still means only that the configured checks passed.

Additive fields may appear in later minor releases. Removing or changing an
existing field requires a major version.
