# CodeProof AI — user guide

CodeProof turns real output from Python quality tools (lint, types, tests,
security, coverage, dependencies, secrets) into a clear, evidence-backed
report — in your terminal, browser workspace, or CI. It shows what ran,
what failed, and what was skipped, and it never claims a passing score
proves correctness. No account, no hosted service: everything stays local.

## Install

```bash
pip install -e ".[checkers]"        # core tools: ruff, mypy, pytest, bandit, semgrep, coverage
pip install 'codeproof-ai[audit]'   # optional: pip-audit dependency auditing
pip install 'codeproof-ai[secrets]' # optional: detect-secrets
codeproof doctor                    # what's installed, and how to install the rest
```

## First scan (60 seconds)

```bash
cd your-project
codeproof quickstart                # writes .codeproof.yml, runs a scan, shows next actions
```

Presets: `--preset fast` (static only, no code execution), `balanced`
(default), `strict` (release gate), `security` (bandit/semgrep/audit/secrets).

## Everyday commands

| Goal | Command |
|---|---|
| Scan now | `codeproof scan . --preset balanced --format all` |
| Re-scan while editing | `codeproof watch . --preset fast` (Ctrl+C stops) |
| Block bad commits | `codeproof hook install` (managed pre-commit block; refuses to overwrite your own hook) |
| Check only what changed | `codeproof scan . --changed` |
| Turn a report into a to-do list | `codeproof next .codeproof/reports/codeproof-report.json` |
| Guided fix steps | `codeproof insights report.json --root .` |
| Apply safe fixes | `codeproof fix report.json --root .` (preview) → add `--apply` on a clean tree |
| Filter a saved report | `codeproof findings report.json --severity high --tool ruff` |
| Compare two runs | `codeproof compare before.json after.json` |
| Legacy-repo adoption | `codeproof baseline create REPORT.json`, then commit `.codeproof-baseline.json` and scan with `--baseline` |
| Accept a specific finding | add a `suppressions:` entry (tool/rule/path/reason/expires) to `.codeproof.yml` |
| Generate coverage | set `checks.coverage.config: "run:80"`, then scan |
| Export an SBOM | `codeproof sbom .` |
| Repeat scans on a large repo | `codeproof scan . --cache` |

Reports land in `.codeproof/reports/`: HTML (self-contained, shareable),
JSON (schema 1.1 with provenance), Markdown, and SARIF on request.

Exit codes: `0` policy passed · `1` policy failed · `2` invalid input.
Inspection commands (`next`, `insights`, `findings`, `trend`, `compare`,
`changed`, `history`, `baseline verify`, …) never gate a build.

## Browser/desktop workspace

```bash
codeproof serve .      # http://127.0.0.1:8765
codeproof desktop .    # same UI in a native window (needs .[desktop])
```

Overview (verdict, next actions, results, findings explorer), History
(runs, changed-code, compare, evidence bundles), Projects (monorepo
aggregate), Tools, Policy (effective policy + suppressions + retention),
Guides. Browser scans ask explicitly before executing repository code or
using the network. Fix guidance offers review-only drafts and, behind a
consent checkbox, one-click application of a single allowlisted fix with
a receipt — snapshots and reports stay local.

## Policy in brief

`.codeproof.yml` is optional; partial files overlay safe defaults
(unknown keys are rejected). Weights are relative; required checks must
pass even at weight 0; `severity_gate` blocks on high-severity findings
independently of score. Full contract: [compatibility.md](compatibility.md).
Changed-code review and ratcheting: [baselines.md](baselines.md).
Fixes never run during scans: [insights.md](insights.md).

## Troubleshooting

- `codeproof doctor` lists missing tools and the exact pip extra for each.
- A missing baseline/pack/bundle fails **before** anything runs (exit 2) —
  re-create it from a fresh report rather than trying to repair checksums.
- `codeproof fix --apply` refuses on a dirty git tree: commit or stash
  first (or pass `--allow-dirty` deliberately; it's recorded in the receipt).
- Untrusted repositories: pytest/import-type checks execute repository
  code. Scan only in a container/CI runner you treat as disposable.
