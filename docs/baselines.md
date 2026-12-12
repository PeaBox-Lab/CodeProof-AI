# Changed-code baselines (v0.5.0)

CodeProof can focus an existing report on the lines you changed, and compare two
saved reports without rerunning any checks. Both operations are local and
read-only: they never execute repository code, contact a network service, or
change the report's score and policy decision.

## Scope a report to changed code

```bash
codeproof scan . --format json
codeproof changed .                         # uncommitted changes vs HEAD
codeproof changed . --base HEAD~1           # vs an earlier commit
codeproof changed . --staged                # staged changes only
codeproof changed . --whole-files           # every finding in a changed file
codeproof changed . --json --output changed.json
```

`codeproof changed` reads `.codeproof/reports/codeproof-report.json` unless
`--report` points elsewhere. It parses a local `git diff --unified=0`, keeping
the new-side line ranges of each hunk, and adds untracked files as fully
changed. Findings are matched to changed files by path and, by default, to
changed lines by line number. Findings without a file location are excluded.

The source report's **score and policy gate still describe the full
repository**. A scoped view is a review aid, not a passing criterion for a diff.
In CI, `git diff` may need a fetch depth that includes the comparison revision;
if git is unavailable or the revision is missing, the command reports the
limitation instead of guessing.

## Compare reports

```bash
codeproof compare before.json after.json --json
```

Findings are matched by a stable identity: tool, rule, path and a normalized
message (whitespace collapsed, case-insensitive). Identical findings in the
same file get an occurrence suffix so duplicates are not lost. A finding that
moves from line 12 to line 40, or is reclassified from warning to error, is
reported under **Moved or reclassified**, with the before/after values. It is
not counted as one resolved plus one new finding.

The comparison also reports:

- `score_delta` and whether check sets, weights or thresholds changed.
- Whether `source_revision` changed, so interpretation can account for a new
  commit.
- Whether `environment_changed`, `rules_changed` or `tool_versions_changed`,
  derived from each report's `execution_context` and recorded checker versions.
  These are warnings, not score adjustments; older reports with no recorded
  context compare as unknown conditions.
- The `identity_method` used, so machine consumers do not have to guess.

Identity is a heuristic, not a semantic proof. An edited message can still
produce a new/resolved pair; a genuinely new finding can be hidden if it is
identical to an existing one. Treat the groups as a review summary and keep the
full JSON evidence available.

Each new report also carries a bounded `execution_context`: Python version,
platform and short SHA-256 digests of the effective policy and, when configured,
the Semgrep rule source. The raw rule file content, absolute paths and secrets
are never stored. A local Semgrep rule file is hashed only when it resolves
inside the scanned repository; remote or invalid configs are represented by a
digest of the config string, so a change still produces a comparison notice.

## Export history

```bash
codeproof history .                         # table
codeproof history . --format csv --output history.csv
codeproof history . --format jsonl --limit 20
codeproof history . --format json --full    # embed complete reports
```

History is read from `.codeproof/workspace/history.sqlite3`. The local GUI adds
an **Export JSON** button and uses the same engine for its comparison and
changed-code panels through `/api/compare` and `/api/changes`.

Exports contain report text exactly as recorded; render it as untrusted data,
not executable markup. Retention is bounded (50 runs by default), so exports
are a snapshot of local history rather than an immutable audit log.

## Exit codes

`changed` and `history` are inspection commands and exit `0` on success, `2` on
invalid input or a missing report. They do not change the scan gate: `0` means
policy passed, `1` means policy failed, `2` means invalid input/config.

## Gate on new findings only (finding baseline)

A legacy repository usually cannot pass a strict policy on day one. A
**finding baseline** snapshots the identities of today's findings so the
severity gate ratchets: existing findings stay visible but cannot block,
while genuinely new ones still can.

```bash
codeproof scan . --format json
codeproof baseline create .codeproof/reports/codeproof-report.json
# commit .codeproof-baseline.json, and either set it in policy…
#   baseline: .codeproof-baseline.json
# …or pass it per run:
codeproof scan . --baseline .codeproof-baseline.json
codeproof baseline verify .codeproof-baseline.json
codeproof baseline inspect .codeproof-baseline.json
```

Semantics, stated once:

- Matching uses the same stable identity as `compare` (tool, rule, path,
  normalized message, occurrence suffix), so "existing" here means exactly
  what `compare` would call neither new nor resolved.
- While a baseline is active, each finding carries `baseline_state`:
  `"existing"` or `"new"`. The **severity gate blocks only on `new`**
  findings. The weighted score, required-check gates, finding counts and
  every report format are unchanged; baselined findings are never hidden.
  SARIF exports carry `baselineState` (`unchanged`/`new`) per result.
- The report gains a `baseline` provenance block (source file name,
  checksum, entry/new/existing counts) and the baseline checksum joins
  `execution_context.rule_digests`, so `compare` surfaces a baseline change
  as `rules_changed`.
- A missing or checksum-mismatched baseline exits `2` **before** any check
  runs. `--baseline` cannot be combined with `--pack` (a pack is a complete
  policy). A policy `baseline:` path must be repository-relative and stay
  inside the repository.
- The checksum is integrity only, **not a signature** — anyone with the file
  can edit and re-checksum it. Review baseline changes in diffs like code.
- Regenerate deliberately (`baseline create REPORT --force`) when the team
  has burned the baseline down; never regenerate silently in CI.

Limitation: identity includes normalized message text, so editing a flagged
line's message makes it `new` — the fail-safe direction (it blocks, then you
regenerate the baseline). Marking happens after cache load, so `--cache`
runs label states correctly and cached results are never polluted.

## Suppress specific findings (policy suppressions)

Baselines accept *everything* that existed at snapshot time. Suppressions
accept *named* findings with a reason and an expiry, in the policy file:

```yaml
suppressions:
  - tool: bandit
    rule: B101
    path: tests/            # exact file, or directory prefix (src/legacy covers src/legacy/a.py)
    reason: assertions in tests are intentional
    expires: "2027-01-01"   # optional ISO date
```

Semantics:

- A suppression matches when the tool matches and, when set, the rule
  matches exactly and the path matches exactly or by directory prefix.
  Tool-less or path-less entries are rejected at policy load (exit 2);
  paths must be repository-relative without `..`.
- Matching findings gain `suppressed: true`, stay in every report format
  (Markdown marks them, SARIF sets `properties.suppressed`, the HTML
  viewer badges them), and cannot block the severity gate. Scores and
  required gates are unchanged — same contract as baselines, and the two
  compose (a finding can be both baselined and suppressed).
- The report carries a `suppressions` block: applied/expired counts plus a
  per-entry record (`tool`, `rule`, `path`, `reason`, `expires`, `matches`,
  `expired`). Entries are bounded (200 per policy) and join the policy
  digest, so `compare` surfaces suppression changes as `rules_changed`.
- **Expiry is loud, not silent:** after `expires`, the entry stops applying
  (findings count at full severity again), the report limitation names it,
  and `codeproof next` adds a "Renew or remove expired suppression(s)"
  action. Marking happens after cache load, like baselines.
- `codeproof insights` may *draft* a suppression entry (YAML snippet) for
  findings with no mechanical fix — review scope and justification, then
  add it yourself. CodeProof never writes policy files.

Prefer fixes over suppressions: every suppression is accepted risk with a
name and a date on it. Review them in diffs like code.
