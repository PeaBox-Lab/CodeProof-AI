# Team workflows

These features make policies and reports easier to review and share without
adding a hosted service. Everything stays local and inspectable.

## Reviewable policy templates

```bash
codeproof templates --json               # list built-in templates
codeproof policy --template team         # print a commented template
codeproof policy --template team --output .codeproof.yml
codeproof policy --diff-template team    # review an existing policy
codeproof policy --diff-template team --json
```

Templates are `starter`, `team`, `release` and `security`. Each generated file
contains:

- the rationale for the checks and threshold;
- review prompts that a human should answer before adopting it;
- the full effective policy, so nothing is hidden in a preset.

`--diff-template` is a **semantic** comparison, not a line diff. It reports
lower thresholds, weaker severity gates, removed required gates, disabled
checks, changed weights and configuration, or extra checks. Each difference
includes an impact such as "weaker gate: severe findings may no longer block
policy". A deliberate difference is valid when reviewed; the tool makes it
visible instead of silently accepting it.

Templates are built from the same presets used by `codeproof scan --preset`,
so a template preview and a scan run agree. They never overwrite an existing
policy unless you explicitly write the output to `.codeproof.yml`.

## Checksum-verified policy packs

```bash
codeproof pack create . --output team.codeproof-pack.json --name team
codeproof pack verify team.codeproof-pack.json
codeproof scan . --pack team.codeproof-pack.json
```

A pack freezes an effective policy with provenance metadata and a SHA-256
checksum. `pack verify` detects changes after creation; `policy --pack` and
`scan --pack` reject policy-changing overrides so the verified policy is the
one that runs. The JSON is plain, bounded and schema-validated. See
[`policy-packs.md`](policy-packs.md) for the contract and its limits — a
checksum is **not a signature** or an identity guarantee.

## Monorepo evidence

```bash
codeproof projects . --json
codeproof aggregate . --project api
```

For repositories with several Python projects, a `.codeproof-workspace.yml`
records project paths, optional per-project policies and weights. Each project
is scanned independently; the aggregate report keeps every project's full
schema 1.1 evidence. The weighted score is a summary only — every project must
pass, so one failing package cannot be hidden by the others. See
[`monorepos.md`](monorepos.md).

## Portable evidence bundles

```bash
codeproof bundle create .codeproof/reports/codeproof-report.json \
  --output review.json --name release --artifact policy:.codeproof.yml
codeproof bundle verify review.json
```

A bundle is one bounded JSON file holding a saved report and any artifacts you
explicitly embed. SHA-256 checksums detect changes after creation; `bundle
verify` is local and read-only. A checksum is **not a signature**: anyone with
the file can edit it. See [`evidence-bundles.md`](evidence-bundles.md).

## Distributable static viewer

```bash
codeproof scan . --format html
codeproof export codeproof-report.json --format html --baseline old.json
```

The HTML report is a **single file** with inline CSS, inline JavaScript and an
embedded JSON payload. There are no external scripts, fonts, stylesheets, or
network calls, so it can be opened from disk, attached to a ticket, or archived.
It includes:

- the full report data under `<script type="application/json">`;
- a "Download JSON" action for the embedded report;
- an optional baseline comparison with new, resolved and moved findings;
- comparison notices when Python/platform conditions, rule digests or checker
  versions differ, so equal scores are not presented as equivalent runs;
- a "Copy comparison" action for a quick summary.

Tool output is escaped in both the rendered cards and the embedded payload, so
a hostile diagnostic cannot execute script or close the data element.

## CLI and CI equivalence checks

```bash
codeproof verify-viewer report.html --report report.json --baseline old.json
python scripts/check_viewer.py
```

`verify-viewer` compares the embedded report and baseline with the saved JSON
files, then recomputes the comparison using the same engine as `codeproof
compare`. It exits `0` when everything agrees, `1` on a mismatch and `2` on
invalid input. CI runs `scripts/check_viewer.py`, which also asserts that the
artifact has no external asset references and that tampering is detected. Both
checks include the `environment_changed`, `rules_changed` and
`tool_versions_changed` notices, so a viewer that hides changed execution
conditions is rejected.

This is an equivalence check for the *comparison payload*, not a claim that the
report proves correctness or that two runs are interchangeable. Pass or fail
still depends on the configured checks. Digests are integrity evidence only:
they are not signatures and do not prove who supplied a policy or rule file.

## Exit codes

The new inspection commands follow the existing contract: `0` success, `1`
comparison mismatch for `verify-viewer`, `2` invalid input or configuration.
Scan policy gates remain `0` policy passed, `1` policy failed, `2` invalid input.
