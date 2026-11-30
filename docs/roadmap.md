<!-- coderabbit-ai-generated:v1 -->

# CodeProof AI — repository audit and delivery roadmap

## Product direction

CodeProof is a local Python CLI and reusable GitHub Action. Its strongest use cases are developer preflight checks, CI policy gates, and portable evidence for code review. Keep the local CLI as the execution engine and make its reports useful to maintainers before introducing a hosted product. A score summarizes configured checks; it cannot establish correctness or replace behavioral tests.

## Current release (v1.6.0, delivered)

The v0.2 revamp added one-command onboarding (`codeproof quickstart`), four presets, severity-aware policy gates, report schema 1.1 with migration, annotations/job summaries, `codeproof export`/`compare`, lockfile auditing, a CI matrix, and `PRODUCT.md`. v0.3 added canonical severity and schema contracts; v0.4 bounded subprocess capture, cancellation, caching and benchmarks; v0.5 added git-diff scoping, stable finding identity and history export. v0.6 adds reviewable policy templates with semantic diffs, a self-contained HTML viewer with embedded data, and CLI/CI comparison equivalence checks (`docs/team-workflows.md`). v0.7 adds keyboard and screen-reader fixes, a validated en/es/fr catalog with browser-locale dates, and high-contrast/reduced-motion support (`docs/accessibility.md`). v0.8 adds an explicit installed-adapter API, a replaceable runner, worker benchmarks and third-party-style examples (`docs/extensions.md`). v0.9 pins the CI/Action toolchain with a weekly compatibility canary, verifies packaged wheel assets, preserves legacy config/report contracts, and contains hostile checker/plugin output (`docs/compatibility.md`). v1.0 adds a deterministic, evidence-backed action plan to the CLI, browser workspace and every report export, with a documented contract and safe suggested commands (`docs/next-actions.md`). v1.1 adds opt-in, evidence-cited fix guidance and review-only diff drafts for a small allowlist of mechanical patterns; no model, network service or automatic edit is involved (`docs/insights.md`). v1.2 adds checksum-verified policy packs for sharing an effective policy with provenance, usable from the CLI and GitHub Action without claiming a signature or identity guarantee (`docs/policy-packs.md`). v1.3 adds project discovery, per-project policies, targeted scans and aggregate workspace evidence without weakening the rule that every project policy must pass (`docs/monorepos.md`). v1.4 adds self-contained evidence bundles that carry a saved report plus optional artifacts with SHA-256 integrity checks, explicitly not signatures (`docs/evidence-bundles.md`). v1.5 makes the local workspace easier to launch and use: a scrolling sidebar and clearer light/dark/high-contrast result typography, full repository-root commands with a consent-gated in-app terminal, and a native desktop launch that runs the same loopback app with the same features (`docs/next-actions.md`, `docs/accessibility.md`, `docs/developer-workspace.md`). v1.6 adds a switchable local workspace: validated local folders, public HTTPS GitHub cloning with explicit consent and bounded git execution, separate history per root, and the same controls in web and desktop modes (`docs/developer-workspace.md`, `docs/compatibility.md`). See `docs/audit.md` for the full audit and decisions. The priorities below remain the forward-looking plan; delivered items are marked in `ROADMAP.md`.

Audit baseline: `7043a711daefaed5a2f973d51ec856a5ef00d703`. The initial package had six adapters, a weighted score, an AST symbol inventory, exposure-test generation, three report formats, and two tests. There was no application server, database, hosted account system, or test-coverage analysis. The inventory should not be described as identifying untested behavior.

## Audit findings and delivered repairs

| Priority | Finding and evidence | Delivered improvement |
|---|---|---|
| P0 | `core.py` checked required gates only for executed results; disabling or omitting one bypassed its gate | Emit required skipped results and fail policy; no weighted evidence cannot pass, including at threshold zero |
| P0 | `config.py` accepted invalid weights/timeouts and replaced all default checks when a partial file existed | Validate policy ranges, unknown settings/tools and version; merge partial overrides with defaults |
| P0 | `action.yml` interpolated inputs directly into shell scripts | Pass inputs through quoted environment variables; upload report artifacts including the hidden report directory |
| P0 | Semgrep ran without `--error`, permitting successful exit despite findings | Findings now produce a failed check; this may lower previously misleading scores |
| P1 | Documented positional CLI paths were interpreted as options | Support documented positional paths and retain the existing `--path` option for compatibility |
| P1 | `adapters.py` returned almost exclusively raw output and import timeouts escaped the adapter | Normalize Ruff/Bandit/Semgrep/pip-audit findings; retain raw diagnostics; contain launch and timeout errors; enforce total import time budget |
| P1 | All adapters ran serially | Configurable worker pool (1–8), stable result order; serial remains default |
| P1 | HTML had only an unstyled summary table | Offline responsive report, policy explanation, search, status filters, expandable findings and raw evidence; keyboard focus styles and live count |
| P1 | No dependency vulnerability or execution-free syntax tools | Opt-in `pip-audit` for root requirements.txt; built-in `syntax` without execution or bytecode writes; discoverable tools and install guidance |
| P1 | Test generation wrote only the first symbol per module without force, duplicated on force, and mishandled package imports | Group symbols by module, replace once on force, preserve existing files, handle package exports and avoid module filename collisions |
| P1 | File discovery descended into environments and caches | Shared deterministic traversal prunes common generated trees, skips symlinks and deduplicates overlapping roots |
| P1 | Only grade and total weights had tests | Regression coverage for policy gates, config, parallel execution, adapter errors, structured evidence, generation, escaping and CLI workflows |

## Compatibility and intentional changes

- Existing six default checks and their weights (100 total) remain. Both new tools are opt-in; all report filenames and JSON schema 1.0 fields remain. Existing `--path` callers remain supported.
- A partial YAML policy now overlays defaults. Previously, specifying only `fail_under` could run no checks. To run a smaller set, disable the other checks explicitly or use `--checks`; remove a tool from `required_tools` only when that policy change is intended.
- Disabled or absent required checks fail policy, matching the README's required-tool guarantee. Empty evidence fails even if the threshold is zero. Invalid or misspelled policies now fail with CLI exit code 2.
- Semgrep findings now fail the check. Optional unavailable checks remain excluded from the score; required unavailable checks block policy.
- Generated filenames now use length-prefixed module components to avoid collisions. Existing generated files are preserved; review and remove obsolete files before regenerating into the same directory.
- Concurrent execution is opt-in because tests and imports execute repository code and may share resources. Each tool has a time budget; concurrency is not a sandbox or a process/memory quota.

## Prioritized roadmap

| Phase | Work | Exit criteria | Effort |
|---|---|---|---|
| 1 — Delivered | Policy integrity, actionable reports, opt-in tools, bounded workers, generation repairs and regression tests | Local CLI and Action retain compatibility; policy bypass regressions pass; report controls work on desktop and mobile | This change |
| 2 — CI adoption | SARIF export and GitHub annotations; machine-readable doctor; configurable local Semgrep rules; lockfile support for pip-audit; supported Python-version matrix | SARIF validates against its schema; annotations point to source lines; offline configuration completes without rule downloads; locked dependency fixtures yield stable findings | M |
| 3 — Faster large repositories | Benchmarked discovery, streamed/limited subprocess output, process-tree cancellation, bounded findings, incremental cache | Representative small/medium/large fixtures publish timings; no orphan processes after timeout; cache keys include source, config, dependency locks, tool/Python versions; changed inputs invalidate results | L |
| 4 — Stronger evidence | Real pytest counts and coverage ingestion; mypy normalization; severity-aware policy; changed-code baselines; versioned report schema | Inventory remains distinct from coverage; original evidence retained; high-severity gates cannot be offset by unrelated passes; schema migration and consumer contract tests pass | L |
| 5 — Team workflows | Report history and comparison; reviewable policy templates; distributable static viewer; accessible navigation/contrast audit | Compare two saved reports without rerunning code; policy changes show a clear diff; keyboard and screen-reader checks pass; report artifacts require no external assets | M |

M and L are relative planning estimates, not delivery dates. Phase 2 should precede persistent history or a hosted service. Hosted authentication, queues, object storage and multi-tenant execution need separate product demand and a security design; this repository does not currently contain those facilities.

## Engineering tools and delivery discipline

- Use Ruff format/lint, mypy with PyYAML stubs, pytest regression tests, and Bandit for changes to process execution and reporting. Keep dependency auditing as an explicit extra rather than a mandatory network dependency for every local scan.
- Packaging smoke tests verify the HTML template, web assets and entry point inside built wheels (`scripts/check_packaging.py`). Direct CI/Action dependencies are pinned in `requirements/ci.txt`; Dependabot and the weekly compatibility workflow define the update cadence (`docs/compatibility.md`). Transitive dependencies are still resolved by pip.
- Measure p50/p95 scan time, peak memory, adapter error rates, policy pass rates with missing tools, and report size on synthetic fixtures before implementing caching or claiming speedups. Worker parallelism is delivered; no benchmarked speedup is claimed.
- Preserve the schema and exit-code contract (0 pass, 1 policy fail, 2 usage/config error). Integration coverage for pinned checker versions and hostile JSON/text/plugin fixtures is in `tests/test_compatibility.py`.

## Remaining limits

Dependency auditing supports requirements.txt, poetry.lock, Pipfile.lock and uv.lock, and requires the optional pip-audit executable plus network access. Resolution can invoke package build tooling; use isolated runners for untrusted manifests. Semgrep auto may retrieve rules. Tool processes still capture output in memory before retaining the final 50 KB; nested child processes are not comprehensively cancelled. Reports now use schema 1.1 with an in-memory migration for 1.0 consumers. The import adapter skips standalone package `__init__.py` files, as before. Syntax checks do not establish runtime importability, and generated tests only check symbol exposure. Reports are snapshots; filters never alter the policy score. Live GitHub Action execution requires pushing and running the workflow. The Python 3.10–3.13 matrix is maintained in v0.9; broader manual accessibility testing remains roadmap work.
