# CodeProof AI — codebase audit

Audit date: 2026-11-30. Scope: current `src/codeproof`, `tests`, `scripts`, `action.yml`, packaging, docs, and workspace assets. This is a product and engineering audit, not a formal security certification.

## What the product already does well

- One validated policy model (`config.Config`) feeds the CLI, workspace, and GitHub Action; partial YAML overlays safe defaults and rejects unknown/invalid keys.
- Adapter boundary (`adapters.run`) normalizes Ruff, mypy, pytest findings and contains tool launch/timeout errors; raw output is retained for evidence.
- Required-tool gates cannot be bypassed by disabling or omitting a check; unavailable optional tools are excluded and reported.
- Deterministic file traversal prunes environments and caches, skips symlinks, and deduplicates overlapping roots.
- Reports escape untrusted text, include SARIF locations safely, and the HTML report is self-contained with offline filters.
- Workspace history is durable in SQLite, bounded, and protected by loopback binding, token checks, Origin/Host validation, and restrictive CSP.
- 232 automated tests cover policy integrity, adapters, reports, CLI, history, HTTP behavior, schema contracts, bounded processes, caching, git-diff scoping, stable finding identity, templates, static viewer equivalence, catalog integrity, extension contracts, wheel packaging, checker-version fixtures, hostile input, SARIF schema validation and the candidate features added below.

## Findings and decisions

| Priority | Finding | Impact | Decision / status |
|---|---|---|---|
| P0 | Onboarding required knowing flags and YAML before seeing value | New users could not reach the core value proposition quickly | **Delivered:** `codeproof quickstart`, four named presets, `init --preset`, `scan --preset`, and quick-start commands in the GUI. |
| P0 | A tool could exit 0 while a high/critical finding still passed the policy | Severity was invisible to gates | **Delivered:** `severity_gate` policy field, severity ranking, `blocking_findings`, and report/HTML visibility. |
| P0 | Reports had no version migration path; consumers could break on new fields | Schema evolution risk | **Delivered:** schema 1.1, `migrate_report`, `report_from_json`, and migration/contract tests. |
| P0 | Tool severities used tool-specific labels; unknown values could bypass severity gates | Inconsistent gating across Bandit, Semgrep and advisories | **Delivered:** canonical `normalize_severity`, adapter normalization, safe downgrade of unknown labels to `warning`. |
| P1 | Legacy configs and shareable policy packs had no explicit export/migration path | Teams could not review or distribute policy changes | **Delivered:** `migrate_policy`, `codeproof policy --preset`, `codeproof policy --migrate --json`. |
| P1 | CI had no annotations or PR-friendly summary; SARIF needed a second scan | Reviewers had to leave the PR to understand failures | **Delivered:** `codeproof annotate` emits workflow annotations + job summary; `codeproof export` renders SARIF from a saved JSON report; Action wires both with opt-in SARIF upload. |
| P1 | Dependency auditing only read `requirements.txt` | Common Poetry/Pipenv/uv repos saw "unavailable" | **Delivered:** read-only support for `poetry.lock`, `Pipfile.lock`, and `uv.lock` by materializing pinned requirements under `.codeproof/audit/`; no environment fallback. |
| P1 | Saved reports could only be compared in the browser | CLI/CI users could not diff two runs without rerunning | **Delivered:** `codeproof compare` with score delta, new/resolved/moved findings from stable identity, config/source-revision warnings, JSON output, and a GUI panel using the same engine. |
| P1 | README led with implementation details rather than a 60-second path | Mass-audience adoption friction | **Delivered:** rewritten quickstart-first README and new `PRODUCT.md` defining usecase, audiences, and USP. |
| P2 | GUI hardcoded "8 integrated checks" while nine tools exist | Small but visible trust issue | **Delivered:** dynamic tool count, quick-start command cards, severity gate in policy facts. |
| P2 | No repository CI workflow | Regressions depended on local discipline | **Delivered:** `.github/workflows/ci.yml` matrix across Python 3.10–3.13 with Ruff, mypy, and pytest. |
| P2 | Subprocess output was buffered before truncation; nested child trees were not fully cancelled | Large repositories and timeouts could leak memory or orphan processes | **Delivered in v0.4.0:** fixed-size tail buffers, explicit truncation evidence, process-group/tree kill on timeout. Cancellation remains best-effort where the OS blocks the kill command. |
| P2 | Incremental caching and diff-scoped scans were absent | Repeated scans redo unchanged work; reviews lacked a changed-code view | **Delivered in v0.4–v0.5:** opt-in content-addressed cache plus local git-diff scoping of findings. Scoped views never alter the source score or policy gate, and findings without a file location are excluded. |
| P2 | Policies and HTML reports were hard to review or share offline | Teams could not see why a gate existed or trust an attached artifact | **Delivered in v0.6:** commented templates with rationale, semantic policy diffs with actionable impacts, a single-file viewer with embedded data, and CLI/CI equivalence plus tamper checks. |
| P2 | Workspace relied on mouse-first controls, English-only chrome and one dark-mode toggle | Keyboard, screen-reader, low-vision and non-English users faced avoidable friction | **Delivered in v0.7:** skip link, visible focus, labeled live regions, table captions, dialog focus return, `en`/`es`/`fr` catalog, browser-locale dates, high-contrast and reduced-motion support, with CI validation. |
| P2 | The adapter engine was hard-coded to one language and one process model | New checkers and languages required editing core files; worker behavior was not measured | **Delivered in v0.8:** explicit installed-adapter API, replaceable runner, opt-in plugin policy/CLI loading, bounded command adapter, two example adapters and published worker benchmarks (`docs/extensions.md`). |
| P2 | CI dependencies floated inside ranges, wheel contents were assumed, and hostile plugin/tool text could abort a scan | Upstream drift or malformed output could break every supported Python version | **Delivered in v0.9:** pinned direct toolchain, weekly compatibility canary, wheel asset/metadata smoke test, additive config/report contracts, checker-version fixtures and bounded adapter/plugin error evidence (`docs/compatibility.md`). |
| P2 | SARIF, Semgrep offline behavior, lockfile fixtures, annotation locations, scale limits and docs had gaps | Consumers could trust an unvalidated export, over-request network consent, emit stale annotation locations, or read stale claims | **Delivered in working tree (v1.14 candidate):** vendored SARIF 2.1.0 CI check with no runtime dependency; contained local Semgrep configs with accurate consent; lockfile/annotation regressions; deterministic cancellation contracts and an opt-in 5,000-file artifact; refreshed documentation. |
| P3 | Hosted team workflows are absent | Some teams want shared history and queues | **Deferred:** requires identity, isolated workers, quotas, residency, and security design before any hosted claim. |

## Architectural assessment

The current architecture is a good fit for the product: a small Python package with a single scan engine, thin adapters, a policy layer, report renderers, a standard-library HTTP workspace, and a composite Action. It is **scalable vertically and organizationally** (shared policy, repeatable reports, bounded concurrency) but not horizontally as a multi-tenant service. That boundary is intentional and documented.

Recommended scaling sequence:

1. Measure before optimizing: fixture-based p50/p95 timings, traced Python heap peaks, scripted adapter error rates, missing-tool decisions, and report sizes. **Done:** `scripts/benchmark.py`, `docs/performance.json` and `docs/performance.md`; process RSS and real checker failure rates remain out of scope.
2. Add bounded/streamed subprocess output and process-tree cancellation. **Done**; deterministic contract tests and an opt-in 5,000-file marker probe record the best-effort limit without claiming load testing.
3. Add a content-addressed cache keyed by source hash, policy, lockfiles, tool versions, and Python version. **Done.**
4. Add changed-file/diff-scoped scans and baseline policies only after findings identity is stable. **Done in v0.5:** stable identity, changed-line scoping, grouped comparison and history export.
5. Consider a hosted service only after the security and operating model is designed. **Deferred.**

## Verification

- `ruff check src tests scripts examples` — clean.
- `mypy src/codeproof` — clean.
- `pytest -q` — 237 passed.
- `python scripts/benchmark.py --runs 5 --output docs/performance.json` — additive timings, traced heap peaks, scripted adapter/missing-tool decisions and report sizes recorded offline.
- `python scripts/check_sarif.py` — emitted SARIF validates against the vendored 2.1.0 schema offline.
- `python scripts/check_viewer.py` — self-contained viewer, embedded comparison and tamper rejection verified.
- `python scripts/check_i18n.py` — catalog parity, UI key coverage and a11y hooks verified.
- `python scripts/check_a11y.py` — static WCAG 2.2 AA source audit reports no findings.
- `python scripts/check_packaging.py` — wheel assets (including the SARIF schema), version metadata and CLI entry point verified.
- Serve smoke — workspace assets (`/`, `/app.js`, `/app.css`) and `/api/changes`, `/api/compare`, `/api/i18n` returned 200 locally; CI checks also cover `scripts/` and `examples/`.

## Engineering limits

- Process cancellation is best-effort and restricted by OS policy; a process that deliberately changes group/session or blocks `taskkill`/`killpg` can escape. The deterministic tests check which kill path is selected, and `docs/performance-scale.json` records observed parent/grandchild markers for three runs only.
- Changed-line scoping uses textual git hunks, not semantic analysis. Renames and generated files are not tracked automatically; include relevant files in `source_paths` and use `--whole-files` when line numbers are unreliable.
- Finding identity is a normalized fingerprint, not a semantic guarantee. Edited messages and duplicate findings can affect grouping; full JSON evidence remains the source of truth.
- History exports read the local SQLite database with bounded retention; they are not an immutable or shared audit trail.
- The static viewer embeds the full report, so large runs produce larger HTML files. It is a portable view, not a secure envelope: anyone with the file can read and edit the embedded data. `verify-viewer` detects mismatches against the saved JSON, not malicious rewrites of both files.
- The v0.7 accessibility work targets WCAG 2.2 AA patterns in core flows (labels, focus, live regions, captions, contrast, reduced motion) and is checked by automated tests. It is not a formal conformance audit or a substitute for manual screen-reader testing. Translations cover UI chrome; tool names, diagnostics and report evidence stay verbatim to preserve meaning.
- Plugins are installed package code. CodeProof resolves only explicitly named entry points, but an installed adapter has the privileges of the scan process. The contract cannot guarantee plugin correctness, safety, or determinism; `cacheable` is an opt-in promise by the author. Worker speedups from `scripts/benchmark_workers.py` measure simulated I/O only and are not guarantees for real checkers.
- `requirements/ci.txt` pins direct dependencies, not the complete transitive graph; pip resolves markers per Python version. Compatibility fixtures cover pinned versions and common output shapes, not every historical checker release. A broken adapter is contained as `error` evidence, but a malicious plugin still runs with scan-process privileges.

## Addendum — 2026-12-12 audit & v1.16 build slice

Scope: full re-audit of `src/codeproof`, `tests`, `scripts`, workflows, packaging and docs, followed by fixes and the first daily-driver features. Headline: engineering quality remains high; the gaps were **release mechanics** and **adoption mechanics**, not engine quality.

| Priority | Finding | Status |
|---|---|---|
| P0 | Version drift: v1.7–v1.15 candidates shipped under `1.6.0`; no v1.x tags; README Action pin `@v1.6.0` dangling; no publish workflow | **Fixed in tree:** version consolidated at `1.16.0`, README pin updated, `release.yml` (trusted publishing) added. Tag + one-time pypi.org trusted-publisher setup remain maintainer steps. |
| P0 | `quickstart` scanned with the preset even when `.codeproof.yml` existed (message claimed otherwise) | **Fixed:** existing policy wins over `--preset`; `--force` regenerates. |
| P0 | Action + Dockerfile installed only `[checkers]`; pip-audit (`[audit]`) silently unavailable in the security preset | **Fixed:** both install `[checkers,audit]`; Dockerfile also gained `.dockerignore`, non-root user. |
| P1 | `_TailBuffer.feed` discarded oversized chunks whole, potentially emptying small-limit buffers (version/git/clone output) | **Fixed + regression test:** chunks keep their tail. |
| P1 | No adoption ratchet for legacy repos (fix-everything or disable checks wholesale) | **Delivered:** finding baselines (`baseline create/verify/inspect`, `scan --baseline`, policy `baseline:`) — existing findings visible but severity-gate-neutral; new findings block. |
| P1 | No formatter check, watch mode, or pre-commit integration despite "pre-commit" preset marketing | **Delivered:** opt-in `format` built-in (check→`ruff` executable mapping), `codeproof watch`, `codeproof hook install/status/uninstall` (refuses unmanaged hooks), `.pre-commit-hooks.yaml`. |
| P2 | No way to filter a saved report or see score trend without the GUI | **Delivered:** `codeproof findings` (tool/severity/rule/path/message filters, JSON) and `codeproof trend` (history sparkline/delta). |
| P2 | `checks.<tool>.config` silently ignored for ruff/mypy/pytest/bandit | **Fixed in v1.17.0:** honored via contained local files for ruff/format/mypy/pytest/bandit; invalid values are `unavailable` with a reason; pip-audit config explicitly rejected; configs join digests + cache fingerprint. Consent flags unified on the registry; workspace profiles derived from presets. |
| P2 | Doctor had a dead-code tautology (`path = None if extra is not None else None`) | **Fixed** while adding the executable mapping. |
| P3 | Workspace scan repo-switch race (policy loaded before lock; root read at thread time) | **Fixed in v2.2:** `start()` atomically snapshots root+db under lock, loads policy from the snapshot, and `_execute` scans/stores against the snapshot (regression-tested with a switch landing during policy load). |
| P3 | `serve --host 0.0.0.0` exposes the token-bearing workspace remotely with no warning | **Fixed in v2.2:** both `serve` and `desktop` print an explicit warning for non-loopback binds (token is not authentication; prefer a trusted authenticated proxy). |

New limits introduced honestly: `watch` polling is mtime-based (same-second same-size edits can be missed on coarse filesystems; the debounce window absorbs bursts); the `format` parser accepts both ruff output shapes but findings are per-file (no line-level diff in findings — the diff lives in bounded `raw_output`); baseline identity inherits compare's message-sensitive heuristic, so rewording a flagged line makes it `new` (fail-safe direction).

Verification for this slice: `pytest -q` — **265 passed**; `ruff check` and `ruff format --check` clean (including under the CI-pinned ruff 0.17.4); `mypy src/codeproof` clean (26 files, with types-PyYAML installed); `check_sarif.py`, `check_viewer.py`, `check_i18n.py`, `check_a11y.py`, `check_packaging.py` all pass. A watch-loop test initially depended on filesystem timestamp resolution and could spin under a fake clock; it now uses size-differing writes plus a fail-fast guard.

Follow-ups delivered after this addendum: v1.17 config wiring + scriptable scans + `--changed` (318 tests), v1.18 coverage generation/secrets/SBOM, v1.19 workspace revamp + facade splits (reporting/workspace-server/core-provenance, each behavior-identical), v1.20 suppressions, and v2.0 reviewed fixes. The v2.0 `fix` apply path initially corrupted CRLF files via Windows text-mode newline translation; application now writes bytes exactly and preserves per-line endings (regression-tested).
