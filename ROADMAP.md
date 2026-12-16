# CodeProof-AI — 10-Release Roadmap

Current release: **2.8.2 - line-ending-preserving fix drafts** (see v2.8.2 entry below; tag/release pending). Previous: 2.8.1 coverage.xml hardening, 2.8.0 second safe-fix wave.

## Guiding principles

- **Evidence over claims**: reports show what ran, what passed/failed, and what was excluded.
- **Local-first & transparent**: predictable execution, explicit limitations, user-controlled network use.
- **Composable**: CLI, GUI, and CI share one core engine and policy.
- **Safe by default**: clear warnings when scanning executes untrusted code.
- **Easy before powerful**: presets and one-command onboarding; full YAML control when needed.

## Releases

### v0.2.0 — Revamp & adoption foundation — **delivered**
- `codeproof quickstart`, four presets, `init --preset`, `scan --preset`.
- Severity-aware policy with `severity_gate` and blocking findings.
- Report schema 1.1 with migration and validation helpers.
- `codeproof annotate` for GitHub annotations + job summary; `codeproof export` for SARIF from saved JSON.
- Lockfile auditing for `poetry.lock`, `Pipfile.lock`, and `uv.lock`.
- `codeproof compare` for two saved reports; GUI quick-start cards and severity display.
- `PRODUCT.md`, `docs/audit.md`, CI matrix, 45 passing tests.

### v0.3.0 — Stronger evidence — **delivered**
- Canonical severity vocabulary (`normalize_severity`) used by every adapter and the policy gate.
- Bandit/Semgrep/pip-audit severities normalized; unknown labels downgrade safely to `warning`.
- Consumer contract tests for schema 1.1 migration, unsupported versions and hostile report text.
- Shareable policy packs via `codeproof policy --preset`; explicit 1.0 → current migration via `--migrate`.
- 49 passing tests.

### v0.4.0 — Faster large repositories — **delivered**
- Reproducible offline harness (`scripts/benchmark.py`) with p50/p95 for 10/200/1000-file fixtures; raw data in `docs/performance.json`, interpretation in `docs/performance.md`.
- Bounded tail buffers for stdout/stderr (`process.py`); truncation is recorded in evidence and summaries.
- Process-tree cancellation on timeout: process groups on POSIX, `taskkill /T /F` on Windows, direct-child fallback.
- Opt-in content-addressed cache keyed on source/test content, policy, lockfiles, tool version, Python version and CodeProof version; network-backed checks excluded; 200-entry cap.
- `codeproof scan --cache/--no-cache` and `codeproof cache` / `codeproof cache --clear`; cache status in the workspace metadata.
- 56 passing tests.

### v0.5.0 — Changed-code baselines — **delivered**
- `codeproof changed` scopes saved findings to changed lines from a local `git diff`; `--base`, `--staged`, `--whole-files`, `--json` and `--output` are supported. Untracked and deleted files count as fully changed.
- Stable finding identity (tool + rule + path + normalized message, with an occurrence suffix for duplicates) groups moved and reclassified findings instead of reporting them as new plus resolved.
- `codeproof compare` now reports new, resolved and moved/reclassified findings, configuration changes and source-revision changes.
- `codeproof history` exports local runs as table, JSON, JSONL, CSV or Markdown; `--full` embeds saved reports.
- GUI history offers grouped comparison, changed-code scoping and history export through read-only local API endpoints.
- 62 passing tests.

### v0.6.0 — Team workflows (part 1) — **delivered**
- Four reviewable templates (`starter`, `team`, `release`, `security`) via `codeproof templates` and `codeproof policy --template`; generated YAML carries rationale and review prompts.
- `codeproof policy --diff-template NAME` produces a semantic diff with actionable impacts for thresholds, gates, required tools, checks, weights and config.
- Static HTML viewer embeds the full report and an optional baseline comparison; no external scripts, styles, fonts or network calls.
- `codeproof export --baseline OLD.json` and `codeproof verify-viewer` check embedded data against saved reports and the CLI comparison engine.
- CI runs `scripts/check_viewer.py`, including an external-asset scan and a tamper-rejection check.
- 67 passing tests.

### v0.7.0 — Accessibility & localization — **delivered**
- Keyboard audit: skip link, visible focus, `N`/`/`/`?`/`Esc` shortcuts, a shortcut dialog instead of an alert, and focus returned to the opener when dialogs close.
- Screen-reader fixes: `aria-current`, labeled live regions, table captions, busy state during refresh, explicit control labels, and a keyboard-reachable policy YAML region.
- Validated `en`/`es`/`fr` catalog served at `/api/i18n`; browser locale is detected, overridable and persisted; dates use `Intl.DateTimeFormat`. Tool output and report evidence remain verbatim.
- High-contrast toggle honoring `prefers-contrast`, plus global reduced-motion handling honoring `prefers-reduced-motion`.
- `scripts/check_i18n.py` in CI plus `tests/test_i18n.py` validate catalog parity, static key references and accessibility hooks.
- 71 passing tests.

### v0.8.0 — Extensibility & multi-language groundwork — **delivered**
- Published adapter contract v1: `AdapterContext`, `Adapter`, `CommandAdapter`, `PythonAdapter` and an explicit entry-point registry (`codeproof.adapters`). Repository code is never auto-loaded; policy `plugins:` or `--plugin` opts in.
- Built-in checks now run through the same adapter boundary. `Runner` plus `ThreadPoolRunner`/`SerialRunner` schedule checks without changing `CheckResult`, scoring, gates or report schema.
- Third-party-style examples for vulture (command adapter) and license checks (pure-Python adapter), with documented entry-point packaging and safety expectations (`docs/extensions.md`).
- `jobs` stays 1–8 with a safe serial default; `scripts/benchmark_workers.py` records measured scheduling speedups and limits (`docs/performance.md`).
- `codeproof plugins` lists installed adapters; GUI tool metadata and execution/network consent now include plugin capabilities.
- 80 passing tests.

### v0.9.0 — Stability & compatibility — **delivered**
- Python 3.10–3.13 is maintained in push/PR CI and in a weekly compatibility workflow; direct dependencies are pinned in `requirements/ci.txt` for CI and the Action.
- Dependabot updates pins weekly (Actions monthly); `docs/compatibility.md` documents the supported versions, additive migrations, exit codes and update cadence.
- `scripts/check_packaging.py` builds a wheel and verifies the viewer template, web assets, extension API, version metadata and CLI entry point in CI and pytest.
- Legacy policies load without silent gate changes; `migrate_policy` and schema 1.1 migration are additive and covered by consumer tests.
- Fixed-output fixtures cover supported Ruff, mypy, pytest, Bandit, Semgrep and pip-audit versions; real executable integration tests run when tools are installed. Hostile JSON/text and plugin failures become bounded evidence instead of crashes.
- 128 passing tests.

### v1.0.0 — Actionable evidence & GA readiness — **delivered**
- Deterministic action-plan schema 1.0 derived only from saved evidence: severity gates, required gates, score impact, setup gaps and human review.
- `codeproof next REPORT.json` plus a short `scan`/`quickstart` summary (`--no-next` opt-out); the same plan appears in the GUI, Markdown, self-contained HTML, job summary and `/api/advice`.
- Suggested commands sanitize tool-provided paths; no check is run, no file is changed, and no finding is invented.
- Documented stability contract (`docs/compatibility.md`), action-plan contract (`docs/next-actions.md`), wheel packaging check for the new module, and version 1.0.0.
- Policy-pack provenance and monorepo aggregation were recorded here as planned and later delivered in v1.2 and v1.3; pack provenance is checksum-only, not a signature or identity claim.
- 134 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.1.0 — Guided insights & review-only drafts — **delivered**
- `codeproof insights REPORT.json --root .` explains findings with suggested steps and at least one citation to saved check output; no model, network call or code execution is used.
- A narrow allowlist produces unified diff drafts for single-line unused imports. Drafts are previewed in the CLI and GUI, never applied, and reject paths outside the repository, symlinks, oversized files and unexpected lines.
- The browser workspace reveals fix guidance only after an explicit **Show fix guidance** click; the JSON contract, note and limitations make the deterministic nature explicit.
- Documented in `docs/insights.md`; packaged module and localized UI keys are covered by existing smoke checks. Model-backed assistance is deliberately **not** claimed.
- Exit criteria met: every insight cites evidence; the feature is opt-in and can be ignored entirely; local-first behavior and evidence-over-claims are preserved.
- 139 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.2.0 — Trustable policy packs — **delivered**
- `codeproof pack create/inspect/verify` stores an effective policy with schema 1.0 provenance metadata and a deterministic SHA-256 checksum.
- `codeproof policy --pack` and `codeproof scan --pack` use only verified packs and reject policy-changing overrides so provenance cannot be silently invalidated.
- Reports made with a pack gain an additive `policy_pack` field; limitations state that a checksum is not a signature. The GitHub Action gains an optional mutually exclusive `policy-pack` input.
- Pack input is bounded, schema-validated, JSON-only and verified with constant-time checksum comparison. Model-backed identity or signing is deliberately **not** claimed (`docs/policy-packs.md`).
- 142 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.3.0 — Focused monorepo evidence — **delivered**
- `codeproof projects` discovers Python project markers without executing code; `.codeproof-workspace.yml` provides reviewable names, paths, optional per-project policies and weights.
- `codeproof aggregate` runs the normal per-project engine, writes JSON/Markdown/self-contained HTML workspace reports, and supports targeted `--project` runs.
- Aggregate score is weighted, but every selected project must pass; the highest project threshold applies unless the manifest sets an aggregate gate. Findings are not deduplicated across projects.
- Project paths are bounded to 50 entries, must stay inside the repository and cannot be symlinks. Manifest and aggregate contracts are documented in `docs/monorepos.md`.
- 146 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.4.0 — Portable evidence bundles — **delivered**
- `codeproof bundle create/inspect/verify` packages a saved schema 1.1 report with optional embedded artifacts into one bounded JSON file with SHA-256 checksums.
- Artifacts are explicitly opted in, relative to the repository, bounded (20 files, 1 MB each, 5 MB total), and verified with constant-time comparisons, canonical base64 and strict schema validation.
- Bundle metadata states that checksum integrity is **not a signature**; verification is local, read-only and never runs checks or extracts files (`docs/evidence-bundles.md`).
- 149 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.5.0 — Runnable local workspace — **delivered**
- The sidebar is a bounded, independently scrolling region; right-side results use readable typography, wrapping tables and consistent light/dark/high-contrast tokens without losing a11y hooks.
- Suggested commands display in full with a repository-root `cd`; Copy works on the full line in the workspace and guide panels.
- **Try here** opens a consent dialog and runs one recomputed, allowlisted command in an in-app terminal (60-second timeout, 20 KB output, process-tree cancellation). No arbitrary shell string is accepted and no fix is applied.
- Web or Desktop launch asks at startup via the launchers; `codeproof desktop .` runs the same loopback server and UI in a native window (optional `.[desktop]` extra). Desktop **Open terminal** displays the command in a new window for review.
- Localized en/es/fr keys, updated launcher/docs and packaging coverage for `desktop.py`; the CLI/GitHub Action/exit-code contracts are unchanged.
- 157 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.6.0 — Switchable local workspace — **delivered**
- The sidebar repository control opens a localized dialog for a validated local folder or a public HTTPS GitHub repository/branch URL. Desktop mode also offers a native folder picker.
- Local paths are strictly resolved and constrained to the startup folder, user home or repeatable `--repo-root` values; `--clones-dir` moves GitHub clones. Each root has its own policy and history.
- GitHub cloning uses a parsed argv (no shell), explicit network consent, no credential prompt, a 180-second timeout and 8 KB output cap. After cloning, the scan dialog opens for the new repository.
- Both new endpoints require the workspace token and matching Origin; repository changes are serialized against scans and local commands. Web and desktop expose identical controls and features.
- **Browse** now works in both modes through a bounded, token-protected folder listing confined to allowed roots; Desktop also offers the native system picker. A live metadata panel reads git branch/commit, policy facts and bounded file counts from a local candidate before switching, while GitHub links get a parse-only preview before any network use. Unclear clone failures now name "not found or private" instead of surfacing raw git text.
- Updated en/es/fr catalogs, accessibility hooks, launcher/CLI docs, compatibility contract and tests; CLI/GitHub Action/exit-code contracts are unchanged.
- 180 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass.

### v1.7.0 candidate — Execution-condition provenance — **delivered in working tree**
- Reports add a bounded `execution_context`: Python version, platform and short SHA-256 digests of the effective policy and, when configured, the Semgrep rule source. Local rule files are hashed only inside the scanned root; remote or invalid configs produce a config-string digest. Raw rules, absolute paths and secrets are not stored.
- `compare` adds `environment_changed`, `rules_changed` and `tool_versions_changed` notices. Timestamp-only differences do not trigger them, and scores, gates and exit codes are unchanged. Schema 1.0/1.1 migration stays additive.
- Notices are surfaced in CLI text and `--json`, the workspace `/api/compare` payload, the Web/Desktop comparison panel with en/es/fr catalogs, Markdown/HTML exports and `verify-viewer`/CI viewer checks.
- 185 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.8 candidate — Configurable history retention — **delivered in working tree**
- `serve` and `desktop` accept `--retention N` (1–500, default 50); both modes share the same setting and prune older runs immediately when it is lowered.
- The workspace metadata exposes the active limit and maximum; a token/Origin-gated `POST /api/retention` accepts a strict bounded integer and reports how many runs were removed. Browser report caching follows the active limit.
- The Quality policy panel offers a labeled number input with a localized hint and polite status in en/es/fr; invalid values are rejected without changing history. Scores, gates, exit codes and the 50-run default are unchanged.
- 188 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.9 candidate — Richer tool evidence & Apache-2.0 — **delivered in working tree**
- pytest runs with `--tb=line`; findings keep the same fields while additive JSON evidence records bounded failed-test node identity, resolved line and reason. ERROR lines are recorded in evidence without changing finding counts or gates.
- mypy diagnostics add bounded column, rule code and raw severity to JSON evidence. All new text and list sizes are capped; `Finding` fields, scores, gates and exit codes remain unchanged.
- The license is now Apache-2.0 with the canonical `LICENSE`, a `NOTICE` file and a packaging check for SPDX metadata; the plugin license example still recognizes other licenses in scanned repositories.
- 191 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.10 candidate — Evidence bundles in the workspace — **delivered in working tree**
- The Scan history page in Web and Desktop creates, lists, inspects, verifies and downloads evidence bundles from completed runs through the same engine as `codeproof bundle`; bundle files stay in `.codeproof/bundles/`.
- Bundle reads are read-only; create and verify require the workspace token, permitted Host and matching Origin. Names, descriptions, artifact specs, list length, bundle size and artifact paths are bounded; changed bundles are listed as unverified rather than crashing the UI.
- Web/Desktop share one API and one en/es/fr catalog; checksum integrity remains explicitly "not a signature" and process exit codes, scores, gates and report schema are unchanged.
- 193 passing tests; Ruff, mypy, `node --check`, viewer/i18n/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.11 candidate — Monorepo projects in the workspace — **delivered in working tree**
- The Web/Desktop **Projects** page exposes read-only `GET /api/projects` discovery with each project's policy source, weight and execution/network consent flags; discovery reads marker files only.
- `POST /api/aggregate` runs the same `codeproof aggregate` engine for a bounded selection (50 projects, 1–8 workers), rejecting unknown/duplicate names and requiring explicit consent derived from effective policies. It is token, Host and Origin gated and serialized against scans, repository changes and local commands.
- Results are bounded and escaped, announced through polite live regions, and downloadable as JSON, Markdown or HTML attachments; the last completed aggregate is restored after restart. Web and Desktop share one page and one API, with en/es/fr catalogs.
- 203 passing tests; Ruff, mypy, `node --check`, viewer/i18n/accessibility/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.12 candidate — Formal static accessibility audit — **delivered in working tree**
- `scripts/check_a11y.py` is a CI-enforced audit of the shipped HTML/CSS/JS: dialog names and close buttons, control labels, one `h1` without skipped levels, live regions, skip link and `<main>` focus target, focus return, shortcut pauses in form fields, focus-visible/contrast/reduced-motion/scroll hooks and escaped dynamic metadata.
- It computes WCAG contrast ratios for 12 foreground/background token pairs across five palettes and reports no findings in this tree. New monorepo status/result regions, consent labels and aggregate metadata hooks are included.
- Documentation states the audit's scope honestly: it is a formal automated source audit, not WCAG certification or manual assistive-technology testing. `tests/test_a11y.py` and the localization hook checks cover the contract.
- 203 passing tests; Ruff, mypy, `node --check`, viewer/i18n/accessibility/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.13 candidate — Machine-readable doctor — **delivered in working tree**
- `codeproof doctor --json` now writes raw JSON to stdout instead of passing JSON through Rich. Long executable paths stay on one line, bracketed install extras are no longer stripped as markup, and the output parses with a standard JSON reader.
- The stable array contract is documented in `README.md` and `docs/compatibility.md`: each row has `tool`, `purpose`, `available`, `path` and `install`. Built-in checks report `path: null`; missing optional tools keep the exact `pip install 'codeproof-ai[checkers]'` or `[audit]` hint.
- A CLI regression test covers a 200+ character path, both install extras and built-in tool rows. Plain `doctor`, scores, gates, exit codes, report schema and version are unchanged.
- 204 passing tests; Ruff, mypy, `node --check`, viewer/i18n/accessibility/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.14 candidate — Hardening and documentation freshness — **delivered in working tree**
- SARIF exports are validated in CI against an offline, vendored SARIF 2.1.0 schema. `jsonschema` is check-only from the optional `checkers`/`dev` extras, not a core runtime dependency; the schema is wheel-verified, and GitHub Action consumers need no new core runtime dependency.
- Semgrep configs are classified before execution: contained relative local files/directories run with normalized POSIX argv and no network consent; `auto`, registry, URL and multi-config values require network consent; absolute, traversal, symlink, missing or malformed local paths become `unavailable` without launching the tool. Advice and monorepo/workspace consent use the same classification.
- Lockfile coverage adds `uv.lock`, direct `requirements.txt`, precedence/fallback, command/evidence and hostile/malformed input regressions without changing auditor results. `annotate` verifies containment and existing lines, rejects absolute/traversal/symlink paths, and still escapes bounded annotations.
- Deterministic cancellation-contract tests cover Windows `taskkill /T /F`, POSIX process-group kill and direct-child fallback. An opt-in 5,000-file probe records observed discovery/fingerprint/scan timings and parent→grandchild markers in `docs/performance-scale.json`; it is not a load test and does not claim escape-proof nested cancellation.
- Stale audit, performance, workspace, extension, compatibility, README and roadmap claims are corrected. 232 passing tests; Ruff, mypy, `node --check`, SARIF/viewer/i18n/accessibility/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.15 candidate — Measurement completeness — **delivered in working tree**
- `scripts/benchmark.py` preserves all timing keys and adds traced Python heap peaks per fixture, UTF-8 report sizes from the existing JSON/Markdown/HTML/SARIF renderers, a forced adapter-error rate, and a missing optional/required-tool decision matrix. `tracemalloc` is named honestly as Python heap, not process RSS.
- `docs/performance.json` and `docs/performance.md` are regenerated and document the measurements, synthetic scope and honest limits; `docs/audit.md` and `docs/roadmap.md` no longer overclaim what was measured.
- Stale GA, extension, workspace and SARIF dependency wording is corrected without changing policy-pack, plugin, normalization or `jsonschema` contracts. A CLI compare regression now covers `rules_changed` in both text and JSON, closing the uncovered execution-condition notice claim.
- 237 passing tests; Ruff, mypy, `node --check`, SARIF/viewer/i18n/accessibility/packaging checks and YAML parsing pass. The package version remains 1.6.0; no release, tag or commit was created for this candidate.

### v1.16.0 — Consolidation & daily-driver workflows — **delivered in working tree**

Full codebase audit (2026-12-12, `docs/audit.md` addendum) followed by the first build slice: make CodeProof part of the loop developers already run — edit → check → commit → ratchet.

- **Version consolidation:** `__init__.py` + `pyproject.toml` bumped 1.6.0 → 1.16.0 so the v1.7–v1.15 candidates carry one honest version; README Action example now points at `@v1.16.0`; `.github/workflows/release.yml` added (tag-triggered wheel/sdist build, packaging smoke, PyPI trusted publishing — one-time trusted-publisher setup on pypi.org, no stored token). Tagging/pushing the release is a maintainer step.
- **Audit bug fixes:** `quickstart` no longer silently scans with a preset when `.codeproof.yml` exists — the checked-in policy wins and the message says so (`--force` regenerates); the GitHub Action and Dockerfile now install `[checkers,audit]` so the security preset's pip-audit evidence is no longer silently unavailable; `_TailBuffer.feed` keeps the tail of a single oversized chunk instead of discarding it whole (regression-tested); Dockerfile hygiene (`.dockerignore`, non-root user, `--no-cache-dir`).
- **New built-in `format` check** (`ruff format --check`, read-only): registered via `TOOL_INFO` like `coverage`/`pip-audit` (opt-in, presets/defaults unchanged), with a check→executable mapping (`format` → `ruff`) shared by doctor, version probes and availability; both old (`Would reformat:`) and new (`unformatted:` + location) ruff output shapes parse into bounded findings; cacheable; advice suggests `ruff format --check` only (never a rewriting command).
- **`codeproof watch`** — debounced polling re-scans on source/test changes (stdlib only, bounded snapshot via the shared traversal exclusions); immediate first scan, `--preset`/`--checks`/`--format`, `--max-runs` for scripts; exits 0 on Ctrl+C/max-runs (feedback loop, not a gate — documented).
- **`codeproof hook install/status/uninstall`** — managed pre-commit block (`--preset fast` default) that refuses to overwrite an unmanaged hook and prints a paste-in snippet instead; reinstall updates only the block; uninstall removes only the block. Plus `.pre-commit-hooks.yaml` for the pre-commit framework.
- **`codeproof baseline create/inspect/verify` + `scan --baseline` / policy `baseline:`** — the adoption ratchet: baselined findings (stable compare identity) stay visible but cannot block the severity gate; only `new` findings block. Checksum-verified (not a signature), bounded (20k entries/4 MB), fail-fast exit 2 before scanning, SARIF `baselineState`, execution-context digest so `compare` notices baseline changes. See `docs/baselines.md`.
- **`codeproof findings`** (filter a saved report by tool/severity/rule/path/message, text or `--json` without rerunning) and **`codeproof trend`** (workspace-history score sparkline + delta, text or `--json`) — both read-only inspection commands.
- New tests: `tests/test_daily_workflow.py`, `tests/test_baseline_gate.py`, tail-buffer regression in `tests/test_performance.py`; packaging asset list extended (`baseline.py`, `hooks.py`, `watch.py`). Verified in working tree: 265 passed, Ruff check/format clean (also under the CI-pinned ruff 0.17.4), mypy clean, SARIF/viewer/i18n/a11y/packaging scripts pass.

### v1.17.0 — Config wiring & scriptable scans — **delivered in working tree**

- **`checks.<tool>.config` is honored** for ruff/format (`--config`), mypy (`--config-file`), pytest/bandit (`-c`): values must be contained local files inside the repository (shared `_contained_path` validation with Semgrep; absolute/traversal/symlink/oversized values make the check `unavailable` with a named reason — never launched, never silently ignored). `pip-audit` config is an explicit `unavailable` (the tool has no config-file option). Resolved configs are recorded in check evidence, digested into `execution_context.rule_digests`, and folded into the cache fingerprint together with conventional root tool configs (`pyproject.toml`, `ruff.toml`, `mypy.ini`, `pytest.ini`, …) so edits invalidate cached results.
- **`scan --quiet`** (report paths only) for hooks/scripts — the managed pre-commit block and `.pre-commit-hooks.yaml` now use it — and **`scan --json-summary`** (exactly one JSON object on stdout; notes move to stderr; mutually exclusive with `--quiet`).
- **`scan --changed [--changed-base REV] [--changed-staged]`** execution scoping: static checks run on changed `.py` files only, pytest/imports excluded and dropped from required gates for that run, scoped policy recorded in the report. Clean tree exits 0 with a "nothing to scan" note; outside a git repo exits 2; incompatible with `--pack`.
- **Consent & vocabulary unification:** advice/monorepo consent flags now derive from the adapter registry (single source of truth; Semgrep's config-dependent network classification retained). This also corrects `coverage` being flagged as code-executing (it only parses XML). Workspace `PROFILES` tool lists are derived from the CLI `PRESETS` (profile keys/labels unchanged for API compatibility).
- Tests in `tests/test_v117_workflows.py`. Verified: 289 passed (1 skipped: Windows symlink creation), ruff check/format clean, mypy clean, CI script gates pass, `--changed` dogfooded on this repository. Version bumped to 1.17.0 (README Action pin updated); tag/release remain maintainer steps.

### v1.18.0 — Coverage generation, secrets & SBOM — **delivered in working tree**

- **Coverage generation mode:** `checks.coverage.config: "run[:threshold]"` executes `coverage run -m pytest` followed by `coverage xml` (bounded, repo coverage config governs measurement), then the existing Cobertura ingestion. A non-zero generation exit fails the check even when partial XML was produced; invalid config values are `unavailable` instead of silently defaulting. The check is now classified code-executing for workspace consent and removed from the result cache (ingest is cheap; generation must run fresh). `coverage.py` joined the `[checkers]` extra.
- **`secrets` built-in check** (detect-secrets, new `[secrets]` extra): whole-tree scan from the repo root, findings at `high` severity carrying detector type/location only — never secret values. detect-secrets exits 0 even with findings, so findings fail the check. Not cacheable (whole-tree file set). Included in the `security` preset; `checks.secrets.config` is an explicit `unavailable` until detect-secrets baselines are supported.
- **`codeproof sbom`** — CycloneDX JSON generated by pip-audit from the same lockfiles as the dependency audit, written to `.codeproof/reports/codeproof-sbom.cyclonedx.json` (or `--output`). Generation never gates on vulnerabilities and never falls back to the ambient environment.
- Tests in `tests/test_v118_workflows.py`, including real `coverage run` and real `detect-secrets` runs. Verified: 307 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass. Version bumped to 1.18.0; tag/release remain maintainer steps.

### v1.19.0 — Clean workspace revamp — **delivered in working tree**

Full UX + structure audit (`docs/ui-redesign.md`), then an additive redesign of the web/desktop workspace with every feature, route, hook and localization retained:

- **Verdict-first overview:** score/policy leads, hero demotes to a compact first-run call-to-action once a report exists; one primary button system (`ds-btn`) for "New scan" everywhere with a visible `N` hint and explained disabled state.
- **History tabs** (Runs · Changed code · Compare · Evidence bundles) replacing the four-panel stack; bundles list before a collapsed creation disclosure; compare direction swap.
- **Design system:** 4pt spacing/type/radius tokens appended to the existing palettes (contrast pairs unchanged by construction), unified cards/pills (colored priority/severity), one empty-state pattern with first-scan CTA, distinct error/warning alerts, profile tool chips in the scan dialog, consent preserved across profile switches.
- **Mobile:** repository switcher always visible (compact sidebar strip), responsive table cards, bottom-sheet dialogs, ≥44px touch targets in toolbars.
- **Structure (behind facades, behaviour-identical):** `reporting.py` split per format with re-export facade; `make_server` extracted to `workspace_server.py` with `workspace.make_server` wrapper (patch targets preserved); `core.py` execution-context helpers extracted with re-exports.
- Screenshot QA committed under `docs/ui-revamp-screenshots/` (13 captures: first-run/results/dialog/history-tabs/projects/tools/policy/guides/dark/mobile, driven through a real UI scan). Independent QA review verified 0 ids/keys/wiring removed and caught+fixed a hidden bundle-status live region and a borderline info-badge contrast (now gated as a 13th pair). Also fixed a latent `cfg` ReferenceError in `renderTools` (threshold/jobs seeding + `updateScope` were unreachable). Version bumped to 1.19.0; tag/release remain maintainer steps.

### v1.20.0 — Suppressions with reasons & expiry — **delivered in working tree**

- **Policy `suppressions:`** — per-finding acceptances `{tool, rule?, path?, reason?, expires?}` (bounded, validated at policy load): matching findings are marked `suppressed`, remain fully visible (Markdown marker, SARIF `properties.suppressed`, HTML badge), and cannot block the severity gate; scores/required gates unchanged, composing with baselines. Report gains a `suppressions` metadata block (applied/expired counts + per-entry matches).
- **Expiry is loud:** expired entries stop applying, appear in limitations and metadata, and `codeproof next` adds a "Renew or remove expired suppression(s)" action. Entries join the policy digest (`rules_changed` in compare) and `policy --diff-template` reports suppression-count changes.
- **Advice consistency fix:** `_severity_entries` now mirrors the engine gate (skips baselined-existing and suppressed), so `next` no longer reports gate-neutral findings as blockers.
- **`insights` drafts:** findings without a mechanical fix gain a review-only `suppression_policy` YAML draft (never written to disk); already-suppressed findings get none.
- Tests in `tests/test_v120_suppressions.py`. Verified: 318 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass. Version bumped to 1.20.0; tag/release remain maintainer steps.

### v2.0.0 — Reviewed fixes — **delivered in working tree**

- **Draft allowlist expanded** (insights): aliased imports and single-line multi-name from-imports (parenthesized or not), with the Ruff-reported symbol verified against the bound name before any draft is produced. Drafts carry `updated_line`/`bound_name`/`detail` so application is exact.
- **`codeproof fix`** — preview by default (writes nothing); `--apply` requires a clean git tree (`--allow-dirty` recorded in the receipt), drift-checks every target line against the preview, writes byte-exact (CRLF regression-tested), applies same-file drafts in descending line order with same-line recomputation, then re-runs Ruff: drafted findings must be gone and no new undefined-name errors may appear, else exit 1.
- **Fix receipt** (`.codeproof/fix-receipt.json`, schema 1.0): applied diffs, before/after SHA-256, per-file failures, verification outcome, `allow_dirty` flag. Undo is `git checkout` (clean-tree precondition) or the receipt diffs.
- Tests in `tests/test_v200_fix.py` including the CRLF corruption regression. Verified: 328 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass. Version bumped to 2.0.0; tag/release remain maintainer steps.

### v2.1.0 — Scale: parallel aggregate & aggregate SARIF — **delivered in working tree**

- **Parallel monorepo aggregate:** `--jobs N` is now a total concurrency budget (projects in parallel, checks serial within a project when parallel, order preserved, first error in project order propagates). Measured with the new `scripts/benchmark_aggregate.py` harness before shipping: 6×40 fixture 142.5s → 63.8s at jobs=4 (**2.23×**), 8×60: 204.8s → 75.5s (**2.71×**), recorded in `docs/performance-aggregate.json`. Cache temp files are now process/thread-unique so concurrent saves cannot collide.
- **Aggregate SARIF:** multi-run SARIF 2.1.0 (one run per project with `properties.project/path`), explicit `--format sarif` on CLI + workspace download (+ UI link), validated against the vendored schema. Not part of `--format all`, mirroring single-project SARIF.
- **Benchmark-gated deferrals (documented, not silently dropped):** per-file cache granularity would require restructuring syntax/imports adapters into per-file sub-results with a new cache schema — the measured project-parallelism addresses the common monorepo-repeat-scan pain first; revisit with profile data from real large repos. Streaming HTML is deferred because report inputs are already policy-bounded (raw-output tails and findings caps bound peak memory independent of report size).
- Tests in `tests/test_v210_scale.py` (serial/parallel equivalence, error-order determinism, concurrent-cache integrity, SARIF schema validation). Verified: 335 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass. Version bumped to 2.1.0; tag/release remain maintainer steps.

### v2.2.0 — Hardening, secrets baselines & suppressions visibility — **delivered in working tree**

- **Workspace scan race fixed:** `Workspace.start` atomically snapshots root + history DB under lock and loads policy from the snapshot; the scan thread scans/stores against the snapshot, so a repository switch during policy load can no longer pair one repo's policy with another's root or history (regression test switches roots mid-load).
- **Non-loopback bind warning:** `serve` and `desktop` print an explicit warning beyond loopback (session token is not authentication).
- **detect-secrets baselines:** `checks.secrets.config` names a contained baseline file; CodeProof scans plainly and subtracts `(path, hashed_secret)` entries itself — never using upstream `--baseline`, which rewrites the file and absorbs new secrets (verified empirically). The baseline file is excluded from scanning; hashes never reach reports; malformed/outside baselines are `unavailable`.
- **Policy page suppressions visibility:** configured entries with reasons/expiry (expired badged from policy dates or latest-report metadata) plus applied/expired summary from the selected report — read-only, mirroring the CLI/policy-first model.
- Tests in `tests/test_v220_hardening.py`. Verified: 342 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass, policy-suppressions screenshot captured. Version bumped to 2.2.0; tag/release remain maintainer steps.

### v2.3.0 — Workspace fix-apply — **delivered in working tree**

- **Insights apply affordance:** mechanical unused-import drafts in the workspace gain an "Apply this fix" zone behind an explicit consent checkbox; the button is disabled until consent, and applies **only the clicked draft** (path/line/bound-name selector), never the whole report.
- **`POST /api/fix`** runs the identical engine as `codeproof fix --apply` — clean-tree precondition (the API never passes `--allow-dirty`), per-file drift checks, receipt, Ruff verification — under the repository-change lock (serialized against scans, aggregates, switches and local commands), token/Origin-gated like every other mutation. Response is bounded (100 applied/failure entries).
- **Absolute-path draft fix:** Ruff JSON carries absolute filenames; `_source_file` previously rejected all absolutes, silently disabling fix drafts for real Ruff reports. Absolutes resolving inside the root are now accepted (containment preserved, regression-tested).
- Draft collection capped at 500 per invocation (`drafts_truncated` surfaced). Screenshot: `15-fix-insights-apply.png`. Verified: 347 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass. Version bumped to 2.3.0; tag/release remain maintainer steps.

### v2.4.0 — Scoped cache fingerprints & live scan progress — **delivered in working tree**

- **Scoped cache keys:** source-only checks (syntax, imports, ruff, format, mypy, bandit) key on a sources+tool-configs fingerprint instead of the whole workspace, so test-only edits (the common inner-loop case) keep those results cached while pytest still invalidates correctly. Full per-file result caching remains deferred by design: imports/mypy/pytest results depend on cross-file semantics (transitive imports, whole-program types, fixtures), and syntax compiles in-process where caching buys nothing — scoped fingerprints capture the sound part of the win. Cache temp files were already made process/thread-unique in v2.1.
- **Live scan progress:** `core.scan(progress=...)` reports each completed check (callback failures can never break a scan); the workspace records progress per run in memory and exposes it on running `/api/runs` summaries, and the activity banner lists completed checks while a scan runs. No schema change.
- Tests in `tests/test_v240_scale.py` (scope invalidation matrix, test-only-edit cache behavior, progress callback isolation, live workspace progress). Verified: 352 passed (1 skipped: Windows symlink), ruff/mypy clean, CI script gates pass. Version bumped to 2.4.0; tag/release remain maintainer steps.

### v2.5.0 — Changed-only workspace scans — **delivered in working tree**

- **Scan dialog parity with CLI `--changed`:** "Changed files only" (with optional Staged) in the scan dialog; `POST /api/scan` accepts `changed_only`/`changed_base`/`changed_staged` with bounded revision validation (option-injection shapes rejected server-side).
- **Scoping before consent:** `_apply_changed_scope` mirrors the CLI exactly (changed `.py` files only, pytest/imports disabled and dropped from required gates, scoped policy recorded in the report), and capabilities are computed after scoping — a scoped run that no longer executes code no longer demands execution consent. Outside a git repo / invalid revision / no changed files fails submission with a named message instead of starting a doomed run.
- Screenshot `16-scan-changed-only.png`. Tests in `tests/test_v250_changed_workspace.py`. Verified: 358 passed (1 skipped: Windows symlink), ruff/mypy/node/a11y/i18n clean, CI script gates pass. Version bumped to 2.5.0; tag/release remain maintainer steps.

### v2.6.0 — Sort-imports fix drafts — **delivered in working tree**

- **I001 drafts via Ruff itself:** generation copies the file to a temp tree (root Ruff config mirrored), runs `ruff check --select I001 --fix` there, and drafts the resulting whole-file diff with an `expected_sha256` drift guard. The repository is untouched during generation; nested per-directory configs are a documented non-mirrored limitation.
- **Apply/verify generalization:** sort drafts apply as whole-file replacements (CRLF preserved, byte-exact); verification now tracks per-draft rule codes (I001 must be gone, F401 stays bound-name-specific, new F821 still fails). One sort draft per file supersedes that file's unused-import drafts in the same run — re-run `fix` for removals afterwards.
- **Absolute-path findings now draft correctly** for both kinds (Ruff JSON filenames; containment still enforced).
- Tests in `tests/test_v260_sort_fix.py`. Verified: 365 passed (1 skipped: Windows symlink), ruff/mypy/node clean, CI script gates pass. Version bumped to 2.6.0; tag/release remain maintainer steps.

### v2.7.0 — Ruff safe-fix drafts — **delivered in working tree**

- **Allowlist generalized to Ruff-classified safe fixes:** F541 (f-string without placeholders), W605 (invalid escape sequence), E713/E714 (`not in`/`is not` tests) now draft through the same temp-copy mechanism as I001 — `ruff check --select <rule> --fix` on a copy, whole-file SHA-256 drift guard, repo untouched during generation. We never pass `--unsafe-fixes`: RET504/SIM105 were probed and excluded because their fixes are unsafe-only, as is any rule without a safe Ruff fix.
- **Application generalized:** whole-file kinds (`sort_imports`, `ruff_safe_fix`) supersede every other same-file draft (one per file per run); receipts carry per-draft `rule_codes` from the draft's `rule`, and verification requires the drafted rule gone (plus the existing bound-name F401/F821 guard). Drafts now carry an explicit `rule` field (F401 drafts included).
- **Workspace parity:** the insights apply affordance accepts `ruff_safe_fix` drafts alongside the existing kinds, through the same single-draft, consent-gated `POST /api/fix` path.
- Tests in `tests/test_v270_safe_fixes.py` (all four rules generate/apply/verify, unsafe-only exclusion, stale-content no-draft, drift, CRLF, supersession, CLI preview/apply, insights exposure). Version bumped to 2.7.0; tag/release remain maintainer steps.

### v2.8.0 - second wave of Ruff safe-fix drafts - **delivered in working tree**

- **Allowlist extended after probing:** RET505/RET506 (needless else after return/raise), UP032 (`.format()` to f-string), UP034 (extraneous parentheses), UP039 (needless class parentheses), PIE790 (needless pass), F632 (`is` with literal), UP008 (super with args) are Ruff-classified safe and self-contained under a narrow `--select`, so they join the temp-copy mechanism. Unsafe-only candidates (SIM201/SIM202/C408/C419/E711/E712/B006) stayed out.
- **RUF100 probed and excluded with evidence:** under `--select RUF100` alone Ruff removes a needed `# noqa: F401` (the suppressed rule is not enabled in that run); a full-context run keeps it. Documented in the allowlist comment and both docs.
- Tests in `tests/test_v280_safe_fixes.py` (each rule generates without touching the repo, applies byte-exact and verifies; RUF100 gets no draft). Version bumped to 2.8.0; tag/release remain maintainer steps.

### v2.8.1 - coverage.xml hardening - **delivered in working tree**

- **Untrusted XML treated as untrusted:** coverage.xml may be committed by third parties, so ingestion now reads it with a 64 MB bound and refuses DTD/entity declarations before parsing. ElementTree expands internal entities, so a crafted file could exhaust memory ("billion laughs"); coverage.py never writes these. The check is encoding-aware: only UTF-8 is accepted and NUL bytes are rejected, because Expat auto-detects UTF-16/32/EBCDIC and a plain byte search for the DTD marker would be bypassable. Malformed XML stays a contained error, and the two reviewed Bandit XML findings (B405 import, B314 parse) carry justified `nosec` annotations instead of silent suppression.
- Tests in `tests/test_v118_workflows.py` (entity-bearing XML refused, UTF-16 with and without BOM refused, UTF-8 BOM accepted, oversized file refused, malformed XML contained). Version bumped to 2.8.1; tag/release remain maintainer steps.

### v2.8.2 - line-ending-preserving fix drafts - **delivered in working tree**

- **Mixed-ending files no longer rewritten wholesale:** Ruff normalizes endings on the temp copy, and application used to convert the entire replacement to CRLF whenever the original contained any CRLF. The draft now re-attaches the original ending per line (`_preserve_line_endings`): equal lines keep their bytes, changed lines reuse the ending of the line they replace, inserted lines use the dominant ending. Uniform-ending files take a linear path; mixed-ending alignment runs only below a line-count guard and falls back to linear content matching above it (683 KB mixed benchmark: ~0.06s; adversarial 100k-line case bounded). `replacement_crlf` stays honored for reports saved by older versions but new drafts carry the exact text.
- Tests in `tests/test_v282_line_endings.py` (mixed CRLF/LF replacement and deletion, pure LF, pure CRLF, no-final-newline helper cases, guarded fallback, preview cap and truncation marker). Diff generation is exact below a line-count guard and a bounded, explicitly truncated positional preview above it (100k-line whole-file change: 39.8s → 0.02s). Fallback content matching uses an index cursor (duplicate-heavy 500 KB file: 23.9s → 0.3s). Version bumped to 2.8.2; tag/release remain maintainer steps.

## Future roadmap (post-2.8)

Direction from the 2026-12-12 audit: **stop adding surfaces; deepen the daily loop.**
The engine and evidence model are mature; adoption mechanics were the gap.

### v1.17 candidate — Config wiring & scriptable scans — **delivered as v1.17.0 above**

Delivered: `checks.<tool>.config` wiring with containment validation, `scan --quiet`/`--json-summary`, `scan --changed` execution scoping, registry-derived consent flags, and presets-derived workspace profiles. Remaining follow-ups in this theme: per-path/per-rule policy excludes (see v1.19 suppressions), and surfacing the two noted workspace hardening items (scan repo-switch race capture, non-loopback bind warning).

### v1.18 candidate — Coverage generation, SBOM, secrets — **delivered as v1.18.0 above**

Delivered: coverage generation (`run:` config), `codeproof sbom` (argued as its own command rather than an `export` format, since an honest SBOM needs the lockfile, not report findings), and the detect-secrets built-in in the security preset. detect-secrets baselines (`checks.secrets.config`) remain a follow-up.

### v1.20 candidate — Suppressions with reasons — **delivered as v1.20.0 above**

Delivered: policy suppressions applied post-cache (findings never deleted), expiry surfaced in report metadata/limitations and `next`, insights suppression drafts that never write policy. Follow-ups since delivered: detect-secrets baseline config and read-only suppressions visibility on the workspace Policy page (v2.2.0); editing stays in the policy file by design.

### v2.0 candidate — Reviewed fixes — **delivered as v2.0.0 above**

Delivered: `codeproof fix` (never during scan) with clean-tree precondition, expanded single-line F401 allowlist, receipt with diffs/hashes, Ruff re-verification, fail-closed drift handling. Follow-up delivered in v2.3.0: workspace apply affordance behind the same consent machinery, single-draft targeted. Broader allowlist only with the same evidence bar.

### v2.1 candidate — Scale — **delivered as v2.1.0 above (parallel aggregate + aggregate SARIF)**

Per-file cache granularity partially delivered in v2.4.0 as scoped fingerprints (the sound subset); full per-file result caching and streaming HTML remain gated on measured need from real large repositories, not synthetic fixtures. A 2026-12-16 profile of this repository (31 modules, 51s cold scan) showed the dominant cost was the imports check spawning one interpreter per module (27s): batching imports in one interpreter, with every failure re-verified alone in a pristine interpreter, cut that check to 1.8s (15×) with identical results. The profile is why per-file result caching stays deferred: repeated dependency imports, not per-file rechecking, were the cost.

### Explicitly not on the roadmap

Hosted multi-tenant service (needs identity/queue/residency design + proven demand), model-backed chat/fixes (needs provider/consent/citation/cost design), and auto-applying fixes during scan (violates the evidence ethos). Release mechanics for all of the above: tag `v<version>` → `release.yml` trusted publishing (one-time pypi.org setup), then update the README Action pin.

## Status notes

- "Delivered" items are present in the current tree. Remaining items are planned, not promised dates.
- Model-backed assistance is not claimed in v1.1; it would need an explicit provider, consent, citation policy and cost/privacy review before entering the roadmap.
- Hosted team edition (auth, queues, multi-tenant storage) needs separate product demand and a security design; it is not scheduled.
- See `docs/audit.md` for engineering limits and the recommended scaling sequence.
