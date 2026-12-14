# Changelog

All notable changes to CodeProof AI are documented here. Versions follow
the delivery history in [ROADMAP.md](ROADMAP.md); the authoritative
stability contract is [docs/compatibility.md](docs/compatibility.md).

## 2.4.0

- Scoped cache fingerprints: source-only checks (syntax, imports, ruff,
  format, mypy, bandit) survive test-only edits; live per-check scan
  progress in the workspace activity banner.

## 2.3.0

- Workspace fix-apply: consent-gated `POST /api/fix` applying a single
  allowlisted draft through the same engine as `codeproof fix --apply`.

## 2.2.0

- Workspace scan race fixed (root/history snapshot at start); non-loopback
  bind warnings; detect-secrets baseline support via parser subtraction;
  suppressions visibility on the Policy page.

## 2.1.0

- Parallel monorepo aggregate (`--jobs` concurrency budget, measured
  2.2–2.7× on synthetic fixtures) and multi-run aggregate SARIF.

## 2.0.0

- Reviewed fixes: `codeproof fix` preview/apply with clean-tree
  precondition, drift checks, fix receipts, and Ruff re-verification;
  draft allowlist expanded to aliased/multi-name imports.

## 1.20.0

- Policy suppressions with reasons and expiry: gate-neutral by design,
  findings remain visible, expiry is surfaced in reports and `next`.

## 1.19.0

- Clean workspace revamp: verdict-first overview, History tabs, design
  tokens/components, mobile fixes — every feature, route and hook retained.
- Behavior-identical structure splits behind facades (reporting,
  workspace server, core provenance).

## 1.18.0

- Coverage generation mode (`run[:threshold]`), built-in `secrets` scan,
  and `codeproof sbom` CycloneDX export.

## 1.17.0

- Per-check `config` wiring with contained-file validation; `scan
  --quiet` / `--json-summary`; `scan --changed` execution scoping;
  registry-unified consent flags.

## 1.16.0

- Consolidation of the v1.7–v1.15 candidates under one version; audit bug
  fixes (quickstart preset override, `[checkers,audit]` installs,
  tail-buffer chunk loss); `format` check, `watch`, pre-commit hooks,
  finding baselines, `findings`/`trend` commands; PyPI trusted-publishing
  release workflow.

## 1.6.0 and earlier

See [ROADMAP.md](ROADMAP.md) for the v0.2–v1.6 delivery history (quickstart
presets, severity gates, schema 1.1, caching, changed-code scoping, static
viewer, accessibility/localization, extension API, deterministic next
actions and insights, policy packs, monorepo aggregation, evidence
bundles, runnable/switchable local workspace).
