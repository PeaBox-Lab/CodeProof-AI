# CodeProof AI — product definition

## One-line description

CodeProof AI turns real output from Python quality tools into a clear, shareable verification report — from your terminal, a local browser workspace, or CI — without sending your code to a service.

## Who it is for

| Audience | Problem today | CodeProof workflow |
|---|---|---|
| Individual Python developers | "Did my change break lint, types, imports, or tests?" | `codeproof quickstart` once, then `codeproof scan --preset fast` before commit. |
| Reviewers and maintainers | "What evidence supports this PR?" | Run the balanced/strict preset, attach HTML/JSON/SARIF, and compare saved reports. |
| Security champions | "Are there known vulnerabilities or risky patterns?" | Security preset with Bandit, Semgrep, and lockfile auditing; opt in to network checks. |
| Release engineers | "Is this release ready by our policy?" | Strict preset, required gates, severity gate, provenance, and CI annotations. |
| New contributors | "What does this project expect?" | Open `codeproof serve`, see tool readiness, policy, presets, and guided workflows. |
| Teams with many repositories | "How do we make verification consistent?" | Reviewable `.codeproof.yml` policy shared across CLI, GUI, and GitHub Action. |

## The USP

**Evidence over claims.** Most quality badges summarize a number. CodeProof shows:

- which checks actually ran, which were unavailable, and which were required;
- normalized findings with file, line, rule, and raw tool output;
- a weighted score that is explicitly not a correctness proof;
- provenance: source revision, tool versions, effective policy, and schema version;
- a deterministic **What to do next** plan that prioritizes the evidence without executing code or inventing fixes;
- opt-in **fix guidance** that cites check output and previews only narrow, mechanical drafts for human review;
- checksum-verified **policy packs** that make an effective policy shareable and reviewable without claiming a signature;
- aggregated **monorepo evidence** where each project keeps its own policy and a weak project cannot be averaged away;
- **portable evidence bundles** with checksum integrity for sharing a report and its artifacts without claiming a signature;
- the same policy enforced in the CLI, the browser workspace, and CI;
- a **baseline ratchet** for legacy repositories: existing findings stay visible but only new ones block the severity gate;
- a **daily-driver loop**: `codeproof watch` while editing, a managed `codeproof hook install` pre-commit block (or the pre-commit framework entry), and `format`/`findings`/`trend` for the in-between moments.

This makes the score auditable, arguable, and useful in review — not just decorative.

## Product principles

1. **Local-first and predictable.** No account, no hosted queue, no mandatory network. Execution and network access are explicit opt-ins in the GUI, and documented in the CLI.
2. **Composable.** One engine (`core.scan`) and one policy model feed CLI, workspace, action, and report exports.
3. **Safe by default.** Syntax checks do not execute code. Tests/imports do, and the UI requires consent. Dependency auditing reads repository lockfiles, never the ambient environment.
4. **Transparent scoring.** Missing required tools fail the gate; optional unavailable tools are excluded and named. Severity gates cannot be averaged away.
5. **Portable evidence.** JSON, Markdown, self-contained HTML, SARIF, schema migration, and CLI comparison of saved reports.

## What it is not

- Not a proof of correctness or a certification.
- Not a coverage tool; it can *ingest* `coverage.xml` but does not measure coverage itself.
- Not an AI chat or autonomous code fixer. Insights are deterministic, evidence-cited guidance with review-only drafts; a model-backed assistant is not claimed.
- Not a hosted multi-tenant service. That would require identity, isolated workers, queues, quotas, data residency, and a separate security review.
- Not a replacement for behavioral tests, code review, or threat modeling.

## Mass-audience ease of use

The product is designed around three entry points:

1. **One command:** `codeproof quickstart` creates a sensible policy, checks tooling, runs a scan, writes reports, and shows the first things to fix.
2. **One browser:** `codeproof serve` opens a guided workspace with next actions, opt-in fix guidance, presets, findings search, history, comparison, exports, and policy inspection.
3. **One CI block:** the composite GitHub Action runs the same policy, emits annotations, writes a job summary, uploads artifacts, and can upload SARIF.

Users can start with a preset and never hand-edit YAML. When they are ready, the effective policy is visible, downloadable, and versionable.

## Roadmap shape

See `ROADMAP.md` for delivery history and the post-1.16 roadmap. v1.16 consolidates CI adoption, stronger evidence, saved-report comparison, deterministic next actions, opt-in fix guidance, verifiable policy packs, focused monorepo scale, portable evidence bundles, the finding-baseline ratchet, and the watch/hook/format daily loop; model-backed assistance would need an explicit consent, citation and privacy design before it is claimed.
