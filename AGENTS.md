# AGENTS.md — operating rules for AI agents in this repository

Adapted from the owner's multi-agent SDLC guidelines for CodeProof AI.
This file is the in-repo contract; user instructions in the current
session take precedence where they conflict.

## 1. Scope & initialization

- Workspace root is this repository (`CodeProof-AI/`). Do not read or
  modify files outside it unless the user explicitly instructs it
  (e.g. the guidelines source file itself).
- On entry, inspect existing code, tests, and docs before planning.
  Stack: Python ≥3.10 package (`src/codeproof`), Typer CLI, stdlib HTTP
  workspace, vanilla HTML/CSS/JS frontend (no build step), SQLite history.
- SDLC handoff artifacts live in `.sdlc/` and are **gitignored** (local
  agent tracking only). Final user-facing docs live in `docs/` and
  `README.md`. Files: `task-board.md`, `01-concept-and-architecture.md`,
  `02-requirements-and-stories.md`, `03-implementation-notes.md`,
  `04-qa-code-review.md`, `05-test-report.md`, `06-validation-report.md`,
  `07-roadmap-and-final-status.md`.

## 2. Agent roles (8)

Orchestrator (owns `.sdlc/task-board.md`: TODO / IN_PROGRESS / BLOCKED /
IN_REVIEW / DONE, dependency-aware dispatch, file-ownership boundaries,
rework loops) plus: Concept Architect, Requirements & Documentation
Specialist, Software Designer & Developer, QA & Code Reviewer,
Test Execution Engineer, Requirements & Product Validator, Roadmap &
Final Status Reviewer. Outputs and the Phase 1–7 flow (discovery →
requirements → parallel build/docs → parallel QA+test → rework →
product validation → final docs/roadmap) follow the owner's guidelines;
stop and escalate after **3 failed fix cycles** on one blocker, and pause
for the user on ambiguous core behavior, missing credentials/APIs, or
destructive/breaking changes.

In this harness the roles map to the primary agent plus `explore`/
`general` subagents: parallel subagents are read-only by default;
implementation stays sequential in the primary agent unless file
ownership is provably disjoint.

## 3. Local rules

- **Parallel safety:** parallel agents never write the same file; only one
  agent installs packages or binds a server port at a time.
- **Destructive gate:** explicit user approval before `rm -rf`-equivalents,
  `git reset --hard`, force-push, dropping databases, or global package
  changes. Temp-dir cleanup of agent-created scratch is fine; deleting
  user or tracked content is not.
- **Secrets:** never hardcode or print credentials; never commit `.env`.
  This app needs **no environment variables** (see `.env.example`).
- **Clean processes:** kill every dev/QA server started during testing.
- **Git:** never auto-commit or push unless the user explicitly asks
  (this project's history is one commit per approved slice).

## 4. Coding standards (repo-specific)

- Read before writing; minimal, focused diffs; no unrelated reformatting.
- Decoupled layers already established — respect them:
  `models`/`config` (policy) → `adapters`/`extensions` (checks) →
  `core` (engine) → `reporting*` (renderers) → `cli`/`workspace` (glue).
  Facade re-exports (`reporting.py`, `core.py` provenance names,
  `workspace.make_server`) are deliberate compatibility shims — do not
  "clean up" without updating every import/patch target.
- **Lazy imports that break cycles must stay lazy:** `config.load →
  registry.load_named`, `advice._tool_flags → registry`,
  `extensions.register_builtins → adapters/cache`, `core → baseline/cache`,
  `workspace.make_server → workspace_server`.
- Validate all external inputs (CLI args via Typer/Pydantic, HTTP bodies
  via `extra="forbid"` models, file paths via containment checks).
  Bounded everything: output tails, file sizes, list lengths.
- **Deliberate containment exceptions** to "never swallow silently":
  process-tree kill fallbacks (`process.py`), best-effort cache writes
  (`cache.py` — commented), hostile tool-output coercion (`adapters.py`
  — becomes evidence), git/version probes (`provenance.py`), and the
  scan progress callback (`core.py` — reporting must not break scans).
  New silent `except: pass` sites need a comment saying why the failure
  is safe to ignore or where it is recorded instead.
- Zero dead code: remove unused imports/constants in touched files.
- Evidence over claims is the product ethos: never claim a score,
  checksum (not a signature), accessibility audit, or benchmark speedup
  beyond what the shipped checks actually measured. Say so in docs.

## 5. Toolchain & quality gates (exact commands)

Use the project venv (`.venv`) on this machine:

```powershell
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\ruff.exe check src tests scripts
.venv\Scripts\ruff.exe format --check src tests scripts examples
.venv\Scripts\python.exe -m mypy src/codeproof
.venv\Scripts\python.exe scripts/check_sarif.py
.venv\Scripts\python.exe scripts/check_viewer.py
.venv\Scripts\python.exe scripts/check_i18n.py
.venv\Scripts\python.exe scripts/check_a11y.py
.venv\Scripts\python.exe scripts/check_packaging.py
node --check src/codeproof/web/app.js
```

Notes: CI pins ruff 0.17.4 (`requirements/ci.txt`) — format with the
pinned version or accept drift. `mypy` runs with
`check_untyped_defs = true` and `disallow_untyped_defs = true` from
`pyproject.toml` (local == CI), with a staged per-module override for
`codeproof.cli` until its callbacks are annotated; never disable rules
or skip tests to force green. Screenshot QA: system Python 3.11
Playwright (`channel="chrome"`) against a locally served workspace;
save captures under `docs/ui-revamp-screenshots/`.

A task is DONE only when: build/lint/typecheck pass, full tests pass
with zero regressions, the validator sign-off exists in
`.sdlc/06-validation-report.md`, and `git status` is clean of temp
files/artifacts/secrets. Final summaries use the format: Project &
Workspace / Done / Pending-Deferred / Verification Evidence / Future
Roadmap.
