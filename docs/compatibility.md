# Compatibility and stability contract (v1.6.0 + working-tree candidates)

CodeProof keeps the local CLI, GUI, GitHub Action and report schema on one engine. A
passing report is evidence that the configured checks passed; it is not proof that
code is correct.

## Supported runtimes and checkers

- Python **3.10, 3.11, 3.12 and 3.13** run in the push/PR and weekly compatibility
  matrices. `requires-python` remains `>=3.10`.
- CI and the GitHub Action install direct dependencies from
  [`requirements/ci.txt`](../requirements/ci.txt): Typer 0.28.0, Rich 14.3.4,
  Pydantic 2.14.3, PyYAML 6.0.3, pytest 8.4.2, Ruff 0.17.4, mypy 1.20.2,
  Bandit 1.9.4, Semgrep 1.184.0, pip-audit 2.10.1 and jsonschema 4.25.1
  (dev/check only). The wheel-build toolchain is pinned to build 1.6.1 and
  hatchling 1.33.0.
- These are exact **direct-dependency constraints**, not a transitive lock file.
  Pip still resolves transitive packages with markers for each Python version.
  That keeps one small file usable across all four supported interpreters.
- `pywebview` for the optional desktop window is an extra, installed on demand by
  the desktop launcher. It is not part of the CI pin file, and every workspace
  feature remains available from `codeproof serve .` without it.

## Update cadence

- Dependabot proposes weekly updates to `requirements/ci.txt` and monthly updates
  to GitHub Actions.
- `.github/workflows/compatibility.yml` runs the compatibility, contract and
  packaging tests every Monday and on demand.
- Review `pyproject.toml` supported ranges monthly and with each release. A checker
  major/minor change that alters output shapes needs a fixture test before its pin
  is promoted.

Run the canary locally with:

```bash
python -m pip install -e ".[dev]" -c requirements/ci.txt
pytest -q tests/test_compatibility.py tests/test_contract.py tests/test_packaging.py
python scripts/check_packaging.py
```

## Backward compatibility

- Partial YAML policies still overlay safe defaults. New fields (`severity_gate`,
  `cache_enabled`, `max_output_bytes`, `jobs`, `plugins`, `max_findings`) are
  additive; loading an older file never changes a threshold, weight or required
  tool silently.
- `codeproof policy --migrate --json` makes inherited defaults explicit without
  rewriting the source file.
- Reports remain schema **1.1**. Schema 1.0 reports are migrated in memory by
  `export`, `compare`, `annotate` and the GUI; unsupported future versions fail
  with a readable error. Migration adds fields only and never recomputes a score
  or policy result. `execution_context` (Python version, platform and bounded
  SHA-256 rule/policy digests) is additive; comparison notices
  (`environment_changed`, `rules_changed`, `tool_versions_changed`) are additive
  JSON keys and do not alter scores, gates or exit codes.
- Action plans are schema **1.0** and are derived from a saved report; `next`
  is an inspection command with exit **0** on success and **2** on bad input.
  New priority values or fields are additive; existing priority names and field
  meanings change only in a major release. `command_details` (argv plus
  `execution`/`network`/`install` flags) and the workspace-only `full_command`
  are additive; the original `commands` strings are unchanged. See
  [`next-actions.md`](next-actions.md).
- `serve` and `desktop` expose the same workspace, APIs and features. `desktop`
  needs the optional `.[desktop]` extra (`pywebview`); without it the CLI exits
  **2** with an install hint and the browser workspace remains available. Desktop
  mode is a native window around the same loopback server, not a hosted service
  or a second UI.
- `serve` and `desktop` accept repeatable `--repo-root` and `--clones-dir`. `codeproof serve .`
  still binds to the startup repository and needs no new options. The UI can switch
  to a local folder only when it resolves inside the startup folder, user home or
  an explicitly allowed root, and it can clone only validated HTTPS GitHub
  repository/branch URLs. `POST /api/repository/local`, `/api/repository/github`,
  `/api/repository/browse` and `/api/repository/preview` require the scan token and
  Origin check; cloning also requires explicit `allow_network: true`, uses no shell
  or credential prompt, and caps git output/time. Browsing is bounded to 200
  subfolders and preview counts at most 5,000 Python files. Each root keeps a
  separate history database. Exit codes remain **0/1/2** as below.
- `serve` and `desktop` also accept `--retention N` (1–500, default 50). The limit
  is additive metadata in `/api/workspace` and can be changed at runtime with
  `POST /api/retention`, which requires the same token and Origin check, accepts a
  strict bounded integer, and prunes older runs immediately. Default behavior is
  unchanged for callers that omit the option. Exit codes remain **0/1/2**.
- The workspace adds read-only `GET /api/bundles`, `GET /api/bundles/<name>` and
  `GET /api/bundles/<name>/download`, plus token/Origin-gated `POST /api/bundles`
  and `POST /api/bundles/verify`. Names, descriptions, artifact specs, list
  length and bundle size are bounded, and changed bundles are reported as
  unverified instead of failing the workspace. CLI bundle contracts and process
  exit codes are unchanged.
- `POST /api/command` accepts only a run id plus action/command indices, requires
  the scan token and Origin checks, recomputes the command from the saved plan,
  enforces an executable allowlist, and caps execution at 60 seconds and 20 KB
  of output. It never accepts an arbitrary shell string and never edits files.
- Insights are schema **1.0**, opt-in and read-only; `insights` exits **0** on
  success and **2** on bad input. Every insight cites saved check output, and a
  `fix_draft` is a reviewable diff with `applied: false`. CodeProof never writes
  source files. See [`insights.md`](insights.md).
- Policy packs are schema **1.0**, JSON-only and bounded to 1 MB. A pack stores
  an effective policy plus a SHA-256 integrity checksum and provenance metadata;
  the checksum is **not a signature**. `pack verify` exits **0** on a valid pack
  and **2** on invalid or tampered input. Reports made with a pack gain an
  additive `policy_pack` field. See [`policy-packs.md`](policy-packs.md).
- Workspace reports are schema **1.0** with kind `codeproof-workspace`. Project
  scans keep their normal schema 1.1 reports. Aggregate pass requires every
  selected project to pass; the weighted score cannot offset a failed project.
  `projects` is read-only, and `aggregate` exits **0** pass, **1** fail, **2**
  invalid input. See [`monorepos.md`](monorepos.md).
- The workspace exposes read-only `GET /api/projects` and `GET /api/aggregate`,
  token/Origin-gated `POST /api/aggregate`, and attachment downloads from
  `GET /api/aggregate/download`. GUI selection is capped at 50 projects and eight
  workers, rejects unknown or duplicate names, and requires explicit
  execution/network consent when any selected project's effective policy needs
  it. Only one scan, aggregate, repository change or local command runs at a
  time; conflicting submissions receive HTTP 409. The GUI reuses the CLI engine,
  so scores, gates, limitations and exit-code semantics are unchanged.
- Semgrep config values are classified before execution. A bounded, relative,
  symlink-free local rule file or directory is normalized to a POSIX path in
  `CheckResult.command` and does not request network consent; `auto`, `p/...`,
  registry, URL and multi-config values do. Absolute, traversal, missing or
  otherwise invalid local paths produce an `unavailable` result without launching
  Semgrep. Scores, gates and exit codes are unchanged.
- SARIF exports are checked against a vendored SARIF 2.1.0 schema by
  `scripts/check_sarif.py` in CI. The schema is package data, `jsonschema` comes
  from the optional `checkers`/`dev` extras and is not a core runtime dependency,
  and no runtime export behavior or report field changes.
- The opt-in `scripts/benchmark_scale.py` probe documents 5,000-file timings and
  parent/grandchild cancellation markers in `docs/performance-scale.json`. It is
  not a load test or a guarantee about nested descendants.
- `doctor --json` writes a raw JSON array on stdout, one object per built-in tool,
  with keys `tool`, `purpose`, `available`, `path` and `install`. `path` is `null`
  for built-in checks and unavailable executables; `install` is `null` when the
  tool is available and otherwise the exact `pip install 'codeproof-ai[EXTRA]'`
  command. Output bypasses Rich so long paths are not wrapped and bracketed
  extras stay literal. Plain `doctor` and all exit codes are unchanged.
- The Web/Desktop assets have a formal static accessibility audit in CI
  (`scripts/check_a11y.py`). It checks dialog names, labels, live regions,
  heading order, focus return, keyboard shortcuts, scroll regions, motion and
  contrast hooks, and computed palette contrast. It is read-only and adds no
  runtime behavior or report field.
- Evidence bundles are schema **1.0**, JSON-only and bounded to 5 MB. A bundle
  carries a schema 1.1 report plus optional embedded artifacts, each with its
  own SHA-256. Checksums are **not signatures**. `bundle verify` exits **0** on
  an internally consistent bundle and **2** on invalid or changed input. See
  [`evidence-bundles.md`](evidence-bundles.md).
- `scan` and `quickstart` print a short next-actions summary by default.
  `--no-next` suppresses it for callers that need the previous output shape.
- Finding baselines are schema **1.0**, JSON-only and bounded (20,000 entries,
  4 MB). `Finding.baseline_state` and `ScanReport.baseline` are additive;
  older reports load with `baseline_state: null`. While active, only `new`
  findings count toward the severity gate; scores and required gates are
  unchanged. `baseline verify` exits **0** on a valid baseline and **2** on
  invalid or changed input; `scan --baseline` with a missing/invalid file
  exits **2** before running checks. See [`baselines.md`](baselines.md).
- `checks.secrets.config` names a known-secrets baseline file (contained
  local file, JSON in detect-secrets baseline shape — create one with
  `detect-secrets scan --all-files > .secrets.baseline`). CodeProof scans
  plainly and subtracts baseline `(path, hashed_secret)` entries itself:
  the upstream `--baseline` mode is never used because it rewrites the
  baseline file and absorbs new findings. The baseline file itself is
  excluded from scanning; malformed/outside baselines are `unavailable`.
  Hashes are used transiently for subtraction and never appear in reports.
- Workspace scans snapshot their repository root and history database
  atomically at start, so a repository switch during policy load cannot
  pair one repo's policy with another's root/history. `serve`/`desktop`
  print a warning when binding beyond loopback.
- Workspace scans accept `changed_only` (plus bounded `changed_base`
  revision validation and `changed_staged`): server-side scoping mirrors
  CLI `--changed` exactly (static checks on changed `.py` files,
  pytest/imports excluded, scoped policy recorded in the report), and
  consent is computed **after** scoping. Outside a git repo, an invalid
  revision, or no changed Python files, scan submission fails with a
  named message (HTTP 400) instead of starting a run.
- Cache keys are scope-aware since v2.4: syntax/imports/ruff/format/mypy/
  bandit key on a sources+tool-configs fingerprint (test-only edits keep
  them cached), other cached checks key on the full workspace fingerprint.
  Keys changed once — pre-v2.4 entries are orphaned and pruned by the
  existing 200-entry cap. Workspace `/api/runs` summaries gain a
  `progress` field (`[{name, status}]`) only while a scan is running.
- `aggregate --jobs N` bounds total concurrency: above 1, projects scan
  in parallel (checks within a project serial), order and first-error
  semantics match the sequential loop. `aggregate --format sarif` writes a
  multi-run SARIF document (explicit format, not part of `all`); the
  workspace aggregate download offers the same formats. Score/gate math
  is unchanged.
- `codeproof fix` is the only writing command and is never invoked by
  scans. The workspace exposes the same engine at `POST /api/fix`
  (token/Origin-gated, repository-change serialized, explicit consent,
  single-draft selector, never `--allow-dirty`): preview by default (writes nothing, exit **0**); `--apply`
  requires a clean git tree (or `--allow-dirty`, recorded in the receipt),
  re-checks each target line against the preview (drift fails closed per
  file), writes byte-exact (CRLF preserved), re-runs Ruff on touched
  files (drafted finding must be gone and no new undefined-name error may
  appear), and records `.codeproof/fix-receipt.json` (schema **1.0**:
  applied diffs, before/after SHA-256, failures, verification). Exit **0**
  applied+verified, **1** application/verification failure, **2** invalid
  input including a dirty tree without `--allow-dirty`. The draft
  allowlist is single-line unused-import removal (plain, aliased, and
  multi-name from-imports with the reported symbol verified), I001
  import sorting, and the Ruff-classified safe fixes
  F541/W605/E713/E714/RET505/RET506/UP032/UP034/UP039/PIE790/F632/UP008
  (RUF100 is excluded: with only the drafted rule selected, Ruff would
  strip a needed noqa):
  the transformation is produced by Ruff itself on a
  temp copy (root config mirrored; nested configs are a documented
  limitation; `--unsafe-fixes` is never passed), guarded by whole-file SHA-256 drift checks, and
  supersedes same-file line drafts in the same run.
- Policy `suppressions` (schema-additive): entries `{tool, rule?, path?,
  reason?, expires?}` (max 200, path repository-relative, expiry ISO date)
  mark matching findings `suppressed: true` post-cache; they stay visible
  everywhere (Markdown marker, SARIF `properties.suppressed`, HTML badge)
  but cannot block the severity gate. Scores/required gates unchanged.
  Expired entries stop applying and are reported in `suppressions`
  metadata, limitations, and a `next` action. Reports without the field
  load with `suppressions: null`. Invalid entries fail policy load (exit 2).
- The built-in `format` check (via the `ruff` executable) is opt-in like
  `coverage`: it joins `TOOL_INFO`, doctor rows and the adapter registry
  without changing defaults, presets or scores for existing policies.
- `checks.<tool>.config` is honored for ruff/format (`--config`), mypy
  (`--config-file`), pytest/bandit (`-c`) and semgrep: the value must be a
  contained local file inside the repository (no absolute/traversal/symlink
  paths, bounded size); anything else makes that check `unavailable` with a
  named reason instead of being silently ignored. `pip-audit` has no
  config-file option, so setting `checks.pip-audit.config` is an explicit
  `unavailable`. Resolved config files join `execution_context` digests and
  the cache fingerprint, so edits invalidate cached results and surface in
  `compare` as `rules_changed`.
- `scan --quiet` suppresses the table/next-actions (report paths remain);
  `scan --json-summary` prints exactly one JSON object to stdout (notes go
  to stderr). The two are mutually exclusive (exit **2**). Exit codes are
  unchanged.
- Coverage `config` grammar is `run[:threshold]` or a bare threshold.
  `run:` modes execute `coverage run -m pytest` and then convert to
  `coverage.xml` (both steps bounded by the check timeout; the XML step is
  attempted even when tests fail so partial coverage is ingested, but a
  non-zero generation exit fails the check). Invalid values are
  `unavailable`, not a silent default-threshold fallback. The coverage
  check is classified as code-executing (for workspace consent) and is no
  longer cacheable. `coverage.py` ships in the `[checkers]` extra.
- The `secrets` check (detect-secrets, `[secrets]` extra) is opt-in except
  in the `security` preset. It exits 0 upstream even with findings, so
  findings themselves fail the check at `high` severity; outputs contain
  detector types and locations only — never secret values (only upstream
  hashes, which are not reproduced). It is not cacheable (whole-tree scan).
  `checks.secrets.config` is currently an explicit `unavailable`.
- `codeproof sbom` writes CycloneDX JSON generated by pip-audit from the
  same lockfiles as the dependency audit; it exits **0** when an SBOM was
  written (vulnerability findings do not gate generation) and **2** when
  generation is impossible (no lockfile, no pip-audit, bad output).
- `scan --changed [--changed-base REV] [--changed-staged]` scopes execution
  to changed `.py` files for static checks and excludes pytest/imports
  (also dropped from required gates for that run); the saved report records
  the scoped policy. It exits **0** with a "nothing to scan" note when no
  Python files changed, **2** outside a git repository, and cannot be
  combined with `--pack`. A changed-only pass is a pre-commit aid, not the
  repository gate — run a full `scan` for release decisions.
- `watch` is an interactive feedback loop, not a gate: it exits **0** when
  stopped with Ctrl+C or when `--max-runs` is reached, regardless of the last
  policy result. `findings` and `trend` are inspection commands (exit **0**,
  **2** on bad input). `hook install/status/uninstall` exit **0** on success
  and **2** on refusal (no git repository, unmanaged hook, invalid preset).
- Exit codes stay **0** policy pass, **1** policy fail or viewer mismatch, and
  **2** invalid usage, policy or report input.
- Extension API v1.0 keeps installed entry points, explicit opt-in and the same
  `CheckResult` model. Adding workers does not change result order, scoring or
  evidence.

## Hostile input behavior

- Malformed JSON, unfamiliar schemas, null fields and wrong JSON types never crash
  `parse_findings`. Unparseable output is retained verbatim as `raw_output` in the
  report, with truncation recorded in evidence.
- A plugin parser or adapter that raises becomes an `error` `CheckResult` with a
  bounded summary and `parse_error`/`adapter_error` evidence. It cannot abort a
  scan or the local GUI.
- Tool text and plugin output remain verbatim in evidence, and HTML/SARIF/API
  renderers escape it. Reviewers see what the tool actually emitted.
- A bundle of fixed-output fixtures covers Ruff, mypy, pytest, Bandit, Semgrep and
  pip-audit shapes; real executable tests run when the pinned tools are available.
- pytest runs use `--tb=line`, so failed-test evidence includes a bounded `nodeid`,
  path, resolved line and reason; mypy diagnostics retain a bounded column, rule
  code and raw severity. Scores, gates and exit codes are unchanged by these
  evidence additions. Added evidence keys are capped at 200 entries with bounded text.

## Packaged artifacts

`python scripts/check_packaging.py` builds a wheel and verifies that it contains:

- `codeproof/report_template.html`, `codeproof/schemas/sarif-2.1.0.json` and the
  `web/` assets for the offline viewer and offline SARIF schema check;
- `codeproof/advice.py`, `codeproof/baseline.py`, `codeproof/desktop.py`, `codeproof/evidence.py`, `codeproof/hooks.py`, `codeproof/insights.py`, `codeproof/monorepo.py`, `codeproof/policy_packs.py`, `codeproof/sbom.py`, `codeproof/templates.py`, `codeproof/extensions.py`, `codeproof/watch.py` and `codeproof/i18n.py`;
- matching package/metadata versions, Apache-2.0 SPDX metadata with `LICENSE` and
  `NOTICE`, and the `codeproof` console-script entry point.

## Limits

- Dependency resolution, remote Semgrep configs (including `auto`) and
  pip-audit can use the network and execute package tooling; use an isolated
  runner for untrusted manifests. Local Semgrep rules are confined to the
  repository, but Semgrep itself is not an OS-level sandbox.
- The compatibility matrix covers the listed interpreters and pins, not every
  historical checker release. Supported checker versions are those in the pin
  file; older output shapes are handled as raw evidence when they cannot be
  normalized.
- This is a stability contract for interfaces and packaging, not a security
  certification or a correctness guarantee.
