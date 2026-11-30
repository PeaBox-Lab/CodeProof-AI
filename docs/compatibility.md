# Compatibility and stability contract (v1.6.0)

CodeProof keeps the local CLI, GUI, GitHub Action and report schema on one engine. A
passing report is evidence that the configured checks passed; it is not proof that
code is correct.

## Supported runtimes and checkers

- Python **3.10, 3.11, 3.12 and 3.13** run in the push/PR and weekly compatibility
  matrices. `requires-python` remains `>=3.10`.
- CI and the GitHub Action install direct dependencies from
  [`requirements/ci.txt`](../requirements/ci.txt): Typer 0.28.0, Rich 14.3.4,
  Pydantic 2.14.3, PyYAML 6.0.3, pytest 8.4.2, Ruff 0.17.4, mypy 1.20.2,
  Bandit 1.9.4, Semgrep 1.184.0 and pip-audit 2.10.1. The wheel-build toolchain
  is pinned to build 1.6.1 and hatchling 1.33.0.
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
  or policy result.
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
  repository/branch URLs. `POST /api/repository/local` and
  `POST /api/repository/github` require the scan token and Origin check; the latter
  also requires explicit `allow_network: true`, uses no shell or credential prompt,
  and caps git output/time. Each root keeps a separate history database. Exit codes
  remain **0/1/2** as below.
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
- Evidence bundles are schema **1.0**, JSON-only and bounded to 5 MB. A bundle
  carries a schema 1.1 report plus optional embedded artifacts, each with its
  own SHA-256. Checksums are **not signatures**. `bundle verify` exits **0** on
  an internally consistent bundle and **2** on invalid or changed input. See
  [`evidence-bundles.md`](evidence-bundles.md).
- `scan` and `quickstart` print a short next-actions summary by default.
  `--no-next` suppresses it for callers that need the previous output shape.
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

## Packaged artifacts

`python scripts/check_packaging.py` builds a wheel and verifies that it contains:

- `codeproof/report_template.html` and the `web/` assets for the offline viewer;
- `codeproof/advice.py`, `codeproof/desktop.py`, `codeproof/evidence.py`, `codeproof/insights.py`, `codeproof/monorepo.py`, `codeproof/policy_packs.py`, `codeproof/templates.py`, `codeproof/extensions.py` and `codeproof/i18n.py`;
- matching package/metadata versions and the `codeproof` console-script entry
  point.

## Limits

- Dependency resolution and Semgrep `auto`/pip-audit can use the network and
  execute package tooling; use an isolated runner for untrusted manifests.
- The compatibility matrix covers the listed interpreters and pins, not every
  historical checker release. Supported checker versions are those in the pin
  file; older output shapes are handled as raw evidence when they cannot be
  normalized.
- This is a stability contract for interfaces and packaging, not a security
  certification or a correctness guarantee.
