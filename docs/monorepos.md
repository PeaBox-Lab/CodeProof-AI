# Monorepos: evidence per project, then aggregate

CodeProof does not pretend that one root policy fits every package in a
monorepo. Starting in v1.3.0, each project is scanned independently with its own
effective policy, and an aggregate report makes the combined result explicit.

## Discover projects

```bash
codeproof projects .            # table
codeproof projects . --json     # machine-readable entries
```

Discovery reads marker files (`pyproject.toml`, `setup.py`, `setup.cfg`,
`Pipfile`, `.codeproof-project.yml`) without executing repository code. It skips
symlinks, generated directories and common virtual environments, and searches
at most six directory levels.

## Configure a workspace

Add `.codeproof-workspace.yml` at the repository root:

```yaml
version: 1
fail_under: 100          # aggregate gate only; optional
projects:
  - name: api
    path: services/api
    policy: policies/api.yml   # optional; relative to repository root
    weight: 1
  - name: worker
    path: services/worker
    weight: 2
```

Names are lowercase and unique. Paths must stay inside the repository and may
not be symlinks. A maximum of 50 projects is enforced. An explicit `policy`
takes precedence over the project's `.codeproof.yml`, which takes precedence
over the root `.codeproof.yml`, then built-in defaults.

If no manifest exists, `codeproof aggregate` uses discovered projects. A
manifest is still recommended so names, weights and policy sources are
reviewable.

## Run scans

```bash
codeproof aggregate .                       # all enabled projects
codeproof aggregate . --project api         # targeted run, repeatable
codeproof aggregate . --workspace ci.yml    # explicit manifest
codeproof aggregate . --format markdown     # json | markdown | html | all
```

`aggregate` writes `codeproof-workspace-report.json`, `.md` and/or `.html` into
`.codeproof/reports/`, alongside single-project reports but under distinct
names. Exit codes are **0** aggregate pass, **1** aggregate fail, **2** invalid
input.

## In the Web/Desktop workspace

The **Projects** page uses the same bounded engine as the CLI. Opening it calls
read-only `GET /api/projects`, which reports the manifest or discovered source,
each project's relative path, effective policy source, weight and the
execution/network consent its enabled checks require. Discovery does not execute
repository code.

Select one or more projects, review the consent notices, then choose
**Aggregate selected projects**. `POST /api/aggregate` requires the workspace
token, a permitted Host and a matching Origin. It rejects unknown or duplicate
names, more than 50 projects, more than eight workers and any selected project
whose checks need execution or network access without the corresponding opt-in.
Only one scan, repository change or aggregate job runs at a time; a conflicting
request receives HTTP 409.

Progress and results appear in polite live regions. The result panel shows the
same score, threshold, per-project policy outcomes and limitations as the CLI
report, with bounded, escaped metadata. Completed aggregations are restored from
`.codeproof/reports/codeproof-workspace-report.json` after a workspace restart,
and the JSON, Markdown and HTML downloads are served as attachments from
`GET /api/aggregate/download`. Web and Desktop share this page and API.

## How aggregation works

- Each project gets a normal `codeproof scan` with its own policy and limitations.
- The aggregate score is the weighted average of project scores.
- The aggregate threshold is the manifest `fail_under` if set; otherwise it is
  the **highest** project threshold, so adding a strict project cannot weaken
  the gate.
- The aggregate policy passes only if **every selected project passes** and the
  weighted score meets the threshold. A strong project cannot average away a
  failed one.
- Findings are not deduplicated across projects; each report remains the
  authoritative evidence for its project.

The aggregate report has schema `1.0` and kind `codeproof-workspace`. Each entry
records the project name, relative path, policy source, weight, and the complete
saved `ScanReport`. Report limitations repeat per-project caveats with a project
prefix.

## Parallel execution & SARIF (v2.1)

`--jobs N` (CLI) / the workspace jobs selector is a **total concurrency
budget**: with N > 1, up to N projects scan concurrently (checks within a
project run serially, so subprocess pressure stays ≤ N), results keep
manifest order, and the first error in project order propagates — exactly
as the sequential loop behaved. `scripts/benchmark_aggregate.py` measures
the fixture used for the v2.1 change (6 projects × 40 files: 142.5s →
63.8s at jobs=4, 2.23×; 8 × 60: 2.71×); numbers are machine-specific.

`codeproof aggregate . --format sarif` writes a multi-run SARIF 2.1.0
document (one run per project, run-level `properties.project`/`path`),
validated against the vendored schema in tests. SARIF is explicit-only
(not part of `--format all`); the workspace aggregate download offers it
alongside JSON/Markdown/HTML.

## Limits

- A shared policy with root-relative `source_paths` may need to be copied into
  each project; the inherited policy is not rewritten.
- Plugins named in a project policy are explicit opt-ins and run with the
  privileges of the CodeProof process.
- The HTML summary is self-contained, but it is a summary: use the JSON report
  for the full per-project evidence. Workspace downloads cap aggregate documents
  at 5 MB; use the CLI report files for larger aggregates.
- A passing aggregate report means the configured checks passed in every
  selected project. It is not a correctness, security or compliance
  certification.

Additive fields may appear in later minor releases. Removing or changing an
existing field requires a major version.
