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

## Limits

- A shared policy with root-relative `source_paths` may need to be copied into
  each project; the inherited policy is not rewritten.
- Plugins named in a project policy are explicit opt-ins and run with the
  privileges of the CodeProof process.
- The HTML summary is self-contained, but it is a summary: use the JSON report
  for the full per-project evidence.
- A passing aggregate report means the configured checks passed in every
  selected project. It is not a correctness, security or compliance
  certification.

Additive fields may appear in later minor releases. Removing or changing an
existing field requires a major version.
