# Extension API (v1.0)

CodeProof keeps Python checks first-class while allowing installed third-party
packages to add checks. The contract is intentionally small: an adapter emits
the same `CheckResult` model as a built-in check, and a runner only schedules
work. Policy scoring, required gates, severity blocking, report schema and exit
codes are never delegated to an extension.

Loading is **explicit**. CodeProof never imports a module found inside the
repository being scanned. A plugin is an installed package that registers an
entry point in the `codeproof.adapters` group, and the user opts in by name in
`.codeproof.yml` (`plugins:`) or with `codeproof scan --plugin NAME`.

## Contract

Published from `src/codeproof/extensions.py`:

- `EXTENSION_API_VERSION = "1.0"` and `ENTRY_POINT_GROUP = "codeproof.adapters"`.
- `AdapterContext`: read-only `root`, `config`, `timeout`, `sources`, `tests` and
  `max_output_bytes` for one check.
- `Adapter`: `name`, `purpose`, `description`, `install_extra`, `cacheable`,
  `network`, `executes_code`, plus `run(context)`, `version()` and `available()`.
- `CommandAdapter`: bounded subprocess helper with a command builder, parser,
  timeout handling, output truncation evidence and verbatim raw output.
- `PythonAdapter`: helper for pure-Python checks; it runs in-process, so it must
  be fast and must not execute repository code.
- `Runner`: `run(items, execute, jobs) -> list[CheckResult]`. Default is
  `ThreadPoolRunner`; `SerialRunner` is available for deterministic debugging,
  and `set_runner()` allows programmatic integrations to replace scheduling.
- `AdapterRegistry`: explicit `register`, `temporary`, `load_named`, `discover`,
  `require` and `info` operations. Built-ins are registered at import time.

Adapter names are 1–40 lowercase letters, digits or hyphens and must start with
a letter. The entry point name must equal `adapter.name`; a mismatch is an
invalid plugin, not a silent rename.

Minimum third-party package layout:

```toml
# pyproject.toml of the plugin package
[project.entry-points."codeproof.adapters"]
vulture = "codeproof_vulture:adapter"
license = "codeproof_license:adapter"
```

```yaml
# .codeproof.yml in the scanned repository
plugins: [vulture, license]
required_tools: [ruff, pytest]
checks:
  vulture: {weight: 10}
  license: {weight: 5}
```

Then either:

```bash
codeproof plugins                         # inspect installed adapters
codeproof scan . --checks ruff,vulture    # policy opt-in is already present
codeproof scan . --plugin license --checks ruff,pytest,license
```

`--plugin` adds the name for that run only; it does not edit the policy file.
An unknown or unreachable plugin is invalid input and exits `2`.

## Examples

Two third-party-style adapters ship in [`examples/plugins`](../examples/plugins):

- `codeproof_vulture.py` — `CommandAdapter` for `vulture`, parsing text output
  into normalized findings with file, line and rule.
- `codeproof_license.py` — `PythonAdapter` that reads a LICENSE file, reports
  missing/unrecognized licenses, and executes no repository code.

They are references, not bundled default checks. Install the actual `vulture`
executable separately if you want to run the first example.

## Safety expectations

- Never execute repository code from an adapter. Mark `executes_code=True` if
  the external tool can execute it, and let the browser/workspace consent gate
  do its job.
- Mark `network=True` for tools that may contact a service so the local
  workspace asks before scanning. Built-in Semgrep is config-aware: a contained
  local rule file or directory does not request network consent, while `auto`,
  registry, URL and multi-config values do. Third-party adapters still declare
  their own capability flags.
- Keep `cacheable=False` unless results are deterministic for the workspace
  fingerprint, tool version and check config. Network-backed checks are never
  cached. Cache keys include `codeproof`, Python and tool versions.
- Preserve verbatim tool messages, paths and evidence. Do not translate or
  rewrite diagnostics to make a result look better.
- Bound any output you create; `CommandAdapter` already does. Custom Python
  adapters should avoid unbounded strings and should report limitations when
  evidence is incomplete.
- Findings use canonical severity labels from `codeproof.config.normalize_severity`.
  Unknown labels are downgraded to `warning`, never promoted.

## Worker defaults

`jobs` remains policy-configurable (`1`–`8`, default `1`) in YAML, CLI, GitHub
Action and the local workspace. The default is deliberately serial: concurrent
checks can execute repository code and simple repositories gain little. Use the
offline harness to measure your own machine before choosing a value:

```bash
python scripts/benchmark_workers.py --runs 5 --output docs/performance-workers.json
```

It registers eight simulated I/O-bound adapters and measures only pool
scheduling; it does not measure any real checker. A separate opt-in
`scripts/benchmark_scale.py` probe measures a 5,000-file fixture and records
parent/grandchild cancellation markers. See [docs/performance.md](performance.md)
for the recorded runs and honest limits.

## Scope boundaries

- Policy packs are delivered with SHA-256 checksum provenance, but no signature,
  identity or correctness guarantee is claimed (`docs/policy-packs.md`).
- No multi-language runner abstraction that changes the report schema; the
  stable boundary is `CheckResult` and the report models in `models.py`.
- No automatic discovery from the scanned repository and no remote plugin
  registry.
- No guarantee that a plugin is correct or safe. Installing an entry point
  grants it the privileges of the CodeProof process; review third-party code.
