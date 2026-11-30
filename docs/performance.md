# Performance baseline (v0.4.0) and worker pool (v0.8.0)

Measured with `python scripts/benchmark.py --runs 5` on the development machine
(Windows, Python 3.12, local SSD). Raw samples are in `docs/performance.json`.
Re-run the harness on your own hardware before drawing conclusions; these are
observations, not guarantees.

The fixtures contain 10, 200 and 1000 generated Python modules. The timed scan
uses the `syntax` check only, with no network access and no external tooling.
Each case is warmed up once and then timed five times; p95 with five samples is
a rough upper observation, not a stable tail estimate.

## Results (seconds, p50 / p95)

| Fixture | Files | Discovery | Fingerprint | Fresh scan | Cached scan |
|---|---:|---:|---:|---:|---:|
| small | 10 | 0.0131 / 0.0152 | 0.0181 / 0.0243 | 0.0892 / 0.1643 | 0.1005 / 0.1749 |
| medium | 200 | 0.1295 / 0.1714 | 0.3612 / 0.4416 | 0.4131 / 0.4772 | 0.2677 / 0.3510 |
| large | 1000 | 0.6874 / 0.9658 | 1.3794 / 1.7327 | 1.4684 / 1.5798 | 1.2966 / 2.4261 |

Re-running on the same host produced different absolute timings; the table now
matches the regenerated `docs/performance.json`. Treat the shape of the results,
not these exact numbers, as the reusable observation.

## Additional measurements

The same offline harness now records the missing measurement dimensions without
changing timings or report contracts:

| Measurement | Observation | Meaning |
|---|---|---|
| Python heap peak | 42,906 / 331,535 / 1,543,886 bytes (small / medium / large) | `tracemalloc` peak for one syntax-only scan; **not** process RSS or native memory. |
| Report size | 1,593 JSON, 762 Markdown, 18,907 HTML, 276 SARIF UTF-8 bytes | Bytes emitted by the existing renderers for the small fixture report. |
| Adapter behavior | 10 errors in 10 results over 5 rounds; rate `1.0` | A forced-failure scenario that checks errors stay bounded evidence. |
| Missing tools | optional unavailable passes at 100; required unavailable fails at 99.01 | A fixed pass/fail matrix for missing tools, not a live outage rate. |

The raw keys are `memory`, `report_sizes_bytes`, `adapter_behavior` and
`policy_decisions` in `docs/performance.json`. The adapter and policy numbers are
scripted scenarios; they show what the engine does, not how often tools fail in
real repositories.

## Opt-in 5,000-file scale probe

The main harness stays offline and uses generated fixtures up to 1,000 modules.
A separate opt-in probe records a larger synthetic run and cancellation evidence:

```bash
python scripts/benchmark_scale.py --files 5000 --runs 3 --output docs/performance-scale.json
```

Raw observations are in [`docs/performance-scale.json`](performance-scale.json).
On the Windows 3.12.10 development machine, 5,000 generated modules produced
p50/p95 of 10.38/12.24 s for discovery, 11.65/13.25 s for fingerprinting and
14.67/15.56 s for the syntax-only scan. Three parent → grandchild cancellation
attempts all timed out as expected and neither marker appeared afterwards. That
is evidence for those three runs on that host only: process-tree cancellation is
best-effort, and this probe is not a load test, a concurrency benchmark or proof
that nested descendants can never escape.

## What the numbers say

- **Discovery is a real cost at scale.** Traversal of 1000 modules took about
  0.69 s at p50 on this run, close to the cheap `syntax` scan. It is
  deterministic and prunes caches and environments, but it is not free; earlier
  runs on the same host measured about 1.3 s.
- **Fingerprinting costs roughly as much as discovery.** It reads file content,
  not just metadata, so cache correctness does not depend on mtimes. For tiny
  repositories this overhead can exceed the cost of simply rerunning a check.
- **Caching helps from roughly 200 files upward.** At 200 modules the cached
  scan was about 35% faster at p50; at 1000 modules about 12% faster, although
  its p95 was worse in this sample. At 10 modules it was slightly slower because
  fingerprinting and cache I/O cost more than compiling ten files. Caching is
  therefore **opt-in**, not a default.
- **The measured scan is a floor, not a typical run.** Real presets invoke
  Ruff, mypy, pytest and other tools, whose runtime usually dwarfs discovery.
  The benchmark isolates the CodeProof overhead so regressions are visible.

## What was changed for scale

- Subprocess output is drained into fixed-size tail buffers instead of being
  accumulated without limit. Truncation is recorded in evidence and the check
  summary. Default cap: 2 MB per stream (`max_output_bytes` in the policy).
- Timeouts terminate the whole process tree (process group on POSIX,
  `taskkill /T /F` on Windows), not just the direct child.
- A content-addressed result cache reuses deterministic checks when source,
  test, policy, lockfile, tool version, Python version and CodeProof version
  are unchanged. `pip-audit` and `semgrep` are never cached because their
  inputs can change remotely.
- Cache entries are capped at 200 files, so long-lived repositories do not
  accumulate unbounded stale results.

## Reproduce

```bash
pip install -e ".[dev]"
python scripts/benchmark.py --runs 5 --output docs/performance.json
```

## Honest limits

- The harness measures a single cheap check and a generated tree. It does not
  measure Ruff/mypy/pytest scaling, process RSS, or behavior on a monorepo. It
  records Python heap peaks with `tracemalloc` and scripted adapter/missing-tool
  decisions, not real checker failure rates.
- Process-tree cancellation is best-effort: an OS-level restriction that blocks
  `taskkill` or `killpg` falls back to killing only the direct child.
- Cache correctness depends on hashing every relevant local input. Generated
  files outside `source_paths`, `test_paths` and root lockfiles are not part of
  the fingerprint; include them in `source_paths` if a check depends on them.

## Worker pool (v0.8.0)

`jobs` has always been configurable from policy, CLI, Action and workspace, and
the default stays `1` so simple repositories stay deterministic. v0.8 adds a
published runner contract and an offline harness that measures only scheduling:

```bash
python scripts/benchmark_workers.py --runs 5 --output docs/performance-workers.json
```

Eight registered adapters each sleep 20 ms, approximating wait-heavy external
checkers. Raw samples are in `docs/performance-workers.json`. On this Windows
development machine, Python 3.12, five timed repetitions after one warm-up:

| Workers | p50 seconds | Speedup vs 1 |
|---:|---:|---:|
| 1 | 0.2909 | 1.00× |
| 2 | 0.1939 | 1.50× |
| 4 | 0.2292 | 1.27× |
| 8 | 0.2305 | 1.26× |

The result is not monotonic: more workers add thread and report overhead, and
this host's scheduler did not benefit from four or eight workers. Treat `2` as
a measured suggestion for I/O-heavy check sets on similar hardware, not a new
default or a guarantee. Real timings depend on the installed checkers, CPU
count, disk and OS policy. See [docs/extensions.md](extensions.md) for the
runner API and safety notes.
