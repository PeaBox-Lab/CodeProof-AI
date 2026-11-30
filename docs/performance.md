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
| small | 10 | 0.0041 / 0.0058 | 0.0089 / 0.0096 | 0.0492 / 0.0614 | 0.0533 / 0.0541 |
| medium | 200 | 0.0746 / 0.0809 | 0.1666 / 0.2428 | 0.3366 / 0.3714 | 0.2789 / 0.2953 |
| large | 1000 | 1.2988 / 2.4677 | 1.5406 / 2.0601 | 1.6928 / 2.2420 | 1.5639 / 1.7168 |

## What the numbers say

- **Discovery is a real cost at scale.** Traversal of 1000 modules takes about
  1.3 s at p50 and dominates the cheap `syntax` scan. It is deterministic and
  prunes caches and environments, but it is not free.
- **Fingerprinting costs roughly as much as discovery.** It reads file content,
  not just metadata, so cache correctness does not depend on mtimes. For tiny
  repositories this overhead can exceed the cost of simply rerunning a check.
- **Caching helps from roughly 200 files upward.** At 200 modules the cached
  scan is about 17% faster at p50; at 1000 modules about 8% faster. At 10
  modules it is slightly slower because fingerprinting and cache I/O cost more
  than compiling ten files. Caching is therefore **opt-in**, not a default.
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
  measure Ruff/mypy/pytest scaling, memory peaks, or behavior on a monorepo.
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
