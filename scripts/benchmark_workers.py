"""Measure worker-pool speedups with simulated I/O-bound adapters.

This harness is offline and deterministic in shape: eight registered adapters
each sleep briefly, matching the wait-heavy profile of external checkers. It
measures CodeProof's scheduling overhead, not any checker's own speed. Use it
to decide a ``jobs:`` value for a repository, not as a claim about scan quality.

Usage::

    python scripts/benchmark_workers.py --runs 5
    python scripts/benchmark_workers.py --runs 5 --output docs/performance-workers.json
"""

from __future__ import annotations

import argparse
import json
import statistics
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.extensions import PythonAdapter, registry
from codeproof.models import CheckResult, Status

CHECKS = 8
SLEEP_SECONDS = 0.02
JOBS = (1, 2, 4, 8)


def _adapter(index: int) -> PythonAdapter:
    def execute(context) -> CheckResult:
        time.sleep(SLEEP_SECONDS)
        return CheckResult(
            name=f"bench-check-{index}",
            status=Status.passed,
            summary="simulated I/O-bound check",
            evidence={"files_checked": len(context.source_list())},
        )

    return PythonAdapter(
        name=f"bench-check-{index}",
        purpose="Benchmark",
        description="Simulated external check",
        runner=execute,
    )


def measure(root: Path, jobs: int, runs: int) -> dict[str, float]:
    names = [f"bench-check-{index}" for index in range(CHECKS)]
    config = Config(
        required_tools=[],
        plugins=names,
        checks={name: CheckConfig(weight=1) for name in names},
    )
    samples: list[float] = []
    for _ in range(runs + 1):  # first pass warms imports and the process pool
        started = time.perf_counter()
        report = scan(root, config, jobs=jobs)
        elapsed = time.perf_counter() - started
        assert report.policy_passed and len(report.results) == CHECKS
        samples.append(elapsed)
    timed = samples[1:]
    return {
        "min": round(min(timed), 4),
        "p50": round(statistics.median(timed), 4),
        "max": round(max(timed), 4),
    }


def benchmark(runs: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="codeproof-workers-") as directory:
        root = Path(directory)
        (root / "src").mkdir()
        (root / "src" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
        with ExitStack() as stack:
            for index in range(CHECKS):
                stack.enter_context(registry.temporary(_adapter(index)))
            timings = {str(jobs): measure(root, jobs, runs) for jobs in JOBS}
    baseline = timings["1"]["p50"] or 1e-9
    return {
        "runs": runs,
        "checks": CHECKS,
        "sleep_per_check_seconds": SLEEP_SECONDS,
        "note": "Simulated I/O-bound adapters; measures worker scheduling only",
        "jobs": {
            jobs: {
                **results,
                "speedup": round(baseline / (results["p50"] or 1e-9), 2),
            }
            for jobs, results in timings.items()
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runs", type=int, default=5, help="timed repetitions per case"
    )
    parser.add_argument("--output", type=Path, help="write JSON results to this path")
    args = parser.parse_args()
    if args.runs < 2:
        parser.error("--runs must be at least 2")
    payload = benchmark(args.runs)
    rendered = json.dumps(payload, indent=2)
    print(rendered)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
