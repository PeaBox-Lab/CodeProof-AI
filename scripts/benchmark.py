"""Reproducible, offline performance harness for CodeProof.

Usage::

    python scripts/benchmark.py --runs 5
    python scripts/benchmark.py --runs 5 --output docs/performance.json

Fixtures are generated in a temporary directory and removed afterwards. No
network access and no repository tooling is required beyond the package itself.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import tempfile
import time
from pathlib import Path

from codeproof.cache import workspace_fingerprint
from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.files import python_files

FIXTURES = {"small": 10, "medium": 200, "large": 1000}


def make_fixture(root: Path, files: int) -> None:
    source = root / "src"
    source.mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    (root / ".codeproof.yml").write_text("fail_under: 70\n")
    for index in range(files):
        module = source / f"module_{index:04d}.py"
        module.write_text(
            f"VALUE_{index} = {index}\n\n\ndef helper_{index}():\n    return {index}\n"
        )


def percentiles(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    count = len(ordered)

    def at(fraction: float) -> float:
        return round(ordered[min(count - 1, math.ceil(fraction * count) - 1)], 4)

    return {
        "min": round(ordered[0], 4),
        "p50": at(0.50),
        "p95": at(0.95),
        "max": round(ordered[-1], 4),
        "mean": round(statistics.mean(ordered), 4),
    }


def measure(action, runs: int) -> dict[str, float]:
    action()  # warm-up, excluded from the sample
    samples = []
    for _ in range(runs):
        started = time.perf_counter()
        action()
        samples.append(time.perf_counter() - started)
    return percentiles(samples)


def benchmark(runs: int) -> dict:
    config = Config(
        required_tools=[],
        source_paths=["src"],
        checks={"syntax": CheckConfig()},
        cache_enabled=False,
    )
    cached = config.model_copy(deep=True)
    cached.cache_enabled = True
    results = {}
    with tempfile.TemporaryDirectory(prefix="codeproof-bench-") as directory:
        root = Path(directory)
        for label, files in FIXTURES.items():
            target = root / label
            make_fixture(target, files)

            def discover(current=target):
                list(python_files(current, ["src"]))

            def fingerprint(current=target):
                workspace_fingerprint(current, config)

            def fresh_scan(current=target):
                scan(current, config)

            def cached_scan(current=target):
                scan(current, cached)

            results[label] = {
                "files": files,
                "discovery_seconds": measure(discover, runs),
                "fingerprint_seconds": measure(fingerprint, runs),
                "scan_seconds": measure(fresh_scan, runs),
                "cached_scan_seconds": measure(cached_scan, runs),
            }
    return {"runs": runs, "fixtures": results}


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
