"""Opt-in large-repository and cancellation-evidence probe.

Usage::

    python scripts/benchmark_scale.py --files 5000 --runs 3 \
        --output docs/performance-scale.json

This is a synthetic, offline probe, not a load test. It generates a temporary
Python tree, measures the discovery/fingerprint/syntax-scan overhead, then
records whether a parent process and its grandchild wrote markers after a
bounded timeout. Process-tree cancellation is best-effort; the artifact reports
only what was observed on the machine where this script was run.
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from codeproof.cache import workspace_fingerprint
from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.files import python_files
from codeproof.process import run_bounded

LIMITS = (
    "Synthetic fixture and syntax-only scan; not a load test or a checker benchmark.",
    "Cancellation is best-effort; markers record only this run's observed descendants.",
    "No network use, peak-memory measurement or monorepo aggregation is included.",
)


def make_fixture(root: Path, files: int) -> None:
    source = root / "src"
    source.mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    (root / ".codeproof.yml").write_text("fail_under: 70\n", encoding="utf-8")
    for index in range(files):
        (source / f"module_{index:05d}.py").write_text(
            f"VALUE_{index} = {index}\n\n\ndef helper_{index}():\n    return {index}\n",
            encoding="utf-8",
        )


def percentiles(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)

    def at(fraction: float) -> float:
        return round(
            ordered[min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1)], 4
        )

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


def cancellation_probe(attempts: int) -> dict:
    timeout = 0.75
    child_delay = 2.0
    observations: list[dict] = []
    for _ in range(attempts):
        with tempfile.TemporaryDirectory(prefix="codeproof-cancel-") as directory:
            root = Path(directory)
            parent_marker = root / "parent-survived.txt"
            grandchild_marker = root / "grandchild-survived.txt"
            child_code = (
                "import time\n"
                f"time.sleep({child_delay})\n"
                f"open({str(grandchild_marker)!r}, 'w').write('child survived')\n"
            )
            parent_code = (
                "import subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, '-c', {child_code!r}])\n"
                f"time.sleep({child_delay + 1})\n"
                f"open({str(parent_marker)!r}, 'w').write('parent survived')\n"
            )
            try:
                run_bounded(
                    [sys.executable, "-c", parent_code],
                    timeout=timeout,
                    max_output_bytes=4096,
                )
                timed_out = False
            except subprocess.TimeoutExpired:
                timed_out = True
            deadline = time.monotonic() + child_delay + 1.5
            while (
                time.monotonic() < deadline
                and not parent_marker.exists()
                and not grandchild_marker.exists()
            ):
                time.sleep(0.05)
            observations.append(
                {
                    "timed_out": timed_out,
                    "parent_survived": parent_marker.exists(),
                    "grandchild_survived": grandchild_marker.exists(),
                }
            )
    return {
        "attempts": attempts,
        "timeout_seconds": timeout,
        "grandchild_delay_seconds": child_delay,
        "observations": observations,
    }


def benchmark(files: int, runs: int) -> dict:
    config = Config(
        required_tools=[],
        source_paths=["src"],
        checks={"syntax": CheckConfig()},
        cache_enabled=False,
    )
    with tempfile.TemporaryDirectory(prefix="codeproof-scale-") as directory:
        root = Path(directory)
        make_fixture(root, files)
        metrics = {
            "discovery_seconds": measure(
                lambda: list(python_files(root, ["src"])), runs
            ),
            "fingerprint_seconds": measure(
                lambda: workspace_fingerprint(root, config), runs
            ),
            "scan_seconds": measure(lambda: scan(root, config), runs),
        }
    return {
        "python": platform.python_version(),
        "platform": sys.platform,
        "files": files,
        "runs": runs,
        "metrics": metrics,
        "cancellation": cancellation_probe(runs),
        "limits": list(LIMITS),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--files", type=int, default=5000, help="generated Python files"
    )
    parser.add_argument(
        "--runs", type=int, default=3, help="timed repetitions per case"
    )
    parser.add_argument("--output", type=Path, help="write JSON results to this path")
    args = parser.parse_args()
    if args.files < 1000:
        parser.error("--files must be at least 1000")
    if args.runs < 2:
        parser.error("--runs must be at least 2")
    rendered = json.dumps(benchmark(args.files, args.runs), indent=2)
    print(rendered)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
