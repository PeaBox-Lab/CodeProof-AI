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
import tracemalloc
from contextlib import contextmanager
from pathlib import Path

from codeproof import core
from codeproof.cache import workspace_fingerprint
from codeproof.config import CheckConfig, Config
from codeproof.core import scan
from codeproof.files import python_files
from codeproof.models import CheckResult, Status
from codeproof.reporting import html as render_html
from codeproof.reporting import markdown, sarif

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


def peak_traced_bytes(action) -> int:
    """Return the Python heap peak for one action; this is not process RSS."""
    tracemalloc.start()
    try:
        action()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak


def report_sizes(report) -> dict[str, int]:
    """Measure UTF-8 bytes produced by the existing report renderers."""
    return {
        "json": len(report.model_dump_json(indent=2).encode("utf-8")),
        "markdown": len(markdown(report).encode("utf-8")),
        "html": len(render_html(report).encode("utf-8")),
        "sarif": len(json.dumps(sarif(report), indent=2).encode("utf-8")),
    }


@contextmanager
def patched_core(**replacements):
    """Temporarily replace core helpers for deterministic benchmark scenarios."""
    originals = {name: getattr(core, name) for name in replacements}
    for name, value in replacements.items():
        setattr(core, name, value)
    try:
        yield
    finally:
        for name, value in originals.items():
            setattr(core, name, value)


def forced_adapter_errors(root: Path, cfg, rounds: int = 5) -> dict:
    """Count errors when every adapter call deliberately fails."""

    def fail(name, root, cfg, timeout, sources, tests, max_output_bytes):
        return CheckResult(
            name=name,
            status=Status.error,
            summary="forced benchmark adapter error",
            evidence={"adapter_error": True},
        )

    results = []
    with patched_core(run=fail, _tool_version=lambda name: None):
        for _ in range(rounds):
            results.append(core.scan(root, cfg))
    total = sum(len(report.results) for report in results)
    errors = sum(
        1
        for report in results
        for result in report.results
        if result.status == Status.error
    )
    return {
        "rounds": rounds,
        "results": total,
        "errors": errors,
        "rate": round(errors / total, 4) if total else 0.0,
    }


def policy_decisions(root: Path) -> dict:
    """Record pass rates for missing optional and required tools."""

    def decide(required: list[str]) -> dict:
        cfg = Config(
            required_tools=required,
            fail_under=70,
            source_paths=["src"],
            checks={
                "syntax": CheckConfig(weight=100),
                "ruff": CheckConfig(weight=1),
            },
        )

        def mixed(name, root, cfg, timeout, sources, tests, max_output_bytes):
            status = Status.passed if name == "syntax" else Status.unavailable
            return CheckResult(name=name, status=status, summary="benchmark fixture")

        with patched_core(run=mixed, _tool_version=lambda name: None):
            report = core.scan(root, cfg)
        return {
            "expected_pass": not required,
            "policy_passed": report.policy_passed,
            "score": report.score,
            "excluded_optional": [
                result.name
                for result in report.results
                if result.status == Status.unavailable and not result.required
            ],
        }

    return {
        "optional_unavailable": decide([]),
        "required_unavailable": decide(["ruff"]),
    }


def benchmark(runs: int) -> dict:
    config = Config(
        required_tools=[],
        source_paths=["src"],
        checks={"syntax": CheckConfig()},
        cache_enabled=False,
    )
    cached = config.model_copy(deep=True)
    cached.cache_enabled = True
    results: dict[str, dict] = {}
    small_report = None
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
                return scan(current, config)

            def cached_scan(current=target):
                scan(current, cached)

            results[label] = {
                "files": files,
                "discovery_seconds": measure(discover, runs),
                "fingerprint_seconds": measure(fingerprint, runs),
                "scan_seconds": measure(fresh_scan, runs),
                "cached_scan_seconds": measure(cached_scan, runs),
                "peak_traced_bytes": peak_traced_bytes(
                    lambda current=target: scan(current, config)
                ),
            }
            if label == "small":
                small_report = fresh_scan()

        sizes = report_sizes(small_report) if small_report is not None else {}
        behavior_cfg = Config(
            required_tools=[],
            source_paths=["src"],
            checks={
                "syntax": CheckConfig(weight=100),
                "ruff": CheckConfig(weight=1),
            },
        )
        adapter_behavior = forced_adapter_errors(root / "small", behavior_cfg)
        decisions = policy_decisions(root / "small")
    return {
        "runs": runs,
        "fixtures": results,
        "memory": {
            "method": "tracemalloc Python heap peak in bytes; not process RSS",
            "fixtures": {
                label: {"scan_peak_bytes": item["peak_traced_bytes"]}
                for label, item in results.items()
            },
        },
        "report_sizes_bytes": sizes,
        "adapter_behavior": adapter_behavior,
        "policy_decisions": decisions,
        "limits": [
            "Synthetic fixtures and syntax-only scans; not a checker benchmark.",
            "tracemalloc sees Python allocations only, not native memory or OS RSS.",
            "Adapter failures and missing tools are scripted scenarios, not live tool rates.",
        ],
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
