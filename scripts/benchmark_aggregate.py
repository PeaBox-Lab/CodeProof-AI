"""Measure aggregate-scan wall time at different project-parallelism levels.

Builds a synthetic monorepo (N projects x F files with lint findings so the
checks do real work), then times `codeproof.monorepo.aggregate` serially
(jobs=1) and with project parallelism (jobs=4), reporting medians. This is
the evidence gate for the v2.1 parallel-aggregate change: no speedup is
claimed from theory alone, and results are machine-specific.

Usage: python scripts/benchmark_aggregate.py [--projects 6] [--files 40]
       [--runs 3] [--output docs/performance-aggregate.json]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeproof.monorepo import aggregate  # noqa: E402


def build_fixture(base: Path, projects: int, files: int) -> Path:
    for index in range(projects):
        project = base / f"proj{index}"
        (project / "src").mkdir(parents=True)
        (project / "pyproject.toml").write_text(
            f'[project]\nname = "proj{index}"\nversion = "0.1.0"\n',
            encoding="utf-8",
        )
        (project / ".codeproof.yml").write_text(
            "required_tools: []\nfail_under: 0\nsource_paths: [src]\ntest_paths: [tests]\n"
            "checks:\n  syntax: {weight: 50}\n  ruff: {weight: 50}\n",
            encoding="utf-8",
        )
        for file_index in range(files):
            (project / "src" / f"module{file_index}.py").write_text(
                f"import os\n\n\ndef f{file_index}(value):\n    return value + {file_index}\n",
                encoding="utf-8",
            )
    return base


def time_runs(root: Path, jobs: int, runs: int) -> float:
    samples = []
    for _ in range(runs):
        started = time.perf_counter()
        aggregate(root, jobs=jobs, cache=False)
        samples.append(time.perf_counter() - started)
    return statistics.median(samples)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projects", type=int, default=6)
    parser.add_argument("--files", type=int, default=40)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="codeproof-aggregate-bench-") as tmp:
        root = build_fixture(Path(tmp), args.projects, args.files)
        serial = time_runs(root, jobs=1, runs=args.runs)
        parallel = time_runs(root, jobs=4, runs=args.runs)
    speedup = serial / parallel if parallel > 0 else 0.0
    payload = {
        "projects": args.projects,
        "files_per_project": args.files,
        "runs_per_level": args.runs,
        "serial_seconds_median": round(serial, 2),
        "parallel4_seconds_median": round(parallel, 2),
        "speedup": round(speedup, 2),
        "note": (
            "Synthetic fixture (syntax+ruff checks with findings); "
            "machine-specific wall time, not a guarantee for other check mixes."
        ),
    }
    print(json.dumps(payload, indent=2))
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
