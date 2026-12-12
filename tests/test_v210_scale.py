"""v2.1 scale: parallel aggregate equivalence, aggregate SARIF, cache races."""

import json

import pytest
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.monorepo import aggregate, sarif, write
from codeproof.workspace import AGGREGATE_FORMATS

runner = CliRunner()


def _project(root, name, *, broken=False, policy=None):
    project = root / name
    (project / "src").mkdir(parents=True)
    (project / "pyproject.toml").write_text(
        f'[project]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (project / ".codeproof.yml").write_text(
        policy
        or (
            "required_tools: []\nfail_under: 50\nsource_paths: [src]\ntest_paths: [tests]\n"
            "checks:\n"
            "  syntax: {weight: 100}\n"
            "  imports: {enabled: false}\n"
            "  ruff: {enabled: false}\n"
            "  mypy: {enabled: false}\n"
            "  pytest: {enabled: false}\n"
            "  bandit: {enabled: false}\n"
            "  semgrep: {enabled: false}\n"
        ),
        encoding="utf-8",
    )
    (project / "src" / "a.py").write_text(
        "def broken(:\n" if broken else "x = 1\n", encoding="utf-8"
    )
    return project


@pytest.fixture
def monorepo(tmp_path):
    _project(tmp_path, "proj-a")
    _project(tmp_path, "proj-b", broken=True)
    _project(tmp_path, "proj-c")
    _project(tmp_path, "proj-d", broken=True)
    return tmp_path


def _summary(report):
    return [
        (
            item.name,
            item.report.score,
            item.report.policy_passed,
            sum(len(result.findings) for result in item.report.results),
        )
        for item in report.projects
    ]


def test_parallel_aggregate_matches_serial(monorepo):
    serial = aggregate(monorepo, jobs=1)
    parallel = aggregate(monorepo, jobs=3)
    assert _summary(parallel) == _summary(serial)
    assert [item.name for item in parallel.projects] == [
        "proj-a",
        "proj-b",
        "proj-c",
        "proj-d",
    ]
    assert parallel.score == serial.score
    assert parallel.policy_passed is False
    assert parallel.counts == serial.counts


def test_aggregate_jobs_validation(monorepo):
    with pytest.raises(ValueError, match="jobs must be between 1 and 8"):
        aggregate(monorepo, jobs=9)
    with pytest.raises(ValueError, match="jobs must be between 1 and 8"):
        aggregate(monorepo, jobs=0)


def test_parallel_aggregate_error_follows_project_order(tmp_path):
    _project(
        tmp_path,
        "aaa",
        policy="fail_under: notanumber\nsource_paths: [src]\ntest_paths: [tests]\n",
    )
    _project(
        tmp_path,
        "bbb",
        policy="jobs: 99\nsource_paths: [src]\ntest_paths: [tests]\n",
    )
    with pytest.raises(ValueError) as caught:
        aggregate(tmp_path, jobs=2)
    assert "fail_under" in str(caught.value)


def test_parallel_aggregate_with_cache_is_consistent(tmp_path):
    # Identical projects produce identical cache keys: concurrent saves must
    # not corrupt entries (unique temp files per thread/process).
    _project(tmp_path, "same-a")
    _project(tmp_path, "same-b")
    report = aggregate(tmp_path, jobs=2, cache=True)
    assert [item.name for item in report.projects] == ["same-a", "same-b"]
    # Cache entries live per project; every entry in both must parse.
    entries = []
    for name in ("same-a", "same-b"):
        cache_dir = tmp_path / name / ".codeproof" / "cache"
        entries.extend(cache_dir.glob("*.json") if cache_dir.is_dir() else [])
    assert entries
    for entry in entries:
        json.loads(entry.read_text(encoding="utf-8"))  # every entry parses


def test_aggregate_sarif_write_and_schema(monorepo):
    report = aggregate(monorepo, jobs=2)
    document = sarif(report)
    assert document["version"] == "2.1.0"
    assert len(document["runs"]) == 4
    assert document["runs"][0]["properties"] == {"project": "proj-a", "path": "proj-a"}
    total_results = sum(len(run["results"]) for run in document["runs"])
    assert total_results == 2  # one syntax error each in proj-b and proj-d

    made = write(report, monorepo / "out", "sarif")
    assert [path.name for path in made] == ["codeproof-workspace-report.sarif"]
    assert json.loads(made[0].read_text(encoding="utf-8")) == document

    from pathlib import Path

    schema_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "codeproof"
        / "schemas"
        / "sarif-2.1.0.json"
    )
    assert schema_path.is_file()
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(document, schema)


def test_aggregate_sarif_only_when_requested(monorepo):
    report = aggregate(monorepo)
    made = write(report, monorepo / "out-all", "all")
    assert {path.suffix for path in made} == {".json", ".md", ".html"}
    assert "sarif" in AGGREGATE_FORMATS


def test_aggregate_cli_sarif_format(monorepo):
    result = runner.invoke(
        app, ["aggregate", str(monorepo), "--format", "sarif", "--jobs", "2"]
    )
    assert result.exit_code in (0, 1)  # proj-b/proj-d fail policy by design
    written = monorepo / ".codeproof" / "reports" / "codeproof-workspace-report.sarif"
    assert written.is_file()
    document = json.loads(written.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert len(document["runs"]) == 4
