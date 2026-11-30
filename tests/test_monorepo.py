import json

import pytest
import yaml
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.config import DEFAULT, CheckConfig
from codeproof.monorepo import (
    WorkspaceSpec,
    aggregate,
    capabilities,
    discover,
    project_overview,
    projects_for,
    summary,
)

runner = CliRunner()


def syntax_policy(root, fail_under: float = 100):
    config = DEFAULT.model_copy(deep=True)
    for check in config.checks.values():
        check.enabled = False
    config.checks["syntax"] = CheckConfig(enabled=True, weight=100)
    config.required_tools = []
    config.source_paths = ["."]
    config.test_paths = ["tests"]
    config.fail_under = fail_under
    (root / ".codeproof.yml").write_text(
        yaml.safe_dump(config.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )


def two_project_repo(tmp_path):
    root = tmp_path / "repo"
    for name in ("api", "worker"):
        project = root / "services" / name
        project.mkdir(parents=True)
        (project / "tests").mkdir()
        syntax_policy(project)
        source = "x = 1\n" if name == "api" else "def broken(:\n"
        (project / "app.py").write_text(source, encoding="utf-8")
    manifest = root / ".codeproof-workspace.yml"
    manifest.write_text(
        """version: 1
fail_under: 100
projects:
  - name: api
    path: services/api
  - name: worker
    path: services/worker
""",
        encoding="utf-8",
    )
    return root, manifest


def test_discovery_finds_markers_and_skips_excluded(tmp_path):
    root = tmp_path / "repo"
    (root / "services/api").mkdir(parents=True)
    (root / "services/api/pyproject.toml").write_text("[project]\nname='api'\n")
    (root / "tools/web").mkdir(parents=True)
    (root / "tools/web/setup.py").write_text("from setuptools import setup\n")
    (root / ".venv/pkg").mkdir(parents=True)
    (root / ".venv/pkg/pyproject.toml").write_text("[project]\nname='venv'\n")
    found = discover(root)
    paths = {item["path"] for item in found}
    assert paths == {"services/api", "tools/web"}
    assert all(item["weight"] == 1 for item in found)


def test_manifest_validation_rejects_escape_and_duplicates(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(ValueError):
        WorkspaceSpec.model_validate(
            {"projects": [{"name": "api", "path": "../outside"}]}
        )
    with pytest.raises(ValueError):
        WorkspaceSpec.model_validate(
            {
                "projects": [
                    {"name": "api", "path": "a"},
                    {"name": "api", "path": "b"},
                ]
            }
        )
    manifest = root / ".codeproof-workspace.yml"
    manifest.write_text(
        "projects:\n  - name: api\n    path: ../outside\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="stay inside"):
        projects_for(root, manifest)


def test_projects_command_lists_manifest_entries(tmp_path):
    root, _ = two_project_repo(tmp_path)
    result = runner.invoke(app, ["projects", str(root), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["source"] == "manifest"
    assert [item["name"] for item in payload["projects"]] == ["api", "worker"]


def test_aggregate_reports_each_project_without_averaging_away_failures(tmp_path):
    root, _ = two_project_repo(tmp_path)
    failed = runner.invoke(app, ["aggregate", str(root), "--format", "json"])
    assert failed.exit_code == 1, failed.output
    report = json.loads(
        (root / ".codeproof/reports/codeproof-workspace-report.json").read_text(
            encoding="utf-8"
        )
    )
    assert report["schema_version"] == "1.0"
    assert report["kind"] == "codeproof-workspace"
    assert report["counts"]["passed"] == 1
    assert report["counts"]["failed"] == 1
    assert report["policy_passed"] is False
    assert report["fail_under"] == 100
    assert any("cannot offset" in text for text in report["limitations"])
    assert report["projects"][0]["policy_source"] == "services/api/.codeproof.yml"

    targeted = runner.invoke(
        app,
        [
            "aggregate",
            str(root),
            "--project",
            "api",
            "--format",
            "all",
        ],
    )
    assert targeted.exit_code == 0, targeted.output
    single = json.loads(
        (root / ".codeproof/reports/codeproof-workspace-report.json").read_text(
            encoding="utf-8"
        )
    )
    assert len(single["projects"]) == 1
    assert single["policy_passed"] is True
    markdown = (root / ".codeproof/reports/codeproof-workspace-report.md").read_text(
        encoding="utf-8"
    )
    viewer = (root / ".codeproof/reports/codeproof-workspace-report.html").read_text(
        encoding="utf-8"
    )
    assert "| Project | Path | Score |" in markdown
    assert "codeproof-workspace-data" in viewer
    assert "http://" not in viewer and "https://" not in viewer
    assert (
        runner.invoke(app, ["aggregate", str(root), "--project", "missing"]).exit_code
        == 2
    )


def test_project_overview_reports_consent_without_scanning(tmp_path):
    root, _ = two_project_repo(tmp_path)
    overview = project_overview(root)
    assert overview["source"] == "manifest"
    assert overview["manifest"] == ".codeproof-workspace.yml"
    assert overview["max_projects"] == 50
    assert [item["name"] for item in overview["projects"]] == ["api", "worker"]
    assert all(
        not item["execution"] and not item["network"] for item in overview["projects"]
    )
    assert all(
        item["policy_source"] == f"services/{item['name']}/.codeproof.yml"
        for item in overview["projects"]
    )


def test_capabilities_detect_execution_and_network_opt_ins(tmp_path):
    config = DEFAULT.model_copy(deep=True)
    for check in config.checks.values():
        check.enabled = False
    config.checks["pytest"] = CheckConfig(enabled=True)
    enabled, execution, network = capabilities(config, tmp_path)
    assert enabled == ["pytest"]
    assert execution is True
    assert network is False

    config.checks["semgrep"] = CheckConfig(enabled=True, config="auto")
    _, _, network = capabilities(config, tmp_path)
    assert network is True

    config.checks["semgrep"] = CheckConfig(enabled=True, config="rules.yml")
    (tmp_path / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    _, _, network = capabilities(config, tmp_path)
    assert network is False

    config.checks["semgrep"] = CheckConfig(enabled=True, config="p/python")
    _, _, network = capabilities(config, tmp_path)
    assert network is True

    config.checks["semgrep"] = CheckConfig(enabled=False)
    config.checks["syntax"] = CheckConfig(enabled=True)
    _, execution, network = capabilities(config, tmp_path)
    assert execution is True  # pytest is still enabled
    assert network is False


def test_project_overview_checks_local_rules_in_each_project_root(tmp_path):
    root = tmp_path / "repo"
    project = root / "app"
    project.mkdir(parents=True)
    (root / ".codeproof-workspace.yml").write_text(
        "projects:\n  - name: app\n    path: app\n", encoding="utf-8"
    )
    (project / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    (project / ".codeproof.yml").write_text(
        "checks:\n  semgrep: {config: rules.yml}\n", encoding="utf-8"
    )

    overview = project_overview(root)
    assert overview["projects"][0]["network"] is False


def test_manifest_bounds_reject_oversized_fields(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(ValueError, match="500 characters"):
        WorkspaceSpec.model_validate(
            {"projects": [{"name": "api", "path": "a/" * 300}]}
        )
    with pytest.raises(ValueError):
        WorkspaceSpec.model_validate(
            {"projects": [{"name": "api", "path": "a", "weight": 10**9}]}
        )


def test_summary_is_bounded_for_untrusted_report_text(tmp_path):
    root, _ = two_project_repo(tmp_path)
    report = aggregate(root, names=["api"])
    report.limitations.append("x" * 5000)
    report.projects[0].policy_source = "p" * 5000
    payload = summary(report)
    assert payload["score"] == report.score
    assert payload["policy_passed"] is True
    assert len(payload["projects"]) == 1
    assert len(payload["projects"][0]["policy_source"]) == 200
    assert len(payload["limitations"]) <= 20
    assert all(len(item) <= 300 for item in payload["limitations"])
