import json

import pytest
import yaml
from typer.testing import CliRunner

from codeproof.cli import app
from codeproof.config import DEFAULT, CheckConfig
from codeproof.monorepo import WorkspaceSpec, discover, projects_for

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
