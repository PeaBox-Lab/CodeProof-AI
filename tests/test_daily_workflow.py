"""Daily-driver workflows: format check, findings, trend, watch and hooks."""

import json
import shutil
import sqlite3

import pytest
from typer.testing import CliRunner

from codeproof import adapters
from codeproof.advice import actions_for
from codeproof.cli import app
from codeproof.config import TOOL_INFO, tool_executable
from codeproof.hooks import (
    HookConflict,
    block,
    hook_status,
    install_hook,
    uninstall_hook,
)
from codeproof.models import CheckResult, Finding, ScanReport, Status
from codeproof.reporting import filter_findings, sparkline, write
from codeproof.watch import changed_files, snapshot, watch

runner = CliRunner()
needs_ruff = pytest.mark.skipif(
    shutil.which("ruff") is None, reason="ruff executable not installed"
)


def _report(results=None, score=80.0, passed=True):
    return ScanReport(
        project="demo",
        target=".",
        generated_at="2026-12-12T00:00:00+00:00",
        codeproof_version="test",
        score=score,
        grade="B",
        policy_passed=passed,
        fail_under=70,
        results=results or [],
    )


def _write_report(tmp_path, report):
    destinations = write(report, tmp_path / "reports", "json")
    return destinations[0]


# ---------------------------------------------------------------- format check


def test_format_is_registered_with_ruff_executable():
    assert TOOL_INFO["format"] == (
        "Format",
        "Checks Python formatting with ruff format; never rewrites files",
        "checkers",
    )
    assert tool_executable("format") == "ruff"
    assert tool_executable("ruff") == "ruff"


def test_format_parser_accepts_both_ruff_output_shapes():
    older = "Would reformat: src/a.py\nWould reformat: src/b.py\n2 files would be reformatted\n"
    findings, evidence = adapters.parse_findings_with_evidence("format", older)
    assert [finding.path for finding in findings] == ["src/a.py", "src/b.py"]
    assert evidence["unformatted_files"] == ["src/a.py", "src/b.py"]
    assert all(finding.rule == "format" for finding in findings)

    newer = (
        "unformatted: File would be reformatted\n"
        " --> src\\a.py:1:2\n"
        "  |\n"
        "  - x=1\n"
        "1 + x = 1\n"
        "unformatted: File would be reformatted\n"
        " --> src/b.py:3:1\n"
        "1 file would be reformatted, 1 file already formatted\n"
    )
    findings, evidence = adapters.parse_findings_with_evidence("format", newer)
    assert [finding.path for finding in findings] == ["src\\a.py", "src/b.py"]
    # Duplicate locations and non-format locations do not double-count.
    repeated = older + "Would reformat: src/a.py\n"
    findings, _ = adapters.parse_findings_with_evidence("format", repeated)
    assert [finding.path for finding in findings] == ["src/a.py", "src/b.py"]


def test_doctor_json_includes_format_row():
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    rows = {row["tool"]: row for row in json.loads(result.output)}
    assert rows["format"]["purpose"] == "Format"
    if shutil.which("ruff"):
        assert rows["format"]["available"] is True
        assert rows["format"]["install"] is None
        assert rows["format"]["path"] == shutil.which("ruff")
    else:
        assert rows["format"]["available"] is False
        assert rows["format"]["install"] == "pip install 'codeproof-ai[checkers]'"


@needs_ruff
def test_format_adapter_passes_and_fails_without_writing(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    bad = source / "bad.py"
    bad.write_text("x=1\n")
    result = adapters.run("format", tmp_path, None, 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.failed
    assert [finding.path for finding in result.findings] == ["src\\bad.py"] or [
        finding.path for finding in result.findings
    ] == ["src/bad.py"]
    assert bad.read_text() == "x=1\n"  # the check never rewrites files

    bad.write_text("x = 1\n")
    result = adapters.run("format", tmp_path, None, 30, ["src"], ["tests"], 100_000)
    assert result.status == Status.passed
    assert result.findings == []


@needs_ruff
def test_scan_checks_format_via_cli(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "bad.py").write_text("x=1\n")
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--checks", "format", "--no-next"]
    )
    assert result.exit_code in (0, 1)  # depends on required-gate defaults
    saved = json.loads(
        (tmp_path / ".codeproof/reports/codeproof-report.json").read_text()
    )
    format_result = next(item for item in saved["results"] if item["name"] == "format")
    assert format_result["status"] == "failed"
    assert format_result["evidence"]["unformatted_files"]


def test_advice_for_format_never_suggests_rewriting():
    report = _report(
        results=[
            CheckResult(
                name="format",
                status=Status.failed,
                summary="1 findings",
                findings=[
                    Finding(
                        level="warning",
                        message="would reformat",
                        path="src/a.py",
                        rule="format",
                    )
                ],
            )
        ]
    )
    plan = actions_for(report)
    commands = [command for action in plan["actions"] for command in action["commands"]]
    assert commands
    assert all(
        "ruff format --check" in command or "codeproof" in command
        for command in commands
    )


# -------------------------------------------------------------------- findings


def _findings_report():
    return _report(
        results=[
            CheckResult(
                name="ruff",
                status=Status.failed,
                findings=[
                    Finding(
                        level="warning",
                        message="unused import OS",
                        path="src/a.py",
                        line=1,
                        rule="F401",
                    ),
                    Finding(
                        level="error",
                        message="undefined name",
                        path="src/b.py",
                        line=9,
                        rule="F821",
                    ),
                ],
            ),
            CheckResult(
                name="bandit",
                status=Status.failed,
                findings=[
                    Finding(
                        level="high",
                        message="try except pass",
                        path="src/a.py",
                        line=4,
                        rule="B110",
                    ),
                    Finding(
                        level="major",
                        message="hardcoded password",
                        path="tests/test_a.py",
                        rule="B105",
                    ),
                ],
            ),
        ]
    )


def test_filter_findings_combines_filters():
    report = _findings_report()
    assert len(filter_findings(report)) == 4
    assert [item["rule"] for item in filter_findings(report, tool="ruff")] == [
        "F401",
        "F821",
    ]
    # Canonical severity: the alias "major" matches the same findings as "high".
    assert len(filter_findings(report, severity="high")) == 2
    assert len(filter_findings(report, severity="major")) == 2
    assert len(filter_findings(report, severity="error")) == 1
    assert [
        item["rule"] for item in filter_findings(report, path_contains="src/a")
    ] == [
        "F401",
        "B110",
    ]
    assert [item["rule"] for item in filter_findings(report, contains="PASSWORD")] == [
        "B105"
    ]
    assert filter_findings(report, tool="ruff", severity="high") == []


def test_findings_command_text_json_and_validation(tmp_path):
    saved = _write_report(tmp_path, _findings_report())
    result = runner.invoke(app, ["findings", str(saved), "--severity", "high"])
    assert result.exit_code == 0
    assert "2 finding(s) match" in result.output
    assert "B105" in result.output and "B110" in result.output

    result = runner.invoke(app, ["findings", str(saved), "--json", "--tool", "ruff"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["total"] == 2 and payload["truncated"] is False
    assert payload["shown"][0]["severity"] == "warning"

    result = runner.invoke(app, ["findings", str(saved), "--severity", "hihg"])
    assert result.exit_code == 2


# ----------------------------------------------------------------------- trend


def test_sparkline_shapes():
    assert sparkline([]) == ""
    assert sparkline([50.0]) == "▁"
    assert sparkline([0.0, 50.0, 100.0]) == "▁▄█"
    assert sparkline([80.0, 80.0]) == "▁▁"


def _seed_history(tmp_path, rows):
    directory = tmp_path / ".codeproof" / "workspace"
    directory.mkdir(parents=True)
    connection = sqlite3.connect(directory / "history.sqlite3")
    with connection:
        connection.execute(
            "CREATE TABLE runs (id TEXT PRIMARY KEY, created TEXT NOT NULL, status TEXT NOT NULL, "
            "profile TEXT NOT NULL, report TEXT, error TEXT, score REAL, passed INTEGER, findings INTEGER)"
        )
        for index, score in enumerate(rows):
            connection.execute(
                "INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    f"run-{index}",
                    f"2026-12-{index + 1:02d}T00:00:00+00:00",
                    "completed",
                    "quality",
                    None,
                    None,
                    score,
                    1 if score >= 70 else 0,
                    3,
                ),
            )
    connection.close()


def test_trend_command_reports_delta_and_sparkline(tmp_path):
    _seed_history(tmp_path, [60.0, 75.0, 90.0])
    result = runner.invoke(app, ["trend", str(tmp_path), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["first_score"] == 60.0
    assert payload["last_score"] == 90.0
    assert payload["delta"] == 30.0
    assert payload["sparkline"] == "▁▄█"
    assert [run["score"] for run in payload["runs"]] == [60.0, 75.0, 90.0]

    result = runner.invoke(app, ["trend", str(tmp_path)])
    assert result.exit_code == 0
    assert "change +30" in result.output


def test_trend_command_without_history_is_friendly(tmp_path):
    result = runner.invoke(app, ["trend", str(tmp_path)])
    assert result.exit_code == 0
    assert "No saved workspace history" in result.output


# ----------------------------------------------------------------------- watch


def test_snapshot_detects_add_modify_and_remove(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    watched = source / "a.py"
    watched.write_text("x = 1\n")
    before, truncated = snapshot(tmp_path, ["src"])
    assert not truncated and "src/a.py" in before

    watched.write_text("x = 22\n")  # different size: deterministic change signal
    after, _ = snapshot(tmp_path, ["src"])
    assert changed_files(before, after) == ["src/a.py"]

    (source / "b.py").write_text("y = 1\n")
    grown, _ = snapshot(tmp_path, ["src"])
    assert changed_files(after, grown) == ["src/b.py"]

    grown.pop("src/b.py")
    assert changed_files(after, grown) == []


def test_watch_loop_rescans_after_change_and_stops_at_max_runs(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    target = source / "a.py"
    target.write_text("x = 1\n")
    seen_changes: list[list[str]] = []
    calls = {"sleep": 0}

    def fake_sleep(_seconds):
        calls["sleep"] += 1
        if calls["sleep"] > 100:
            raise AssertionError("watch loop did not progress")
        if calls["sleep"] == 1:
            # Different size (not just mtime) so detection cannot depend on
            # filesystem timestamp resolution.
            target.write_text("x = 22222\n")

    def scan_once():
        return _report()

    summary = watch(
        tmp_path,
        ["src"],
        scan_once,
        interval=0.1,
        debounce=0.1,
        max_runs=2,
        sleep=fake_sleep,
        on_change=seen_changes.append,
    )
    assert summary["runs"] == 2
    assert summary["last_passed"] is True
    assert seen_changes == [["src/a.py"]]


def test_watch_propagates_keyboard_interrupt(tmp_path):
    (tmp_path / "src").mkdir()
    with pytest.raises(KeyboardInterrupt):
        watch(
            tmp_path,
            ["src"],
            lambda: _report(),
            interval=0.1,
            debounce=0,
            sleep=lambda _seconds: (_ for _ in ()).throw(KeyboardInterrupt),
        )


@needs_ruff
def test_watch_command_max_runs_exits_zero(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x = 1\n")
    result = runner.invoke(
        app,
        ["watch", str(tmp_path), "--checks", "syntax", "--max-runs", "1", "--no-next"],
    )
    assert result.exit_code == 0
    assert "Watch finished after 1 scan(s)" in result.output


# ----------------------------------------------------------------------- hook


def _git_repo(tmp_path):
    hooks = tmp_path / ".git" / "hooks"
    hooks.mkdir(parents=True)
    return hooks / "pre-commit"


def test_hook_install_status_update_uninstall(tmp_path):
    hook = _git_repo(tmp_path)
    assert hook_status(tmp_path)["state"] == "not-installed"

    result = install_hook(tmp_path, "fast")
    assert result["action"] == "created"
    text = hook.read_text()
    assert text.startswith("#!/bin/sh\n")
    assert "codeproof scan . --preset fast" in text
    assert hook_status(tmp_path)["state"] == "installed"

    install_hook(tmp_path, "balanced")
    text = hook.read_text()
    assert "--preset balanced" in text
    assert text.count("# >>> codeproof >>>") == 1
    assert text.count("# <<< codeproof <<<") == 1

    # Content the user added around the block survives an uninstall.
    hook.write_text(text + "\necho user-added\n")
    result = uninstall_hook(tmp_path)
    assert result["action"] == "block-removed"
    assert "echo user-added" in hook.read_text()
    assert "codeproof scan" not in hook.read_text()

    # The user's remaining line makes the hook unmanaged again: reinstalling
    # must refuse rather than overwrite it.
    with pytest.raises(HookConflict):
        install_hook(tmp_path, "fast")

    hook.write_text("#!/bin/sh\n")
    install_hook(tmp_path, "fast")
    result = uninstall_hook(tmp_path)
    assert result["action"] == "file-removed"
    assert not hook.exists()
    assert hook_status(tmp_path)["state"] == "not-installed"


def test_hook_refuses_to_overwrite_unmanaged_hook(tmp_path):
    hook = _git_repo(tmp_path)
    hook.write_text("#!/bin/sh\necho mine\n")
    assert hook_status(tmp_path)["state"] == "unmanaged"
    with pytest.raises(HookConflict):
        install_hook(tmp_path, "fast")
    assert hook.read_text() == "#!/bin/sh\necho mine\n"
    assert "codeproof scan" in block("fast")


def test_hook_outside_git_repository_errors(tmp_path):
    assert hook_status(tmp_path)["state"] == "no-git"
    with pytest.raises(ValueError, match="No .git repository"):
        install_hook(tmp_path, "fast")
    with pytest.raises(ValueError, match="Unknown preset"):
        install_hook(tmp_path, "nope")


def test_hook_cli_lifecycle(tmp_path):
    _git_repo(tmp_path)
    result = runner.invoke(app, ["hook", "install", str(tmp_path)])
    assert result.exit_code == 0
    assert (
        "Hook created" in result.output.replace("\n", " ")
        or "Hook created" in result.output
    )
    result = runner.invoke(app, ["hook", "status", str(tmp_path), "--json"])
    assert result.exit_code == 0
    assert json.loads(result.output)["state"] == "installed"
    result = runner.invoke(app, ["hook", "uninstall", str(tmp_path)])
    assert result.exit_code == 0
    result = runner.invoke(app, ["hook", "status", str(tmp_path)])
    assert "not-installed" in result.output
