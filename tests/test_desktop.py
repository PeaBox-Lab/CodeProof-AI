import shlex

from typer.testing import CliRunner

from codeproof.advice import full_command
from codeproof.cli import app
from codeproof.desktop import (
    applescript_quote,
    terminal_display,
    terminal_launcher,
)

runner = CliRunner()


def test_full_command_includes_repository_root():
    assert full_command("ruff check src/a.py", "/repo/my app", "linux") == (
        "cd '/repo/my app' && ruff check src/a.py"
    )
    assert full_command("ruff check src/a.py", r"C:\repo\my app", "win32") == (
        'cd /d "C:\\repo\\my app" && ruff check src/a.py'
    )


def test_terminal_launchers_display_command_without_running_it(monkeypatch):
    command = "cd /d C:\\repo && pytest -q"
    expected = terminal_display(command, "win32")
    assert expected == "echo cd /d C:\\repo ^&^& pytest -q"
    assert terminal_launcher(command, "win32") == ["cmd", "/K", expected]

    mac_command = "cd '/repo' && pytest -q"
    mac_display = terminal_display(mac_command, "darwin")
    mac = terminal_launcher(mac_command, "darwin")
    assert mac[:2] == ["osascript", "-e"]
    assert mac_display == f"printf '\\n%s\\n\\n' {shlex.quote(mac_command)}"
    assert mac[2].startswith('tell application "Terminal" to do script "printf')
    assert mac[2].endswith(applescript_quote(mac_display))

    monkeypatch.setattr("codeproof.desktop.shutil.which", lambda name: "/usr/bin/xterm")
    linux = terminal_launcher(mac_command, "linux")
    assert linux == [
        "/usr/bin/xterm",
        "-e",
        "bash",
        "-lc",
        f"printf '\\n%s\\n\\n' {shlex.quote(mac_command)}",
    ]


def test_applescript_quote_escapes_backslashes_and_quotes():
    assert applescript_quote('say "hi"\\now') == '"say \\"hi\\"\\\\now"'


def test_desktop_help_advertises_same_workspace():
    result = runner.invoke(app, ["desktop", "--help"])
    assert result.exit_code == 0, result.output
    assert "native desktop window" in result.output
    assert "--repo-root" in result.output
    assert "--clones-dir" in result.output
