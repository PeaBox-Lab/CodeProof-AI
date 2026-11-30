"""Optional native desktop shell for the local workspace.

The desktop window loads the exact same loopback server and assets as the browser
launch, so both modes have the same features. Only the window chrome and the
"Open terminal window" bridge are native. ``pywebview`` is optional; the CLI
reports a clear install hint when it is missing.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
import threading
from pathlib import Path

from .advice import full_command
from .config import load
from .workspace import DEFAULT_RETENTION, Workspace, make_server, select_command


def applescript_quote(value: str) -> str:
    """Quote a string for an AppleScript ``do script`` command."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _cmd_display(command: str) -> str:
    """Escape a literal command for ``cmd /K echo`` without expanding metacharacters."""
    escaped = []
    for char in command:
        if char in "^&|<>":
            escaped.append("^" + char)
        elif char == "%":
            escaped.append("%%")
        else:
            escaped.append(char)
    return "echo " + "".join(escaped)


def terminal_display(command: str, platform: str | None = None) -> str:
    """Return a read-only shell line that prints ``command`` for human review."""
    if (platform or sys.platform) == "win32":
        return _cmd_display(command)
    return f"printf '\\n%s\\n\\n' {shlex.quote(command)}"


def terminal_launcher(command: str, platform: str | None = None) -> list[str]:
    """Build a platform command that opens a new terminal showing ``command``."""
    name = platform or sys.platform
    display = terminal_display(command, name)
    if name == "win32":
        return ["cmd", "/K", display]
    if name == "darwin":
        script = 'tell application "Terminal" to do script ' + applescript_quote(
            display
        )
        return ["osascript", "-e", script]
    candidates = (
        "x-terminal-emulator",
        "gnome-terminal",
        "xfce4-terminal",
        "konsole",
        "xterm",
    )
    for candidate in candidates:
        executable = shutil.which(candidate)
        if not executable:
            continue
        if candidate == "gnome-terminal":
            return [executable, "--", "bash", "-lc", display]
        return [executable, "-e", "bash", "-lc", display]
    raise RuntimeError(
        "No terminal emulator was found. Install one, or use 'Try here' instead."
    )


def open_terminal(command: str, cwd: Path, platform: str | None = None) -> None:
    """Start a detached terminal window; the command is displayed, not auto-run."""
    argv = terminal_launcher(command, platform)
    if (platform or sys.platform) == "win32":
        flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
        subprocess.Popen(  # noqa: S603 - argv is built locally
            argv, cwd=str(cwd), creationflags=flags
        )
    else:
        subprocess.Popen(  # noqa: S603 - argv is built locally
            argv, cwd=str(cwd), start_new_session=True
        )


class Api:
    """Small JS bridge exposed only inside the native desktop window."""

    def __init__(self, workspace: Workspace):
        self.workspace = workspace

    def choose_folder(self) -> dict[str, object]:
        """Return a folder selected with the native dialog, if the user picks one."""
        try:
            import webview  # type: ignore[import-not-found]

            result = webview.windows[0].create_file_dialog(webview.FOLDER_DIALOG)
            path = result[0] if isinstance(result, (list, tuple)) else result
            if not path:
                return {"ok": False, "cancelled": True}
            return {"ok": True, "path": str(path)}
        except Exception as exc:  # bridge errors must not break the window
            return {"ok": False, "error": str(exc)}

    def open_terminal(self, run: str, action: int, command: int) -> dict[str, object]:
        try:
            spec = select_command(self.workspace, run, int(action), int(command))
            text = full_command(str(spec["command"]), self.workspace.root, sys.platform)
            open_terminal(text, self.workspace.root, sys.platform)
            return {"ok": True, "command": text}
        except Exception as exc:  # bridge errors must not break the window
            return {"ok": False, "error": str(exc)}


def launch(
    root: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    allowed_host: str | None = None,
    allowed_roots: list[Path] | tuple[Path, ...] | None = None,
    clone_root: Path | None = None,
    title: str = "CodeProof",
    retention: int = DEFAULT_RETENTION,
) -> None:
    """Serve the local workspace and open it in a native window."""
    try:
        import webview  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - depends on optional extra
        raise RuntimeError(
            "Desktop mode needs pywebview. Install it with "
            "\"python -m pip install 'codeproof-ai[desktop]'\" "
            "or launch the browser workspace instead."
        ) from exc

    directory = root.resolve()
    load(directory)
    workspace = Workspace(
        directory,
        retention=retention,
        allowed_roots=allowed_roots,
        clone_root=clone_root,
    )
    workspace.desktop = True
    server = make_server(workspace, host=host, port=port, allowed_host=allowed_host)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://{host}:{port}/"
    try:
        window = webview.create_window(
            f"{title} · {directory.name}",
            url,
            js_api=Api(workspace),
            width=1360,
            height=900,
            min_size=(960, 640),
        )
        # Silence a lint false positive: the window handle keeps the API alive.
        _ = window
        webview.start()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
