"""Bounded, cancellable subprocess execution.

``subprocess.run(capture_output=True)`` keeps every byte until the child exits.
That is unsafe for tools which can emit large volumes of diagnostics, and its
timeout kills only the direct child. This module drains both pipes into fixed
size tail buffers and, on timeout, terminates the whole process tree.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
from collections import deque
from dataclasses import dataclass
from typing import Any, BinaryIO

CHUNK = 8192


@dataclass
class BoundedRun:
    stdout: str
    stderr: str
    returncode: int
    truncated: bool = False
    bytes_seen: int = 0


class _TailBuffer:
    """Keep at most ``limit`` characters, discarding the oldest chunk."""

    def __init__(self, limit: int) -> None:
        self.limit = max(1, limit)
        self._parts: deque[str] = deque()
        self._size = 0
        self.total = 0
        self.truncated = False

    def feed(self, chunk: str) -> None:
        if not chunk:
            return
        self.total += len(chunk)
        if len(chunk) >= self.limit:
            # A single oversized chunk keeps only its tail. Dropping whole
            # chunks here could otherwise empty a small-limit buffer (for
            # example a 4096-byte version probe fed one 8192-byte read).
            self._parts = deque([chunk[-self.limit :]])
            self._size = self.limit
            self.truncated = self.total > self.limit
            return
        self._parts.append(chunk)
        self._size += len(chunk)
        while self._size > self.limit:
            removed = self._parts.popleft()
            self._size -= len(removed)
            self.truncated = True

    def text(self) -> str:
        return "".join(self._parts)


def kill_tree(proc: subprocess.Popen) -> None:
    """Best-effort termination of a process and everything it spawned."""
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        # start_new_session makes the child a process-group leader.
        targets = [proc.pid]
        try:
            if proc.poll() is None:
                targets.append(os.getpgid(proc.pid))
        except (OSError, ProcessLookupError):
            pass
        for target in targets:
            try:
                os.killpg(target, signal.SIGKILL)
                return
            except (OSError, ProcessLookupError):
                continue
    try:
        proc.kill()
    except OSError:
        pass


def _drain(stream: BinaryIO, buffer: _TailBuffer) -> None:
    try:
        while True:
            chunk = stream.read(CHUNK)
            if not chunk:
                break
            buffer.feed(chunk.decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def run_bounded(
    cmd: list[str],
    *,
    cwd: os.PathLike | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    max_output_bytes: int = 2_000_000,
) -> BoundedRun:
    """Run a command with bounded output capture and full tree cancellation.

    Raises ``subprocess.TimeoutExpired`` on timeout (with the partial output
    attached) and lets ``OSError`` from process creation propagate, matching
    the contract of ``subprocess.run`` used by the adapters.
    """
    kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "bufsize": 0,
        "cwd": cwd,
        "env": env,
    }
    if os.name == "posix":
        kwargs["start_new_session"] = True
    elif sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    proc = subprocess.Popen([str(part) for part in cmd], **kwargs)
    stdout, stderr = _TailBuffer(max_output_bytes), _TailBuffer(max_output_bytes)
    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, stdout), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()

    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for reader in readers:
            reader.join(timeout=2)
        raise subprocess.TimeoutExpired(
            cmd, float(timeout or 0), output=stdout.text(), stderr=stderr.text()
        ) from None

    for reader in readers:
        reader.join(timeout=5)
    return BoundedRun(
        stdout=stdout.text(),
        stderr=stderr.text(),
        returncode=proc.returncode if proc.returncode is not None else -1,
        truncated=stdout.truncated or stderr.truncated,
        bytes_seen=stdout.total + stderr.total,
    )
