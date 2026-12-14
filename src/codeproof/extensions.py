"""Stable extension API for custom CodeProof checks (contract version 1.0).

Adapters emit the same :class:`~codeproof.models.CheckResult` model as built-in
checks. Runners only schedule adapter execution, so the policy, score, severity
gate and report schema remain unchanged. Nothing is loaded from a repository:
third-party adapters are installed packages resolved by an explicit entry point
name in a policy (``plugins:``) or on the CLI (``--plugin``).
"""

from __future__ import annotations

import importlib.metadata as metadata
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .models import CheckResult, Status

EXTENSION_API_VERSION = "1.0"
ENTRY_POINT_GROUP = "codeproof.adapters"
MAX_WORKERS = 8
NAME_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,39}$")


@dataclass(frozen=True)
class AdapterContext:
    """Read-only inputs supplied to an adapter for one check."""

    root: Path
    config: str | None = None
    timeout: int = 300
    sources: tuple[str, ...] = ("src",)
    tests: tuple[str, ...] = ("tests",)
    max_output_bytes: int = 2_000_000

    def source_list(self) -> list[str]:
        return list(self.sources)

    def test_list(self) -> list[str]:
        return list(self.tests)


@runtime_checkable
class Adapter(Protocol):
    """Stable contract for a CodeProof check."""

    name: str
    purpose: str
    description: str
    install_extra: str | None
    cacheable: bool
    network: bool
    executes_code: bool

    def run(self, context: AdapterContext) -> CheckResult: ...

    def version(self) -> str | None: ...

    def available(self) -> bool: ...


@dataclass(frozen=True)
class AdapterInfo:
    """Serializable description used by CLI/GUI tool lists."""

    name: str
    purpose: str
    description: str
    install_extra: str | None
    cacheable: bool
    network: bool
    executes_code: bool
    source: str
    available: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "purpose": self.purpose,
            "description": self.description,
            "install_extra": self.install_extra,
            "cacheable": self.cacheable,
            "network": self.network,
            "executes_code": self.executes_code,
            "source": self.source,
            "available": self.available,
        }


def _valid_name(name: str) -> str:
    if not NAME_PATTERN.fullmatch(name):
        raise ValueError(
            f"Invalid adapter name '{name}': use 1-40 lowercase letters, digits or '-', starting with a letter"
        )
    return name


def _bounded_version(executable: str) -> str | None:
    try:
        from .process import run_bounded

        result = run_bounded(
            [executable, "--version"], timeout=2, max_output_bytes=4096
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (result.stdout or result.stderr or "").strip()
    return output.splitlines()[0].strip() if output else None


class CommandAdapter:
    """Adapter for an external executable with bounded output and safe failure.

    Third-party adapters can subclass this or simply configure an instance.
    The command builder never receives repository code as text; it receives
    :class:`AdapterContext` so paths, timeout and capture limits stay under the
    engine's control.
    """

    def __init__(
        self,
        *,
        name: str,
        purpose: str,
        description: str = "",
        executable: str | None = None,
        command: Callable[[AdapterContext], Sequence[str]] | None = None,
        parse: Callable[[str, AdapterContext], list[Any]] | None = None,
        install_extra: str | None = None,
        cacheable: bool = False,
        network: bool = False,
        executes_code: bool = False,
    ) -> None:
        self.name = _valid_name(name)
        self.purpose = purpose
        self.description = description
        self.executable = executable or name
        self.install_extra = install_extra
        self.cacheable = cacheable
        self.network = network
        self.executes_code = executes_code
        self._command = command
        self._parse = parse

    def build_command(self, context: AdapterContext) -> list[str]:
        command = (
            self._command(context)
            if self._command is not None
            else [self.executable, *context.source_list()]
        )
        return [str(value) for value in command]

    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def version(self) -> str | None:
        return _bounded_version(self.executable) if self.available() else None

    def parse(self, output: str, context: AdapterContext) -> list[Any]:
        return self._parse(output, context) if self._parse is not None else []

    def run(self, context: AdapterContext) -> CheckResult:
        from .process import run_bounded

        command = self.build_command(context)
        if not self.available():
            return CheckResult(
                name=self.name,
                status=Status.unavailable,
                command=command,
                summary=f"{self.executable} is not installed",
            )
        started = time.perf_counter()
        try:
            result = run_bounded(
                command,
                cwd=context.root,
                timeout=context.timeout,
                max_output_bytes=context.max_output_bytes,
                env={**os.environ, "NO_COLOR": "1"},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return CheckResult(
                name=self.name,
                status=Status.error,
                command=command,
                duration_seconds=round(time.perf_counter() - started, 3),
                summary=(
                    f"timed out after {context.timeout}s"
                    if isinstance(exc, subprocess.TimeoutExpired)
                    else str(exc)
                ),
            )
        evidence: dict[str, Any] = {}
        try:
            findings = self.parse(result.stdout or "", context)
        except Exception as exc:
            # A third-party parser must never abort the whole scan. Raw output
            # remains in the report so reviewers can see what failed to parse.
            findings = []
            evidence["parse_error"] = str(exc)[:500]
        if result.truncated:
            evidence["output_truncated"] = True
        summary = (
            f"{len(findings)} findings"
            if findings
            else (
                "passed"
                if result.returncode == 0
                else "Check failed; expand output for details"
            )
        )
        if result.truncated:
            summary += f" (output limited to {context.max_output_bytes} bytes)"
        combined = (result.stdout or "") + (
            "\n" + result.stderr if result.stderr else ""
        )
        return CheckResult(
            name=self.name,
            status=Status.passed if result.returncode == 0 else Status.failed,
            command=command,
            duration_seconds=round(time.perf_counter() - started, 3),
            exit_code=result.returncode,
            summary=summary,
            findings=findings,
            evidence=evidence,
            raw_output=combined[-50000:],
        )


class PythonAdapter:
    """Adapter implemented entirely in Python, with no external executable."""

    def __init__(
        self,
        *,
        name: str,
        purpose: str,
        description: str = "",
        runner: Callable[[AdapterContext], CheckResult],
        install_extra: str | None = None,
        cacheable: bool = False,
        network: bool = False,
        executes_code: bool = False,
        available: Callable[[], bool] | None = None,
        version: Callable[[], str | None] | None = None,
    ) -> None:
        self.name = _valid_name(name)
        self.purpose = purpose
        self.description = description
        self.install_extra = install_extra
        self.cacheable = cacheable
        self.network = network
        self.executes_code = executes_code
        self._runner = runner
        self._available = available
        self._version = version

    def run(self, context: AdapterContext) -> CheckResult:
        return self._runner(context)

    def available(self) -> bool:
        return self._available() if self._available is not None else True

    def version(self) -> str | None:
        return self._version() if self._version is not None else None


@runtime_checkable
class Runner(Protocol):
    """Scheduling contract; report construction is never delegated to a runner."""

    name: str

    def run(
        self,
        items: Sequence[Any],
        execute: Callable[[Any], CheckResult],
        jobs: int,
    ) -> list[CheckResult]: ...


class SerialRunner:
    name = "serial"

    def run(
        self,
        items: Sequence[Any],
        execute: Callable[[Any], CheckResult],
        jobs: int,
    ) -> list[CheckResult]:
        return [execute(item) for item in items]


class ThreadPoolRunner:
    """Bounded worker pool. Results keep policy order, not completion order."""

    name = "thread-pool"

    def run(
        self,
        items: Sequence[Any],
        execute: Callable[[Any], CheckResult],
        jobs: int,
    ) -> list[CheckResult]:
        if jobs <= 1:
            return SerialRunner().run(items, execute, jobs)
        workers = max(1, min(MAX_WORKERS, jobs))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(execute, items))


_runner: Runner = ThreadPoolRunner()


def get_runner() -> Runner:
    return _runner


def set_runner(runner: Runner) -> None:
    """Replace the scheduler for programmatic integrations and tests."""
    global _runner
    if not callable(getattr(runner, "run", None)):
        raise ValueError("runner must implement Runner.run")
    _runner = runner


def _entry_points(group: str) -> list[metadata.EntryPoint]:
    points = metadata.entry_points()
    select = getattr(points, "select", None)
    if callable(select):
        return list(select(group=group))
    return list(getattr(points, "get", lambda *_: ())(group, ()))


def _validate_adapter(adapter: Any, expected: str | None = None) -> Adapter:
    for attribute in (
        "name",
        "purpose",
        "description",
        "install_extra",
        "cacheable",
        "network",
        "executes_code",
        "run",
        "version",
        "available",
    ):
        if not hasattr(adapter, attribute):
            raise ValueError(f"Adapter is missing required attribute '{attribute}'")
    _valid_name(adapter.name)
    if expected is not None and adapter.name != expected:
        raise ValueError(
            f"Entry point '{expected}' registered adapter '{adapter.name}'"
        )
    return adapter


class AdapterRegistry:
    """Process-local registry. Plugins are only resolved when explicitly named."""

    def __init__(self) -> None:
        self._adapters: dict[str, Adapter] = {}
        self._sources: dict[str, str] = {}
        self._builtin_names: set[str] = set()
        register_builtins(self)

    def register(self, adapter: Any, *, source: str = "api") -> Adapter:
        checked = _validate_adapter(adapter)
        name = checked.name
        if name in self._adapters:
            raise ValueError(f"Adapter already registered: {name}")
        self._adapters[name] = checked
        self._sources[name] = source
        return checked

    def unregister(self, name: str) -> bool:
        if name in self._builtin_names:
            raise ValueError(f"Cannot unregister built-in adapter: {name}")
        self._adapters.pop(name, None)
        return self._sources.pop(name, None) is not None

    @contextmanager
    def temporary(self, adapter: Any, *, source: str = "test") -> Iterator[Adapter]:
        """Register an adapter for one scope, then restore the previous state."""
        name = getattr(adapter, "name", "")
        previous = self._adapters.get(name)
        previous_source = self._sources.get(name)
        try:
            yield self.register(adapter, source=source)
        finally:
            if name in self._builtin_names and previous is None:
                raise ValueError(f"Cannot replace built-in adapter: {name}")
            if previous is None:
                self.unregister(name)
            else:
                self._adapters[name] = previous
                self._sources[name] = previous_source or source

    def get(self, name: str) -> Adapter | None:
        return self._adapters.get(name)

    def require(self, name: str) -> Adapter:
        adapter = self.get(name)
        if adapter is None:
            raise ValueError(
                f"Unknown adapter '{name}'. Add it to policy 'plugins:' or pass --plugin, "
                "or run `codeproof plugins` to list installed adapters."
            )
        return adapter

    def names(self) -> list[str]:
        return sorted(self._adapters)

    def builtin_names(self) -> set[str]:
        return set(self._builtin_names)

    def plugin_names(self) -> list[str]:
        return sorted(set(self._adapters) - self._builtin_names)

    def source_of(self, name: str) -> str:
        return self._sources.get(name, "unknown")

    def info(self) -> list[AdapterInfo]:
        infos = []
        for adapter in self._adapters.values():
            try:
                available = bool(adapter.available())
            except Exception:
                available = False
            infos.append(
                AdapterInfo(
                    name=adapter.name,
                    purpose=adapter.purpose,
                    description=adapter.description,
                    install_extra=adapter.install_extra,
                    cacheable=adapter.cacheable,
                    network=adapter.network,
                    executes_code=adapter.executes_code,
                    source=self._sources.get(adapter.name, "unknown"),
                    available=available,
                )
            )
        return infos

    def _load_entry(self, name: str) -> Adapter | None:
        matches = [
            entry for entry in _entry_points(ENTRY_POINT_GROUP) if entry.name == name
        ]
        if len(matches) > 1:
            raise ValueError(
                f"Multiple entry points named '{name}' in {ENTRY_POINT_GROUP}"
            )
        if not matches:
            return None
        adapter = _validate_adapter(matches[0].load(), expected=name)
        if name in self._adapters:
            return self._adapters[name]
        return self.register(adapter, source="entry-point")

    def load_named(self, names: Sequence[str]) -> list[str]:
        """Resolve only explicitly requested entry points; return loaded names."""
        loaded = []
        for name in names:
            _valid_name(name)
            if name in self._adapters:
                continue
            adapter = self._load_entry(name)
            if adapter is None:
                raise ValueError(
                    f"Plugin '{name}' is not installed. Add an entry point named '{name}' "
                    f"in the '{ENTRY_POINT_GROUP}' group, or run `codeproof plugins`."
                )
            loaded.append(name)
        return loaded

    def discover(self) -> dict[str, str | None]:
        """Explicitly list installed adapters; errors are returned, never raised."""
        findings: dict[str, str | None] = {}
        for entry in _entry_points(ENTRY_POINT_GROUP):
            try:
                self._load_entry(entry.name)
                findings[entry.name] = None
            except Exception as exc:
                findings[entry.name] = str(exc)
        return findings


def register_builtins(registry: AdapterRegistry) -> None:
    """Wrap existing engine checks in the published adapter contract."""
    from . import adapters as adapter_mod
    from .cache import CACHEABLE
    from .config import TOOL_INFO, tool_executable

    def run_builtin(tool: str, context: AdapterContext) -> CheckResult:
        return adapter_mod.run(
            tool,
            context.root,
            context.config,
            context.timeout,
            context.source_list(),
            context.test_list(),
            context.max_output_bytes,
        )

    def builtin_available(tool: str, package: str | None) -> bool:
        return package is None or shutil.which(tool_executable(tool)) is not None

    def builtin_version(tool: str) -> str | None:
        executable = tool_executable(tool)
        return _bounded_version(executable) if shutil.which(executable) else None

    for name, (purpose, description, extra) in TOOL_INFO.items():
        if name not in registry._adapters:
            registry._adapters[name] = PythonAdapter(
                name=name,
                purpose=purpose,
                description=description,
                install_extra=extra,
                cacheable=name in CACHEABLE,
                network=name in {"semgrep", "pip-audit"},
                # Coverage generation (`run:` config) executes the test
                # suite, so consent treats the check as executing even
                # though plain coverage.xml ingest does not.
                executes_code=name
                in {"imports", "pytest", "mypy", "pip-audit", "coverage"},
                runner=partial(run_builtin, name),
                available=partial(builtin_available, name, extra),
                version=partial(builtin_version, name),
            )
            registry._sources[name] = "built-in"
            registry._builtin_names.add(name)


registry = AdapterRegistry()
