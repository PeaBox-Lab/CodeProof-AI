"""Validated scan policies, with partial files layered over safe defaults."""

import os
import re
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

TOOL_INFO = {
    "imports": ("Import smoke", "Executes each source module in a subprocess", None),
    "ruff": ("Lint", "Fast Python lint checks", "checkers"),
    "format": (
        "Format",
        "Checks Python formatting with ruff format; never rewrites files",
        "checkers",
    ),
    "mypy": ("Types", "Static type analysis", "checkers"),
    "pytest": ("Tests", "Executes the repository test suite", "checkers"),
    "bandit": ("Security", "Python security analysis", "checkers"),
    "semgrep": (
        "Patterns",
        "Security rules (auto rules may use the network)",
        "checkers",
    ),
    "syntax": (
        "Syntax",
        "Compiles source without executing it or writing bytecode",
        None,
    ),
    "pip-audit": (
        "Dependencies",
        "Audits dependency lockfiles against vulnerability services",
        "audit",
    ),
    "secrets": (
        "Secrets",
        "Scans files for likely credentials with detect-secrets; config names a known-secrets baseline to subtract (findings carry no secret values)",
        "secrets",
    ),
    "coverage": (
        "Coverage",
        "Ingests coverage.xml (Cobertura) rates; config 'run[:threshold]' generates it first",
        "checkers",
    ),
}

# Checks whose executable differs from the check name (doctor, version probes
# and availability checks all resolve through this one mapping).
TOOL_EXECUTABLES = {"format": "ruff", "secrets": "detect-secrets"}


def tool_executable(name: str) -> str:
    """Return the executable that implements a built-in check."""
    return TOOL_EXECUTABLES.get(name, name)


# Canonical vocabulary used by every adapter and by the severity gate.
# Unknown tool severities are treated as warnings, never silently promoted.
SEVERITY_LEVELS = ("info", "low", "medium", "warning", "high", "error", "critical")
SEVERITY_ALIASES = {
    "note": "info",
    "information": "info",
    "info": "info",
    "low": "low",
    "minor": "low",
    "medium": "medium",
    "moderate": "medium",
    "warning": "warning",
    "warn": "warning",
    "high": "high",
    "major": "high",
    "severe": "high",
    "error": "error",
    "critical": "critical",
    "fatal": "critical",
}

SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "warning": 2,
    "medium": 2,
    "high": 3,
    "error": 3,
    "critical": 4,
}


def normalize_severity(value: str | None) -> str:
    """Map a tool-specific severity label to the canonical vocabulary."""
    key = str(value or "").strip().lower()
    return SEVERITY_ALIASES.get(key, "warning")


SEMGREP_REMOTE_PREFIXES = (
    "p/",
    "registry:",
    "http://",
    "https://",
    "git://",
    "ssh://",
    "git@",
)
_MAX_SEMGREP_CONFIG_CHARS = 500
_MAX_SEMGREP_RULE_FILES = 200
_MAX_SEMGREP_RULE_BYTES = 1_048_576


def semgrep_uses_network(config: str | None) -> bool:
    """Return whether a Semgrep config is remote (including the auto default)."""
    value = (config or "").strip()
    if not value or value == "auto":
        return True
    lowered = value.lower()
    return lowered.startswith(SEMGREP_REMOTE_PREFIXES) or "://" in value or "," in value


def _contained_path(root: Path, config: str | None) -> Path | None:
    """Resolve a repo-relative path that stays inside ``root``, or return None.

    Absolute paths, ``~``, drive prefixes, ``..`` segments and symlinked
    components are all rejected; the resolved target must exist inside the
    (resolved) root. Shared by Semgrep rules and per-check config files.
    """
    if config is None:
        return None
    value = config.strip()
    if (
        not value
        or len(value) > _MAX_SEMGREP_CONFIG_CHARS
        or any(char in value for char in ("\0", "\r", "\n"))
    ):
        return None
    normalized = value.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    if (
        candidate.is_absolute()
        or normalized.startswith("~")
        or normalized.startswith("//")
        or re.match(r"^[A-Za-z]:", normalized)
        or ".." in candidate.parts
    ):
        return None

    base = root.resolve()
    target = base.joinpath(*candidate.parts)
    cursor = base
    for part in candidate.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return None
    try:
        resolved = target.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None
    if resolved != base and base not in resolved.parents:
        return None
    return resolved


_MAX_CONFIG_FILE_BYTES = 1_048_576


def contained_config_file(root: Path, config: str | None) -> Path | None:
    """Resolve a contained local config *file* for a check, or return None.

    Used for ``checks.<tool>.config`` on ruff, format, mypy, pytest and
    bandit: the value must be a bounded regular file inside the repository,
    never a symlink, URL, directory or path outside the root.
    """
    resolved = _contained_path(root, config)
    if resolved is None or resolved.is_symlink() or not resolved.is_file():
        return None
    try:
        if resolved.stat().st_size > _MAX_CONFIG_FILE_BYTES:
            return None
    except OSError:
        return None
    return resolved


def semgrep_local_config(root: Path, config: str | None) -> Path | None:
    """Resolve a contained local rule file/directory, or return None.

    Remote references and invalid local paths are deliberately not resolved
    here. Local candidates stay inside ``root``, never traverse symlinks and
    are bounded before they are passed to Semgrep or hashed for provenance.
    """
    if semgrep_uses_network(config) or config is None:
        return None
    resolved = _contained_path(root, config)
    if resolved is None:
        return None

    count = 0
    total = 0
    if resolved.is_file():
        paths = [resolved]
    elif resolved.is_dir():
        paths = []
        for current, directories, files in os.walk(resolved, followlinks=False):
            here = Path(current)
            directories[:] = [
                name for name in directories if not (here / name).is_symlink()
            ]
            paths.extend(here / name for name in files)
    else:
        return None
    for path in paths:
        if path.is_symlink() or not path.is_file():
            return None
        try:
            total += path.stat().st_size
        except OSError:
            return None
        count += 1
        if count > _MAX_SEMGREP_RULE_FILES or total > _MAX_SEMGREP_RULE_BYTES:
            return None
    return resolved


class CheckConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    weight: float = Field(default=1, ge=0, allow_inf_nan=False)
    config: str | None = None
    max_findings: int | None = Field(default=None, ge=1)


def _clean_suppression_text(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if len(text) > limit or any(ord(char) < 32 for char in text):
        raise ValueError(
            f"suppression text must be at most {limit} printable characters"
        )
    return text


class Suppression(BaseModel):
    """One policy suppression: matching findings stay visible but cannot
    block the severity gate. ``path`` matches exactly or as a directory
    prefix; ``expires`` is an ISO date after which it stops applying."""

    model_config = ConfigDict(extra="forbid")

    tool: str
    rule: str | None = None
    path: str | None = None
    reason: str | None = None
    expires: str | None = None

    @field_validator("tool")
    @classmethod
    def valid_tool(cls, value: str) -> str:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", value or ""):
            raise ValueError("suppression tool must be a valid check name")
        return value

    @field_validator("rule")
    @classmethod
    def clean_rule(cls, value: str | None) -> str | None:
        return _clean_suppression_text(value, 120)

    @field_validator("reason")
    @classmethod
    def clean_reason(cls, value: str | None) -> str | None:
        return _clean_suppression_text(value, 200)

    @field_validator("path")
    @classmethod
    def valid_path(cls, value: str | None) -> str | None:
        text = _clean_suppression_text(value, 500)
        if text is None:
            return None
        normalized = text.replace("\\", "/")
        candidate = PurePosixPath(normalized)
        if (
            candidate.is_absolute()
            or normalized.startswith("~")
            or normalized.startswith("//")
            or re.match(r"^[A-Za-z]:", normalized)
            or ".." in candidate.parts
        ):
            raise ValueError(
                "suppression path must be repository-relative without '..'"
            )
        return normalized

    @field_validator("expires")
    @classmethod
    def valid_expires(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            raise ValueError("suppression expires must be an ISO date (YYYY-MM-DD)")
        try:
            from datetime import date

            date.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"invalid suppression expiry date: {text}") from exc
        return text


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    fail_under: float = Field(default=70, ge=0, le=100, allow_inf_nan=False)
    source_paths: list[str] = Field(default_factory=lambda: ["src"])
    test_paths: list[str] = Field(default_factory=lambda: ["tests"])
    timeout_seconds: int = Field(default=300, ge=1)
    jobs: int = Field(default=1, ge=1, le=8)
    cache_enabled: bool = False
    max_output_bytes: int = Field(default=2_000_000, ge=1024)
    required_tools: list[str] = Field(default_factory=lambda: ["ruff", "pytest"])
    severity_gate: Literal["off", "medium", "high", "critical"] = "off"
    # Repo-relative baseline file (created by `codeproof baseline create`).
    # Resolution and containment are enforced where the file is read.
    baseline: str | None = None
    suppressions: list[Suppression] = Field(default_factory=list, max_length=200)
    plugins: list[str] = Field(default_factory=list)
    checks: dict[str, CheckConfig] = Field(default_factory=dict)

    @model_validator(mode="after")
    def valid_policy(self) -> "Config":
        if len(self.plugins) != len(set(self.plugins)):
            raise ValueError("plugins must not contain duplicate names")
        for name in self.plugins:
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", name):
                raise ValueError(f"Invalid plugin name: {name}")
        allowed = set(TOOL_INFO) | set(self.plugins)
        unknown = (
            set(self.checks)
            | set(self.required_tools)
            | {item.tool for item in self.suppressions}
        ) - allowed
        if unknown:
            raise ValueError("Unknown tools: " + ", ".join(sorted(unknown)))
        if not self.source_paths or not self.test_paths:
            raise ValueError("source_paths and test_paths must not be empty")
        if any(not path.strip() for path in self.source_paths + self.test_paths):
            raise ValueError("Source and test paths must not be blank")
        if self.baseline is not None and not self.baseline.strip():
            raise ValueError("baseline must not be blank when set")
        return self


DEFAULT = Config(
    checks={
        "imports": CheckConfig(weight=10),
        "ruff": CheckConfig(weight=15),
        "mypy": CheckConfig(weight=15),
        "pytest": CheckConfig(weight=30),
        "bandit": CheckConfig(weight=15),
        "semgrep": CheckConfig(weight=15, config="auto"),
    }
)

# Presets are intentional policy choices, not masks. They replace required gates
# so new users never see a confusing "required tool disabled" failure.
PRESETS: dict[str, dict] = {
    "fast": {
        "label": "Fast feedback",
        "description": "Pre-commit static checks with no code execution.",
        "weights": {"syntax": 10, "ruff": 40, "mypy": 50},
        "required": ["ruff"],
        "fail_under": 70,
        "severity_gate": "off",
    },
    "balanced": {
        "label": "Balanced",
        "description": "Everyday quality gate: lint, types, tests and security.",
        "weights": {
            "syntax": 10,
            "ruff": 20,
            "mypy": 20,
            "pytest": 40,
            "bandit": 10,
        },
        "required": ["ruff", "pytest"],
        "fail_under": 70,
        "severity_gate": "high",
    },
    "strict": {
        "label": "Strict release",
        "description": "All checks plus coverage, with high-severity findings blocking.",
        "weights": {
            "syntax": 5,
            "ruff": 15,
            "mypy": 20,
            "pytest": 30,
            "bandit": 10,
            "semgrep": 10,
            "coverage": 10,
        },
        "required": ["ruff", "pytest", "mypy"],
        "fail_under": 85,
        "severity_gate": "high",
    },
    "security": {
        "label": "Security review",
        "description": "Security patterns and dependency advisories.",
        "weights": {
            "syntax": 10,
            "bandit": 25,
            "semgrep": 25,
            "pip-audit": 25,
            "secrets": 15,
        },
        "required": ["bandit"],
        "fail_under": 70,
        "severity_gate": "high",
    },
}


def preset_config(name: str, base: Config | None = None) -> Config:
    """Return a per-run config for a named preset without mutating the base."""
    if name not in PRESETS:
        raise ValueError(f"Unknown preset: {name}. Choose from: {', '.join(PRESETS)}")
    preset = PRESETS[name]
    cfg = (base or DEFAULT).model_copy(deep=True)
    for check in cfg.checks.values():
        check.enabled = False
    for tool, weight in preset["weights"].items():
        check = cfg.checks.setdefault(tool, CheckConfig())
        check.enabled = True
        check.weight = weight
    cfg.required_tools = list(preset["required"])
    cfg.fail_under = preset["fail_under"]
    cfg.severity_gate = preset["severity_gate"]
    return cfg


def load(root: Path, explicit: Path | None = None) -> Config:
    path = explicit if explicit is not None else root / ".codeproof.yml"
    if not path.exists():
        if explicit is not None:
            raise ValueError(f"Policy file not found: {path}")
        return DEFAULT.model_copy(deep=True)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise TypeError("Policy must be a YAML mapping")
    defaults = DEFAULT.model_dump()
    overrides = data.get("checks", {})
    if not isinstance(overrides, dict):
        raise TypeError("checks must be a YAML mapping")
    checks = defaults["checks"]
    for name, settings in overrides.items():
        if not isinstance(settings, dict):
            raise TypeError(f"Check {name} must be a YAML mapping")
        checks[name] = {**checks.get(name, {}), **settings}
    cfg = Config.model_validate({**defaults, **data, "checks": checks})
    # Plugin code is installed package code, never repository code. Resolve only
    # names the policy explicitly opts into, so loading remains deterministic.
    from .extensions import registry

    registry.load_named(cfg.plugins)
    return cfg


def migrate_policy(data: dict) -> dict:
    """Return a copy of a policy with fields added since 1.0 made explicit.

    This is intentionally additive: no threshold, weight, or required gate is
    changed. Old files continue to work through ``load`` without rewriting.
    """
    if not isinstance(data, dict):
        raise TypeError("Policy must be a YAML mapping")
    migrated = dict(data)
    migrated.setdefault("version", 1)
    migrated.setdefault("severity_gate", "off")
    migrated.setdefault("baseline", None)
    migrated.setdefault("suppressions", [])
    migrated.setdefault("cache_enabled", False)
    migrated.setdefault("max_output_bytes", 2_000_000)
    migrated.setdefault("plugins", [])
    checks = migrated.get("checks", {})
    if isinstance(checks, dict):
        clean = {}
        for name, settings in checks.items():
            if isinstance(settings, dict):
                settings = dict(settings)
                settings.setdefault("max_findings", None)
            clean[name] = settings
        migrated["checks"] = clean
    return migrated
