import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Status(str, Enum):
    passed = "passed"
    failed = "failed"
    unavailable = "unavailable"
    error = "error"
    skipped = "skipped"


_MAX_CONTEXT_TEXT = 120
_MAX_RULE_DIGESTS = 20
_RULE_NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
_HEX_DIGEST = re.compile(r"^[0-9a-f]{7,64}$")


def normalize_execution_context(value: object) -> dict[str, Any]:
    """Keep only bounded, non-sensitive execution facts from report input."""
    if not isinstance(value, dict):
        return {}
    clean: dict[str, Any] = {}
    for key in ("python_version", "platform"):
        raw = value.get(key)
        if raw is None:
            continue
        text = str(raw).strip()[:_MAX_CONTEXT_TEXT]
        if text:
            clean[key] = text
    rules = value.get("rule_digests")
    if isinstance(rules, dict):
        digests: dict[str, str] = {}
        for name, digest in sorted(rules.items(), key=lambda item: str(item[0])):
            tool = str(name).strip()[:40]
            if not _RULE_NAME.fullmatch(tool):
                continue
            value_text = str(digest).strip().lower()[:64]
            if not _HEX_DIGEST.fullmatch(value_text):
                continue
            digests[tool] = value_text
            if len(digests) >= _MAX_RULE_DIGESTS:
                break
        if digests:
            clean["rule_digests"] = digests
    return clean


class Finding(BaseModel):
    level: str = "info"
    message: str
    path: str | None = None
    line: int | None = None
    rule: str | None = None
    # Additive in schema 1.1+: set only while a baseline is active during a
    # scan. Older reports simply omit it (None) and remain valid.
    baseline_state: Literal["new", "existing"] | None = None
    # Set while a policy suppression matches this finding during a scan.
    suppressed: bool = False


class CheckResult(BaseModel):
    name: str
    status: Status
    command: list[str] = Field(default_factory=list)
    duration_seconds: float = 0
    exit_code: int | None = None
    summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    raw_output: str | None = None
    weight: float = 0
    required: bool = False


class ScopedFinding(BaseModel):
    tool: str
    level: str
    rule: str | None = None
    path: str | None = None
    line: int | None = None
    message: str


class ChangeReport(BaseModel):
    """A focused view of findings on lines touched by a local git change."""

    schema_version: str = "1.0"
    project: str
    base: str | None = None
    staged: bool = False
    files_changed: list[str] = Field(default_factory=list)
    findings: list[ScopedFinding] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    schema_version: str = "1.1"
    project: str
    target: str
    generated_at: str
    codeproof_version: str
    score: float
    grade: str
    policy_passed: bool
    fail_under: float
    results: list[CheckResult]
    limitations: list[str] = Field(default_factory=list)
    source_revision: str | None = None
    tool_versions: dict[str, str] = Field(default_factory=dict)
    execution_context: dict[str, Any] = Field(default_factory=dict)
    policy: dict[str, Any] | None = None
    policy_pack: dict[str, Any] | None = None
    baseline: dict[str, Any] | None = None
    suppressions: dict[str, Any] | None = None
    severity_gate: str = "off"
    severity_blocked: bool = False
    blocking_findings: list[str] = Field(default_factory=list)

    @field_validator("execution_context", mode="before")
    @classmethod
    def clean_execution_context(cls, value: object) -> dict[str, Any]:
        return normalize_execution_context(value)


class WorkspaceProjectReport(BaseModel):
    """One project's saved evidence inside an aggregate workspace report."""

    name: str
    path: str
    policy_source: str
    weight: float
    report: ScanReport


class WorkspaceReport(BaseModel):
    """Aggregate evidence across independently scanned projects."""

    schema_version: str = "1.0"
    kind: str = "codeproof-workspace"
    root: str
    generated_at: str
    codeproof_version: str
    score: float
    grade: str
    fail_under: float
    policy_passed: bool
    source_revision: str | None = None
    projects: list[WorkspaceProjectReport] = Field(default_factory=list)
    counts: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    policy: dict[str, Any] = Field(default_factory=dict)
