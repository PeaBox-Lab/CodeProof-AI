"""Finding baselines: ratchet a legacy repository instead of fixing it all.

A baseline snapshots the stable identities (see
:func:`codeproof.reporting.iter_finding_identities`) of the findings in a
known report. While a scan runs with an active baseline, findings already in
the baseline are labelled ``existing`` and cannot block the severity gate;
findings not in it are labelled ``new`` and can. Scores, required-check
gates, and the findings themselves are unchanged — baselined findings stay
fully visible in every report format.

The SHA-256 checksum proves the file did not change after creation; it is
**not** a signature or identity proof, exactly like policy packs and
evidence bundles. Reading is local, bounded and read-only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import __version__
from .models import ScanReport
from .reporting import iter_finding_identities

SCHEMA_VERSION: Final[Literal["1.0"]] = "1.0"
KIND: Final[Literal["codeproof-baseline"]] = "codeproof-baseline"
MAX_BASELINE_BYTES = 4_000_000
MAX_BASELINE_ENTRIES = 20_000

_TOOL_NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
_IDENTITY = re.compile(r"^[0-9a-f]{16}(#\d{1,6})?$")
_CHECKSUM = re.compile(r"^[0-9a-f]{64}$")


def _bounded_text(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    text = value.strip()[:limit]
    return text or None


class BaselineEntry(BaseModel):
    """One baselined finding identity plus human-reviewable context."""

    model_config = ConfigDict(extra="forbid")

    identity: str
    tool: str
    rule: str | None = None
    path: str | None = None

    @field_validator("identity")
    @classmethod
    def valid_identity(cls, value: str) -> str:
        if not _IDENTITY.fullmatch(value):
            raise ValueError(
                "identity must be a finding fingerprint with optional #n suffix"
            )
        return value

    @field_validator("tool")
    @classmethod
    def valid_tool(cls, value: str) -> str:
        if not _TOOL_NAME.fullmatch(value):
            raise ValueError("tool must be 1-40 lowercase letters, digits or '-'")
        return value

    @field_validator("rule", "path")
    @classmethod
    def bounded_context(cls, value: str | None) -> str | None:
        if value is not None and (len(value) > 500 or any(ord(c) < 32 for c in value)):
            raise ValueError("rule/path must be bounded printable text")
        return value


class Baseline(BaseModel):
    """A versioned snapshot of finding identities with a checksum."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    kind: Literal["codeproof-baseline"]
    created_at: str
    codeproof_version: str
    source_revision: str | None = None
    entries: list[BaselineEntry] = Field(max_length=MAX_BASELINE_ENTRIES)
    baseline_sha256: str

    @field_validator("created_at")
    @classmethod
    def valid_timestamp(cls, value: str) -> str:
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("must be an ISO 8601 timestamp") from exc
        return value

    @field_validator("codeproof_version")
    @classmethod
    def bounded_version(cls, value: str) -> str:
        if len(value) > 64 or any(ord(char) < 32 for char in value):
            raise ValueError("invalid codeproof_version metadata")
        return value

    @field_validator("source_revision")
    @classmethod
    def bounded_revision(cls, value: str | None) -> str | None:
        return _bounded_text(value, 120)

    @field_validator("baseline_sha256")
    @classmethod
    def valid_checksum(cls, value: str) -> str:
        if not _CHECKSUM.fullmatch(value):
            raise ValueError("must be a 64-character lowercase SHA-256 hex digest")
        return value

    @model_validator(mode="after")
    def unique_identities(self) -> Baseline:
        identities = [entry.identity for entry in self.entries]
        if len(identities) != len(set(identities)):
            raise ValueError("baseline entries must not contain duplicate identities")
        return self


def _body(baseline: Baseline) -> dict[str, Any]:
    return {
        "schema_version": baseline.schema_version,
        "kind": baseline.kind,
        "created_at": baseline.created_at,
        "codeproof_version": baseline.codeproof_version,
        "source_revision": baseline.source_revision,
        "entries": [entry.model_dump(mode="json") for entry in baseline.entries],
    }


def baseline_checksum(body: dict[str, Any]) -> str:
    """Deterministic SHA-256 over a baseline body (everything but the checksum)."""
    try:
        raw = json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Baseline is not valid JSON data: {exc}") from exc
    return hashlib.sha256(raw).hexdigest()


def create(report: ScanReport) -> Baseline:
    """Snapshot every finding identity in a saved report.

    Refuses (rather than truncates) when the report holds more findings
    than the bounded baseline can represent.
    """
    entries: list[BaselineEntry] = []
    for identity, tool, finding in iter_finding_identities(report.results):
        entries.append(
            BaselineEntry(
                identity=identity,
                tool=tool,
                rule=_bounded_text(finding.rule, 60),
                path=_bounded_text(finding.path, 500),
            )
        )
        if len(entries) > MAX_BASELINE_ENTRIES:
            raise ValueError(
                f"Report has more than {MAX_BASELINE_ENTRIES} findings; "
                "a baseline cannot represent it without hiding findings"
            )
    entries.sort(key=lambda entry: entry.identity)
    draft = Baseline(
        schema_version=SCHEMA_VERSION,
        kind=KIND,
        created_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version=__version__,
        source_revision=report.source_revision,
        entries=entries,
        baseline_sha256="0" * 64,
    )
    draft.baseline_sha256 = baseline_checksum(_body(draft))
    return draft


def verify(baseline: Baseline) -> None:
    """Raise ValueError when the stored entries no longer match the checksum."""
    expected = baseline_checksum(_body(baseline))
    if not hmac.compare_digest(expected, baseline.baseline_sha256):
        raise ValueError(
            "baseline checksum mismatch; the file was changed after creation"
        )


def parse(data: str | bytes | dict[str, Any]) -> Baseline:
    """Validate and verify baseline data without touching the filesystem."""
    if isinstance(data, dict):
        document = dict(data)
    else:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        if len(text.encode("utf-8")) > MAX_BASELINE_BYTES:
            raise ValueError(f"baseline exceeds {MAX_BASELINE_BYTES} bytes")
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"baseline must be JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("baseline must be a JSON object")
    baseline = Baseline.model_validate(document)
    verify(baseline)
    return baseline


def read(path: Path) -> Baseline:
    """Read a bounded baseline from disk and verify its checksum."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Cannot read baseline {path}: {exc}") from exc
    if len(raw) > MAX_BASELINE_BYTES:
        raise ValueError(f"baseline exceeds {MAX_BASELINE_BYTES} bytes")
    return parse(raw)


def to_json(baseline: Baseline) -> str:
    return (
        json.dumps(baseline.model_dump(mode="json"), ensure_ascii=False, indent=2)
        + "\n"
    )


def identities(baseline: Baseline) -> set[str]:
    return {entry.identity for entry in baseline.entries}


def provenance(
    baseline: Baseline, source_name: str, *, new: int, existing: int
) -> dict[str, Any]:
    """Return the additive report metadata for an active, verified baseline."""
    return {
        "schema_version": baseline.schema_version,
        "source": source_name,
        "baseline_sha256": baseline.baseline_sha256,
        "entries": len(baseline.entries),
        "new": new,
        "existing": existing,
        "created_at": baseline.created_at,
        "codeproof_version": baseline.codeproof_version,
        "verified": True,
        "signature": "none; checksum integrity only",
    }
