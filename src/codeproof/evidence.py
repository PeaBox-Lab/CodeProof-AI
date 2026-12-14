"""Portable, integrity-checked evidence bundles.

A bundle is one bounded JSON file that carries a saved CodeProof report plus
optional artifacts explicitly added by the caller. A SHA-256 checksum over the
canonical bundle body detects changes made after creation.

This is **checksum integrity only**. It is not a signature, identity check or
security certification: anyone with the file can edit both the body and the
checksum. Creating, inspecting and verifying bundles is local and read-only.
"""

from __future__ import annotations

import base64
import binascii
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

SCHEMA_VERSION: Final[Literal["1.0"]] = "1.0"
KIND: Final[Literal["codeproof-evidence-bundle"]] = "codeproof-evidence-bundle"
MAX_BUNDLE_BYTES = 5_000_000
MAX_ARTIFACT_BYTES = 1_000_000
MAX_ARTIFACTS = 20
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ROLE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_MEDIA = re.compile(r"^[a-z0-9][a-z0-9.+/-]{0,79}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _canonical(value: Any) -> bytes:
    """Serialize deterministically for checksum verification."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Value is not valid JSON data: {exc}") from exc


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _normalize_path(value: str) -> str:
    text = value.replace("\\", "/").strip()
    parts = [part for part in text.split("/") if part]
    if not text or text.startswith("/") or ":" in parts[0]:
        raise ValueError("path must be relative to the repository root")
    if any(part in {"..", "~"} for part in parts):
        raise ValueError("path must stay inside the repository")
    if len(text) > 200 or any(ord(char) < 32 for char in text):
        raise ValueError("path must be at most 200 printable characters")
    return "/".join(parts)


class BundleArtifact(BaseModel):
    """One embedded file with its own integrity metadata."""

    model_config = ConfigDict(extra="forbid")

    path: str
    role: str
    media_type: str
    size: int
    sha256: str
    content_base64: str

    @field_validator("role")
    @classmethod
    def valid_role(cls, value: str) -> str:
        if not _ROLE.fullmatch(value):
            raise ValueError("must be 1-32 lowercase letters, digits or '-'")
        return value

    @field_validator("media_type")
    @classmethod
    def valid_media_type(cls, value: str) -> str:
        if not _MEDIA.fullmatch(value):
            raise ValueError("must be a short lowercase media type")
        return value

    @field_validator("sha256")
    @classmethod
    def valid_checksum(cls, value: str) -> str:
        if not _SHA256.fullmatch(value):
            raise ValueError("must be a 64-character lowercase SHA-256 hex digest")
        return value


class EvidenceBundle(BaseModel):
    """A versioned report snapshot with embedded artifacts and a checksum."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    kind: Literal["codeproof-evidence-bundle"]
    name: str
    description: str = ""
    created_at: str
    codeproof_version: str
    report_sha256: str
    bundle_sha256: str
    report: dict[str, Any]
    artifacts: list[BundleArtifact] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        if not _LABEL.fullmatch(value):
            raise ValueError(
                "must be 1-64 characters: letters, digits, '.', '_' or '-'"
            )
        return value

    @field_validator("description")
    @classmethod
    def valid_description(cls, value: str) -> str:
        if len(value) > 500 or any(ord(char) < 32 for char in value):
            raise ValueError(
                "must be at most 500 characters with no control characters"
            )
        return value

    @field_validator("created_at")
    @classmethod
    def valid_timestamp(cls, value: str) -> str:
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("must be an ISO 8601 timestamp") from exc
        return value

    @field_validator("report_sha256", "bundle_sha256")
    @classmethod
    def valid_checksum(cls, value: str) -> str:
        if not _SHA256.fullmatch(value):
            raise ValueError("must be a 64-character lowercase SHA-256 hex digest")
        return value

    @model_validator(mode="after")
    def bounded(self) -> EvidenceBundle:
        if len(self.artifacts) > MAX_ARTIFACTS:
            raise ValueError(f"a bundle holds at most {MAX_ARTIFACTS} artifacts")
        return self


def _artifact_bytes(artifact: BundleArtifact) -> bytes:
    try:
        raw = base64.b64decode(artifact.content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64 in artifact {artifact.path}: {exc}") from exc
    # Reject alternate encodings of the same bytes so verification is canonical.
    if base64.b64encode(raw).decode("ascii") != artifact.content_base64:
        raise ValueError(f"non-canonical base64 in artifact {artifact.path}")
    if len(raw) != artifact.size:
        raise ValueError(f"artifact size mismatch: {artifact.path}")
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError(
            f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {artifact.path}"
        )
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, artifact.sha256):
        raise ValueError(f"artifact checksum mismatch: {artifact.path}")
    return raw


def body(bundle: EvidenceBundle) -> dict[str, Any]:
    """Return the canonical body covered by ``bundle_sha256``."""
    data = bundle.model_dump(mode="json")
    data.pop("bundle_sha256", None)
    return data


def verify(bundle: EvidenceBundle) -> None:
    """Raise ValueError when any checksum, schema or bound does not hold."""
    if not isinstance(bundle.report, dict):
        raise ValueError("bundle report must be a JSON object")
    ScanReport.model_validate(bundle.report)
    expected_report = _sha256(bundle.report)
    if not hmac.compare_digest(expected_report, bundle.report_sha256):
        raise ValueError("report checksum mismatch; the bundle changed after creation")
    total = 0
    seen: set[str] = set()
    for artifact in bundle.artifacts:
        if artifact.path in seen:
            raise ValueError(f"duplicate artifact path: {artifact.path}")
        seen.add(artifact.path)
        try:
            _normalize_path(artifact.path)
        except ValueError as exc:
            raise ValueError(f"unsafe artifact path: {exc}") from exc
        total += len(_artifact_bytes(artifact))
    if total > MAX_BUNDLE_BYTES:
        raise ValueError(f"embedded artifacts exceed {MAX_BUNDLE_BYTES} bytes")
    expected_body = _sha256(body(bundle))
    if not hmac.compare_digest(expected_body, bundle.bundle_sha256):
        raise ValueError("bundle checksum mismatch; the bundle changed after creation")
    if len(bundle.codeproof_version) > 64 or any(
        ord(char) < 32 for char in bundle.codeproof_version
    ):
        raise ValueError("invalid codeproof_version metadata")


def add_artifact(
    root: Path,
    relative: str,
    role: str = "evidence",
    media_type: str = "application/octet-stream",
    existing: list[BundleArtifact] | None = None,
) -> BundleArtifact:
    """Read one bounded repository file as a portable embedded artifact."""
    label = _normalize_path(relative)
    if not _ROLE.fullmatch(role):
        raise ValueError("role must be 1-32 lowercase letters, digits or '-'")
    if not _MEDIA.fullmatch(media_type):
        raise ValueError("media_type must be a short lowercase media type")
    candidate = root.resolve() / Path(*label.split("/"))
    if candidate.is_symlink():
        raise ValueError(f"symlinked artifacts are not supported: {label}")
    target = candidate.resolve()
    base = root.resolve()
    if target != base and base not in target.parents:
        raise ValueError(f"artifact escapes the repository: {label}")
    if not target.is_file():
        raise ValueError(f"artifact file does not exist: {label}")
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise ValueError(f"Cannot read artifact {label}: {exc}") from exc
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes: {label}")
    used = sum(item.size for item in (existing or []))
    if used + len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError(f"embedded artifacts exceed {MAX_BUNDLE_BYTES} bytes")
    if label in {item.path for item in (existing or [])}:
        raise ValueError(f"duplicate artifact path: {label}")
    return BundleArtifact(
        path=label,
        role=role,
        media_type=media_type,
        size=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        content_base64=base64.b64encode(raw).decode("ascii"),
    )


def create(
    report: ScanReport,
    name: str,
    description: str = "",
    artifacts: list[BundleArtifact] | None = None,
) -> EvidenceBundle:
    """Create an in-memory bundle from an already validated report."""
    data = report.model_dump(mode="json")
    bundle = EvidenceBundle(
        schema_version=SCHEMA_VERSION,
        kind=KIND,
        name=name,
        description=description,
        created_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version=__version__,
        report_sha256=_sha256(data),
        bundle_sha256="0" * 64,
        report=data,
        artifacts=list(artifacts or []),
    )
    bundle.bundle_sha256 = _sha256(body(bundle))
    verify(bundle)
    return bundle


def parse(data: str | bytes | dict[str, Any]) -> EvidenceBundle:
    """Validate and verify bundle data without touching the filesystem."""
    if isinstance(data, dict):
        document = dict(data)
    else:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        if len(text.encode("utf-8")) > MAX_BUNDLE_BYTES:
            raise ValueError(f"evidence bundle exceeds {MAX_BUNDLE_BYTES} bytes")
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"evidence bundle must be JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("evidence bundle must be a JSON object")
    bundle = EvidenceBundle.model_validate(document)
    verify(bundle)
    return bundle


def is_valid_name(value: object) -> bool:
    """Return whether a value is a safe bundle filename label."""
    return isinstance(value, str) and bool(_LABEL.fullmatch(value))


def parse_artifact_spec(value: object) -> tuple[str, str]:
    """Parse a bounded ``ROLE:PATH`` artifact label from CLI or workspace input."""
    if not isinstance(value, str):
        raise ValueError("artifact must be a string")
    text = value.strip()
    if not text or len(text) > 300 or any(ord(char) < 32 for char in text):
        raise ValueError("artifact must be a short printable ROLE:PATH label")
    if ":" in text:
        role, path = text.split(":", 1)
        if not role or not path:
            raise ValueError("expected ROLE:PATH")
    else:
        role, path = "evidence", text
    if not _ROLE.fullmatch(role):
        raise ValueError("role must be 1-32 lowercase letters, digits or '-'")
    if not path or ":" in path:
        raise ValueError("path must be relative to the repository root")
    return role, path


def read(path: Path) -> EvidenceBundle:
    """Read a bounded evidence bundle from disk and verify its checksums."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_BUNDLE_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"Cannot read evidence bundle {path}: {exc}") from exc
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError(f"evidence bundle exceeds {MAX_BUNDLE_BYTES} bytes")
    return parse(raw)


def to_json(bundle: EvidenceBundle) -> str:
    return (
        json.dumps(bundle.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n"
    )


def provenance(bundle: EvidenceBundle, path: Path) -> dict[str, Any]:
    """Return review metadata with an explicit non-signature statement."""
    return {
        "schema_version": bundle.schema_version,
        "name": bundle.name,
        "description": bundle.description,
        "created_at": bundle.created_at,
        "codeproof_version": bundle.codeproof_version,
        "report_sha256": bundle.report_sha256,
        "bundle_sha256": bundle.bundle_sha256,
        "artifacts": [
            {
                "path": item.path,
                "role": item.role,
                "size": item.size,
                "sha256": item.sha256,
            }
            for item in bundle.artifacts
        ],
        "source": path.name,
        "verified": True,
        "signature": "none; checksum integrity only",
    }
