"""Shareable policy packs with a checksum-based provenance record.

A pack is a JSON file containing an effective CodeProof policy plus deterministic
metadata. The checksum proves that the policy bytes did not change after the
pack was created; it is **not** a signature, identity check, or security
certification. Reading and verifying packs is local and read-only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, field_validator

from . import __version__
from .config import Config

SCHEMA_VERSION: Final[Literal["1.0"]] = "1.0"
KIND: Final[Literal["codeproof-policy-pack"]] = "codeproof-policy-pack"
MAX_PACK_BYTES = 1_000_000
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def canonical_policy(policy: dict[str, Any]) -> bytes:
    """Serialize a policy deterministically for checksum verification."""
    try:
        return json.dumps(
            policy,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Policy is not valid JSON data: {exc}") from exc


def policy_checksum(policy: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_policy(policy)).hexdigest()


class PolicyPack(BaseModel):
    """A versioned policy snapshot and its provenance metadata."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    kind: Literal["codeproof-policy-pack"]
    name: str
    version: str
    description: str = ""
    generated_at: str
    codeproof_version: str
    policy_sha256: str
    policy: dict[str, Any]

    @field_validator("name", "version")
    @classmethod
    def valid_label(cls, value: str) -> str:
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

    @field_validator("generated_at")
    @classmethod
    def valid_timestamp(cls, value: str) -> str:
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("must be an ISO 8601 timestamp") from exc
        return value

    @field_validator("policy_sha256")
    @classmethod
    def valid_checksum(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("must be a 64-character lowercase SHA-256 hex digest")
        return value


def create(
    config: Config,
    name: str,
    version: str,
    description: str = "",
) -> PolicyPack:
    """Create an in-memory pack from an already validated effective policy."""
    policy = config.model_dump(mode="json")
    return PolicyPack(
        schema_version=SCHEMA_VERSION,
        kind=KIND,
        name=name,
        version=version,
        description=description,
        generated_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version=__version__,
        policy_sha256=policy_checksum(policy),
        policy=policy,
    )


def verify(pack: PolicyPack) -> None:
    """Raise ValueError when the stored policy no longer matches its checksum."""
    Config.model_validate(pack.policy)
    expected = policy_checksum(pack.policy)
    if not hmac.compare_digest(expected, pack.policy_sha256):
        raise ValueError(
            "policy checksum mismatch; the pack was changed after creation"
        )
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", pack.codeproof_version):
        # Older versions may use other formats; keep this bounded and printable.
        if len(pack.codeproof_version) > 64 or any(
            ord(char) < 32 for char in pack.codeproof_version
        ):
            raise ValueError("invalid codeproof_version metadata")


def parse(data: str | bytes | dict[str, Any]) -> PolicyPack:
    """Validate and verify pack data without touching the filesystem."""
    if isinstance(data, dict):
        document = dict(data)
    else:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        if len(text.encode("utf-8")) > MAX_PACK_BYTES:
            raise ValueError(f"policy pack exceeds {MAX_PACK_BYTES} bytes")
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"policy pack must be JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("policy pack must be a JSON object")
    pack = PolicyPack.model_validate(document)
    verify(pack)
    return pack


def read(path: Path) -> PolicyPack:
    """Read a bounded policy pack from disk and verify its checksum."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Cannot read policy pack {path}: {exc}") from exc
    if len(raw) > MAX_PACK_BYTES:
        raise ValueError(f"policy pack exceeds {MAX_PACK_BYTES} bytes")
    return parse(raw)


def to_json(pack: PolicyPack) -> str:
    return json.dumps(pack.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n"


def provenance(pack: PolicyPack, path: Path) -> dict[str, Any]:
    """Return the additive report metadata for a verified pack."""
    return {
        "schema_version": pack.schema_version,
        "name": pack.name,
        "version": pack.version,
        "description": pack.description,
        "policy_sha256": pack.policy_sha256,
        "source": path.name,
        "codeproof_version": pack.codeproof_version,
        "verified": True,
        "signature": "none; checksum integrity only",
    }
