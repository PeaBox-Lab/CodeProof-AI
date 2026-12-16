"""Reviewed fixes: apply allowlisted insights drafts, explicitly and safely.

`codeproof fix` is the only writing path in CodeProof, and it is opt-in
twice over: a preview shows every diff first, and application requires
either a clean git tree (so `git checkout` is always a safe undo) or an
explicit `--allow-dirty`. Each file is re-read and its target line must
still match the previewed original (drift fails closed per file). Every
application writes a receipt (`.codeproof/fix-receipt.json`) with
before/after hashes and diffs, then re-runs Ruff on the touched files:
the drafted finding must be gone and no new undefined-name error may
appear, or the run exits non-zero. Scans never call this module.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .insights import _fix_draft, _import_rewrite, _source_file
from .models import ScanReport
from .process import run_bounded

RECEIPT_SCHEMA = "1.0"
MAX_FIX_DRAFTS = 500
# Draft kinds that replace a whole file (computed from the original bytes):
# at most one per file per run, and they supersede every other same-file
# draft because applying a second would conflict with the previewed content.
WHOLE_FILE_KINDS = frozenset({"sort_imports", "ruff_safe_fix"})
_BACKTICK_NAME = re.compile(r"`([^`]+)`")


def collect_drafts(report: ScanReport, root: Path) -> list[dict[str, Any]]:
    """Collect applicable fix drafts from a saved report, deduplicated.

    Capped at MAX_FIX_DRAFTS so a pathological report cannot turn one
    invocation into unbounded file writes; the cap is surfaced by
    `run_fix` as ``drafts_truncated``.
    """
    drafts: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for result in report.results:
        for finding in result.findings:
            if len(drafts) >= MAX_FIX_DRAFTS:
                return drafts
            draft = _fix_draft(root, result, finding)
            if draft is None:
                continue
            key = (draft["path"], draft["line"], draft.get("bound_name") or "")
            if key in seen:
                continue
            seen.add(key)
            drafts.append(draft)
    # One whole-file draft per file (it replaces the file), and it
    # supersedes same-file line drafts: applying both would conflict
    # (the whole-file text is computed from the original content), so the
    # user re-runs fix afterwards for any remaining changes.
    whole_paths = {
        draft["path"] for draft in drafts if draft["kind"] in WHOLE_FILE_KINDS
    }
    if whole_paths:
        kept = []
        seen_whole: set[str] = set()
        for draft in drafts:
            if draft["kind"] in WHOLE_FILE_KINDS:
                if draft["path"] in seen_whole:
                    continue
                seen_whole.add(draft["path"])
            elif draft["path"] in whole_paths:
                continue
            kept.append(draft)
        drafts = kept
    return drafts


def clean_tree(root: Path) -> tuple[bool, str]:
    """True when `git status --porcelain` is empty in the repository."""
    if not shutil.which("git"):
        return False, "git is not installed"
    try:
        cp = run_bounded(
            ["git", "status", "--porcelain"],
            cwd=root,
            timeout=30,
            max_output_bytes=65_536,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"git status could not run: {exc}"
    if cp.returncode != 0:
        detail = (cp.stderr or cp.stdout or "git status failed").strip()[-300:]
        return False, detail
    lines = [line for line in (cp.stdout or "").splitlines() if line.strip()]
    if lines:
        return False, f"{len(lines)} uncommitted change(s) (first: {lines[0][:120]})"
    return True, ""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify(
    root: Path,
    applied: list[dict[str, Any]],
    timeout: int,
    max_output_bytes: int,
) -> dict[str, Any]:
    """Re-run Ruff on touched files; fail if drafted findings remain or break."""
    if not shutil.which("ruff"):
        return {
            "tool": "ruff",
            "status": "unavailable",
            "detail": "ruff not installed; verification skipped",
        }
    files = sorted({entry["path"] for entry in applied})
    bound_by_file: dict[str, set[str]] = {}
    codes_by_file: dict[str, set[str]] = {}
    whole_files: set[str] = set()
    for entry in applied:
        bound_by_file.setdefault(entry["path"], set()).add(entry["bound_name"])
        codes_by_file.setdefault(entry["path"], set()).update(
            entry.get("rule_codes") or []
        )
        if entry.get("kind") in WHOLE_FILE_KINDS:
            whole_files.add(entry["path"])
    cmd = ["ruff", "check", *files, "--output-format", "json"]
    try:
        cp = run_bounded(
            cmd,
            cwd=root,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            env={**os.environ, "NO_COLOR": "1"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "tool": "ruff",
            "status": "failed",
            "detail": f"verification could not run: {exc}",
        }
    try:
        parsed = json.loads(cp.stdout or "[]")
    except ValueError:
        parsed = []
    still_present: list[dict[str, Any]] = []
    new_errors: list[dict[str, Any]] = []
    if isinstance(parsed, list):
        for item in parsed:
            if not isinstance(item, dict):
                continue
            raw_path = str(item.get("filename") or "")
            normalized = raw_path.replace("\\", "/")
            root_text = str(root.resolve()).replace("\\", "/")
            if normalized.startswith(root_text + "/"):
                normalized = normalized[len(root_text) + 1 :]
            normalized = normalized.removeprefix("./")
            bound_names = bound_by_file.get(normalized, set())
            if not bound_names:
                continue
            message = str(item.get("message") or "")
            match = _BACKTICK_NAME.search(message)
            name = match.group(1) if match else ""
            code = str(item.get("code") or "")
            record = {"path": normalized, "code": code, "message": message[:300]}
            if code == "F401" and name in bound_names:
                still_present.append(record)
            elif code == "F821" and (name in bound_names or normalized in whole_files):
                # Whole-file drafts have no bound name; any F821 in such a
                # file is treated as new (conservative: a pre-existing one
                # also fails the run closed for review).
                new_errors.append(record)
            elif code in codes_by_file.get(normalized, set()) and code != "F401":
                still_present.append(record)
    status = "failed" if (still_present or new_errors) else "passed"
    return {
        "tool": "ruff",
        "status": status,
        "exit_code": cp.returncode,
        "still_present": still_present,
        "new_errors": new_errors,
    }


def apply_drafts(
    root: Path,
    drafts: list[dict[str, Any]],
    *,
    timeout: int = 300,
    max_output_bytes: int = 2_000_000,
) -> dict[str, Any]:
    """Write drafted files with per-file drift checks, then verify with Ruff."""
    applied: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    # Descending line order per file: deletions above a target would shift
    # its index; same-line drafts (two unused names in one import) are
    # recomputed against the current line instead of failing on drift.
    ordered = sorted(drafts, key=lambda item: (item["path"], -int(item["line"])))
    applied_lines: set[tuple[str, int]] = set()
    for draft in ordered:
        path_text = draft["path"]
        target = _source_file(root, path_text)
        if target is None:
            failures.append(
                {
                    "path": path_text,
                    "error": "path no longer resolves inside the repository",
                }
            )
            continue
        try:
            before_bytes = target.read_bytes()
            before_text = before_bytes.decode("utf-8")
        except (OSError, UnicodeError) as exc:
            failures.append({"path": path_text, "error": f"cannot read file: {exc}"})
            continue
        if draft.get("kind") in WHOLE_FILE_KINDS:
            # Whole-file replacement guarded by the generation-time hash:
            # any drift at all fails closed for this file.
            if _sha(before_bytes) != draft.get("expected_sha256"):
                failures.append(
                    {
                        "path": path_text,
                        "error": "drift: file changed since preview; skipping",
                    }
                )
                continue
            replacement = draft["replacement_text"]
            if draft.get("replacement_crlf"):
                # Older drafts (saved before 2.8.2) carried Ruff's normalized
                # text plus a whole-file CRLF flag; new drafts preserve each
                # line's original ending and set the flag false.
                replacement = replacement.replace("\r\n", "\n").replace("\n", "\r\n")
            after_bytes = replacement.encode("utf-8")
            try:
                target.write_bytes(after_bytes)
            except OSError as exc:
                failures.append(
                    {"path": path_text, "error": f"cannot write file: {exc}"}
                )
                continue
            applied_lines.add((path_text, int(draft["line"])))
            applied.append(
                {
                    "path": path_text,
                    "kind": draft["kind"],
                    "detail": draft.get("detail", ""),
                    "line": draft["line"],
                    "bound_name": "",
                    "rule_codes": [
                        code
                        for code in [
                            draft.get("rule")
                            or ("I001" if draft["kind"] == "sort_imports" else "")
                        ]
                        if code
                    ],
                    "sha256_before": _sha(before_bytes),
                    "sha256_after": _sha(after_bytes),
                    "diff": draft["diff"],
                }
            )
            continue
        lines = before_text.splitlines(keepends=True)
        index = int(draft["line"]) - 1
        updated_line = draft.get("updated_line")
        line_key = (path_text, int(draft["line"]))
        if index < 0 or index >= len(lines):
            failures.append(
                {
                    "path": path_text,
                    "error": f"drift: line {draft['line']} no longer exists; skipping",
                }
            )
            continue
        current_original = lines[index].rstrip("\r\n")
        if line_key in applied_lines:
            rewrite = _import_rewrite(current_original, draft.get("bound_name") or None)
            if rewrite is None:
                failures.append(
                    {
                        "path": path_text,
                        "error": f"could not recompute fix for line {draft['line']} after an earlier fix on it; skipping",
                    }
                )
                continue
            updated_line = rewrite[0]
        elif current_original != draft["original"]:
            failures.append(
                {
                    "path": path_text,
                    "error": f"drift: line {draft['line']} changed since preview; skipping",
                }
            )
            continue
        if updated_line is None:
            new_lines = lines[:index] + lines[index + 1 :]
        else:
            # Preserve the file's own line ending for the replaced line.
            if lines[index].endswith("\r\n"):
                newline = "\r\n"
            elif lines[index].endswith("\n"):
                newline = "\n"
            else:
                newline = ""
            new_lines = lines[:index] + [updated_line + newline] + lines[index + 1 :]
        after_text = "".join(new_lines)
        try:
            # Byte-exact write: text mode would translate newlines on
            # Windows and corrupt CRLF files on the next application.
            target.write_bytes(after_text.encode("utf-8"))
        except OSError as exc:
            failures.append({"path": path_text, "error": f"cannot write file: {exc}"})
            continue
        applied_lines.add(line_key)
        applied.append(
            {
                "path": path_text,
                "kind": draft["kind"],
                "detail": draft.get("detail", ""),
                "line": draft["line"],
                "bound_name": draft.get("bound_name", ""),
                "rule_codes": [draft.get("rule") or "F401"],
                "sha256_before": _sha(before_bytes),
                "sha256_after": _sha(after_text.encode("utf-8")),
                "diff": draft["diff"],
            }
        )
    verification = (
        _verify(root, applied, timeout, max_output_bytes) if applied else None
    )
    success = not failures and (
        verification is None or verification["status"] in ("passed", "unavailable")
    )
    return {
        "applied": applied,
        "failures": failures,
        "verification": verification,
        "success": success,
    }


def run_fix(
    report: ScanReport,
    root: Path,
    *,
    apply: bool = False,
    allow_dirty: bool = False,
    timeout: int = 300,
    max_output_bytes: int = 2_000_000,
    only: tuple[str, int, str] | None = None,
) -> dict[str, Any]:
    """Preview drafts, or apply them under the clean-tree precondition.

    ``only`` restricts collection to one draft identified by
    ``(path, line, bound_name)`` — the workspace applies one insight's
    fix at a time and must not silently apply every draft in the run.
    """
    drafts = collect_drafts(report, root)
    if only is not None:
        drafts = [
            draft
            for draft in drafts
            if (draft["path"], int(draft["line"]), draft.get("bound_name") or "")
            == only
        ]
    truncated = len(drafts) >= MAX_FIX_DRAFTS
    if not apply:
        return {
            "mode": "preview",
            "drafts": drafts,
            "drafts_truncated": truncated,
            "applied": [],
            "failures": [],
            "verification": None,
            "success": True,
        }
    if not allow_dirty:
        clean, reason = clean_tree(root)
        if not clean:
            raise ValueError(
                "refusing to apply fixes on a dirty git tree: "
                f"{reason}; commit or stash first, or pass --allow-dirty"
            )
    outcome = apply_drafts(
        root, drafts, timeout=timeout, max_output_bytes=max_output_bytes
    )
    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "kind": "codeproof-fix-receipt",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "codeproof_version": __version__,
        "report_project": report.project,
        "allow_dirty": allow_dirty,
        "applied": outcome["applied"],
        "failures": outcome["failures"],
        "verification": outcome["verification"],
        "success": outcome["success"],
        "signature": "none; receipt is a local record, not proof of authorship",
    }
    return {
        "mode": "apply",
        "drafts": drafts,
        "drafts_truncated": truncated,
        **outcome,
        "receipt": receipt,
    }


def write_receipt(
    root: Path, receipt: dict[str, Any], destination: Path | None = None
) -> Path:
    """Write the fix receipt as bounded JSON under .codeproof/ by default."""
    target = (
        destination
        if destination is not None
        else root / ".codeproof" / "fix-receipt.json"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return target
