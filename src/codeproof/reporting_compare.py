"""Report comparison, finding identity and saved-report filtering.

Split from reporting.py (facade) in v1.19: identity ordering here is
load-bearing — comparison, baselines and gate marking must agree on which
occurrence of a repeated finding is which.
"""

import hashlib
import json
from collections.abc import Iterable, Iterator
from typing import Any

from .config import normalize_severity
from .models import CheckResult, Finding, ScanReport, normalize_execution_context


def cell(value: Any) -> str:
    """Escape a value for a Markdown table cell."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\n", "<br>")
        .replace("\r", "")
    )


_SPARKLINE = "▁▂▃▄▅▆▇█"


def finding_identity(tool: str, finding: Finding) -> str:
    """Stable identity that survives a line move or a severity reclassification."""
    payload = {
        "tool": tool,
        "rule": finding.rule,
        "path": finding.path,
        "message": " ".join(str(finding.message).split()).lower(),
    }
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def iter_finding_identities(
    results: Iterable[CheckResult],
) -> Iterator[tuple[str, str, Finding]]:
    """Yield ``(identity, tool, finding)`` in report order with occurrence suffixes.

    This single ordering is load-bearing: comparison, baselines and gate
    marking must all agree on which occurrence of a repeated finding is
    which, so every consumer iterates through here.
    """
    occurrences: dict[str, int] = {}
    for check in results:
        for finding in check.findings:
            fingerprint = finding_identity(check.name, finding)
            # Repeated identical findings would otherwise overwrite each other.
            # An occurrence suffix keeps them distinct while still matching a
            # finding that moves to a different line.
            index = occurrences.get(fingerprint, 0)
            occurrences[fingerprint] = index + 1
            identity = fingerprint if index == 0 else f"{fingerprint}#{index}"
            yield identity, check.name, finding


def _comparison_entries(report: ScanReport) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for identity, tool, finding in iter_finding_identities(report.results):
        entries[identity] = {
            "identity": identity,
            "tool": tool,
            "level": finding.level,
            "rule": finding.rule,
            "path": finding.path,
            "line": finding.line,
            "message": finding.message,
        }
    return entries


def compare_reports(before: ScanReport, after: ScanReport) -> dict[str, Any]:
    """Compare two saved reports without rerunning any checks.

    Findings are matched by a stable fingerprint of tool, rule, path and
    normalized message. Line numbers and severity are reported as changes,
    not as a brand-new finding plus a resolved one.
    """
    old, new = _comparison_entries(before), _comparison_entries(after)
    old_context = normalize_execution_context(before.execution_context)
    new_context = normalize_execution_context(after.execution_context)

    def order(entry: dict[str, Any]) -> tuple[str, str, int, str, str]:
        return (
            entry["tool"],
            entry["path"] or "",
            entry["line"] or 0,
            entry["rule"] or "",
            entry["message"],
        )

    added = sorted((new[key] for key in new if key not in old), key=order)
    resolved = sorted((old[key] for key in old if key not in new), key=order)
    changed = []
    for key in sorted(new.keys() & old.keys()):
        previous, current = old[key], new[key]
        differences: dict[str, Any] = {}
        if previous["line"] != current["line"]:
            differences["line"] = {"before": previous["line"], "after": current["line"]}
        if previous["level"] != current["level"]:
            differences["level"] = {
                "before": previous["level"],
                "after": current["level"],
            }
        if differences:
            changed.append({**current, "changes": differences})

    def signature(report: ScanReport) -> list[tuple[str, float, bool, float]]:
        return [
            (check.name, check.weight, check.required, report.fail_under)
            for check in report.results
        ]

    return {
        "score_delta": round(after.score - before.score, 2),
        "added": added,
        "resolved": resolved,
        "changed": changed,
        "configuration_changed": signature(before) != signature(after),
        "source_revision_changed": before.source_revision != after.source_revision,
        "tool_versions_changed": before.tool_versions != after.tool_versions,
        "environment_changed": (
            old_context.get("python_version") != new_context.get("python_version")
            or old_context.get("platform") != new_context.get("platform")
        ),
        "rules_changed": old_context.get("rule_digests")
        != new_context.get("rule_digests"),
        "identity_method": "tool+rule+path+normalized-message",
        "before": before,
        "after": after,
    }


def _markdown_comparison(report: ScanReport, baseline: ScanReport) -> str:
    """Bounded Markdown summary of an explicit baseline comparison."""
    comparison = compare_reports(baseline, report)
    lines = [
        f"- Score change: {comparison['score_delta']:+.2f}",
        f"- New findings: {len(comparison['added'])}",
        f"- Resolved findings: {len(comparison['resolved'])}",
        f"- Moved or reclassified: {len(comparison['changed'])}",
    ]
    notices = [
        "Policy configuration differs; scores may not be comparable."
        if comparison["configuration_changed"]
        else "",
        "Source revisions differ; findings are matched by stable identity."
        if comparison["source_revision_changed"]
        else "",
        "Rule or policy digests differ; findings may not be directly comparable."
        if comparison["rules_changed"]
        else "",
        "Checker versions differ; tool behaviour may have changed."
        if comparison["tool_versions_changed"]
        else "",
        "Python or platform conditions differ; treat score changes as indicative only."
        if comparison["environment_changed"]
        else "",
    ]
    lines.extend(f"- {cell(note)}" for note in notices if note)
    lines.append(
        f"_{cell(comparison['identity_method'])}; full evidence remains in both reports._"
    )
    return "\n\n## Baseline comparison\n\n" + "\n".join(lines) + "\n"


def filter_findings(
    report: ScanReport,
    *,
    tool: str | None = None,
    severity: str | None = None,
    rule: str | None = None,
    path_contains: str | None = None,
    contains: str | None = None,
) -> list[dict[str, Any]]:
    """Return saved findings matching every supplied filter (read-only).

    Severity matching uses the canonical vocabulary, so ``--severity major``
    and ``--severity high`` select the same findings. Messages are bounded
    here so a hostile or plugin-produced report cannot flood a terminal.
    """
    wanted_level = normalize_severity(severity) if severity else None
    wanted_path = path_contains.replace("\\", "/") if path_contains else None
    wanted_text = contains.lower() if contains else None
    matched: list[dict[str, Any]] = []
    for result in report.results:
        if tool and result.name != tool:
            continue
        for finding in result.findings:
            level = normalize_severity(finding.level)
            if wanted_level and level != wanted_level:
                continue
            if rule and finding.rule != rule:
                continue
            path = (finding.path or "").replace("\\", "/")
            if wanted_path and wanted_path not in path:
                continue
            if wanted_text and wanted_text not in finding.message.lower():
                continue
            matched.append(
                {
                    "tool": result.name,
                    "level": finding.level,
                    "severity": level,
                    "rule": finding.rule,
                    "path": finding.path,
                    "line": finding.line,
                    "message": finding.message[:500],
                }
            )
    return matched


def sparkline(values: list[float]) -> str:
    """Render a one-line relative sparkline for a chronological score series."""
    if not values:
        return ""
    low, high = min(values), max(values)
    if high == low:
        return _SPARKLINE[0] * len(values)
    span = high - low
    return "".join(
        _SPARKLINE[min(7, max(0, int((value - low) / span * 7)))] for value in values
    )
