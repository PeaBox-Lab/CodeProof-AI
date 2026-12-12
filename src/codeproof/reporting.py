import hashlib
import json
from collections.abc import Iterator
from html import escape
from pathlib import Path
from typing import Any

from .advice import actions_for
from .config import normalize_severity
from .models import Finding, ScanReport, Status, normalize_execution_context


def cell(value):
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\n", "<br>")
        .replace("\r", "")
    )


def migrate_report(data: str | dict) -> dict:
    """Upgrade a stored JSON report to the current schema version."""
    report = json.loads(data) if isinstance(data, str) else dict(data)
    version = str(report.get("schema_version", "1.0"))
    if version == "1.0":
        report["schema_version"] = "1.1"
        report.setdefault("severity_gate", "off")
        report.setdefault("severity_blocked", False)
        report.setdefault("blocking_findings", [])
        report.setdefault("source_revision", None)
        report.setdefault("tool_versions", {})
        report.setdefault("execution_context", {})
        report.setdefault("policy", None)
        report.setdefault("policy_pack", None)
        report.setdefault("baseline", None)
    elif version != "1.1":
        raise ValueError(f"Unsupported report schema: {version}")
    return report


def report_from_json(data: str | dict) -> ScanReport:
    """Validate a stored report, migrating older schema versions in memory."""
    return ScanReport.model_validate(migrate_report(data))


_SPARKLINE = "▁▂▃▄▅▆▇█"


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


def iter_finding_identities(results) -> Iterator[tuple[str, str, Finding]]:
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

    def order(entry: dict[str, Any]):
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

    def signature(report: ScanReport):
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


def markdown(report: ScanReport, baseline: ScanReport | None = None) -> str:
    rows = [
        "| Check | Status | Required | Weight | Duration | Summary |",
        "|---|---|---|---:|---:|---|",
    ]
    for result in report.results:
        rows.append(
            f"| {cell(result.name)} | {result.status.value} | {'yes' if result.required else 'no'} | "
            f"{result.weight:g} | {result.duration_seconds:.2f}s | {cell(result.summary)} |"
        )
    gate = f" · severity gate {report.severity_gate}"
    if report.severity_blocked:
        gate += " (BLOCKED)"
    text = (
        f"# CodeProof: {cell(report.project)}\n\n**Score:** {report.score}/100 ({report.grade})  \n"
        f"**Policy:** {'PASS' if report.policy_passed else 'FAIL'} · threshold {report.fail_under:g}{gate}\n\n"
        + "\n".join(rows)
    )
    plan = actions_for(report)
    text += f"\n\n## What to do next\n\n{cell(plan['headline'])}\n"
    if plan["actions"]:
        for index, action in enumerate(plan["actions"][:5], 1):
            text += (
                f"\n### {index}. {cell(action['title'])} ({action['priority']})\n\n"
                f"- Why: {cell(action['why'])}\n"
            )
            for item in action["evidence"][:3]:
                text += f"  - Evidence: {cell(item)}\n"
            for command in action["commands"][:2]:
                text += f"  - Try: `{cell(command)}`\n"
            text += f"- Impact: {cell(action['impact'])}\n"
    else:
        text += "\nNo blocking action from the configured gates. Review the evidence with your team.\n"
    text += f"\n_{cell(plan['note'])}_\n"
    if report.blocking_findings:
        text += "\n\n## Severity blockers\n" + "\n".join(
            "- " + cell(item) for item in report.blocking_findings
        )
    for result in report.results:
        if result.findings:
            text += f"\n\n## {cell(result.name)} findings\n"
            for finding in result.findings:
                location = f"{finding.path or ''}{':' + str(finding.line) if finding.line else ''}"
                text += f"\n- {cell(finding.rule or finding.level)} · {cell(location)}: {cell(finding.message)}"
    context = normalize_execution_context(report.execution_context)
    provenance = ""
    if report.source_revision or report.tool_versions or context or report.baseline:
        provenance = "\n\n## Provenance\n"
        if report.source_revision:
            provenance += f"- Source revision: `{report.source_revision}`\n"
        for name, version in report.tool_versions.items():
            provenance += f"- {name}: {cell(version)}\n"
        if context.get("python_version"):
            provenance += f"- Python: {cell(context['python_version'])}\n"
        if context.get("platform"):
            provenance += f"- Platform: {cell(context['platform'])}\n"
        for name, digest in sorted(context.get("rule_digests", {}).items()):
            provenance += f"- {cell(name)} rule digest: `{cell(digest)}`\n"
        if isinstance(report.baseline, dict) and report.baseline:
            baseline_info = report.baseline
            provenance += (
                f"- Baseline: {cell(baseline_info.get('source', 'baseline'))} "
                f"(sha256:{cell(str(baseline_info.get('baseline_sha256', ''))[:16])}...) · "
                f"{baseline_info.get('existing', 0)} existing / {baseline_info.get('new', 0)} new · "
                "checksum only, not a signature\n"
            )
    comparison = _markdown_comparison(report, baseline) if baseline is not None else ""
    return (
        text
        + provenance
        + comparison
        + "\n\n## Limitations\n"
        + "\n".join("- " + cell(item) for item in report.limitations)
        + "\n"
    )


def html(report: ScanReport, baseline: ScanReport | None = None):
    cards = []
    for result in report.results:
        findings = "".join(
            f'<li><div class="finding-meta"><span>{escape(item.rule or item.level)}</span>'
            f"<code>{escape(item.path or 'No file location')}{':' + str(item.line) if item.line else ''}</code></div>"
            f"<p>{escape(item.message)}</p></li>"
            for item in result.findings
        )
        detail = (
            f'<h4>Findings ({len(result.findings)})</h4><ul class="findings">{findings}</ul>'
            if findings
            else ""
        )
        if result.command:
            detail += (
                "<h4>Command arguments</h4><pre>"
                + escape(str(result.command))
                + "</pre>"
            )
        if result.raw_output:
            detail += "<h4>Tool output</h4><pre>" + escape(result.raw_output) + "</pre>"
        if result.evidence:
            detail += "<h4>Evidence</h4><pre>" + escape(str(result.evidence)) + "</pre>"
        cards.append(
            f'<article class="check" data-status="{result.status.value}">'
            f'<details><summary><span class="status-dot {result.status.value}"></span>'
            f'<span class="check-title">{escape(result.name)}<small>{escape(result.summary)}</small></span>'
            f'<span class="required">{"Required" if result.required else "Optional"}</span>'
            f'<span class="duration">{result.duration_seconds:.2f}s</span>'
            f'<span class="badge {result.status.value}">{result.status.value}</span><span class="chevron">⌄</span></summary>'
            f'<div class="check-body"><p class="muted">Policy weight: {result.weight:g}</p>{detail or "<p>No additional evidence.</p>"}</div>'
            "</details></article>"
        )
    plan = actions_for(report)
    next_items = []
    for index, action in enumerate(plan["actions"][:5], 1):
        evidence = "".join(
            f"<li>{escape(item)}</li>" for item in action["evidence"][:3]
        )
        commands = "".join(
            f"<code>{escape(command)}</code>" for command in action["commands"][:2]
        )
        next_items.append(
            f'<article class="next-item"><span class="next-rank" aria-hidden="true">{index}</span>'
            f"<div><h3>{escape(action['title'])}</h3><p>{escape(action['why'])}</p>"
            + (f"<ul>{evidence}</ul>" if evidence else "")
            + (f'<div class="next-commands">{commands}</div>' if commands else "")
            + f'<p class="muted">Impact: {escape(action["impact"])}</p></div></article>'
        )
    next_html = (
        f'<p class="next-headline">{escape(plan["headline"])}</p>'
        f'<p class="muted">{escape(plan["note"])}</p>'
        + (
            "".join(next_items)
            if next_items
            else "<p>No blocking action from the configured gates.</p>"
        )
    )
    template = (
        Path(__file__).with_name("report_template.html").read_text(encoding="utf-8")
    )
    passed = sum(result.status == Status.passed for result in report.results)
    context = normalize_execution_context(report.execution_context)
    execution_bits = []
    if context.get("python_version"):
        execution_bits.append(f"Python {context['python_version']}")
    if context.get("platform"):
        execution_bits.append(context["platform"])
    if context.get("rule_digests"):
        execution_bits.append(f"{len(context['rule_digests'])} rule digest(s)")
    attention = sum(
        result.status in (Status.failed, Status.error)
        or (result.required and result.status != Status.passed)
        for result in report.results
    )
    replacements = {
        "project": escape(report.project),
        "target": escape(report.target),
        "generated": escape(report.generated_at),
        "score": f"{report.score:g}",
        "grade": escape(report.grade),
        "policy": "Passed" if report.policy_passed else "Failed",
        "policy_class": "passed" if report.policy_passed else "failed",
        "threshold": f"{report.fail_under:g}",
        "severity": (
            f"{report.severity_gate}"
            + (" · blocked" if report.severity_blocked else "")
        ),
        "passed": str(passed),
        "total": str(len(report.results)),
        "attention": str(attention),
        "findings": str(sum(len(result.findings) for result in report.results)),
        "next": next_html,
        "cards": "".join(cards),
        "limitations": "".join(
            f"<li>{escape(item)}</li>" for item in report.limitations
        ),
        "execution": (
            "Execution: " + escape(" · ".join(execution_bits)) if execution_bits else ""
        ),
        "version": escape(report.codeproof_version),
    }
    # The viewer carries its own data so a single HTML file works offline.
    # Unicode-escaping markup keeps untrusted tool output from closing the
    # script tag or being mistaken for HTML by a reader.
    comparison = compare_reports(baseline, report) if baseline is not None else None
    payload = {
        "kind": "codeproof-viewer-data",
        "schema_version": "1.0",
        "report": json.loads(report.model_dump_json()),
        "advice": plan,
        "baseline": json.loads(baseline.model_dump_json()) if baseline else None,
        "comparison": (
            {
                key: value
                for key, value in comparison.items()
                if key not in ("before", "after")
            }
            if comparison
            else None
        ),
    }
    serialized = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    replacements["data"] = (
        serialized.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    # One replacement pass prevents report text from being interpreted as template tokens.
    import re

    return re.sub(r"@@(\w+)@@", lambda match: replacements[match[1]], template)


def write(report: ScanReport, out: Path, fmt: str, baseline: ScanReport | None = None):
    if fmt not in {"all", "json", "markdown", "html", "sarif"}:
        raise ValueError(f"Unsupported report format: {fmt}")
    out.mkdir(parents=True, exist_ok=True)
    made = []
    renderers = {
        "json": ("json", lambda: report.model_dump_json(indent=2)),
        "markdown": ("md", lambda: markdown(report, baseline)),
        "html": ("html", lambda: html(report, baseline)),
    }
    for name, (suffix, render) in renderers.items():
        if fmt in ("all", name):
            path = out / f"codeproof-report.{suffix}"
            path.write_text(render(), encoding="utf-8")
            made.append(path)
    if fmt == "sarif":
        import json

        path = out / "codeproof-report.sarif"
        path.write_text(json.dumps(sarif(report), indent=2), encoding="utf-8")
        made.append(path)
    raw = out.parent / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    for result in report.results:
        if result.raw_output:
            (raw / f"{result.name}.txt").write_text(result.raw_output, encoding="utf-8")
    return made


def sarif(report: ScanReport):
    """Export normalized findings for SARIF 2.1.0 consumers."""
    rules: dict[str, Any] = {}
    results = []
    root = Path(report.target).resolve()
    for check in report.results:
        for finding in check.findings:
            rule = f"{check.name}/{finding.rule or 'finding'}"
            rules.setdefault(
                rule,
                {"id": rule, "shortDescription": {"text": finding.rule or check.name}},
            )
            level = (
                "error"
                if finding.level.lower() in {"error", "high", "critical"}
                else "note"
                if finding.level.lower() in {"info", "low"}
                else "warning"
            )
            item: dict[str, Any] = {
                "ruleId": rule,
                "level": level,
                "message": {"text": finding.message},
            }
            if finding.baseline_state == "existing":
                item["baselineState"] = "unchanged"
            elif finding.baseline_state == "new":
                item["baselineState"] = "new"
            if finding.path:
                original = Path(finding.path)
                path: Path | None = None
                if original.is_absolute():
                    try:
                        path = original.resolve().relative_to(root)
                    except ValueError:
                        path = None
                else:
                    if ".." not in original.parts:
                        candidate = (root / original).resolve()
                        try:
                            path = candidate.relative_to(root)
                        except ValueError:
                            path = None
                if path is not None and ".." not in path.parts:
                    from urllib.parse import quote

                    location: dict[str, Any] = {
                        "artifactLocation": {
                            "uri": quote(path.as_posix()),
                            "uriBaseId": "%SRCROOT%",
                        }
                    }
                    if finding.line and finding.line > 0:
                        location["region"] = {"startLine": finding.line}
                    item["locations"] = [{"physicalLocation": location}]
            results.append(item)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeProof AI",
                        "version": report.codeproof_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
