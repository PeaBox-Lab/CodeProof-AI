"""Report migration, rendering and writing (facade).

Comparison/identity live in reporting_compare.py and SARIF export in
reporting_sarif.py (split in v1.19); this module re-exports them so every
existing ``from .reporting import ...`` keeps working unchanged.
"""

import json
from html import escape
from pathlib import Path

from .advice import actions_for
from .models import ScanReport, Status, normalize_execution_context
from .reporting_compare import (
    _comparison_entries,
    _markdown_comparison,
    cell,
    compare_reports,
    filter_findings,
    finding_identity,
    iter_finding_identities,
    sparkline,
)
from .reporting_sarif import sarif

__all__ = [
    "_comparison_entries",
    "cell",
    "compare_reports",
    "filter_findings",
    "finding_identity",
    "html",
    "iter_finding_identities",
    "markdown",
    "migrate_report",
    "report_from_json",
    "sarif",
    "sparkline",
    "write",
]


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
        report.setdefault("suppressions", None)
    elif version != "1.1":
        raise ValueError(f"Unsupported report schema: {version}")
    return report


def report_from_json(data: str | dict) -> ScanReport:
    """Validate a stored report, migrating older schema versions in memory."""
    return ScanReport.model_validate(migrate_report(data))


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
                marker = " (suppressed)" if finding.suppressed else ""
                text += f"\n- {cell(finding.rule or finding.level)} · {cell(location)}: {cell(finding.message)}{marker}"
    context = normalize_execution_context(report.execution_context)
    provenance = ""
    if (
        report.source_revision
        or report.tool_versions
        or context
        or report.baseline
        or report.suppressions
    ):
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
        if isinstance(report.suppressions, dict) and report.suppressions:
            suppression_info = report.suppressions
            provenance += (
                f"- Suppressions: {suppression_info.get('applied', 0)} applied · "
                f"{suppression_info.get('expired', 0)} expired "
                "(findings stay visible)\n"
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


def html(report: ScanReport, baseline: ScanReport | None = None) -> str:
    cards = []
    suppressed_marker = '<span class="badge">suppressed</span>'
    for result in report.results:
        findings = "".join(
            f'<li><div class="finding-meta"><span>{escape(item.rule or item.level)}</span>'
            f"<code>{escape(item.path or 'No file location')}{':' + str(item.line) if item.line else ''}</code>"
            f"{suppressed_marker if item.suppressed else ''}</div>"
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


def write(
    report: ScanReport, out: Path, fmt: str, baseline: ScanReport | None = None
) -> list[Path]:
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
