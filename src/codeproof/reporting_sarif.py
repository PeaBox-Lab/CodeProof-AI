"""SARIF 2.1.0 export for normalized findings (split from reporting.py)."""

from pathlib import Path
from typing import Any

from .models import ScanReport


def sarif(report: ScanReport) -> dict[str, Any]:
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
            if finding.suppressed:
                properties = dict(item.get("properties") or {})
                properties["suppressed"] = True
                item["properties"] = properties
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
