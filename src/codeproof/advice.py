"""Deterministic next actions derived from a saved report.

No code is run and no findings are invented. This module turns existing evidence
into a short, prioritized to-do list: severity and required gates first, then
score impact, setup gaps and non-blocking review.

Command suggestions are also structured: ``commands`` stays the original list of
strings, while ``command_details`` adds a bounded argv plus safety flags for the
local workspace. Building a plan still runs nothing.
"""

from __future__ import annotations

import shlex
import sys
from typing import Any

from .config import (
    SEVERITY_RANK,
    TOOL_INFO,
    normalize_severity,
    semgrep_uses_network,
)
from .models import CheckResult, Finding, ScanReport, Status

SCHEMA_VERSION = "1.0"
# Fallbacks for tools with no registered adapter. Registered adapters —
# built-in or plugin — are the single source of truth for consent flags
# (see extensions.register_builtins); these sets only cover suggestions
# that name a tool which is not loaded.
_FALLBACK_EXECUTION_TOOLS = {"imports", "mypy", "pip-audit", "pytest"}
_FALLBACK_NETWORK_TOOLS = {"pip-audit", "semgrep"}


def _tool_flags(tool: str | None) -> tuple[bool, bool]:
    """Return ``(executes_code, network)`` for a tool, registry-first."""
    from .extensions import registry

    adapter = registry.get(tool) if tool else None
    if adapter is not None:
        return bool(adapter.executes_code), bool(adapter.network)
    return tool in _FALLBACK_EXECUTION_TOOLS, tool in _FALLBACK_NETWORK_TOOLS


def _arg(value: Any) -> str:
    """Render a tool-provided path as a copyable, neutral shell argument."""
    text = str(value or "").replace("\\", "/").replace("\r", " ").replace("\n", " ")
    text = text.strip()
    if not text:
        return "."
    unsafe = ";&|`$<>()\"'"
    if any(char in text for char in unsafe):
        text = "".join("_" if char in unsafe else char for char in text)
    if text.startswith("-"):
        text = "./" + text
    if any(char.isspace() for char in text):
        return f'"{text}"'
    return text


def _quote_path(value: Any, platform: str | None = None) -> str:
    """Quote a repository path for a ``cd`` prefix without executing it."""
    text = str(value or ".").replace("\r", " ").replace("\n", " ").strip() or "."
    if (platform or sys.platform).startswith("win"):
        return '"' + text.replace('"', '\\"') + '"'
    return shlex.quote(text)


def full_command(command: str, target: Any = ".", platform: str | None = None) -> str:
    """Return a copyable command that first enters the repository root."""
    name = platform or sys.platform
    cd = (
        f"cd /d {_quote_path(target, name)}"
        if name.startswith("win")
        else f"cd {_quote_path(target, name)}"
    )
    return f"{cd} && {command}"


def _spec(command: str, *, tool: str | None = None) -> dict[str, Any]:
    """Attach a safe argv and honest flags to a generated command string."""
    argv = shlex.split(command)
    install = (
        argv[:3] == ["python", "-m", "pip"] and len(argv) > 3 and argv[3] == "install"
    )
    executes_code, uses_network = _tool_flags(tool)
    execution = (
        install
        or executes_code
        or "pytest" in argv
        or "mypy" in argv
        or "imports" in argv
    )
    if tool == "semgrep":
        # Semgrep network use depends on the configured rule source, which
        # the generic adapter flag cannot express.
        index = argv.index("--config") if "--config" in argv else -1
        config = argv[index + 1] if index >= 0 and index + 1 < len(argv) else "auto"
        network = install or semgrep_uses_network(config)
    else:
        network = (
            install
            or uses_network
            or ("--config" in argv and "auto" in argv)
            or "pip-audit" in argv
        )
    return {
        "command": command,
        "argv": argv,
        "execution": execution,
        "network": network,
        "install": install,
    }


def _install(name: str) -> str:
    extra = TOOL_INFO.get(name, (None, None, None))[2]
    if extra:
        return f"python -m pip install 'codeproof-ai[{extra}]'"
    return f"codeproof doctor  # inspect {name}"


def _install_spec(name: str) -> dict[str, Any]:
    command = _install(name)
    if command.startswith("python -m pip install"):
        return _spec(command)
    # `codeproof doctor` is read-only, but it is copied as-is for transparency.
    return _spec("codeproof doctor", tool=None)


def _command_spec(
    result: CheckResult, finding: Finding | None = None
) -> dict[str, Any]:
    path = _arg(
        (finding.path if finding and finding.path else None)
        or (result.command[-1] if result.command else None)
        or "."
    )
    commands = {
        "ruff": f"ruff check {path}",
        "format": f"ruff format --check {path}",
        "mypy": f"mypy {path} --no-error-summary",
        "pytest": f"pytest {path} -q",
        "bandit": f"bandit {path} -f json -q",
        "semgrep": f"semgrep scan --config auto {path}",
        "syntax": f"python -m py_compile {path}",
        "imports": "codeproof scan . --checks imports",
        "coverage": "codeproof scan . --checks coverage",
        "pip-audit": "codeproof scan . --checks pip-audit",
    }
    if result.name == "semgrep" and "--config" in result.command:
        index = result.command.index("--config")
        if index + 1 < len(result.command):
            config = _arg(result.command[index + 1])
            commands["semgrep"] = f"semgrep scan --config {config} {path}"
    text = commands.get(result.name, f"codeproof scan . --checks {result.name}")
    return _spec(text, tool=result.name)


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _unique_specs(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    result = []
    for value in values:
        command = str(value["command"])
        if command and command not in seen:
            seen.add(command)
            result.append(value)
    return result


def _finding_line(result: CheckResult, finding: Finding) -> str:
    location = finding.path or "no file"
    if finding.line:
        location += f":{finding.line}"
    message = " ".join(finding.message.split())
    if len(message) > 180:
        message = message[:177] + "..."
    return f"{result.name} · {finding.rule or finding.level} · {location}: {message}"


def _evidence(
    result: CheckResult, findings: list[Finding] | None = None, limit: int = 3
) -> list[str]:
    selected = findings if findings is not None else result.findings
    lines = []
    if result.summary:
        lines.append(f"{result.name}: {result.summary}")
    lines.extend(_finding_line(result, item) for item in selected[:limit])
    omitted = len(selected) - min(len(selected), limit)
    if omitted > 0:
        lines.append(f"+ {omitted} more finding(s) in the report")
    return lines[: limit + 2]


def _command(result: CheckResult, finding: Finding | None = None) -> str:
    """Backward-compatible string form used by local fix guidance."""
    return str(_command_spec(result, finding)["command"])


def _commands(result: CheckResult, findings: list[Finding]) -> list[dict[str, Any]]:
    suggested = [_command_spec(result, item) for item in findings[:2]]
    suggested.append(_command_spec(result))
    return _unique_specs(suggested)[:2]


def _action(
    priority: str,
    title: str,
    why: str,
    evidence: list[str],
    commands: list[dict[str, Any]],
    impact: str,
) -> dict[str, Any]:
    return {
        "priority": priority,
        "title": title,
        "why": why,
        "evidence": evidence,
        "commands": [spec["command"] for spec in commands],
        "command_details": commands,
        "impact": impact,
    }


def _severity_entries(report: ScanReport) -> list[tuple[CheckResult, Finding]]:
    gate = SEVERITY_RANK.get(report.severity_gate, 0)
    if not gate:
        return []
    entries = []
    for result in report.results:
        for finding in result.findings:
            # Mirror the engine gate: baselined-existing and suppressed
            # findings do not block, so they are not advice blockers either.
            if finding.suppressed or finding.baseline_state == "existing":
                continue
            level = normalize_severity(finding.level)
            if SEVERITY_RANK.get(level, 2) >= gate:
                entries.append((result, finding))
    return entries


def _headline(report: ScanReport, blockers: int, required: int) -> str:
    score = f"{report.score:g}/{report.fail_under:g}"
    if report.policy_passed:
        return f"Configured gates passed — score {score}. Review the remaining evidence before shipping."
    if blockers:
        return f"Policy blocked by {blockers} severity finding(s), not just the score ({score})."
    if required:
        return f"Policy blocked by {required} required check(s) — score {score}."
    if report.score < report.fail_under:
        gap = report.fail_under - report.score
        return f"Score {score} is {gap:g} point(s) below the configured gate."
    return f"Policy did not pass — score {score}. Review the evidence below."


def actions_for(report: ScanReport) -> dict[str, Any]:
    """Build a short, evidence-backed action plan from a saved report."""
    blockers = _severity_entries(report)
    required = [
        result
        for result in report.results
        if result.required and result.status != Status.passed
    ]
    required.sort(key=lambda item: (-item.weight, item.name))
    actions: list[dict[str, Any]] = []

    if blockers:
        shown = blockers[:5]
        actions.append(
            _action(
                "block",
                f"Resolve {len(blockers)} finding(s) at or above '{report.severity_gate}'",
                "The severity gate blocks policy independently of the weighted score.",
                [_finding_line(result, finding) for result, finding in shown],
                _unique_specs(
                    [
                        spec
                        for result, finding in shown
                        for spec in _commands(result, [finding])
                    ]
                )[:3],
                "Clears the severity block; the weighted score is unchanged.",
            )
        )

    for result in required:
        why = {
            Status.unavailable: "A required tool is missing, so its gate cannot be evaluated.",
            Status.skipped: "A required check is disabled or absent from the policy.",
            Status.error: "A required check could not complete reliably.",
        }.get(result.status, "Required checks must pass even when the score is high.")
        commands = _commands(result, result.findings)
        if result.status in (Status.unavailable, Status.skipped):
            commands.insert(0, _install_spec(result.name))
        actions.append(
            _action(
                "block",
                f"{result.status.value.title()} required check: {result.name}",
                why,
                _evidence(result),
                _unique_specs(commands)[:2],
                f"Unblocks the required gate; can restore up to {result.weight:g} score point(s).",
            )
        )

    score_impact = [
        result
        for result in report.results
        if not result.required and result.status in (Status.failed, Status.error)
    ]
    score_impact.sort(key=lambda item: (-item.weight, item.name))
    for result in score_impact[:3]:
        actions.append(
            _action(
                "score",
                f"Resolve {result.name} to recover up to {result.weight:g} point(s)",
                "This optional check did not pass and still contributes to the weighted score.",
                _evidence(result),
                _commands(result, result.findings),
                f"Passing it can add up to {result.weight:g} of {sum(item.weight for item in report.results):g} total weight.",
            )
        )

    if report.score < report.fail_under:
        gap = round(report.fail_under - report.score, 2)
        actions.append(
            _action(
                "score",
                f"Close a {gap:g}-point score gap",
                "The weighted score is below the configured threshold; gates above may still block.",
                [f"Score {report.score:g}, threshold {report.fail_under:g}"],
                [_spec("codeproof changed . --json")],
                "Focuses review on lines you touched; the full report still determines the score.",
            )
        )

    missing = [
        result
        for result in report.results
        if result.status == Status.unavailable and not result.required
    ]
    for result in missing[:2]:
        actions.append(
            _action(
                "setup",
                f"Install optional checker: {result.name}",
                "It was excluded from the score, so this area has no evidence yet.",
                _evidence(result),
                [_install_spec(result.name)],
                "Adds evidence for this check; no score is awarded until a check actually passes.",
            )
        )

    if not report.results:
        actions.insert(
            0,
            _action(
                "setup",
                "Enable at least one check",
                "No weighted check contributed evidence, so the policy cannot pass.",
                ["The report has no check results."],
                [_spec("codeproof quickstart . --preset balanced", tool="imports")],
                "Creates a reviewable policy and runs a first scan.",
            ),
        )

    suppressions = report.suppressions if isinstance(report.suppressions, dict) else {}
    expired_rules = [
        rule for rule in (suppressions.get("rules") or []) if rule.get("expired")
    ]
    if expired_rules:
        actions.append(
            _action(
                "setup",
                f"Renew or remove {len(expired_rules)} expired suppression(s)",
                "Expired suppressions no longer apply; matching findings count "
                "at full severity again until the suppression is renewed or "
                "the finding is fixed.",
                [
                    f"{rule.get('tool')} · {rule.get('rule') or '*'} · "
                    f"{rule.get('path') or '*'} (expired {rule.get('expires')})"
                    for rule in expired_rules[:5]
                ],
                [_spec("codeproof policy .")],
                "Restores the intended gate for accepted findings after review.",
            )
        )

    if report.policy_passed:
        remaining = sum(len(result.findings) for result in report.results)
        if remaining:
            actions.append(
                _action(
                    "review",
                    f"Review {remaining} non-blocking finding(s)",
                    "Configured gates passed; these findings did not breach them.",
                    [
                        _finding_line(result, finding)
                        for result in report.results
                        for finding in result.findings[:2]
                    ][:4],
                    [_spec("codeproof changed . --json")],
                    "No score change; human judgment remains the final gate.",
                )
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "headline": _headline(report, len(blockers), len(required)),
        "policy_passed": report.policy_passed,
        "score": report.score,
        "threshold": report.fail_under,
        "severity_gate": report.severity_gate,
        "generated_at": report.generated_at,
        "source": f"schema {report.schema_version} report from CodeProof {report.codeproof_version}",
        "note": "Derived from saved evidence; this command ran no checks and changed no files.",
        "counts": {
            "severity_blockers": len(blockers),
            "required_blockers": len(required),
            "actions": len(actions),
        },
        "actions": actions,
    }
