"""Reviewable policy templates with explicit rationale and actionable diffs.

Templates are intentionally built from the same presets as the CLI. They are a
starting point for a checked-in ``.codeproof.yml``, not a hidden override: every
generated file contains the reasoning and the review prompts as comments.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass
from typing import Any

import yaml

from .config import DEFAULT, Config, preset_config


@dataclass(frozen=True)
class PolicyTemplate:
    name: str
    label: str
    preset: str
    rationale: str
    review_prompts: tuple[str, ...]


TEMPLATES: dict[str, PolicyTemplate] = {
    "starter": PolicyTemplate(
        name="starter",
        label="Starter feedback",
        preset="fast",
        rationale=(
            "Fast static checks for pre-commit use. No repository code is "
            "executed and no network service is contacted. Useful for early "
            "feedback; intentionally too narrow to be a release gate."
        ),
        review_prompts=(
            "Add tests before using this policy as a merge gate.",
            "Confirm the threshold matches how strict your team wants local feedback.",
        ),
    ),
    "team": PolicyTemplate(
        name="team",
        label="Team quality gate",
        preset="balanced",
        rationale=(
            "Everyday gate across lint, types, tests and security patterns. "
            "pytest executes repository code, so run it only on trusted "
            "checkouts. High-severity findings block independently of score."
        ),
        review_prompts=(
            "Verify CI can safely execute your test suite.",
            "Decide whether bandit findings should be a required gate for your team.",
        ),
    ),
    "release": PolicyTemplate(
        name="release",
        label="Release gate",
        preset="strict",
        rationale=(
            "Release-oriented gate that adds coverage and pattern scanning to "
            "the team checks. A high threshold and high-severity blocker reduce "
            "the chance that an unrelated passing check averages away a risk."
        ),
        review_prompts=(
            "Confirm coverage.xml is produced before this gate runs.",
            "Semgrep auto rules may use the network; pin a local rule file if needed.",
        ),
    ),
    "security": PolicyTemplate(
        name="security",
        label="Security review",
        preset="security",
        rationale=(
            "Security-focused review with dependency advisories. pip-audit and "
            "Semgrep auto rules use network services; keep them opt-in where "
            "data residency or offline builds matter."
        ),
        review_prompts=(
            "Choose a local Semgrep rule file if network access is restricted.",
            "Ensure a supported lockfile exists for dependency auditing.",
        ),
    ),
}


def template_config(name: str, base: Config | None = None) -> Config:
    """Build a fresh config for a named template."""
    template = TEMPLATES.get(name)
    if template is None:
        raise ValueError(
            f"Unknown template: {name}. Choose from: {', '.join(TEMPLATES)}"
        )
    return preset_config(template.preset, base or DEFAULT)


def template_yaml(name: str, base: Config | None = None) -> str:
    """Render a template as a commented, copyable policy file."""
    template = TEMPLATES.get(name)
    if template is None:
        raise ValueError(
            f"Unknown template: {name}. Choose from: {', '.join(TEMPLATES)}"
        )
    cfg = template_config(name, base)
    header = [
        f"# CodeProof policy template: {template.label}",
        "# Rationale:",
    ]
    header.extend("#   " + line for line in textwrap.wrap(template.rationale, 84))
    header.append("# Review before adopting:")
    for prompt in template.review_prompts:
        header.extend("#   - " + line for line in textwrap.wrap(prompt, 80))
    header.append(
        "# Weights are relative; required checks must pass regardless of weight."
    )
    return (
        "\n".join(header)
        + "\n"
        + yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False)
    )


_GATE_RANK = {"off": 0, "medium": 1, "high": 2, "critical": 3}


def _field_change(
    field: str, expected: Any, actual: Any, impact: str
) -> dict[str, Any]:
    return {
        "field": field,
        "template": expected,
        "local": actual,
        "impact": impact,
    }


def policy_diff(name: str, local: Config) -> dict[str, Any]:
    """Compare a local policy with a template in semantic, actionable terms."""
    template = TEMPLATES.get(name)
    if template is None:
        raise ValueError(
            f"Unknown template: {name}. Choose from: {', '.join(TEMPLATES)}"
        )
    expected = template_config(name)
    changes: list[dict[str, Any]] = []

    if local.fail_under != expected.fail_under:
        direction = (
            "lower threshold: CI may pass code the template would reject"
            if local.fail_under < expected.fail_under
            else "higher threshold: expect more failures until the team adapts"
        )
        changes.append(
            _field_change(
                "fail_under", expected.fail_under, local.fail_under, direction
            )
        )
    if local.severity_gate != expected.severity_gate:
        weaker = _GATE_RANK[local.severity_gate] < _GATE_RANK[expected.severity_gate]
        changes.append(
            _field_change(
                "severity_gate",
                expected.severity_gate,
                local.severity_gate,
                "weaker gate: severe findings may no longer block policy"
                if weaker
                else "stricter gate: expect findings to block more often",
            )
        )
    if len(getattr(local, "suppressions", [])) != len(expected.suppressions):
        changes.append(
            _field_change(
                "suppressions",
                len(expected.suppressions),
                len(local.suppressions),
                "suppressed findings stay visible but cannot block the severity "
                "gate; confirm each is justified and unexpired",
            )
        )
    for field in ("source_paths", "test_paths", "timeout_seconds", "jobs"):
        if getattr(local, field) != getattr(expected, field):
            changes.append(
                _field_change(
                    field,
                    getattr(expected, field),
                    getattr(local, field),
                    "scan inputs or runtime differ; scores may not be comparable",
                )
            )

    missing = sorted(set(expected.required_tools) - set(local.required_tools))
    extra = sorted(set(local.required_tools) - set(expected.required_tools))
    if missing:
        changes.append(
            _field_change(
                "required_tools",
                expected.required_tools,
                local.required_tools,
                "removed required gate(s): " + ", ".join(missing),
            )
        )
    if extra:
        changes.append(
            _field_change(
                "required_tools",
                expected.required_tools,
                local.required_tools,
                "added required gate(s): " + ", ".join(extra),
            )
        )

    for tool in sorted(set(expected.checks) | set(local.checks)):
        want = expected.checks.get(tool)
        have = local.checks.get(tool)
        if want is None:
            changes.append(
                _field_change(
                    f"checks.{tool}",
                    "absent",
                    have.model_dump(mode="json") if have is not None else "absent",
                    "extra check changes score or evidence; confirm it is intentional",
                )
            )
            continue
        if not want.enabled:
            if have is not None and have.enabled:
                changes.append(
                    _field_change(
                        f"checks.{tool}.enabled",
                        False,
                        True,
                        "check is outside this template; confirm it is intentional",
                    )
                )
            continue
        if have is None:
            changes.append(
                _field_change(
                    f"checks.{tool}.enabled",
                    True,
                    "absent",
                    "check contributes no evidence; this can hide regressions",
                )
            )
            continue
        if not have.enabled:
            changes.append(
                _field_change(
                    f"checks.{tool}.enabled",
                    True,
                    have.model_dump(mode="json"),
                    "check contributes no evidence; this can hide regressions",
                )
            )
            continue
        if have.weight != want.weight:
            changes.append(
                _field_change(
                    f"checks.{tool}.weight",
                    want.weight,
                    have.weight,
                    "score emphasis differs; compare scores with care",
                )
            )
        if have.config != want.config:
            changes.append(
                _field_change(
                    f"checks.{tool}.config",
                    want.config,
                    have.config,
                    "tool configuration differs; review the underlying command",
                )
            )

    return {
        "template": name,
        "label": template.label,
        "rationale": template.rationale,
        "review_prompts": list(template.review_prompts),
        "equivalent": not changes,
        "changes": changes,
    }


def render_diff(result: dict[str, Any]) -> str:
    """Render a semantic policy diff as plain, actionable text."""
    lines = [
        f"Policy vs template '{result['template']}' ({result['label']}):",
        "Rationale: " + result["rationale"],
    ]
    if result["equivalent"]:
        lines.append("Equivalent to the template. No review changes needed.")
    else:
        for item in result["changes"]:
            lines.append(
                f"• {item['field']}: template={item['template']} "
                f"local={item['local']} — {item['impact']}"
            )
    lines.append("Review prompts:")
    lines.extend(f"  - {prompt}" for prompt in result["review_prompts"])
    lines.append(
        "Templates are guidance; a deliberate difference is valid when reviewed."
    )
    return "\n".join(lines)
