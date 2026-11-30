"""Third-party-style CodeProof adapter example: vulture dead-code checks.

Install as an entry point in the ``codeproof.adapters`` group::

    [project.entry-points."codeproof.adapters"]
    vulture = "codeproof_vulture:adapter"

Then opt in explicitly in a policy::

    plugins: [vulture]
    checks:
      vulture: {weight: 10}
    required_tools: [ruff, pytest]
"""

from __future__ import annotations

import re

from codeproof.extensions import AdapterContext, CommandAdapter
from codeproof.models import Finding

_LINE = re.compile(r"^(?P<path>.+?):(?P<line>\d+):\s*(?P<message>.+?)\s*$")


def parse_vulture(output: str, context: AdapterContext) -> list[Finding]:
    """Convert vulture's text output into canonical CodeProof findings."""
    findings: list[Finding] = []
    for raw in output.splitlines():
        match = _LINE.match(raw.strip())
        if not match:
            continue
        message = match.group("message")
        rule = None
        if message.endswith(")"):
            head, _, tail = message.rpartition(" (")
            if head and tail:
                message, rule = head, tail[:-1]
        findings.append(
            Finding(
                level="warning",
                message=message,
                path=match.group("path"),
                line=int(match.group("line")),
                rule=rule or "vulture",
            )
        )
    return findings


def build_command(context: AdapterContext) -> list[str]:
    """Use only paths and limits passed in by the engine."""
    return ["vulture", "--min-confidence", "80", *context.source_list()]


adapter = CommandAdapter(
    name="vulture",
    purpose="Dead code",
    description="Reports unused Python code; install the vulture package separately",
    executable="vulture",
    command=build_command,
    parse=parse_vulture,
    install_extra=None,
    cacheable=True,
    network=False,
    executes_code=False,
)
