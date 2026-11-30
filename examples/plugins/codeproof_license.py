"""Third-party-style CodeProof adapter example: pure-Python license check.

Register with an entry point named ``license`` in the ``codeproof.adapters``
group, then add ``license`` to the policy's ``plugins`` list. This adapter reads
only a license file in the repository; it does not execute repository code.
"""

from __future__ import annotations

from codeproof.extensions import AdapterContext, PythonAdapter
from codeproof.models import CheckResult, Finding, Status

CANDIDATES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")
RECOGNIZED = ("MIT License", "Apache License", "BSD", "MPL", "GPL")


def check_license(context: AdapterContext) -> CheckResult:
    path = next(
        (
            candidate
            for name in CANDIDATES
            if (candidate := context.root / name).is_file()
        ),
        None,
    )
    if path is None:
        return CheckResult(
            name="license",
            status=Status.failed,
            summary="No license file found",
            findings=[
                Finding(
                    level="error",
                    message="Add a LICENSE file with a recognized open-source license",
                    path="LICENSE",
                    rule="license.missing",
                )
            ],
            evidence={"checked": list(CANDIDATES)},
        )
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return CheckResult(
            name="license",
            status=Status.error,
            summary=str(exc),
        )
    matched = [name for name in RECOGNIZED if name.lower() in text.lower()]
    relative = (
        str(path.relative_to(context.root))
        if path.is_relative_to(context.root)
        else str(path)
    )
    findings = (
        []
        if matched
        else [
            Finding(
                level="warning",
                message="License text did not match a recognized template",
                path=relative,
                rule="license.unrecognized",
            )
        ]
    )
    return CheckResult(
        name="license",
        status=Status.passed if matched else Status.failed,
        summary=f"Recognized: {', '.join(matched)}"
        if matched
        else "Unrecognized license",
        findings=findings,
        evidence={"license_file": relative, "recognized": matched},
    )


adapter = PythonAdapter(
    name="license",
    purpose="License",
    description="Checks for a recognized license file without executing code",
    runner=check_license,
    cacheable=True,
)
