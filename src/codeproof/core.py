from collections.abc import Callable
from datetime import date, datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__
from .config import (
    SEVERITY_RANK,
    CheckConfig,
    Config,
    Suppression,
    normalize_severity,
)

if TYPE_CHECKING:
    from .baseline import Baseline
from .extensions import (
    AdapterContext,
    get_runner,
    registry,
)
from .models import CheckResult, Finding, ScanReport, Status
from .provenance import (
    _execution_context,
    _git_revision,
    _tool_version,
    grade,
)
from .reporting import iter_finding_identities


def _suppression_matches(suppression: Suppression, finding: Finding) -> bool:
    """True when a policy suppression selects this finding.

    Rule must match exactly when set; path matches exactly or as a
    directory prefix (``src/legacy`` covers ``src/legacy/a.py``).
    The tool name is compared by the caller via the owning result.
    """
    if suppression.rule and finding.rule != suppression.rule:
        return False
    if suppression.path:
        finding_path = (finding.path or "").replace("\\", "/")
        wanted = suppression.path.replace("\\", "/").rstrip("/")
        if finding_path != wanted and not finding_path.startswith(wanted + "/"):
            return False
    return True


def run(
    name: str,
    root: Path,
    cfg: str | None,
    timeout: int,
    sources: list[str],
    tests: list[str],
    max_output_bytes: int,
) -> CheckResult:
    """Dispatch one check through the published adapter contract."""
    adapter = registry.require(name)
    try:
        result = adapter.run(
            AdapterContext(
                root=root,
                config=cfg,
                timeout=timeout,
                sources=tuple(sources),
                tests=tuple(tests),
                max_output_bytes=max_output_bytes,
            )
        )
    except Exception as exc:
        # A broken or hostile adapter becomes evidence, not a crashed scan.
        return CheckResult(
            name=name,
            status=Status.error,
            summary=f"Adapter failed: {str(exc)[:500]}",
            evidence={"adapter_error": True},
        )
    if result.name != name:
        raise ValueError(
            f"Adapter '{name}' returned a result named '{result.name}'; evidence must match the policy check"
        )
    return result


def scan(
    root: Path,
    cfg: Config,
    fail_under: float | None = None,
    jobs: int | None = None,
    cache: bool | None = None,
    policy_pack: dict[str, Any] | None = None,
    baseline: "Baseline | tuple[Baseline, str] | None" = None,
    progress: Callable[[str, str], None] | None = None,
) -> ScanReport:
    threshold = cfg.fail_under if fail_under is None else fail_under
    workers = cfg.jobs if jobs is None else jobs
    if not 0 <= threshold <= 100:
        raise ValueError("fail_under must be between 0 and 100")
    if not 1 <= workers <= 8:
        raise ValueError("jobs must be between 1 and 8")
    selected = [(name, check) for name, check in cfg.checks.items() if check.enabled]
    use_cache = cfg.cache_enabled if cache is None else bool(cache)

    # Resolve an active baseline before any check runs: a missing or tampered
    # baseline must fail fast, never silently scan without its gate semantics.
    # Callers may pass a verified Baseline (optionally as ``(baseline, source)``)
    # or set ``baseline:`` in the policy, which must stay inside the repository.
    baseline_obj = None
    baseline_source = "baseline"
    if isinstance(baseline, tuple):
        baseline_obj, baseline_source = baseline
    elif baseline is not None:
        baseline_obj = baseline
    if baseline_obj is None and cfg.baseline:
        from .baseline import read as read_baseline

        raw_baseline = Path(cfg.baseline)
        if raw_baseline.is_absolute():
            raise ValueError("policy baseline must be a repository-relative path")
        base = root.resolve()
        resolved_baseline = (base / raw_baseline).resolve()
        if resolved_baseline != base and base not in resolved_baseline.parents:
            raise ValueError("policy baseline escapes the repository")
        baseline_obj = read_baseline(resolved_baseline)
        baseline_source = resolved_baseline.name

    # Tool versions and workspace fingerprints are inputs to the cache key,
    # so compute each scope once rather than once per check. Source-scoped
    # checks (syntax/ruff/...) key on sources+configs only, so test-only
    # edits keep those caches warm; everything else keys on the full hash.
    tool_versions = {name: _tool_version(name) for name, _ in selected}
    fingerprints: dict[str, str] = {}

    def fingerprint_for(check_name: str) -> str:
        from .cache import (
            SOURCE_SCOPE_CHECKS,
            scoped_fingerprint,
            workspace_fingerprint,
        )

        scope = "sources" if check_name in SOURCE_SCOPE_CHECKS else "full"
        if scope not in fingerprints:
            fingerprints[scope] = (
                scoped_fingerprint(root, cfg, "sources")
                if scope == "sources"
                else workspace_fingerprint(root, cfg)
            )
        return fingerprints[scope]

    def notify(name: str, status: Status) -> None:
        if progress is None:
            return
        try:
            progress(name, status.value)
        except Exception:
            pass  # progress reporting must never break a scan

    cached_names: list[str] = []

    def execute(item: tuple[str, CheckConfig]) -> CheckResult:
        name, check = item
        key = None
        result = None
        adapter = registry.require(name)
        if use_cache and adapter.cacheable:
            from .cache import load_result, result_key, save_result

            key = result_key(
                root, cfg, name, check, tool_versions.get(name), fingerprint_for(name)
            )
            result = load_result(root, key)
            if result is not None:
                result = result.model_copy(deep=True)
                result.evidence = {**result.evidence, "cached": True}
                cached_names.append(name)
        if result is None:
            result = run(
                name,
                root,
                check.config,
                cfg.timeout_seconds,
                cfg.source_paths,
                cfg.test_paths,
                cfg.max_output_bytes,
            )
            if key is not None:
                save_result(root, key, result)
        if check.max_findings is not None and len(result.findings) > check.max_findings:
            omitted = len(result.findings) - check.max_findings
            result.findings = result.findings[: check.max_findings]
            result.evidence = {**result.evidence, "findings_omitted": omitted}
            if "findings truncated" not in result.summary:
                result.summary = result.summary + f" ({omitted} more omitted)"
        result.weight = check.weight
        result.required = name in cfg.required_tools
        notify(name, result.status)
        return result

    # The runner preserves policy order even when workers finish out of order.
    results = get_runner().run(selected, execute, workers)
    for name in dict.fromkeys(cfg.required_tools):
        if not any(result.name == name for result in results):
            results.append(
                CheckResult(
                    name=name,
                    status=Status.skipped,
                    required=True,
                    summary="Required check is disabled or absent from the policy",
                )
            )
            notify(name, Status.skipped)
    included = [
        r
        for r in results
        if r.status not in (Status.unavailable, Status.skipped) or r.required
    ]
    denominator = sum(r.weight for r in included)
    score = (
        100 * sum(r.weight for r in included if r.status == Status.passed) / denominator
        if denominator
        else 0
    )
    required_ok = all(not r.required or r.status == Status.passed for r in results)
    unavailable = [
        r.name for r in results if r.status == Status.unavailable and not r.required
    ]
    limitations = [
        "Passing configured checks is not proof of correctness.",
        "pytest and import checks may execute repository code.",
    ]
    if unavailable:
        limitations.append(
            "Optional checks excluded from score: " + ", ".join(unavailable)
        )
    if cached_names:
        limitations.append(
            "Reused cached results for "
            + ", ".join(sorted(set(cached_names)))
            + "; pip-audit and semgrep always run fresh."
        )
    if denominator == 0:
        limitations.append(
            "No weighted checks contributed evidence; policy cannot pass."
        )
    if policy_pack:
        limitations.append(
            "Policy pack provenance was checked by SHA-256 checksum only; it is "
            "not a signature or an identity guarantee."
        )
    report_tool_versions = {
        result.name: version
        for result in results
        if (version := tool_versions.get(result.name))
    }
    for name in getattr(cfg, "plugins", []):
        adapter = registry.get(name)
        if adapter is not None:
            try:
                version = adapter.version()
            except Exception:
                version = None
            if version:
                report_tool_versions[name] = version

    # Baseline marking happens after cache load and result assembly, so
    # cached CheckResults are never polluted with gate state. Scores and
    # required gates are untouched; only the severity gate (below) reads it.
    baseline_meta = None
    baseline_new = baseline_existing = 0
    if baseline_obj is not None:
        from .baseline import identities as baseline_identities
        from .baseline import provenance as baseline_provenance

        known = baseline_identities(baseline_obj)
        for identity, _tool, finding in iter_finding_identities(results):
            if identity in known:
                finding.baseline_state = "existing"
                baseline_existing += 1
            else:
                finding.baseline_state = "new"
                baseline_new += 1
        baseline_meta = baseline_provenance(
            baseline_obj,
            baseline_source,
            new=baseline_new,
            existing=baseline_existing,
        )
        limitations.append(
            f"Baseline '{baseline_source}' active: {baseline_existing} existing "
            f"finding(s) do not block the severity gate; {baseline_new} new "
            "finding(s) can. Scores, required gates and finding visibility "
            "are unchanged."
        )
    else:
        for result in results:
            for finding in result.findings:
                finding.baseline_state = None

    # Policy suppressions mark alongside the baseline, also post-cache:
    # suppressed findings stay in every report but cannot block the
    # severity gate. Expired suppressions stop applying (and are counted
    # in the report metadata so renewal is visible, not silent).
    suppression_meta = None
    cfg_suppressions = getattr(cfg, "suppressions", None) or []
    if cfg_suppressions:
        today = date.today()
        applied = 0
        expired_rules = 0
        rule_stats = []
        for suppression in cfg_suppressions:
            expiry = (
                date.fromisoformat(suppression.expires) if suppression.expires else None
            )
            expired = expiry is not None and expiry < today
            matches = 0
            for result in results:
                if result.name != suppression.tool:
                    continue
                for finding in result.findings:
                    if _suppression_matches(suppression, finding):
                        matches += 1
                        if not expired:
                            finding.suppressed = True
            if expired:
                expired_rules += 1
            else:
                applied += matches
            rule_stats.append(
                {
                    "tool": suppression.tool,
                    "rule": suppression.rule,
                    "path": suppression.path,
                    "reason": suppression.reason,
                    "expires": suppression.expires,
                    "matches": matches,
                    "expired": expired,
                }
            )
        suppression_meta = {
            "applied": applied,
            "expired": expired_rules,
            "rules": rule_stats,
        }
        limitations.append(
            f"Suppressions active: {applied} finding(s) suppressed by policy do "
            f"not block the severity gate; {expired_rules} expired "
            "suppression(s) no longer apply. Suppressed findings remain visible."
        )
    else:
        for result in results:
            for finding in result.findings:
                finding.suppressed = False

    # A severity gate is independent of the weighted score: a high-severity
    # finding cannot be averaged away by unrelated passing checks.
    gate = SEVERITY_RANK.get(cfg.severity_gate, 0)
    blocking = []
    if gate:
        for result in results:
            for finding in result.findings:
                if finding.suppressed or finding.baseline_state == "existing":
                    continue
                level = normalize_severity(finding.level)
                if SEVERITY_RANK.get(level, 2) >= gate:
                    location = finding.path or "no file"
                    if finding.line:
                        location += f":{finding.line}"
                    blocking.append(
                        f"{result.name} · {finding.rule or level} · {location}: "
                        f"{finding.message}"
                    )
    severity_blocked = bool(blocking)
    if severity_blocked:
        limitations.append(
            f"Severity gate '{cfg.severity_gate}' blocked policy: "
            f"{len(blocking)} finding(s) at or above the configured level."
        )

    return ScanReport(
        project=root.name,
        target=str(root),
        generated_at=datetime.now(timezone.utc).isoformat(),
        codeproof_version=__version__,
        score=round(score, 2),
        grade=grade(score),
        policy_passed=score >= threshold
        and required_ok
        and denominator > 0
        and not severity_blocked,
        fail_under=threshold,
        results=results,
        limitations=limitations,
        source_revision=_git_revision(root),
        tool_versions=report_tool_versions,
        execution_context=_execution_context(
            root,
            cfg,
            baseline_obj.baseline_sha256 if baseline_obj is not None else None,
        ),
        policy=cfg.model_dump(mode="json"),
        policy_pack=policy_pack,
        baseline=baseline_meta,
        suppressions=suppression_meta,
        severity_gate=cfg.severity_gate,
        severity_blocked=severity_blocked,
        blocking_findings=blocking,
    )
