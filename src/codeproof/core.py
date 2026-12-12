import hashlib
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    SEVERITY_RANK,
    contained_config_file,
    normalize_severity,
    semgrep_local_config,
    tool_executable,
)
from .extensions import (
    AdapterContext,
    get_runner,
    registry,
)
from .models import CheckResult, ScanReport, Status
from .process import run_bounded
from .reporting import iter_finding_identities


def grade(x: float) -> str:
    return (
        "A"
        if x >= 90
        else "B"
        if x >= 80
        else "C"
        if x >= 70
        else "D"
        if x >= 60
        else "F"
    )


def _git_revision(root: Path) -> str | None:
    try:
        cp = run_bounded(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=root,
            timeout=2,
            max_output_bytes=4096,
        )
        if cp.returncode == 0:
            value = (cp.stdout or "").strip()
            return value or None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _tool_version(name: str) -> str | None:
    import shutil

    if name in {"syntax", "imports"}:
        return None
    executable = tool_executable(name)
    path = shutil.which(executable)
    if not path:
        return None
    try:
        cp = run_bounded(
            [executable, "--version"],
            timeout=2,
            max_output_bytes=4096,
        )
        output = (cp.stdout or cp.stderr or "").strip()
        if output:
            return output.splitlines()[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


MAX_RULE_FILE_BYTES = 1_048_576
_POLICY_CONTEXT_KEYS = (
    "fail_under",
    "severity_gate",
    "required_tools",
    "source_paths",
    "test_paths",
    "timeout_seconds",
    "max_output_bytes",
    "plugins",
    "checks",
)


def _context_digest(payload: Any) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _file_digest(path: Path) -> str | None:
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            return None
        with resolved.open("rb") as handle:
            return hashlib.sha256(handle.read(MAX_RULE_FILE_BYTES)).hexdigest()[:16]
    except (OSError, RuntimeError, ValueError):
        return None


def _execution_context(
    root: Path, cfg, baseline_sha256: str | None = None
) -> dict[str, Any]:
    """Collect bounded, non-sensitive facts that affect how checks ran."""
    data = cfg.model_dump(mode="json")
    policy = {key: data[key] for key in _POLICY_CONTEXT_KEYS if key in data}
    context: dict[str, Any] = {
        "python_version": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}".strip(),
        "rule_digests": {"policy": _context_digest(policy)},
    }
    # Every check with a config gets a digest: the contained file's content
    # when it resolves locally, otherwise a digest of the bounded config
    # string (remote Semgrep references, invalid local paths). A changed
    # config file therefore surfaces in `compare` as rules_changed.
    for tool in ("ruff", "format", "mypy", "pytest", "bandit", "semgrep"):
        check = cfg.checks.get(tool)
        if not (check and check.enabled and check.config):
            continue
        config = check.config[:500]
        if tool == "semgrep":
            local = semgrep_local_config(root, check.config)
        else:
            local = contained_config_file(root, check.config)
        digest = _file_digest(local) if local is not None else None
        context["rule_digests"][tool] = digest or _context_digest({"config": config})
    if baseline_sha256:
        # A changed baseline changes which findings can block, so comparison
        # should surface it alongside rule/policy changes.
        context["rule_digests"]["baseline"] = baseline_sha256[:16]
    return context


def run(name, root, cfg, timeout, sources, tests, max_output_bytes):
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
    root, cfg, fail_under=None, jobs=None, cache=None, policy_pack=None, baseline=None
):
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
    if baseline_obj is None and getattr(cfg, "baseline", None):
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

    # Tool versions and the workspace hash are inputs to the cache key, so
    # compute them once rather than once per check.
    tool_versions = {name: _tool_version(name) for name, _ in selected}
    workspace_hash = None
    if use_cache:
        from .cache import workspace_fingerprint

        workspace_hash = workspace_fingerprint(root, cfg)
    cached_names: list[str] = []

    def execute(item):
        name, check = item
        key = None
        result = None
        adapter = registry.require(name)
        if use_cache and adapter.cacheable:
            from .cache import load_result, result_key, save_result

            key = result_key(
                root, cfg, name, check, tool_versions.get(name), workspace_hash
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

    # A severity gate is independent of the weighted score: a high-severity
    # finding cannot be averaged away by unrelated passing checks.
    gate = SEVERITY_RANK.get(cfg.severity_gate, 0)
    blocking = []
    if gate:
        for result in results:
            for finding in result.findings:
                if baseline_obj is not None and finding.baseline_state == "existing":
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
        severity_gate=cfg.severity_gate,
        severity_blocked=severity_blocked,
        blocking_findings=blocking,
    )
