import csv
import io
import json
import re
import shutil
import textwrap
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Annotated, Any

import typer
import yaml
from rich.console import Console
from rich.table import Table

from . import templates as template_mod
from .advice import actions_for
from .baseline import Baseline
from .changes import git_changes, scope_report
from .config import (
    DEFAULT,
    PRESETS,
    SEVERITY_ALIASES,
    TOOL_INFO,
    CheckConfig,
    Config,
    load,
    migrate_policy,
    preset_config,
    tool_executable,
)
from .core import scan as execute
from .discovery import generate, symbols
from .evidence import BundleArtifact
from .evidence import add_artifact as add_bundle_artifact
from .evidence import create as create_bundle
from .evidence import parse_artifact_spec as parse_bundle_artifact_spec
from .evidence import provenance as bundle_provenance
from .evidence import read as read_bundle
from .evidence import to_json as bundle_to_json
from .extensions import ENTRY_POINT_GROUP, EXTENSION_API_VERSION, registry
from .insights import MAX_FILE_BYTES, insights_for
from .models import ScanReport
from .monorepo import aggregate as aggregate_projects
from .monorepo import projects_for
from .monorepo import write as write_workspace
from .policy_packs import create as create_policy_pack
from .policy_packs import provenance as pack_provenance
from .policy_packs import read as read_policy_pack
from .policy_packs import to_json as pack_to_json
from .reporting import (
    cell,
    compare_reports,
    filter_findings,
    markdown,
    report_from_json,
    sparkline,
    write,
)
from .workspace import DEFAULT_RETENTION, MAX_RETENTION, read_history

app = typer.Typer(
    no_args_is_help=True,
    help="Evidence-backed Python repository checks. Start with quickstart.",
)
pack_app = typer.Typer(
    no_args_is_help=True,
    help="Create and verify checksum-bearing policy packs.",
)
app.add_typer(pack_app, name="pack")
bundle_app = typer.Typer(
    no_args_is_help=True,
    help="Create and verify portable, checksum-bearing evidence bundles.",
)
app.add_typer(bundle_app, name="bundle")
hook_app = typer.Typer(
    no_args_is_help=True,
    help="Install or remove the managed Git pre-commit hook.",
)
app.add_typer(hook_app, name="hook")
baseline_app = typer.Typer(
    no_args_is_help=True,
    help="Create and verify finding baselines for the severity gate.",
)
app.add_typer(baseline_app, name="baseline")
console = Console()


class Format(str, Enum):
    all = "all"
    json = "json"
    markdown = "markdown"
    html = "html"
    sarif = "sarif"


class Preset(str, Enum):
    fast = "fast"
    balanced = "balanced"
    strict = "strict"
    security = "security"


class WorkspaceFormat(str, Enum):
    all = "all"
    json = "json"
    markdown = "markdown"
    html = "html"
    sarif = "sarif"


def policy(root: Path, config: Path | None = None) -> Config:
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    try:
        return load(root, config)
    except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
        raise typer.BadParameter(f"Invalid policy: {exc}") from exc


def read_report(path: Path) -> ScanReport:
    try:
        return report_from_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot read report {path}: {exc}") from exc


def load_policy_pack(path: Path) -> tuple[Config, dict[str, Any], Any]:
    """Read a verified pack, validate its policy, and load explicitly named plugins."""
    target = path.resolve()
    try:
        pack = read_policy_pack(target)
        config = Config.model_validate(pack.policy)
        registry.load_named(config.plugins)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot use policy pack {path}: {exc}") from exc
    return config, pack_provenance(pack, target), pack


def cli_baseline(
    root: Path, cfg: Config, flag: Path | None = None
) -> tuple[Baseline, str] | None:
    """Resolve the effective baseline for a CLI scan, failing fast with exit 2.

    An explicit ``--baseline`` may point anywhere (the user typed it); a
    policy ``baseline:`` entry must stay inside the repository root.
    Returns ``(baseline, source_name)`` or None when no baseline is active.
    """
    from .baseline import read as read_baseline

    if flag is not None:
        target = flag.resolve()
        try:
            return read_baseline(target), target.name
        except (OSError, ValueError) as exc:
            raise typer.BadParameter(f"Cannot use baseline {flag}: {exc}") from exc
    if cfg.baseline:
        raw = Path(cfg.baseline)
        if raw.is_absolute():
            raise typer.BadParameter(
                "policy baseline must be a repository-relative path"
            )
        base = root.resolve()
        target = (base / raw).resolve()
        if target != base and base not in target.parents:
            raise typer.BadParameter("policy baseline escapes the repository")
        try:
            return read_baseline(target), target.name
        except (OSError, ValueError) as exc:
            raise typer.BadParameter(
                f"Cannot use baseline from policy ({cfg.baseline}): {exc}"
            ) from exc
    return None


def print_report(report: ScanReport) -> None:
    table = Table("Check", "Status", "Required", "Time", "Summary")
    for result in report.results:
        table.add_row(
            result.name,
            result.status.value,
            "yes" if result.required else "no",
            f"{result.duration_seconds:.2f}s",
            result.summary,
        )
    console.print(table)
    console.print(
        f"Score {report.score}/100 ({report.grade}); policy "
        f"{'PASS' if report.policy_passed else 'FAIL'} (threshold {report.fail_under:g})"
    )
    if report.severity_blocked:
        console.print(
            f"Severity gate '{report.severity_gate}' blocked policy with "
            f"{len(report.blocking_findings)} finding(s)."
        )


def print_next_actions(
    report: ScanReport, report_path: Path | None = None, limit: int = 3
) -> None:
    """Show a short, evidence-backed to-do list after a scan."""
    plan = actions_for(report)
    actions = plan["actions"][:limit]
    target = str(report_path) if report_path else "REPORT.json"
    if not actions:
        console.print(
            "Next: no blocking action; review the remaining evidence with your team.",
            markup=False,
        )
        console.print(f"  Full plan: codeproof next {target} --limit 20", markup=False)
        return
    console.print("\nNext actions (derived from this report):", markup=False)
    for action in actions:
        console.print(f"  • {action['title']} — {action['impact']}", markup=False)
        if action["commands"]:
            console.print(f"    $ {action['commands'][0]}", markup=False)
    console.print(f"  Full plan: codeproof next {target} --limit 20", markup=False)


@app.command()
def tools() -> None:
    """List supported tools, execution behavior, and installation extras."""
    table = Table("Tool", "Purpose", "Behavior", "Install extra")
    for name, (purpose, description, extra) in TOOL_INFO.items():
        table.add_row(name, purpose, description, extra or "built in")
    console.print(table)
    console.print("Installed adapters: codeproof plugins")


@app.command("plugins")
def plugins_command(
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """List installed third-party adapters without loading repository code."""
    errors = registry.discover()
    rows = [info.as_dict() for info in registry.info()]
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "api_version": EXTENSION_API_VERSION,
                    "entry_point_group": ENTRY_POINT_GROUP,
                    "adapters": rows,
                    "errors": errors,
                },
                indent=2,
            )
        )
        return
    table = Table("Adapter", "Source", "Purpose", "Cacheable", "Status")
    for row in rows:
        table.add_row(
            row["name"],
            row["source"],
            row["purpose"],
            "yes" if row["cacheable"] else "no",
            "available" if row["available"] else f"install {row['install_extra']}",
        )
    for name, failure in errors.items():
        if failure:
            table.add_row(name, "entry-point", "Import failed", "no", failure)
    console.print(table)
    console.print(
        f"Extension API v{EXTENSION_API_VERSION}; entry points: {ENTRY_POINT_GROUP}"
    )
    if errors:
        console.print("Failed adapters are listed with their import error above.")


@app.command()
def doctor(
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """Check tool availability and show how to install missing tools."""
    rows = []
    for name, (purpose, _description, extra) in TOOL_INFO.items():
        path = None
        if extra is None:
            available = True
        else:
            path = shutil.which(tool_executable(name))
            available = bool(path)
        rows.append(
            {
                "tool": name,
                "purpose": purpose,
                "available": available,
                "path": path,
                "install": None
                if available
                else f"pip install 'codeproof-ai[{extra}]'",
            }
        )
    if json_output:
        # Raw output matters: Rich wraps long executable paths and interprets
        # bracketed install extras as markup, which breaks JSON consumers.
        typer.echo(json.dumps(rows, indent=2))
        return
    table = Table("Tool", "Status", "Next step")
    for row in rows:
        table.add_row(
            str(row["tool"]),
            "available" if row["available"] else "missing",
            "Ready" if row["available"] else str(row["install"]),
        )
    console.print(table)
    console.print(
        "Dependency auditing needs requirements.txt, poetry.lock, Pipfile.lock or "
        "uv.lock. Semgrep auto and pip-audit use the network."
    )
    console.print("Installed custom adapters: codeproof plugins")


@app.command()
def init(
    path: Annotated[Path, typer.Argument()] = Path("."),
    force: bool = False,
    preset: Annotated[
        Preset | None,
        typer.Option(help="Start from a named policy preset instead of defaults"),
    ] = None,
    path_option: Annotated[Path | None, typer.Option("--path", hidden=True)] = None,
) -> None:
    """Create a commented policy without overwriting an existing one."""
    root = (path_option or path).resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    dest = root / ".codeproof.yml"
    if dest.exists() and not force:
        raise typer.BadParameter("policy exists; use --force")
    cfg = preset_config(preset.value) if preset else DEFAULT.model_copy(deep=True)
    header = (
        "# Weights are relative. Required checks must pass even with weight 0.\n"
        "# Use `codeproof scan --preset NAME` to try a preset without editing this file.\n"
    )
    if preset:
        header += f"# Generated from the {preset.value} preset: {PRESETS[preset.value]['description']}\n"
    dest.write_text(
        header + yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )
    console.print(f"Created {dest}")


@app.command("templates")
def templates_command(
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """List reviewable policy templates with their rationale."""
    items: list[dict[str, Any]] = [
        {
            "name": item.name,
            "label": item.label,
            "preset": item.preset,
            "rationale": item.rationale,
            "review_prompts": list(item.review_prompts),
        }
        for item in template_mod.TEMPLATES.values()
    ]
    if json_output:
        typer.echo(json.dumps(items, indent=2))
        return
    table = Table(title="CodeProof policy templates")
    for column in ("Name", "Label", "Based on", "Rationale"):
        table.add_column(column)
    for item in items:
        table.add_row(
            item["name"],
            item["label"],
            item["preset"],
            textwrap.shorten(item["rationale"], width=72, placeholder="…"),
        )
    console.print(table)
    console.print("Preview: codeproof policy --template team")
    console.print("Review:  codeproof policy --diff-template team")


@pack_app.command("create")
def pack_create(
    path: Annotated[Path, typer.Argument()] = Path("."),
    output: Annotated[
        Path, typer.Option("--output", help="Pack file to create")
    ] = Path("codeproof-policy-pack.json"),
    name: Annotated[
        str, typer.Option(help="Short pack name (letters, digits, '.', '_' or '-')")
    ] = "team",
    version: Annotated[str, typer.Option(help="Pack version label")] = "1.0.0",
    description: Annotated[str, typer.Option(help="Human-readable purpose")] = "",
    config: Annotated[
        Path | None, typer.Option("--config", help="Policy YAML to package")
    ] = None,
    preset: Annotated[
        Preset | None, typer.Option(help="Package a built-in preset instead")
    ] = None,
    force: bool = typer.Option(False, help="Replace an existing pack file"),
) -> None:
    """Package an effective policy with a checksum-based provenance record."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    destination = output.resolve()
    if destination.exists() and not force:
        raise typer.BadParameter(f"Pack exists; use --force: {destination}")
    effective = policy(root, config)
    if preset is not None:
        effective = preset_config(preset.value, effective)
    try:
        pack = create_policy_pack(effective, name, version, description)
    except (ValueError, TypeError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(pack_to_json(pack), encoding="utf-8")
    except OSError as exc:
        raise typer.BadParameter(f"Cannot write policy pack: {exc}") from exc
    console.print(f"Policy pack: {destination}")
    console.print(
        f"{pack.name} {pack.version} · sha256:{pack.policy_sha256} · "
        "checksum only, not a signature"
    )


@pack_app.command("inspect")
def pack_inspect(
    path: Annotated[Path, typer.Argument(help="Policy pack JSON file")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Print the verified pack as JSON")
    ] = False,
) -> None:
    """Show a verified pack's provenance and effective policy summary."""
    target = path.resolve()
    try:
        pack = read_policy_pack(target)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot verify policy pack {path}: {exc}") from exc
    if json_output:
        typer.echo(pack_to_json(pack), nl=False)
        return
    console.print(f"Pack: {pack.name} {pack.version}")
    if pack.description:
        console.print(pack.description, markup=False)
    console.print(f"Schema: {pack.schema_version}")
    console.print(f"Created: {pack.generated_at} by CodeProof {pack.codeproof_version}")
    console.print(f"Policy SHA-256: {pack.policy_sha256}")
    console.print(f"Threshold: {pack.policy['fail_under']:g}")
    console.print(f"Required: {', '.join(pack.policy['required_tools']) or 'none'}")
    enabled = [
        name for name, item in pack.policy["checks"].items() if item.get("enabled")
    ]
    console.print(f"Enabled checks: {', '.join(enabled) or 'none'}")
    console.print("Verified by checksum; this pack is not signed.", markup=False)


@pack_app.command("verify")
def pack_verify(
    path: Annotated[Path, typer.Argument(help="Policy pack JSON file")],
) -> None:
    """Verify a pack's checksum and policy without printing the full policy."""
    target = path.resolve()
    try:
        pack = read_policy_pack(target)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot verify policy pack {path}: {exc}") from exc
    console.print(
        f"PASS: {pack.name} {pack.version} · sha256:{pack.policy_sha256} · "
        "checksum only, not a signature"
    )


def _artifact_spec(value: str) -> tuple[str, str]:
    """Parse ``ROLE:PATH``; when the role is omitted use ``evidence``."""
    try:
        return parse_bundle_artifact_spec(value)
    except ValueError as exc:
        raise typer.BadParameter(f"Invalid artifact '{value}': {exc}") from exc


@bundle_app.command("create")
def bundle_create(
    report: Annotated[Path, typer.Argument(help="Saved CodeProof JSON report")],
    output: Annotated[
        Path, typer.Option("--output", help="Bundle file to create")
    ] = Path("codeproof-evidence-bundle.json"),
    name: Annotated[str, typer.Option(help="Short bundle name")] = "evidence",
    description: Annotated[str, typer.Option(help="Human-readable purpose")] = "",
    root: Annotated[
        Path, typer.Option("--root", help="Repository root for --artifact paths")
    ] = Path("."),
    artifact: Annotated[
        list[str] | None,
        typer.Option(
            "--artifact",
            help="Embed ROLE:PATH (relative to --root); repeatable",
        ),
    ] = None,
    force: bool = typer.Option(False, help="Replace an existing bundle file"),
) -> None:
    """Bundle a saved report with optional artifacts and a checksum manifest."""
    destination = output.resolve()
    if destination.exists() and not force:
        raise typer.BadParameter(f"Bundle exists; use --force: {destination}")
    base = root.resolve()
    if not base.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {base}")
    saved = read_report(report)
    embedded: list[BundleArtifact] = []
    try:
        for spec in artifact or []:
            role, relative = _artifact_spec(spec)
            embedded.append(
                add_bundle_artifact(base, relative, role, existing=embedded)
            )
        bundle = create_bundle(saved, name, description, embedded)
    except (ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot create evidence bundle: {exc}") from exc
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(bundle_to_json(bundle), encoding="utf-8")
    except OSError as exc:
        raise typer.BadParameter(f"Cannot write evidence bundle: {exc}") from exc
    console.print(f"Evidence bundle: {destination}")
    console.print(
        f"{bundle.name} · {len(bundle.artifacts)} artifact(s) · "
        f"sha256:{bundle.bundle_sha256}"
    )
    console.print(
        "Checksum integrity only, not a signature; anyone with the file can edit it.",
        markup=False,
    )


@bundle_app.command("inspect")
def bundle_inspect(
    path: Annotated[Path, typer.Argument(help="Evidence bundle JSON file")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Print verification metadata as JSON")
    ] = False,
) -> None:
    """Inspect a verified bundle without extracting embedded artifacts."""
    target = path.resolve()
    try:
        bundle = read_bundle(target)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(
            f"Cannot verify evidence bundle {path}: {exc}"
        ) from exc
    metadata = bundle_provenance(bundle, target)
    if json_output:
        typer.echo(json.dumps(metadata, indent=2))
        return
    saved = ScanReport.model_validate(bundle.report)
    console.print(f"Bundle: {bundle.name}")
    if bundle.description:
        console.print(bundle.description, markup=False)
    console.print(f"Schema: {bundle.schema_version}")
    console.print(
        f"Created: {bundle.created_at} by CodeProof {bundle.codeproof_version}"
    )
    console.print(
        f"Report: {saved.project} · {saved.score:g}/100 ({saved.grade}) · "
        f"policy {'PASS' if saved.policy_passed else 'FAIL'}"
    )
    console.print(f"Report SHA-256: {bundle.report_sha256}")
    console.print(f"Bundle SHA-256: {bundle.bundle_sha256}")
    for item in bundle.artifacts:
        console.print(
            f"Artifact: {item.path} · {item.role} · {item.size} byte(s) · "
            f"sha256:{item.sha256}",
            markup=False,
        )
    console.print("Verified by checksum; this bundle is not signed.", markup=False)


@bundle_app.command("verify")
def bundle_verify(
    path: Annotated[Path, typer.Argument(help="Evidence bundle JSON file")],
) -> None:
    """Verify a bundle's report and artifact checksums."""
    target = path.resolve()
    try:
        bundle = read_bundle(target)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(
            f"Cannot verify evidence bundle {path}: {exc}"
        ) from exc
    console.print(
        f"PASS: {bundle.name} · {len(bundle.artifacts)} artifact(s) · "
        f"sha256:{bundle.bundle_sha256} · checksum only, not a signature"
    )


@baseline_app.command("create")
def baseline_create(
    report: Annotated[Path, typer.Argument(help="Saved CodeProof JSON report")],
    output: Annotated[
        Path, typer.Option("--output", help="Baseline file to create")
    ] = Path(".codeproof-baseline.json"),
    force: bool = typer.Option(False, help="Replace an existing baseline file"),
) -> None:
    """Snapshot a report's finding identities as a severity-gate baseline."""
    from .baseline import create as create_baseline
    from .baseline import to_json as baseline_to_json

    destination = output.resolve()
    if destination.exists() and not force:
        raise typer.BadParameter(f"Baseline exists; use --force: {destination}")
    saved = read_report(report)
    try:
        baseline_doc = create_baseline(saved)
    except (ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot create baseline: {exc}") from exc
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(baseline_to_json(baseline_doc), encoding="utf-8")
    except OSError as exc:
        raise typer.BadParameter(f"Cannot write baseline: {exc}") from exc
    console.print(f"Baseline: {destination}")
    console.print(
        f"{len(baseline_doc.entries)} finding(s) baselined · "
        f"sha256:{baseline_doc.baseline_sha256} · checksum only, not a signature",
        markup=False,
    )
    console.print(
        "Existing findings will stay visible but cannot block the severity "
        "gate; new findings still can. Use with `codeproof scan --baseline` "
        "or set `baseline:` in .codeproof.yml.",
        markup=False,
    )


@baseline_app.command("inspect")
def baseline_inspect(
    path: Annotated[Path, typer.Argument(help="Baseline JSON file")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Print the verified baseline as JSON")
    ] = False,
) -> None:
    """Show a verified baseline's provenance and entry count."""
    from .baseline import read as read_baseline
    from .baseline import to_json as baseline_to_json

    target = path.resolve()
    try:
        baseline_doc = read_baseline(target)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot verify baseline {path}: {exc}") from exc
    if json_output:
        typer.echo(baseline_to_json(baseline_doc), nl=False)
        return
    console.print(f"Baseline: {target.name}")
    console.print(f"Schema: {baseline_doc.schema_version}")
    console.print(
        f"Created: {baseline_doc.created_at} by CodeProof {baseline_doc.codeproof_version}"
    )
    if baseline_doc.source_revision:
        console.print(f"Source revision: {baseline_doc.source_revision}")
    console.print(f"Entries: {len(baseline_doc.entries)}")
    console.print(f"Baseline SHA-256: {baseline_doc.baseline_sha256}")
    console.print("Verified by checksum; this baseline is not signed.", markup=False)


@baseline_app.command("verify")
def baseline_verify(
    path: Annotated[Path, typer.Argument(help="Baseline JSON file")],
) -> None:
    """Verify a baseline's checksum without printing its entries."""
    from .baseline import read as read_baseline

    target = path.resolve()
    try:
        baseline_doc = read_baseline(target)
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(f"Cannot verify baseline {path}: {exc}") from exc
    console.print(
        f"PASS: {len(baseline_doc.entries)} entr(ies) · "
        f"sha256:{baseline_doc.baseline_sha256} · checksum only, not a signature"
    )


@app.command("policy")
def show_policy(
    path: Annotated[Path, typer.Argument()] = Path("."),
    config: Path | None = None,
    preset: Preset | None = None,
    pack: Annotated[
        Path | None, typer.Option("--pack", help="Load a verified policy pack")
    ] = None,
    template: Annotated[
        str | None, typer.Option("--template", help="Print a commented template")
    ] = None,
    diff_template: Annotated[
        str | None,
        typer.Option("--diff-template", help="Review local policy against a template"),
    ] = None,
    migrate: bool = typer.Option(False, help="Show fields added since 1.0 explicitly"),
    json_output: Annotated[
        bool, typer.Option("--json", help="Print JSON instead of YAML")
    ] = False,
    output: Annotated[
        Path | None, typer.Option(help="Write to a file instead of stdout")
    ] = None,
) -> None:
    """Show the effective policy, a shareable preset, or a reviewed template diff."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    choices = [item for item in (template, diff_template) if item]
    if len(choices) > 1 or (choices and (preset is not None or migrate)):
        raise typer.BadParameter(
            "--template and --diff-template are exclusive with --preset and --migrate"
        )
    if pack is not None and any(
        (config is not None, preset is not None, choices, migrate)
    ):
        raise typer.BadParameter(
            "--pack cannot be combined with --config, --preset, --template, "
            "--diff-template or --migrate"
        )
    for name in choices:
        if name not in template_mod.TEMPLATES:
            raise typer.BadParameter(
                f"Unknown template: {name}. Choose from: {', '.join(template_mod.TEMPLATES)}"
            )
    if pack is not None:
        cfg, metadata, _ = load_policy_pack(pack)
        typer.echo(
            f"# Verified pack {metadata['name']} {metadata['version']} "
            f"sha256:{metadata['policy_sha256']} (checksum only, not signed)",
            err=True,
        )
    else:
        cfg = policy(root, config)
    if diff_template is not None:
        result = template_mod.policy_diff(diff_template, cfg)
        rendered = (
            json.dumps(result, indent=2)
            if json_output
            else template_mod.render_diff(result)
        )
    elif template is not None:
        rendered = template_mod.template_yaml(template)
    else:
        if preset is not None:
            cfg = preset_config(preset.value, cfg)
        data = cfg.model_dump(mode="json")
        if migrate:
            data = migrate_policy(data)
        rendered = (
            json.dumps(data, indent=2)
            if json_output
            else yaml.safe_dump(data, sort_keys=False)
        )
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"Policy: {output}")
    else:
        typer.echo(rendered)


@app.command()
def quickstart(
    path: Annotated[Path, typer.Argument()] = Path("."),
    preset: Annotated[
        Preset, typer.Option(help="Policy preset to use for this first run")
    ] = Preset.balanced,
    force: bool = typer.Option(
        False, help="Replace an existing .codeproof.yml with the preset"
    ),
    format: Format = Format.all,
    show_next: Annotated[
        bool,
        typer.Option(
            "--next/--no-next", help="Show a short next-actions summary after the scan"
        ),
    ] = True,
) -> None:
    """Create a policy, check tooling, and run a first scan in one step."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    dest = root / ".codeproof.yml"
    base = policy(root)
    if dest.exists() and not force:
        # An existing policy is evidence too: it wins over --preset. Applying
        # the preset only to the run would silently scan with a different
        # gate than the checked-in file declares.
        console.print(
            "Using your existing .codeproof.yml (not modified); its policy "
            "takes precedence over --preset. Pass --force to regenerate it "
            f"from the {preset.value} preset.",
            markup=False,
        )
        run_cfg = base
        preset_label = "existing policy"
    else:
        run_cfg = preset_config(preset.value, base)
        dest.write_text(
            "# Generated by `codeproof quickstart`.\n"
            + "# Delete or edit this file to change the repository policy.\n"
            + yaml.safe_dump(run_cfg.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        console.print(f"Created {dest} from the {preset.value} preset.")
        preset_label = preset.value
    missing = [
        name
        for name, (_, _, extra) in TOOL_INFO.items()
        if extra and not shutil.which(name)
    ]
    if missing:
        console.print(
            "Optional tools not found: "
            + ", ".join(missing)
            + ". Install with `pip install 'codeproof-ai[checkers,audit]'`."
        )
    if preset_label == "existing policy":
        console.print(
            "Running your existing policy. Browser scans require explicit "
            "execution/network opt-ins."
        )
    else:
        console.print(
            f"Running the {preset.value} preset: {PRESETS[preset.value]['label']}. "
            "Browser scans require explicit execution/network opt-ins."
        )
    active_baseline = cli_baseline(root, run_cfg)
    report = execute(root, run_cfg, baseline=active_baseline)
    print_report(report)
    destinations = write(report, root / ".codeproof/reports", format.value)
    for destination in destinations:
        console.print(f"Report: {destination}")
    if show_next:
        print_next_actions(
            report,
            next((item for item in destinations if item.suffix == ".json"), None),
        )
    raise typer.Exit(0 if report.policy_passed else 1)


@app.command()
def inventory(
    path: Annotated[Path, typer.Argument()] = Path("."),
    path_option: Annotated[Path | None, typer.Option("--path", hidden=True)] = None,
) -> None:
    """List public top-level symbols; this is an inventory, not coverage analysis."""
    root = (path_option or path).resolve()
    cfg = policy(root)
    table = Table("Symbol", "File", "Line")
    data = symbols(root, cfg.source_paths)
    for name, file, line in data:
        table.add_row(name, str(file), str(line))
    console.print(table)
    console.print(f"{len(data)} public symbols")


@app.command("generate-tests")
def generate_tests(
    path: Annotated[Path, typer.Argument()] = Path("."),
    path_option: Annotated[Path | None, typer.Option("--path", hidden=True)] = None,
    output: Path = Path("tests/generated"),
    force: bool = False,
) -> None:
    """Generate reviewable exposure checks. These are not behavioral tests."""
    root = (path_option or path).resolve()
    cfg = policy(root)
    made = generate(root, cfg.source_paths, root / output, force)
    console.print(
        f"Created {len(made)} files; review before running (imports execute code)."
    )


@app.command()
def scan(
    path: Annotated[Path, typer.Argument()] = Path("."),
    path_option: Annotated[Path | None, typer.Option("--path", hidden=True)] = None,
    format: Format = Format.all,
    fail_under: float | None = typer.Option(None, min=0, max=100),
    output: Path = Path(".codeproof/reports"),
    config: Path | None = None,
    pack: Annotated[
        Path | None,
        typer.Option(
            "--pack",
            help="Run the policy from a verified pack; other policy overrides are rejected",
        ),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="Verified baseline file; existing findings cannot block the severity gate (new ones still can)",
        ),
    ] = None,
    jobs: int | None = typer.Option(None, min=1, max=8),
    checks: str | None = typer.Option(
        None, help="Comma-separated tools to run. Required tools remain policy gates."
    ),
    preset: Annotated[
        Preset | None,
        typer.Option(help="Run a named preset without editing your policy"),
    ] = None,
    cache_enabled: Annotated[
        bool | None,
        typer.Option(
            "--cache/--no-cache",
            help="Reuse cached results for deterministic checks (network checks never cached)",
        ),
    ] = None,
    plugin: Annotated[
        list[str] | None,
        typer.Option(
            "--plugin",
            help="Explicitly load an installed adapter by entry point name (repeatable)",
        ),
    ] = None,
    show_next: Annotated[
        bool,
        typer.Option(
            "--next/--no-next", help="Show a short next-actions summary after the scan"
        ),
    ] = True,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress the results table and next-actions summary (report paths still printed)",
        ),
    ] = False,
    json_summary: Annotated[
        bool,
        typer.Option(
            "--json-summary",
            help="Print a machine-readable JSON summary to stdout instead of the table",
        ),
    ] = False,
    changed_only: Annotated[
        bool,
        typer.Option(
            "--changed",
            help="Scan only changed Python files (static checks; pytest/imports excluded)",
        ),
    ] = False,
    changed_base: Annotated[
        str,
        typer.Option(
            "--changed-base", help="Git revision to compare against for --changed"
        ),
    ] = "HEAD",
    changed_staged: Annotated[
        bool,
        typer.Option(
            "--changed-staged",
            help="Use staged changes for --changed instead of the working tree",
        ),
    ] = False,
) -> None:
    """Run checks and write reports. Exit 0: policy passes; 1: fails; 2: invalid input."""
    if quiet and json_summary:
        raise typer.BadParameter("--quiet and --json-summary are mutually exclusive")
    plugin = plugin or []
    root = (path_option or path).resolve()
    metadata: dict[str, Any] | None = None
    active_baseline = None

    def note(message: str) -> None:
        # In --json-summary mode stdout must stay pure JSON; notes go to stderr.
        if json_summary:
            typer.echo(message, err=True)
        else:
            console.print(message, markup=False)

    if pack is not None:
        if any(
            (
                config is not None,
                preset is not None,
                checks is not None,
                fail_under is not None,
                bool(plugin),
                baseline is not None,
                changed_only,
            )
        ):
            raise typer.BadParameter(
                "--pack cannot be combined with --config, --preset, --checks, "
                "--fail-under, --plugin, --baseline or --changed"
            )
        cfg, metadata, _ = load_policy_pack(pack)
        note(
            f"Policy pack {metadata['name']} {metadata['version']} verified by "
            "checksum; not signed"
        )
    else:
        cfg = policy(root, config)
        if plugin:
            try:
                registry.load_named(plugin)
            except ValueError as exc:
                raise typer.BadParameter(str(exc)) from exc
            for name in plugin:
                if name not in cfg.plugins:
                    cfg.plugins.append(name)
        if preset is not None:
            if checks is not None:
                note("--checks was provided; preset selection was ignored.")
            else:
                cfg = preset_config(preset.value, cfg)
        if checks is not None:
            selected = {name.strip() for name in checks.split(",") if name.strip()}
            if not selected or selected - set(registry.names()):
                raise typer.BadParameter(
                    "--checks must name supported tools; see codeproof tools"
                )
            for name in sorted(selected):
                cfg.checks.setdefault(name, CheckConfig(weight=10))
            for name, check in cfg.checks.items():
                check.enabled = name in selected
        if changed_only:
            from .changes import git_changes

            change_set = git_changes(root, base=changed_base, staged=changed_staged)
            if not change_set.available:
                raise typer.BadParameter(
                    f"Cannot determine changed files: {change_set.error}"
                )
            py_files = sorted(
                path
                for path in change_set.files
                if path.endswith(".py") and (root / path).is_file()
            )
            if not py_files:
                note("No changed Python files; nothing to scan in --changed mode.")
                raise typer.Exit(0)
            # Scope execution, not evidence: static checks run on the changed
            # files only. Test/import execution is excluded (and dropped from
            # required gates for this run); the saved report records the
            # scoped policy, so a full scan remains the repository gate.
            cfg.source_paths = py_files
            for name in ("pytest", "imports"):
                if name in cfg.checks:
                    cfg.checks[name].enabled = False
            cfg.required_tools = [
                tool for tool in cfg.required_tools if tool not in ("pytest", "imports")
            ]
            note(
                f"Changed-only scan: {len(py_files)} Python file(s) vs "
                f"{changed_base}{' (staged)' if changed_staged else ''}; "
                "pytest/imports excluded. The report records this scoped "
                "policy; run a full scan for the repository gate."
            )
        active_baseline = cli_baseline(root, cfg, baseline)
        if active_baseline is not None:
            note(
                f"Baseline {active_baseline[1]} verified by checksum; existing "
                "findings cannot block the severity gate"
            )
    if quiet or json_summary:
        report = execute(
            root,
            cfg,
            fail_under,
            jobs,
            cache_enabled,
            metadata,
            baseline=active_baseline,
        )
    else:
        with console.status("Running repository checks…"):
            report = execute(
                root,
                cfg,
                fail_under,
                jobs,
                cache_enabled,
                metadata,
                baseline=active_baseline,
            )
    destinations = write(report, root / output, format.value)
    if json_summary:
        typer.echo(
            json.dumps(
                {
                    "score": report.score,
                    "grade": report.grade,
                    "policy_passed": report.policy_passed,
                    "fail_under": report.fail_under,
                    "severity_gate": report.severity_gate,
                    "severity_blocked": report.severity_blocked,
                    "changed_only": changed_only,
                    "results": [
                        {
                            "name": result.name,
                            "status": result.status.value,
                            "required": result.required,
                            "summary": result.summary,
                            "duration_seconds": result.duration_seconds,
                            "findings": len(result.findings),
                        }
                        for result in report.results
                    ],
                    "reports": [str(destination) for destination in destinations],
                },
                indent=2,
            )
        )
    elif quiet:
        for destination in destinations:
            console.print(f"Report: {destination}")
    else:
        print_report(report)
        for destination in destinations:
            console.print(f"Report: {destination}")
        if show_next:
            print_next_actions(
                report,
                next((item for item in destinations if item.suffix == ".json"), None),
            )
    raise typer.Exit(0 if report.policy_passed else 1)


@app.command("projects")
def projects_command(
    path: Annotated[Path, typer.Argument()] = Path("."),
    workspace: Annotated[
        Path | None,
        typer.Option("--workspace", help="Explicit workspace manifest to inspect"),
    ] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable project entries")
    ] = False,
) -> None:
    """Discover monorepo projects or list a workspace manifest. Read-only."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    manifest = workspace.resolve() if workspace is not None else None
    try:
        spec, entries = projects_for(root, manifest)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "source": "manifest" if spec is not None else "discovered",
                    "projects": entries,
                },
                indent=2,
            )
        )
        return
    table = Table(title="CodeProof projects")
    for column in ("Name", "Path", "Policy", "Weight"):
        table.add_column(column)
    for entry in entries:
        table.add_row(
            entry["name"],
            entry["path"],
            entry.get("policy") or "auto",
            f"{entry.get('weight', 1):g}",
        )
    console.print(table)
    console.print("Run all: codeproof aggregate .")
    console.print("Run one: codeproof aggregate . --project NAME")


@app.command("aggregate")
def aggregate_command(
    path: Annotated[Path, typer.Argument()] = Path("."),
    workspace: Annotated[
        Path | None,
        typer.Option("--workspace", help="Explicit workspace manifest to use"),
    ] = None,
    project: Annotated[
        list[str] | None,
        typer.Option("--project", help="Run only this project (repeatable)"),
    ] = None,
    format: WorkspaceFormat = WorkspaceFormat.all,
    output: Annotated[
        Path, typer.Option("--output", help="Aggregate report directory")
    ] = Path(".codeproof/reports"),
    jobs: int | None = typer.Option(None, min=1, max=8),
    cache_enabled: Annotated[
        bool | None,
        typer.Option(
            "--cache/--no-cache",
            help="Reuse cached results for deterministic checks",
        ),
    ] = None,
) -> None:
    """Scan selected projects and aggregate evidence. Exit 0 pass, 1 fail, 2 invalid."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    manifest = workspace.resolve() if workspace is not None else None
    try:
        report = aggregate_projects(root, manifest, project, jobs, cache_enabled)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(
        f"Workspace score {report.score:g}/100 ({report.grade}) · "
        f"threshold {report.fail_under:g} · "
        f"policy {'PASS' if report.policy_passed else 'FAIL'}",
        markup=False,
    )
    for item in report.projects:
        console.print(
            f"  {item.name}: {item.report.score:g} · "
            f"{'PASS' if item.report.policy_passed else 'FAIL'} · {item.policy_source}",
            markup=False,
        )
    for destination in write_workspace(report, root / output, format.value):
        console.print(f"Report: {destination}")
    raise typer.Exit(0 if report.policy_passed else 1)


@app.command("cache")
def cache_command(
    path: Annotated[Path, typer.Argument()] = Path("."),
    clear: bool = typer.Option(False, "--clear", help="Remove all cached results"),
) -> None:
    """Inspect or clear the local result cache."""
    from . import cache as cache_mod

    root = path.resolve()
    if clear:
        console.print(f"Cleared {cache_mod.clear(root)} cached result(s).")
        return
    info = cache_mod.stats(root)
    console.print(f"Cache: {info['entries']} result(s), {info['bytes']} bytes")
    console.print(f"Location: {cache_mod.cache_dir(root)}")
    console.print("Enable with `codeproof scan --cache` or `cache_enabled: true`.")


@app.command()
def sbom(
    path: Annotated[Path, typer.Argument(help="Repository directory")] = Path("."),
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            help="SBOM file to write (default: .codeproof/reports/codeproof-sbom.cyclonedx.json)",
        ),
    ] = None,
) -> None:
    """Generate a CycloneDX SBOM from the repository lockfile via pip-audit.

    Uses the same lockfile reading as the dependency audit and never falls
    back to the ambient environment. Generation does not gate on
    vulnerabilities: pip-audit may exit non-zero when it finds some, but
    the SBOM is still written. pip-audit may consult the vulnerability
    database (network), matching the dependency-audit check.
    """
    from .sbom import generate_sbom

    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    cfg = policy(root)
    try:
        result = generate_sbom(root, cfg.timeout_seconds, cfg.max_output_bytes)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    destination = (
        output.resolve()
        if output is not None
        else root / ".codeproof/reports/codeproof-sbom.cyclonedx.json"
    )
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(result["sbom"], indent=2) + "\n", encoding="utf-8"
        )
    except OSError as exc:
        raise typer.BadParameter(f"Cannot write SBOM: {exc}") from exc
    console.print(
        f"SBOM: {destination} · {result['components']} component(s) "
        f"from {result['manifest']}",
        markup=False,
    )
    if result["truncated"]:
        console.print(
            "Note: pip-audit output was bounded; the SBOM may be incomplete.",
            markup=False,
        )


@app.command()
def export(
    report: Annotated[
        Path, typer.Argument(help="Saved codeproof-report.json to render")
    ],
    format: Format = Format.all,
    output: Path = Path(".codeproof/reports"),
    baseline: Annotated[
        Path | None,
        typer.Option(help="Include a baseline comparison in HTML and Markdown exports"),
    ] = None,
) -> None:
    """Render a saved JSON report as HTML, Markdown, SARIF, or all three."""
    data = read_report(report)
    old = read_report(baseline) if baseline is not None else None
    for destination in write(data, output, format.value, old):
        console.print(f"Report: {destination}")


@app.command("verify-viewer")
def verify_viewer(
    viewer: Annotated[Path, typer.Argument(help="Self-contained HTML report")],
    report: Annotated[
        Path | None, typer.Option(help="Source JSON report to compare")
    ] = None,
    baseline: Annotated[
        Path | None, typer.Option(help="Baseline JSON report to compare")
    ] = None,
) -> None:
    """Verify embedded viewer data against saved reports and the comparison engine."""
    try:
        text = viewer.read_text(encoding="utf-8")
    except OSError as exc:
        raise typer.BadParameter(f"Cannot read HTML viewer: {exc}") from exc
    match = re.search(
        r'<script type="application/json" id="codeproof-data">(.*?)</script>',
        text,
        re.S,
    )
    if not match:
        raise typer.BadParameter("No embedded CodeProof data found in this HTML file")
    try:
        embedded = json.loads(match.group(1))
        if embedded.get("kind") != "codeproof-viewer-data":
            raise ValueError("Not a CodeProof viewer payload")
    except (ValueError, TypeError, AttributeError) as exc:
        raise typer.BadParameter(f"Invalid embedded data: {exc}") from exc

    def canonical(value: Any) -> Any:
        return json.loads(json.dumps(value, sort_keys=True, default=str))

    problems = []
    if report is not None:
        expected = canonical(json.loads(read_report(report).model_dump_json()))
        if canonical(embedded.get("report")) != expected:
            problems.append("Embedded report differs from the source JSON report.")
    if embedded.get("advice") is not None and embedded.get("report") is not None:
        expected_advice = canonical(actions_for(report_from_json(embedded["report"])))
        if canonical(embedded.get("advice")) != expected_advice:
            problems.append("Embedded next actions do not match the saved report.")
    if baseline is not None:
        expected_old = canonical(json.loads(read_report(baseline).model_dump_json()))
        if canonical(embedded.get("baseline")) != expected_old:
            problems.append("Embedded baseline differs from the baseline JSON report.")
    embedded_old = embedded.get("baseline")
    if embedded_old:
        computed = compare_reports(
            report_from_json(embedded_old), report_from_json(embedded["report"])
        )
        expected_comparison = {
            key: value
            for key, value in computed.items()
            if key not in ("before", "after")
        }
        if canonical(embedded.get("comparison")) != canonical(expected_comparison):
            problems.append(
                "Embedded comparison differs from the CLI comparison engine."
            )
    elif embedded.get("comparison") is not None:
        problems.append("Comparison is embedded without a baseline.")

    if problems:
        for problem in problems:
            console.print(f"MISMATCH: {problem}")
        raise typer.Exit(1)
    console.print("Viewer verified: embedded data and comparison match the CLI engine.")


@app.command()
def compare(
    baseline: Annotated[Path, typer.Argument(help="Older saved JSON report")],
    current: Annotated[Path, typer.Argument(help="Newer saved JSON report")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """Compare two saved reports without rerunning any checks."""
    result = compare_reports(read_report(baseline), read_report(current))
    added, resolved, moved = result["added"], result["resolved"], result["changed"]
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "score_delta": result["score_delta"],
                    "configuration_changed": result["configuration_changed"],
                    "source_revision_changed": result["source_revision_changed"],
                    "tool_versions_changed": result["tool_versions_changed"],
                    "rules_changed": result["rules_changed"],
                    "environment_changed": result["environment_changed"],
                    "identity_method": result["identity_method"],
                    "added": added,
                    "resolved": resolved,
                    "changed": moved,
                },
                indent=2,
                default=str,
            )
        )
        return
    console.print(f"Score change: {result['score_delta']:+.2f}")
    if result["configuration_changed"]:
        console.print(
            "Check sets, weights or thresholds differ; scores are not directly comparable."
        )
    if result["source_revision_changed"]:
        console.print(
            "Source revisions differ; findings are matched by stable identity."
        )
    if result["rules_changed"]:
        console.print(
            "Rule or policy digests differ; findings may not be directly comparable."
        )
    if result["tool_versions_changed"]:
        console.print("Checker versions differ; tool behaviour may have changed.")
    if result["environment_changed"]:
        console.print(
            "Python or platform conditions differ; treat score changes as indicative only."
        )
    for label, entries in (
        ("New findings", added),
        ("Resolved findings", resolved),
        ("Moved or reclassified findings", moved),
    ):
        console.print(f"\n{label} ({len(entries)}):")
        for item in entries[:25]:
            location = item["path"] or "no file"
            if item["line"]:
                location += f":{item['line']}"
            detail = ""
            if "changes" in item:
                detail = (
                    " ("
                    + ", ".join(
                        f"{key} {value['before']}→{value['after']}"
                        for key, value in item["changes"].items()
                    )
                    + ")"
                )
            console.print(
                f"  • {item['tool']} · {item['rule'] or item['level']} · "
                f"{location}: {item['message']}{detail}"
            )
        if len(entries) > 25:
            console.print(f"  … {len(entries) - 25} more")
    console.print(
        "\nFindings are matched by tool, rule, path and normalized message; "
        "line moves are not new findings."
    )


@app.command()
def changed(
    path: Annotated[Path, typer.Argument(help="Repository directory")] = Path("."),
    base: Annotated[
        str | None, typer.Option("--base", help="Git revision to compare against")
    ] = "HEAD",
    staged: Annotated[
        bool,
        typer.Option("--staged", help="Use staged changes instead of the working tree"),
    ] = False,
    whole_files: Annotated[
        bool,
        typer.Option("--whole-files", help="Count every finding in a changed file"),
    ] = False,
    report: Annotated[
        Path | None, typer.Option("--report", help="Saved JSON report to scope")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", help="Write the change report as JSON")
    ] = None,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """Show findings on lines changed since a git revision. Read-only; never gates."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    source = (report or root / ".codeproof/reports/codeproof-report.json").resolve()
    if not source.is_file():
        raise typer.BadParameter(
            f"No saved report found at {source}; run `codeproof scan` first"
        )
    findings = scope_report(
        read_report(source),
        git_changes(root, base=base, staged=staged),
        whole_files=whole_files,
    )
    payload = json.loads(findings.model_dump_json())
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        console.print(f"Change report: {output}")
    if json_output:
        typer.echo(json.dumps(payload, indent=2, default=str))
        return
    if output is not None:
        return
    summary = findings.summary
    console.print(
        f"Changed-code findings: {summary.get('findings_scoped', 0)} "
        f"of {summary.get('findings_total', 0)}"
    )
    console.print(
        f"Files changed: {summary.get('files_changed', 0)} · "
        f"scope: {summary.get('scope', 'unavailable')}"
    )
    for item in findings.findings[:25]:
        location = item.path or "no file"
        if item.line:
            location += f":{item.line}"
        console.print(
            f"  • {item.tool} · {item.rule or item.level} · {location}: {item.message}"
        )
    if len(findings.findings) > 25:
        console.print(f"  … {len(findings.findings) - 25} more")
    for limitation in findings.limitations:
        console.print(f"Note: {limitation}")


@app.command("next")
def next_actions(
    report: Annotated[Path, typer.Argument(help="Saved codeproof-report.json")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Print a machine-readable action plan")
    ] = False,
    limit: Annotated[
        int, typer.Option(help="Maximum number of actions to show (1-20)")
    ] = 6,
) -> None:
    """Turn a saved report into a prioritized, evidence-backed to-do list."""
    if not 1 <= limit <= 20:
        raise typer.BadParameter("limit must be between 1 and 20")
    payload = actions_for(read_report(report))
    payload["actions"] = payload["actions"][:limit]
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
        return
    console.print(payload["headline"], markup=False)
    console.print(
        f"Score {payload['score']:g} · threshold {payload['threshold']:g} · {payload['source']}",
        markup=False,
    )
    console.print(payload["note"], markup=False)
    if not payload["actions"]:
        console.print(
            "No next action from the configured gates. Review the report with your team."
        )
        return
    for index, action in enumerate(payload["actions"], 1):
        console.print()
        console.print(
            f"{index}. {action['title']} [{action['priority']}]", markup=False
        )
        console.print(f"   Why: {action['why']}", markup=False)
        for line in action["evidence"]:
            console.print(f"     • {line}", markup=False)
        for command in action["commands"]:
            console.print(f"   $ {command}", markup=False)
        console.print(f"   Impact: {action['impact']}", markup=False)


@app.command("insights")
def insights_command(
    report: Annotated[Path, typer.Argument(help="Saved codeproof-report.json")],
    root: Annotated[
        Path, typer.Option(help="Repository root used only to preview safe diff drafts")
    ] = Path("."),
    json_output: Annotated[
        bool, typer.Option("--json", help="Print a machine-readable insight payload")
    ] = False,
    limit: Annotated[
        int, typer.Option(help="Maximum number of insights to show (1-20)")
    ] = 6,
) -> None:
    """Explain findings with evidence citations and review-only diff drafts."""
    if not 1 <= limit <= 20:
        raise typer.BadParameter("limit must be between 1 and 20")
    repository = root.resolve()
    if not repository.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    payload = insights_for(read_report(report), repository, limit)
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
        return
    console.print(payload["note"], markup=False)
    counts = payload["counts"]
    console.print(
        f"{counts['insights']} insight(s) · {counts['fix_drafts']} review-only draft(s) · "
        f"{counts['findings']} finding(s) in report",
        markup=False,
    )
    if not payload["insights"]:
        console.print("No findings need guidance in this report.", markup=False)
        return
    for index, item in enumerate(payload["insights"], 1):
        console.print()
        console.print(f"{index}. {item['title']} [{item['severity']}]", markup=False)
        console.print(f"   Why: {item['why']}", markup=False)
        for step in item["steps"]:
            console.print(f"   - {step}", markup=False)
        console.print("   Evidence cited:", markup=False)
        for citation in item["citations"]:
            console.print(f"     • {citation}", markup=False)
        draft = item["fix_draft"]
        if draft is None:
            console.print("   Draft: none; follow the steps above.", markup=False)
            continue
        console.print(
            f"   Draft: {draft['kind']} at {draft['path']}:{draft['line']} (not applied)",
            markup=False,
        )
        lines = draft["diff"].splitlines()
        for line in lines[:16]:
            console.print(f"     {line}", markup=False)
        if len(lines) > 16:
            console.print(f"     … {len(lines) - 16} more diff line(s)", markup=False)
        console.print(f"   {draft['warning']}", markup=False)


@app.command("fix")
def fix_command(
    report: Annotated[Path, typer.Argument(help="Saved codeproof-report.json")],
    root: Annotated[
        Path, typer.Option(help="Repository root the drafts apply to")
    ] = Path("."),
    apply_flag: Annotated[
        bool,
        typer.Option(
            "--apply",
            help="Write the previewed drafts (requires a clean git tree unless --allow-dirty)",
        ),
    ] = False,
    allow_dirty: Annotated[
        bool,
        typer.Option(
            "--allow-dirty",
            help="Apply even with uncommitted changes (recorded in the receipt)",
        ),
    ] = False,
    receipt: Annotated[
        Path | None,
        typer.Option(
            "--receipt", help="Receipt file (default: .codeproof/fix-receipt.json)"
        ),
    ] = None,
) -> None:
    """Preview or apply allowlisted mechanical fixes from a saved report.

    Preview (default) writes nothing. --apply writes only the allowlisted
    drafts (currently unused-import removal), refuses on a dirty git tree
    unless --allow-dirty is passed, verifies each file's target line still
    matches the preview, re-runs Ruff on touched files, and records
    everything in a fix receipt. Exit 0: preview shown or fixes applied
    and verified; 1: application or verification failed; 2: invalid input
    (including a dirty tree without --allow-dirty).
    """
    from .fix import run_fix, write_receipt

    repository = root.resolve()
    if not repository.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    cfg = policy(repository)
    saved = read_report(report)
    try:
        outcome = run_fix(
            saved,
            repository,
            apply=apply_flag,
            allow_dirty=allow_dirty,
            timeout=cfg.timeout_seconds,
            max_output_bytes=cfg.max_output_bytes,
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    drafts = outcome["drafts"]
    console.print(
        f"{len(drafts)} applicable fix draft(s) from {report.name}.", markup=False
    )
    if not drafts:
        console.print(
            "No allowlisted fixes for this report; nothing changed.", markup=False
        )
        return
    verb = "Applying" if apply_flag else "Preview (no files written)"
    console.print(f"{verb}:", markup=False)
    for draft in drafts:
        console.print(
            f"  {draft['path']}:{draft['line']} — {draft.get('detail', draft['kind'])}",
            markup=False,
        )
        lines = draft["diff"].splitlines()
        for line in lines[:16]:
            console.print(f"    {line}", markup=False)
        if len(lines) > 16:
            console.print(f"    … {len(lines) - 16} more diff line(s)", markup=False)
    if not apply_flag:
        console.print(
            "Preview only. Re-run with --apply on a clean git tree to write these fixes.",
            markup=False,
        )
        return
    destination = receipt.resolve() if receipt is not None else None
    try:
        receipt_path = write_receipt(repository, outcome["receipt"], destination)
    except OSError as exc:
        raise typer.BadParameter(
            f"Fixes were applied but the receipt could not be written: {exc}"
        ) from exc
    console.print(
        f"Applied {len(outcome['applied'])} fix(es); {len(outcome['failures'])} failure(s).",
        markup=False,
    )
    verification = outcome["verification"] or {}
    console.print(
        f"Verification (ruff): {verification.get('status', 'not run')}.",
        markup=False,
    )
    for failure in outcome["failures"]:
        console.print(f"  FAILED {failure['path']}: {failure['error']}", markup=False)
    console.print(f"Receipt: {receipt_path}", markup=False)
    console.print("Undo with: git checkout -- <files above>", markup=False)
    raise typer.Exit(0 if outcome["success"] else 1)


@app.command("history")
def history_command(
    path: Annotated[Path, typer.Argument(help="Repository directory")] = Path("."),
    format: Annotated[
        str, typer.Option("--format", help="table, json, jsonl, csv or markdown")
    ] = "table",
    output: Annotated[
        Path | None, typer.Option("--output", help="Write export to a file")
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=500)] = 50,
    full: Annotated[
        bool,
        typer.Option("--full", help="Include complete saved reports in JSON exports"),
    ] = False,
) -> None:
    """Export the local scan history without rerunning checks."""
    if format not in {"table", "json", "jsonl", "csv", "markdown"}:
        raise typer.BadParameter(f"Unsupported history format: {format}")
    records = read_history(path.resolve(), limit=limit, full=full)
    if full and format in {"json", "jsonl"}:
        for record in records:
            if record.get("report"):
                record["report"] = json.loads(record["report"])

    if format == "table":
        table = Table(title=f"Local scan history ({len(records)} runs)")
        for column in ("Created", "Preset", "Status", "Score", "Policy", "Findings"):
            table.add_column(column)
        for item in records:
            table.add_row(
                str(item["created"]),
                str(item["profile"]),
                str(item["status"]),
                "" if item["score"] is None else f"{item['score']:g}",
                "—" if item["policy_passed"] is None else str(item["policy_passed"]),
                str(item["findings"]),
            )
        console.print(table)
        return

    if format == "json":
        rendered = json.dumps(records, indent=2, default=str)
    elif format == "jsonl":
        rendered = "\n".join(json.dumps(item, default=str) for item in records)
    elif format == "csv":
        stream = io.StringIO()
        columns = [
            "id",
            "created",
            "status",
            "profile",
            "score",
            "policy_passed",
            "findings",
            "error",
        ]
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
        rendered = stream.getvalue().rstrip("\n")
    else:
        lines = [
            "| Created | Preset | Status | Score | Policy | Findings |",
            "|---|---|---|---:|---|---:|",
        ]
        for item in records:
            lines.append(
                "| "
                + " | ".join(
                    cell(item[key])
                    for key in (
                        "created",
                        "profile",
                        "status",
                        "score",
                        "policy_passed",
                        "findings",
                    )
                )
                + " |"
            )
        rendered = "\n".join(lines)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"Exported {len(records)} run(s) to {output}")
    else:
        typer.echo(rendered)


def _annotation_location(
    root: Path, raw_path: str | None, line: int | None
) -> tuple[str | None, int | None]:
    """Return a safe relative path and an existing line, when both can be verified."""
    if not raw_path:
        return None, None
    normalized = raw_path.replace("\\", "/")
    candidate = PurePosixPath(normalized)
    if (
        not candidate.parts
        or re.match(r"^[A-Za-z]:", normalized)
        or candidate.is_absolute()
        or ".." in candidate.parts
    ):
        return None, None
    relative = candidate.as_posix()
    base = root.resolve()
    original = base.joinpath(*candidate.parts)
    if original.is_symlink():
        return None, None
    target = original.resolve()
    if target != base and base not in target.parents:
        return None, None
    saved_line = (
        line
        if isinstance(line, int) and not isinstance(line, bool) and line > 0
        else None
    )
    try:
        if not target.is_file() or target.stat().st_size > MAX_FILE_BYTES:
            # A moved report may no longer have its source. Keep the relative
            # location, but do not claim a line that cannot be verified.
            return relative, None
        line_count = len(target.read_text(encoding="utf-8").splitlines())
    except (OSError, UnicodeError, ValueError):
        return relative, None
    verified_line = (
        saved_line if saved_line is not None and saved_line <= line_count else None
    )
    return relative, verified_line


@app.command()
def annotate(
    report: Annotated[Path, typer.Argument(help="Saved codeproof-report.json")],
    summary: Annotated[
        Path | None, typer.Option(help="Write a GitHub job summary to this file")
    ] = None,
    limit: int = typer.Option(50, min=0, max=500),
) -> None:
    """Emit GitHub workflow annotations and an optional job summary."""
    data = read_report(report)
    root = Path(data.target)
    emitted = 0
    for check in data.results:
        for finding in check.findings:
            if emitted >= limit:
                break
            level = finding.level.lower()
            command = "error" if level in {"error", "high", "critical"} else "warning"
            properties = []
            location, located_line = _annotation_location(
                root, finding.path, finding.line
            )
            if location:
                safe = (
                    location.replace("%", "%25")
                    .replace("\r", "%0D")
                    .replace("\n", "%0A")
                    .replace(":", "%3A")
                    .replace(",", "%2C")
                )
                properties.append(f"file={safe}")
            if located_line:
                properties.append(f"line={located_line}")
            prefix = (
                f"::{command} {','.join(properties)}::"
                if properties
                else f"::{command}::"
            )
            message = (
                finding.message.replace("%", "%25")
                .replace("\r", "%0D")
                .replace("\n", "%0A")
            )
            typer.echo(f"{prefix}{message}")
            emitted += 1
        if emitted >= limit:
            break
    if summary is not None:
        summary.parent.mkdir(parents=True, exist_ok=True)
        summary.write_text(
            markdown(data)
            + f"\n\n_Annotations: {emitted} · schema v{data.schema_version}_\n",
            encoding="utf-8",
        )


@app.command("findings")
def findings_command(
    report: Annotated[Path, typer.Argument(help="Saved codeproof-report.json")],
    tool: Annotated[
        str | None, typer.Option("--tool", help="Only this check, e.g. ruff or bandit")
    ] = None,
    severity: Annotated[
        str | None,
        typer.Option(
            "--severity",
            help="Canonical level: info, low, medium, warning, high, error or critical",
        ),
    ] = None,
    rule: Annotated[
        str | None, typer.Option("--rule", help="Only this rule/code, e.g. F401")
    ] = None,
    path_contains: Annotated[
        str | None, typer.Option("--path", help="Path substring, e.g. src/api")
    ] = None,
    contains: Annotated[
        str | None,
        typer.Option("--contains", help="Case-insensitive message substring"),
    ] = None,
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=10000, help="Maximum findings to show")
    ] = 200,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """Filter a saved report's findings without rerunning any checks. Never gates."""
    if severity and severity.strip().lower() not in SEVERITY_ALIASES:
        raise typer.BadParameter(
            f"Unknown severity '{severity}'. Choose from: info, low, medium, "
            "warning, high, error, critical (aliases such as major/error work too)"
        )
    matched = filter_findings(
        read_report(report),
        tool=tool,
        severity=severity,
        rule=rule,
        path_contains=path_contains,
        contains=contains,
    )
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "total": len(matched),
                    "shown": matched[:limit],
                    "truncated": len(matched) > limit,
                },
                indent=2,
            )
        )
        return
    console.print(f"{len(matched)} finding(s) match.", markup=False)
    for item in matched[:limit]:
        location = item["path"] or "no file"
        if item["line"]:
            location += f":{item['line']}"
        console.print(
            f"  • {item['tool']} · {item['rule'] or item['severity']} · "
            f"{location}: {item['message']}",
            markup=False,
        )
    if len(matched) > limit:
        console.print(f"  … {len(matched) - limit} more (raise --limit to show them)")


@app.command("trend")
def trend_command(
    path: Annotated[Path, typer.Argument(help="Repository directory")] = Path("."),
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=500, help="Most recent runs to use")
    ] = 20,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """Show the saved workspace-history score trend. Read-only; never gates."""
    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    records = list(reversed(read_history(root, limit=limit)))
    scores = [item["score"] for item in records if item["score"] is not None]
    delta = (scores[-1] - scores[0]) if len(scores) >= 2 else None
    if json_output:
        typer.echo(
            json.dumps(
                {
                    "runs": records,
                    "first_score": scores[0] if scores else None,
                    "last_score": scores[-1] if scores else None,
                    "delta": delta,
                    "sparkline": sparkline([float(score) for score in scores]),
                },
                indent=2,
                default=str,
            )
        )
        return
    if not records:
        console.print(
            "No saved workspace history yet. Open `codeproof serve .` and run a "
            "scan, or use `codeproof scan .` for a one-off report.",
            markup=False,
        )
        return
    table = Table(title=f"Score trend ({len(records)} runs)")
    for column in ("Created", "Preset", "Score", "Policy", "Findings"):
        table.add_column(column)
    for item in records:
        table.add_row(
            str(item["created"]),
            str(item["profile"]),
            "" if item["score"] is None else f"{item['score']:g}",
            "—" if item["policy_passed"] is None else str(item["policy_passed"]),
            str(item["findings"]),
        )
    console.print(table)
    if len(scores) >= 2:
        console.print(
            f"Sparkline (oldest → newest): {sparkline([float(score) for score in scores])}"
            f"  ·  change {delta:+g} ({scores[0]:g} → {scores[-1]:g})",
            markup=False,
        )
    elif scores:
        console.print(
            f"Only one scored run saved so far ({scores[0]:g}); no trend yet.",
            markup=False,
        )


@app.command()
def watch(
    path: Annotated[Path, typer.Argument()] = Path("."),
    preset: Annotated[
        Preset | None,
        typer.Option("--preset", help="Run a named preset without editing your policy"),
    ] = None,
    checks: Annotated[
        str | None,
        typer.Option(
            "--checks", help="Comma-separated tools to run, like `scan --checks`"
        ),
    ] = None,
    format: Format = Format.json,
    output: Path = Path(".codeproof/reports"),
    interval: Annotated[
        float,
        typer.Option(
            "--interval", min=0.1, max=60.0, help="Seconds between change polls"
        ),
    ] = 1.0,
    debounce: Annotated[
        float,
        typer.Option(
            "--debounce",
            min=0.0,
            max=10.0,
            help="Quiet seconds after a change before rescanning",
        ),
    ] = 0.5,
    max_runs: Annotated[
        int,
        typer.Option(
            "--max-runs",
            min=0,
            max=100000,
            help="Stop after N scans (0 = run until Ctrl+C)",
        ),
    ] = 0,
    show_next: Annotated[
        bool,
        typer.Option("--next/--no-next", help="Show next actions after each scan"),
    ] = True,
) -> None:
    """Re-run a scan whenever source or test files change. Ctrl+C stops.

    Watch mode is for local feedback loops: it exits 0 when you stop it (or
    when --max-runs is reached) regardless of the last policy result. Use
    `codeproof scan` when you need a gating exit code.
    """
    from .watch import watch as run_watch

    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    cfg = policy(root)
    if preset is not None:
        cfg = preset_config(preset.value, cfg)
    if checks is not None:
        selected = {name.strip() for name in checks.split(",") if name.strip()}
        if not selected or selected - set(registry.names()):
            raise typer.BadParameter(
                "--checks must name supported tools; see codeproof tools"
            )
        for name in sorted(selected):
            cfg.checks.setdefault(name, CheckConfig(weight=10))
        for name, check in cfg.checks.items():
            check.enabled = name in selected
    cli_baseline(root, cfg)  # fail fast (exit 2) before entering the loop
    runs: list[int] = []

    def scan_once() -> ScanReport:
        # Core re-resolves a policy baseline each run, so regenerating the
        # baseline file takes effect without restarting watch.
        return execute(root, cfg)

    def on_run(report: ScanReport, count: int) -> None:
        runs.append(count)
        console.print(f"\n--- scan #{count} -------------------------", markup=False)
        print_report(report)
        destinations = write(report, root / output, format.value)
        for destination in destinations:
            console.print(f"Report: {destination}")
        if show_next:
            print_next_actions(
                report,
                next((item for item in destinations if item.suffix == ".json"), None),
            )

    def on_change(changed: list[str]) -> None:
        preview = ", ".join(changed[:5])
        suffix = f" (+{len(changed) - 5} more)" if len(changed) > 5 else ""
        console.print(f"Changed: {preview}{suffix}", markup=False)

    console.print(
        f"Watching {root} (poll {interval:g}s, debounce {debounce:g}s). Ctrl+C stops.",
        markup=False,
    )
    try:
        summary = run_watch(
            root,
            [*cfg.source_paths, *cfg.test_paths],
            scan_once,
            interval=interval,
            debounce=debounce,
            max_runs=max_runs,
            on_run=on_run,
            on_change=on_change,
        )
    except KeyboardInterrupt:
        console.print(f"\nWatch stopped after {len(runs)} scan(s).", markup=False)
        raise typer.Exit(0) from None
    console.print(f"Watch finished after {summary['runs']} scan(s).", markup=False)


@hook_app.command("install")
def hook_install(
    path: Annotated[Path, typer.Argument()] = Path("."),
    preset: Annotated[
        Preset, typer.Option("--preset", help="Preset the hook runs on every commit")
    ] = Preset.fast,
) -> None:
    """Install the managed pre-commit block (never overwrites an unmanaged hook)."""
    from .hooks import HookConflict, install_hook, snippet

    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    try:
        result = install_hook(root, preset.value)
    except HookConflict as exc:
        console.print(str(exc), markup=False)
        console.print(snippet(preset.value), markup=False)
        raise typer.Exit(2) from None
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"Hook {result['action']}: {result['path']}", markup=False)
    console.print(f"Runs: codeproof scan . --preset {preset.value}", markup=False)
    warnings = result["warnings"]
    if isinstance(warnings, list):
        for warning in warnings:
            console.print(f"Warning: {warning}", markup=False)


@hook_app.command("status")
def hook_status_command(
    path: Annotated[Path, typer.Argument()] = Path("."),
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON")
    ] = False,
) -> None:
    """Show whether the managed pre-commit hook is installed."""
    from .hooks import hook_status

    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    try:
        result = hook_status(root)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    if json_output:
        typer.echo(json.dumps(result, indent=2))
        return
    console.print(f"Pre-commit hook: {result['state']}", markup=False)
    if result["path"]:
        console.print(f"Path: {result['path']}", markup=False)
    if result["state"] == "not-installed":
        console.print("Install with: codeproof hook install", markup=False)


@hook_app.command("uninstall")
def hook_uninstall(
    path: Annotated[Path, typer.Argument()] = Path("."),
) -> None:
    """Remove only the CodeProof-managed block from the pre-commit hook."""
    from .hooks import uninstall_hook

    root = path.resolve()
    if not root.is_dir():
        raise typer.BadParameter(f"Repository directory does not exist: {root}")
    try:
        result = uninstall_hook(root)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"Hook {result['action']}: {result['path']}", markup=False)


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _nonloopback_warning(host: str) -> str | None:
    """Warn when binding beyond loopback exposes the token-bearing workspace."""
    if host.strip().lower() in LOOPBACK_HOSTS:
        return None
    return (
        f"Warning: binding to {host} exposes the workspace beyond this machine. "
        "The per-session token limits cross-site calls but is not user "
        "authentication; use a trusted reverse proxy with its own auth, or "
        "prefer the loopback default (127.0.0.1)."
    )


@app.command()
def serve(
    path: Annotated[Path, typer.Argument()] = Path("."),
    host: str = "127.0.0.1",
    port: int = typer.Option(8765, min=1, max=65535),
    allowed_host: str | None = typer.Option(
        None, help="Additional hostname for a trusted local reverse proxy"
    ),
    repo_root: Annotated[
        list[Path] | None,
        typer.Option(
            "--repo-root",
            help="Repeatable root that the workspace may switch to (default: home and startup folder)",
        ),
    ] = None,
    clones_dir: Annotated[
        Path | None,
        typer.Option(
            help="Folder used for GitHub clones (default: sibling 'codeproof-clones')"
        ),
    ] = None,
    retention: Annotated[
        int,
        typer.Option(
            min=1,
            max=MAX_RETENTION,
            help=f"Completed runs kept per repository (1-{MAX_RETENTION}, default: {DEFAULT_RETENTION})",
        ),
    ] = DEFAULT_RETENTION,
) -> None:
    """Open the local developer workspace with scan history and findings."""
    from .workspace import Workspace, make_server

    root = path.resolve()
    policy(root)
    workspace = Workspace(
        root,
        retention=retention,
        allowed_roots=repo_root,
        clone_root=clones_dir,
    )
    warning = _nonloopback_warning(host)
    if warning:
        console.print(warning, markup=False)
    try:
        server = make_server(workspace, host, port, allowed_host)
    except OSError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"CodeProof workspace: http://{host}:{port} · {root.name}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


@app.command()
def desktop(
    path: Annotated[Path, typer.Argument()] = Path("."),
    host: str = "127.0.0.1",
    port: int = typer.Option(8765, min=1, max=65535),
    allowed_host: str | None = typer.Option(
        None, help="Additional hostname for a trusted local reverse proxy"
    ),
    repo_root: Annotated[
        list[Path] | None,
        typer.Option(
            "--repo-root",
            help="Repeatable root that the workspace may switch to (default: home and startup folder)",
        ),
    ] = None,
    clones_dir: Annotated[
        Path | None,
        typer.Option(
            help="Folder used for GitHub clones (default: sibling 'codeproof-clones')"
        ),
    ] = None,
    retention: Annotated[
        int,
        typer.Option(
            min=1,
            max=MAX_RETENTION,
            help=f"Completed runs kept per repository (1-{MAX_RETENTION}, default: {DEFAULT_RETENTION})",
        ),
    ] = DEFAULT_RETENTION,
) -> None:
    """Open the same workspace in a native desktop window (needs pywebview)."""
    from .desktop import launch as launch_desktop

    root = path.resolve()
    policy(root)
    warning = _nonloopback_warning(host)
    if warning:
        console.print(warning, markup=False)
    try:
        launch_desktop(
            root, host, port, allowed_host, repo_root, clones_dir, retention=retention
        )
    except RuntimeError as exc:
        raise typer.BadParameter(str(exc)) from exc
    except OSError as exc:
        raise typer.BadParameter(str(exc)) from exc


if __name__ == "__main__":
    app()
