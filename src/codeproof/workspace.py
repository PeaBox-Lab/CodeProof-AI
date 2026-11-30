"""A repository-scoped local workspace with bounded, durable scan history."""

import json
import secrets
import shutil
import sqlite3
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from subprocess import TimeoutExpired
from typing import Any, Literal
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .advice import actions_for, full_command
from .changes import git_changes, scope_report
from .config import PRESETS, CheckConfig, load
from .core import scan
from .extensions import registry
from .i18n import catalog_payload
from .insights import insights_for
from .models import ScanReport
from .process import run_bounded
from .reporting import compare_reports, html, markdown, sarif
from .repositories import clone_github_repository, resolve_local_path

PROFILES = {
    "quality": {
        "label": "Code quality",
        "description": "Lint, types, tests and security before you commit.",
        "tools": ["syntax", "ruff", "mypy", "pytest", "bandit"],
    },
    "quick": {
        "label": "Fast feedback",
        "description": "Static checks plus your required policy gates.",
        "tools": ["syntax", "ruff", "mypy"],
    },
    "security": {
        "label": "Security review",
        "description": "Security patterns and dependency vulnerabilities.",
        "tools": ["syntax", "bandit", "semgrep", "pip-audit"],
    },
    "policy": {
        "label": "Repository policy",
        "description": "Run every enabled check in your policy.",
        "tools": [],
    },
}


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["quality", "quick", "security", "policy"] = "quality"
    fail_under: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    jobs: int = Field(default=1, ge=1, le=8)
    allow_execution: bool = False
    allow_network: bool = False


def selected_policy(root: Path, request: ScanRequest):
    cfg = load(root)
    if request.profile != "policy":
        selected = set(PROFILES[request.profile]["tools"]) | set(cfg.required_tools)
        for name in PROFILES[request.profile]["tools"]:
            if name not in cfg.checks:
                cfg.checks[name] = CheckConfig(weight=10)
        for name, check in cfg.checks.items():
            check.enabled = check.enabled and name in selected
    cfg.jobs = request.jobs
    if request.fail_under is not None:
        cfg.fail_under = request.fail_under
    return cfg


def capabilities(cfg, root: Path):
    enabled = [name for name, check in cfg.checks.items() if check.enabled]
    execution = bool(set(enabled) & {"pytest", "imports", "pip-audit", "mypy"})
    semgrep_config = (
        cfg.checks["semgrep"].config or "auto" if "semgrep" in cfg.checks else "auto"
    )
    network = "pip-audit" in enabled or (
        "semgrep" in enabled
        and (semgrep_config == "auto" or not (root / semgrep_config).exists())
    )
    for name in enabled:
        adapter = registry.get(name)
        if adapter is None:
            continue
        execution = execution or adapter.executes_code
        network = network or adapter.network
    return enabled, execution, network


def read_history(root: Path, limit: int = 50, full: bool = False) -> list[dict]:
    """Read saved runs without constructing a Workspace (which mutates state)."""
    database = root / ".codeproof" / "workspace" / "history.sqlite3"
    if not database.is_file():
        return []
    columns = (
        "id,created,status,profile,score,passed,findings,error,report"
        if full
        else "id,created,status,profile,score,passed,findings,error"
    )
    connection = sqlite3.connect(database, timeout=10)
    try:
        rows = connection.execute(
            f"SELECT {columns} FROM runs ORDER BY created DESC LIMIT ?", (limit,)
        ).fetchall()
    finally:
        connection.close()
    records = []
    for row in rows:
        record = {
            "id": row[0],
            "created": row[1],
            "status": row[2],
            "profile": row[3],
            "score": row[4],
            "policy_passed": bool(row[5]) if row[5] is not None else None,
            "findings": row[6] or 0,
            "error": row[7],
        }
        if full:
            record["report"] = row[8]
        records.append(record)
    return records


MAX_COMMAND_SECONDS = 60
MAX_COMMAND_CHARS = 20_000
_ALLOWED_EXECUTABLES = {
    "python",
    "ruff",
    "mypy",
    "pytest",
    "bandit",
    "semgrep",
    "codeproof",
    "pip-audit",
}


class CommandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run: str = Field(min_length=1, max_length=64)
    action: int = Field(ge=0, le=50)
    command: int = Field(ge=0, le=5)


class LocalRepositoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=500)


class GitHubRepositoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=500)
    allow_network: Literal[True]


def _resolved_argv(argv: list[str]) -> list[str]:
    if not isinstance(argv, list) or not 1 <= len(argv) <= 12:
        raise ValueError("Suggested command is malformed")
    for part in argv:
        if not isinstance(part, str) or len(part) > 200 or "\0" in part:
            raise ValueError("Suggested command is malformed")
        if any(char in part for char in "\r\n"):
            raise ValueError("Suggested command is malformed")
    executable = argv[0]
    if executable not in _ALLOWED_EXECUTABLES:
        raise ValueError(f"Command '{executable}' is not in the local allowlist")
    if executable in {"python", "py"}:
        if len(argv) < 3 or argv[1] != "-m":
            raise ValueError("Only 'python -m ...' commands can run here")
        return [sys.executable, *argv[1:]]
    if executable == "codeproof":
        return [sys.executable, "-m", "codeproof.cli", *argv[1:]]
    found = shutil.which(executable)
    if not found:
        raise ValueError(f"'{executable}' is not installed on PATH")
    return [found, *argv[1:]]


def select_command(
    workspace: "Workspace", run: str, action_index: int, command_index: int
) -> dict[str, Any]:
    """Select one advice-generated command; never accept a caller-supplied argv."""
    plan = actions_for(workspace.report(run))
    actions = plan.get("actions", [])
    if action_index >= len(actions):
        raise ValueError("Action is not in the saved plan")
    details = actions[action_index].get("command_details", [])
    if command_index >= len(details):
        raise ValueError("Command is not in the saved plan")
    spec = details[command_index]
    if not isinstance(spec, dict):
        raise ValueError("Suggested command is malformed")
    _resolved_argv(list(spec.get("argv", [])))
    return spec


def run_advice_command(
    workspace: "Workspace", request: CommandRequest
) -> dict[str, Any]:
    """Run one bounded, allowlisted command in the repository root."""
    with workspace.command_lock:
        with workspace.lock:
            if workspace.changing:
                raise RuntimeError("The repository is changing. Try again shortly.")
        spec = select_command(workspace, request.run, request.action, request.command)
        argv = _resolved_argv(list(spec["argv"]))
        cwd = workspace.root
        try:
            completed = run_bounded(
                argv,
                cwd=cwd,
                timeout=MAX_COMMAND_SECONDS,
                max_output_bytes=MAX_COMMAND_CHARS // 2,
            )
        except TimeoutExpired as exc:
            raise ValueError(
                f"Command timed out after {MAX_COMMAND_SECONDS} seconds"
            ) from exc
        except OSError as exc:
            raise ValueError(str(exc)) from exc
        stdout, stderr = completed.stdout, completed.stderr
        truncated = (
            completed.truncated or len(stdout) + len(stderr) > MAX_COMMAND_CHARS
        )
        return {
            "command": spec["command"],
            "cwd": str(cwd),
            "exit_code": completed.returncode,
            "stdout": stdout[:MAX_COMMAND_CHARS],
            "stderr": stderr[:MAX_COMMAND_CHARS],
            "truncated": truncated,
            "execution": bool(spec.get("execution")),
            "network": bool(spec.get("network")),
            "install": bool(spec.get("install")),
        }


class Workspace:
    def __init__(
        self,
        root: Path,
        retention: int = 50,
        allowed_roots: list[Path] | tuple[Path, ...] | None = None,
        clone_root: Path | None = None,
    ):
        if retention < 1:
            raise ValueError("retention must be at least 1")
        self.root = root.resolve()
        if not self.root.is_dir():
            raise ValueError("Repository directory does not exist")
        self.retention = retention
        self.clone_root = (
            clone_root.expanduser().resolve()
            if clone_root is not None
            else self.root.parent / "codeproof-clones"
        )
        candidates = [self.root]
        candidates.extend(allowed_roots or [self.root, Path.home()])
        candidates.append(self.clone_root)
        roots: list[Path] = []
        for candidate in candidates:
            try:
                resolved = candidate.expanduser().resolve()
            except (OSError, RuntimeError):
                continue
            if resolved not in roots:
                roots.append(resolved)
        self.allowed_roots = tuple(roots)
        self.lock = threading.Lock()
        self.command_lock = threading.Lock()
        self.repo_lock = threading.Lock()
        self.active: str | None = None
        self.changing = False
        self.desktop = False
        self.token = secrets.token_urlsafe(32)
        self._prepare_history()

    def _prepare_history(self):
        self.directory = self.root / ".codeproof" / "workspace"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.db = self.directory / "history.sqlite3"
        with self.connect() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, created TEXT NOT NULL, status TEXT NOT NULL, profile TEXT NOT NULL, report TEXT, error TEXT, score REAL, passed INTEGER, findings INTEGER)"
            )
            db.execute(
                "UPDATE runs SET status='interrupted', error='Workspace stopped before this scan completed' WHERE status='running'"
            )

    @contextmanager
    def repository_change(self):
        with self.lock:
            if self.active or self.changing:
                raise RuntimeError("Finish the current scan or repository change first")
            self.changing = True
        if not self.repo_lock.acquire(blocking=False):
            with self.lock:
                self.changing = False
            raise RuntimeError("Another repository change is in progress")
        if not self.command_lock.acquire(blocking=False):
            self.repo_lock.release()
            with self.lock:
                self.changing = False
            raise RuntimeError("Wait for the local command to finish first")
        try:
            yield
        finally:
            self.command_lock.release()
            self.repo_lock.release()
            with self.lock:
                self.changing = False

    def _apply_root(self, target: Path):
        load(target)  # Validate the new repository policy before switching.
        self.root = target
        self._prepare_history()

    def use_local_path(self, value: object) -> dict[str, Any]:
        with self.repository_change():
            target = resolve_local_path(value, list(self.allowed_roots), self.root)
            self._apply_root(target)
        return self.metadata()

    def clone_from_github(self, value: object) -> dict[str, Any]:
        with self.repository_change():
            cloned = clone_github_repository(value, self.clone_root)
            self._apply_root(cloned.path)
        return {
            **self.metadata(),
            "clone": {
                "url": cloned.spec.clone_url,
                "branch": cloned.spec.branch,
                "path": str(cloned.path),
                "output": cloned.output,
                "truncated": cloned.truncated,
            },
        }

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.db, timeout=10)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _cache_info(self):
        from .cache import stats

        info = stats(self.root)
        return {**info, "enabled": load(self.root).cache_enabled}

    def metadata(self):
        cfg = load(self.root)
        profiles = {}
        for key, info in PROFILES.items():
            selected = selected_policy(self.root, ScanRequest(profile=key))
            enabled, execution, network = capabilities(selected, self.root)
            profiles[key] = {
                **info,
                "tools": enabled,
                "execution": execution,
                "network": network,
            }
        return {
            "project": self.root.name,
            "target": str(self.root),
            "platform": sys.platform,
            "desktop": self.desktop,
            "repository_roots": [str(root) for root in self.allowed_roots],
            "clone_root": str(self.clone_root),
            "token": self.token,
            "policy": cfg.model_dump(mode="json"),
            "policy_yaml": yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
            "presets": {
                name: {
                    "label": info["label"],
                    "description": info["description"],
                    "tools": list(info["weights"]),
                    "required": info["required"],
                    "fail_under": info["fail_under"],
                    "severity_gate": info["severity_gate"],
                }
                for name, info in PRESETS.items()
            },
            "profiles": profiles,
            "cache": self._cache_info(),
            "tools": [
                {
                    "id": info.name,
                    "label": info.purpose,
                    "description": info.description,
                    "available": info.available,
                    "install": f"pip install 'codeproof-ai[{info.install_extra}]'"
                    if info.install_extra
                    else (
                        "Installed adapter" if info.source != "built-in" else "Included"
                    ),
                }
                for info in registry.info()
            ],
        }

    def history(self):
        with self.connect() as db:
            rows = db.execute(
                f"SELECT id,created,status,profile,score,passed,findings,error FROM runs ORDER BY created DESC LIMIT {self.retention}"
            ).fetchall()
        summaries = []
        for id_, created, status, profile, score, passed, findings, error in rows:
            summaries.append(
                {
                    "id": id_,
                    "created": created,
                    "status": status,
                    "profile": profile,
                    "score": score,
                    "policy_passed": bool(passed) if passed is not None else None,
                    "findings": findings or 0,
                    "error": error,
                }
            )
        return summaries

    def report(self, id_: str):
        with self.connect() as db:
            row = db.execute("SELECT report FROM runs WHERE id=?", (id_,)).fetchone()
        if not row or row[0] is None:
            raise KeyError("Completed report not found")
        return ScanReport.model_validate_json(row[0])

    def start(self, request: ScanRequest):
        cfg = selected_policy(self.root, request)
        _, execution, network = capabilities(cfg, self.root)
        if execution and not request.allow_execution:
            raise ValueError(
                "This profile executes repository or package code. Enable execution to continue."
            )
        if network and not request.allow_network:
            raise ValueError(
                "This profile uses network services. Enable network access to continue."
            )
        with self.lock:
            if self.active:
                raise RuntimeError("A scan is already running. Wait for it to finish.")
            if self.changing:
                raise RuntimeError("The repository is changing. Try again shortly.")
            id_ = uuid4().hex
            with self.connect() as db:
                db.execute(
                    "INSERT INTO runs(id,created,status,profile) VALUES(?,?,?,?)",
                    (
                        id_,
                        datetime.now(timezone.utc).isoformat(),
                        "running",
                        request.profile,
                    ),
                )
                db.execute(
                    f"DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY created DESC LIMIT {self.retention})"
                )
            self.active = id_
            threading.Thread(target=self._execute, args=(id_, cfg), daemon=True).start()
        return id_

    def _execute(self, id_, cfg):
        try:
            report = scan(self.root, cfg)
            with self.connect() as db:
                db.execute(
                    "UPDATE runs SET status='complete',report=?,score=?,passed=?,findings=? WHERE id=?",
                    (
                        report.model_dump_json(),
                        report.score,
                        int(report.policy_passed),
                        sum(len(r.findings) for r in report.results),
                        id_,
                    ),
                )
        except Exception as exc:
            with self.connect() as db:
                db.execute(
                    "UPDATE runs SET status='error',error=? WHERE id=?", (str(exc), id_)
                )
        finally:
            with self.lock:
                self.active = None


def make_server(
    workspace: Workspace, host="127.0.0.1", port=8765, allowed_host: str | None = None
):
    assets = Path(__file__).with_name("web")
    allowed = {"localhost", "127.0.0.1", "::1"}
    if allowed_host:
        allowed.add(allowed_host.lower())

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *args):
            pass

        def respond(
            self, data, status=200, content_type="application/json", attachment=None
        ):
            body = (
                json.dumps(data).encode()
                if content_type == "application/json"
                else data.encode()
            )
            self.send_response(status)
            self.send_header("Content-Type", content_type + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
            if attachment:
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{attachment}"'
                )
            self.end_headers()
            self.wfile.write(body)

        def valid_host(self):
            try:
                return (
                    urlsplit("http://" + self.headers.get("Host", "")).hostname
                    in allowed
                )
            except ValueError:
                return False

        def do_GET(self):
            if not self.valid_host():
                self.respond({"error": "Host is not allowed"}, 403)
                return
            path = urlsplit(self.path).path
            try:
                if path == "/api/workspace":
                    self.respond(workspace.metadata())
                elif path == "/api/i18n":
                    self.respond(catalog_payload())
                elif path == "/api/advice":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    if run_id:
                        target = workspace.report(run_id)
                    else:
                        completed = next(
                            (
                                run
                                for run in workspace.history()
                                if run["status"] == "complete"
                            ),
                            None,
                        )
                        if completed is None:
                            raise KeyError("No completed scan for advice")
                        target = workspace.report(completed["id"])
                    payload = actions_for(target)
                    payload["actions"] = payload["actions"][:8]
                    for action in payload["actions"]:
                        for spec in action.get("command_details", []):
                            spec["full_command"] = full_command(
                                spec["command"], workspace.root, sys.platform
                            )
                    self.respond(payload)
                elif path == "/api/insights":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    if run_id:
                        target = workspace.report(run_id)
                    else:
                        completed = next(
                            (
                                run
                                for run in workspace.history()
                                if run["status"] == "complete"
                            ),
                            None,
                        )
                        if completed is None:
                            raise KeyError("No completed scan for insights")
                        target = workspace.report(completed["id"])
                    payload = insights_for(target, workspace.root, limit=8)
                    self.respond(payload)
                elif path == "/api/runs":
                    self.respond(workspace.history())
                elif path == "/api/changes":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    base = query.get("base", ["HEAD"])[0] or None
                    flags = {
                        key: query.get(key, ["false"])[0].lower()
                        in {"1", "true", "yes"}
                        for key in ("staged", "whole_files")
                    }
                    if run_id:
                        target = workspace.report(run_id)
                    else:
                        completed = next(
                            (
                                run
                                for run in workspace.history()
                                if run["status"] == "complete"
                            ),
                            None,
                        )
                        if completed is None:
                            raise KeyError("No completed scan to scope")
                        target = workspace.report(completed["id"])
                    changes = git_changes(
                        workspace.root, base=base, staged=flags["staged"]
                    )
                    result = scope_report(
                        target, changes, whole_files=flags["whole_files"]
                    )
                    self.respond(result.model_dump(mode="json"))
                elif path == "/api/compare":
                    query = parse_qs(urlsplit(self.path).query)
                    baseline = query.get("baseline", [""])[0]
                    current = query.get("current", [""])[0]
                    if not baseline or not current or baseline == current:
                        raise ValueError("Choose two different completed runs")
                    result = compare_reports(
                        workspace.report(baseline), workspace.report(current)
                    )
                    self.respond(
                        {
                            key: value
                            for key, value in result.items()
                            if key not in ("before", "after")
                        }
                    )
                elif path.startswith("/api/runs/"):
                    parts = path.split("/")
                    if len(parts) not in (4, 5):
                        raise KeyError("Not found")
                    report = workspace.report(parts[3])
                    if len(parts) == 4:
                        self.respond(report.model_dump(mode="json"))
                    else:
                        exports = {
                            "json": (
                                report.model_dump_json(indent=2),
                                "application/json",
                            ),
                            "html": (html(report), "text/html"),
                            "markdown": (markdown(report), "text/markdown"),
                            "sarif": (
                                json.dumps(sarif(report), indent=2),
                                "application/sarif+json",
                            ),
                        }
                        if parts[4] not in exports:
                            raise KeyError("Unknown export")
                        content, kind = exports[parts[4]]
                        # Download documents rather than render tool output under the workspace origin.
                        self.respond(
                            content,
                            content_type=kind
                            if kind != "application/json"
                            else "application/octet-stream",
                            attachment=f"codeproof-{parts[3]}.{ {'markdown': 'md'}.get(parts[4], parts[4]) }",
                        )
                elif path in ("/", "/app.css", "/app.js"):
                    filename = {
                        "/": "index.html",
                        "/app.css": "app.css",
                        "/app.js": "app.js",
                    }[path]
                    kind = {
                        "/": "text/html",
                        "/app.css": "text/css",
                        "/app.js": "text/javascript",
                    }[path]
                    self.respond(
                        (assets / filename).read_text(encoding="utf-8"),
                        content_type=kind,
                    )
                else:
                    self.respond({"error": "Not found"}, 404)
            except KeyError:
                self.respond({"error": "Report not found"}, 404)
            except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
                self.respond({"error": str(exc)}, 400)

        def do_POST(self):
            if not self.valid_host() or not secrets.compare_digest(
                self.headers.get("X-CodeProof-Token", ""), workspace.token
            ):
                self.respond({"error": "Invalid workspace session"}, 403)
                return
            origin = self.headers.get("Origin")
            if origin and origin not in (
                "http://" + self.headers.get("Host", ""),
                "https://" + self.headers.get("Host", ""),
            ):
                self.respond({"error": "Origin is not allowed"}, 403)
                return
            if self.path not in (
                "/api/scan",
                "/api/command",
                "/api/repository/local",
                "/api/repository/github",
            ):
                self.respond({"error": "Not found"}, 404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    raise ValueError("Request must contain 1–65536 bytes")
                body = self.rfile.read(length)
                if self.path == "/api/command":
                    result = run_advice_command(
                        workspace, CommandRequest.model_validate_json(body)
                    )
                    self.respond(result)
                elif self.path == "/api/repository/local":
                    request = LocalRepositoryRequest.model_validate_json(body)
                    self.respond(workspace.use_local_path(request.path))
                elif self.path == "/api/repository/github":
                    request = GitHubRepositoryRequest.model_validate_json(body)
                    self.respond(workspace.clone_from_github(request.url))
                else:
                    request = ScanRequest.model_validate_json(body)
                    self.respond({"id": workspace.start(request)}, 202)
            except RuntimeError as exc:
                self.respond({"error": str(exc)}, 409)
            except KeyError:
                self.respond({"error": "Report not found"}, 404)
            except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
                self.respond({"error": str(exc)}, 400)

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server
