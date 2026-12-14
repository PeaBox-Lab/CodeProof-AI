"""HTTP transport for the local workspace (split from workspace.py).

The Workspace class (state, persistence, policy) stays in workspace.py;
this module owns only HTTP: host/token/origin gating, routing, CSP and
response shaping. `codeproof.workspace.make_server` remains the public
entry point and delegates here, so existing imports and test patch
targets on the Workspace class are unaffected.
"""

from __future__ import annotations

import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

import yaml

from .advice import actions_for, full_command
from .changes import git_changes, scope_report
from .i18n import catalog_payload
from .insights import insights_for
from .models import ScanReport
from .reporting import compare_reports, html, markdown, sarif
from .workspace import (
    AggregateRequest,
    BrowseRequest,
    BundleCreateRequest,
    BundleRequest,
    CommandRequest,
    FixRequest,
    GitHubRepositoryRequest,
    LocalRepositoryRequest,
    RepositoryPreviewRequest,
    RetentionRequest,
    ScanRequest,
    run_advice_command,
)

if TYPE_CHECKING:
    from .workspace import Workspace


def make_server(
    workspace: Workspace,
    host: str = "127.0.0.1",
    port: int = 8765,
    allowed_host: str | None = None,
) -> ThreadingHTTPServer:
    assets = Path(__file__).with_name("web")
    allowed = {"localhost", "127.0.0.1", "::1"}
    if allowed_host:
        allowed.add(allowed_host.lower())

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *args: Any) -> None:
            pass

        def respond(
            self,
            data: Any,
            status: int = 200,
            content_type: str = "application/json",
            attachment: str | None = None,
        ) -> None:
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

        def valid_host(self) -> bool:
            try:
                return (
                    urlsplit("http://" + self.headers.get("Host", "")).hostname
                    in allowed
                )
            except ValueError:
                return False

        def drain_request_body(self) -> None:
            """Consume a bounded body before an early rejection closes the socket."""
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return
            if length > 0:
                self.rfile.read(min(length, 65536))

        def _target_report(self, run_id: str | None, missing: str) -> ScanReport:
            """Report for an explicit run id, else the latest completed run."""
            if run_id:
                return workspace.report(run_id)
            completed = next(
                (run for run in workspace.history() if run["status"] == "complete"),
                None,
            )
            if completed is None:
                raise KeyError(missing)
            return workspace.report(completed["id"])

        def do_GET(self) -> None:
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
                    target = self._target_report(run_id, "No completed scan for advice")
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
                    target = self._target_report(
                        run_id, "No completed scan for insights"
                    )
                    payload = insights_for(target, workspace.root, limit=8)
                    self.respond(payload)
                elif path == "/api/runs":
                    self.respond(workspace.history())
                elif path == "/api/projects":
                    self.respond(workspace.project_overview())
                elif path == "/api/aggregate":
                    self.respond(workspace.aggregate_status())
                elif path == "/api/aggregate/download":
                    query = parse_qs(urlsplit(self.path).query)
                    fmt = query.get("format", ["json"])[0]
                    content, kind, filename = workspace.aggregate_document(fmt)
                    self.respond(
                        content,
                        content_type=kind,
                        attachment=f"codeproof-workspace-report.{filename}",
                    )
                elif path == "/api/bundles":
                    self.respond(workspace.list_bundles())
                elif path.startswith("/api/bundles/"):
                    parts = path.split("/")
                    if len(parts) == 4:
                        self.respond(
                            workspace.inspect_bundle(BundleRequest(name=parts[3]))
                        )
                    elif len(parts) == 5 and parts[4] == "download":
                        self.respond(
                            workspace.bundle_document(parts[3]),
                            content_type="application/octet-stream",
                            attachment=f"codeproof-bundle-{parts[3]}.json",
                        )
                    else:
                        self.respond({"error": "Not found"}, 404)
                elif path == "/api/changes":
                    query = parse_qs(urlsplit(self.path).query)
                    run_id = query.get("run", [None])[0]
                    base = query.get("base", ["HEAD"])[0] or None
                    flags = {
                        key: query.get(key, ["false"])[0].lower()
                        in {"1", "true", "yes"}
                        for key in ("staged", "whole_files")
                    }
                    target = self._target_report(run_id, "No completed scan to scope")
                    changes = git_changes(
                        workspace.root, base=base, staged=flags["staged"]
                    )
                    scoped = scope_report(
                        target, changes, whole_files=flags["whole_files"]
                    )
                    self.respond(scoped.model_dump(mode="json"))
                elif path == "/api/compare":
                    query = parse_qs(urlsplit(self.path).query)
                    baseline = query.get("baseline", [""])[0]
                    current = query.get("current", [""])[0]
                    if not baseline or not current or baseline == current:
                        raise ValueError("Choose two different completed runs")
                    comparison = compare_reports(
                        workspace.report(baseline), workspace.report(current)
                    )
                    self.respond(
                        {
                            key: value
                            for key, value in comparison.items()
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
            except RuntimeError as exc:
                self.respond({"error": str(exc)}, 409)
            except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
                self.respond({"error": str(exc)}, 400)

        def do_POST(self) -> None:
            if not self.valid_host() or not secrets.compare_digest(
                self.headers.get("X-CodeProof-Token", ""), workspace.token
            ):
                self.drain_request_body()
                self.respond({"error": "Invalid workspace session"}, 403)
                return
            origin = self.headers.get("Origin")
            if origin and origin not in (
                "http://" + self.headers.get("Host", ""),
                "https://" + self.headers.get("Host", ""),
            ):
                self.drain_request_body()
                self.respond({"error": "Origin is not allowed"}, 403)
                return
            if self.path not in (
                "/api/scan",
                "/api/command",
                "/api/repository/local",
                "/api/repository/github",
                "/api/repository/browse",
                "/api/repository/preview",
                "/api/retention",
                "/api/aggregate",
                "/api/bundles",
                "/api/bundles/verify",
                "/api/fix",
            ):
                self.drain_request_body()
                self.respond({"error": "Not found"}, 404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    raise ValueError("Request must contain 1–65536 bytes")
                body = self.rfile.read(length)
                if self.path == "/api/command":
                    command_result = run_advice_command(
                        workspace, CommandRequest.model_validate_json(body)
                    )
                    self.respond(command_result)
                elif self.path == "/api/repository/local":
                    local_request = LocalRepositoryRequest.model_validate_json(body)
                    self.respond(workspace.use_local_path(local_request.path))
                elif self.path == "/api/repository/github":
                    github_request = GitHubRepositoryRequest.model_validate_json(body)
                    self.respond(workspace.clone_from_github(github_request.url))
                elif self.path == "/api/repository/browse":
                    browse_request = BrowseRequest.model_validate_json(body)
                    self.respond(workspace.browse_repository(browse_request.path))
                elif self.path == "/api/repository/preview":
                    preview_request = RepositoryPreviewRequest.model_validate_json(body)
                    self.respond(workspace.preview_repository(preview_request))
                elif self.path == "/api/retention":
                    retention_request = RetentionRequest.model_validate_json(body)
                    self.respond(workspace.set_retention(retention_request.retention))
                elif self.path == "/api/aggregate":
                    aggregate_request = AggregateRequest.model_validate_json(body)
                    self.respond(workspace.start_aggregate(aggregate_request), 202)
                elif self.path == "/api/bundles":
                    bundle_create_request = BundleCreateRequest.model_validate_json(
                        body
                    )
                    self.respond(workspace.create_bundle(bundle_create_request))
                elif self.path == "/api/bundles/verify":
                    bundle_request = BundleRequest.model_validate_json(body)
                    self.respond(workspace.verify_bundle(bundle_request))
                elif self.path == "/api/fix":
                    fix_request = FixRequest.model_validate_json(body)
                    selector = (
                        fix_request.path,
                        fix_request.line,
                        fix_request.bound_name,
                    )
                    if any(part is not None for part in selector) and not all(
                        part is not None for part in selector
                    ):
                        raise ValueError(
                            "path, line and bound_name must be given together"
                        )
                    sel_path, sel_line, sel_bound = selector
                    only_selector = (
                        (str(sel_path), int(sel_line), str(sel_bound))
                        if sel_path is not None
                        and sel_line is not None
                        and sel_bound is not None
                        else None
                    )
                    self.respond(
                        workspace.apply_fix(
                            fix_request.run,
                            consent=fix_request.consent,
                            allow_dirty=fix_request.allow_dirty,
                            only=only_selector,
                        )
                    )
                else:
                    scan_request = ScanRequest.model_validate_json(body)
                    self.respond({"id": workspace.start(scan_request)}, 202)
            except RuntimeError as exc:
                self.respond({"error": str(exc)}, 409)
            except KeyError:
                self.respond({"error": "Report not found"}, 404)
            except (ValueError, TypeError, OSError, yaml.YAMLError) as exc:
                self.respond({"error": str(exc)}, 400)

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server
