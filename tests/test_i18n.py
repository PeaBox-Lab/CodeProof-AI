import json
import re
import threading
from http.client import HTTPConnection
from pathlib import Path

from codeproof.i18n import (
    CATALOG,
    catalog_payload,
    locale_for,
    translate,
    validate_catalog,
)
from codeproof.workspace import Workspace, make_server

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "src" / "codeproof" / "web"


def test_catalog_is_complete_and_safe():
    assert validate_catalog() == []
    assert set(CATALOG) == {"en", "es", "fr"}
    assert len(CATALOG["en"]) > 150
    assert all(len(entries) == len(CATALOG["en"]) for entries in CATALOG.values())
    assert catalog_payload()["locales"] == ["en", "es", "fr"]


def test_locale_mapping_and_translation_fallback():
    assert locale_for("es-ES") == "es"
    assert locale_for("fr_CA") == "fr"
    assert locale_for("de-DE") == "en"
    assert locale_for(None) == "en"
    assert translate("es", "summary.ready") == CATALOG["es"]["summary.ready"]
    assert translate("de", "summary.ready") == CATALOG["en"]["summary.ready"]
    assert translate("fr", "summary.updated", value="today") == (
        CATALOG["fr"]["summary.updated"].replace("{value}", "today")
    )
    assert translate("en", "missing.key", "fallback") == "fallback"


def test_static_ui_uses_valid_translation_keys():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")
    css = (WEB / "app.css").read_text(encoding="utf-8")
    keys = set(re.findall(r'data-i18n(?:-aria|-placeholder)?="([\w.]+)"', html))
    keys |= set(re.findall(r"\b(?:t|tr)\('([\w.]+)'", js))
    assert keys
    assert not keys - set(CATALOG["en"])
    for token in (
        'id="locale-select"',
        'id="contrast-toggle"',
        'id="shortcuts-dialog"',
        'id="repo-dialog"',
        'id="folder-dialog"',
        'id="repo-preview"',
        'id="repo-browse"',
        'id="bundle-panel"',
        'id="bundle-run"',
        'id="bundle-create-btn"',
        'id="bundle-list"',
        'id="projects-refresh"',
        'id="project-list"',
        'id="aggregate-execution"',
        'id="aggregate-network"',
        'id="aggregate-run"',
        'id="aggregate-result"',
        'aria-live="polite"',
        'class="skip"',
    ):
        assert token in html
    assert 'hidden data-i18n="repo.browse"' not in html
    for token in (
        "Intl.DateTimeFormat",
        "function applyI18n",
        "function openFolderBrowser",
        "function showPreview",
        "async function loadBundles",
        "bundle.inspect",
        "async function loadProjects",
        "async function loadAggregate",
        "data-project=",
        "aria.aggregateDetails",
        "aria-busy",
    ):
        assert token in js
    for token in (
        "prefers-reduced-motion",
        "prefers-contrast",
        "data-contrast='high'",
        ".project-list",
        ".aggregate-controls",
    ):
        assert token in css


def test_workspace_serves_catalog_and_accessible_assets(tmp_path):
    workspace = Workspace(tmp_path)
    server = make_server(workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def get(path):
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            body = response.read().decode("utf-8")
            return response.status, body
        finally:
            connection.close()

    try:
        status, body = get("/api/i18n")
        assert status == 200
        assert json.loads(body) == catalog_payload()
        for path in ("/", "/app.js", "/app.css"):
            status, body = get(path)
            assert status == 200
            assert body
        status, html = get("/")
        assert 'data-i18n="app.skip"' in html
        assert 'data-i18n-aria="nav.aria"' in html
        assert 'id="shortcuts-dialog"' in html
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
