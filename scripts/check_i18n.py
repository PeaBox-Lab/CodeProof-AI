"""CI check for the workspace accessibility and localization contract.

Validates the translation catalog, every static translation key used by the
HTML/JS, and the presence of keyboard, screen-reader, contrast and reduced-motion
hooks. It is read-only and exits 1 with actionable messages on failure.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from codeproof.i18n import CATALOG, validate_catalog

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "src" / "codeproof" / "web" / "index.html"
JS = ROOT / "src" / "codeproof" / "web" / "app.js"
CSS = ROOT / "src" / "codeproof" / "web" / "app.css"


def main() -> int:
    problems = validate_catalog()
    english = set(CATALOG["en"])
    html = HTML.read_text(encoding="utf-8")
    js = JS.read_text(encoding="utf-8")
    css = CSS.read_text(encoding="utf-8")

    html_keys = set(re.findall(r'data-i18n(?:-aria|-placeholder)?="([\w.]+)"', html))
    js_keys = set(re.findall(r"\b(?:t|tr)\('([\w.]+)'", js))
    js_keys |= {
        f"guide.{name}.{part}"
        for name in ("preCommit", "pr", "security", "release")
        for part in ("title", "desc", "action")
    }
    for label, keys in (("HTML", html_keys), ("JS", js_keys)):
        missing = sorted(keys - english)
        if missing:
            problems.append(f"{label} uses untranslated keys: {missing}")

    required_html = {
        'id="locale-select"': "locale selector",
        'id="theme-toggle"': "theme toggle",
        'id="contrast-toggle"': "high-contrast toggle",
        'id="terminal-dialog"': "local command terminal",
        'id="repo-dialog"': "repository switcher",
        'id="folder-dialog"': "folder browser",
        'id="repo-preview"': "repository metadata preview",
        'id="repo-browse"': "always-visible folder browser button",
        'id="retention-count"': "history retention control",
        'id="retention-apply"': "history retention apply button",
        'id="bundle-panel"': "evidence bundle panel",
        'id="bundle-run"': "bundle run selector",
        'id="bundle-create-btn"': "bundle create button",
        'id="bundle-list"': "bundle list region",
        'id="projects-refresh"': "monorepo project refresh button",
        'id="project-list"': "monorepo project list region",
        'id="aggregate-execution"': "aggregate execution consent",
        'id="aggregate-network"': "aggregate network consent",
        'id="aggregate-run"': "aggregate run button",
        'id="aggregate-result"': "aggregate result region",
        'id="shortcuts-dialog"': "keyboard shortcut dialog",
        'aria-live="polite"': "polite live region",
        'role="alert"': "assertive error region",
        'class="skip"': "skip link",
        "data-i18n=": "translation attributes",
    }
    for token, label in required_html.items():
        if token not in html:
            problems.append(f"index.html is missing the {label} ({token})")
    if 'hidden data-i18n="repo.browse"' in html:
        problems.append("index.html hides the Browse button from Web mode")

    required_css = {
        "prefers-reduced-motion": "reduced-motion support",
        "prefers-contrast": "contrast preference support",
        "data-contrast='high'": "high-contrast palette",
        "overflow-y:auto": "scrollable sidebar",
        ".visually-hidden": "screen-reader-only utility",
        ":focus-visible": "visible keyboard focus",
        ".project-list": "monorepo project list styling",
        ".aggregate-controls": "aggregate control styling",
    }
    for token, label in required_css.items():
        if token not in css:
            problems.append(f"app.css is missing the {label} ({token})")

    required_js = {
        "Intl.DateTimeFormat(state.locale": "browser-locale date formatting",
        "function applyI18n": "runtime translation application",
        "aria-busy": "busy state for dynamic regions",
        "function openModal": "focused dialog opening",
        "function openFolderBrowser": "server-backed folder browser",
        "function showPreview": "repository metadata preview",
        "$('#retention-apply').onclick": "history retention control",
        "$('#bundle-create-btn').onclick": "evidence bundle creation",
        "async function loadBundles": "evidence bundle refresh",
        "bundle.inspect": "evidence bundle inspection",
        "async function loadProjects": "monorepo project refresh",
        "async function loadAggregate": "aggregate refresh",
        "data-project=": "project selection controls",
        "aria.aggregateDetails": "aggregate metadata label",
        "data-i18n": "translation attribute handling",
    }
    for token, label in required_js.items():
        if token not in js:
            problems.append(f"app.js is missing the {label} ({token})")

    if problems:
        for problem in problems:
            print(f"FAIL: {problem}")
        return 1
    print(
        f"PASS: {len(CATALOG)} locales, {len(english)} validated keys, "
        f"{len(html_keys)} HTML and {len(js_keys)} JS references; "
        "a11y hooks present"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
