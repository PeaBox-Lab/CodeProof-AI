"""Formal static accessibility audit for the local workspace UI.

The check reads the shipped HTML, CSS and JavaScript and applies WCAG 2.2
AA-oriented structural, keyboard, screen-reader, motion and contrast checks. It
is deterministic, read-only and runs in CI. It complements, and does not
replace, manual testing with assistive technology in a target environment.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "src" / "codeproof" / "web" / "index.html"
JS = ROOT / "src" / "codeproof" / "web" / "app.js"
CSS = ROOT / "src" / "codeproof" / "web" / "app.css"

HEX = re.compile(r"^#[0-9a-f]{6}$", re.IGNORECASE)

# Token pairs that must remain distinguishable in every palette. Text pairs use
# the WCAG AA 4.5:1 threshold; focus indicators use the 3:1 non-text threshold.
CONTRAST_PAIRS = (
    ("body text", "ink", "bg", 4.5),
    ("secondary text", "muted", "bg", 4.5),
    ("panel text", "ink", "surface", 4.5),
    ("panel secondary text", "muted", "surface", 4.5),
    ("primary button", "accent-ink", "accent", 4.5),
    ("sidebar text", "sidebar-ink", "sidebar", 4.5),
    ("sidebar secondary text", "sidebar-muted", "sidebar", 4.5),
    ("focus ring on canvas", "accent", "bg", 3.0),
    ("focus ring on panel", "accent", "surface", 3.0),
    ("error badge", "danger", "danger-soft", 4.5),
    ("success badge", "good", "good-soft", 4.5),
    ("warning badge", "warn", "warn-soft", 4.5),
    ("info badge", "accent", "surface", 4.5),
)


def _rgb(color: str) -> tuple[float, float, float]:
    return tuple(int(color[offset : offset + 2], 16) / 255 for offset in (1, 3, 5))


def _luminance(color: str) -> float:
    channels = []
    for value in _rgb(color):
        channels.append(
            value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
        )
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(first: str, second: str) -> float:
    """Return the WCAG contrast ratio for two six-digit hex colors."""
    if not HEX.fullmatch(first) or not HEX.fullmatch(second):
        raise ValueError(f"Expected six-digit hex colors, got {first!r} and {second!r}")
    light, dark = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def _palette(css: str, selector: str) -> dict[str, str]:
    match = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    if match is None:
        return {}
    return dict(re.findall(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;", match.group(1)))


def _palettes(css: str) -> dict[str, dict[str, str]]:
    return {
        name: palette
        for name, selector in (
            ("light", ":root"),
            ("dark", ":root[data-theme='dark']"),
            ("system dark", ":root:not([data-theme='light'])"),
            ("high contrast", ":root[data-contrast='high']"),
            ("prefers more contrast", ":root:not([data-contrast='normal'])"),
        )
        if (palette := _palette(css, selector))
    }


def _html_audit(html: str, problems: list[str]) -> None:
    ids = set(re.findall(r'\bid="([\w-]+)"', html))

    dialogs = re.findall(r"<dialog\b([^>]*)>", html)
    if not dialogs:
        problems.append("index.html has no native dialog")
    for attributes in dialogs:
        dialog_id = re.search(r'\bid="([\w-]+)"', attributes)
        if dialog_id is None:
            problems.append("a dialog has no id")
            continue
        name = dialog_id.group(1)
        labelled_by = re.search(r'aria-labelledby="([\w\s-]+)"', attributes)
        if not labelled_by and "aria-label=" not in attributes:
            problems.append(f"dialog {name} has no accessible name")
        if labelled_by and any(
            token not in ids for token in labelled_by.group(1).split()
        ):
            problems.append(f"dialog {name} points to a missing label id")
        if f'data-close="{name}"' not in html:
            problems.append(f"dialog {name} has no close button")

    labels = re.findall(r"<label\b[^>]*>.*?</label>", html, re.DOTALL)
    controls = re.findall(r"<(input|select|textarea)\b([^>]*)>", html)
    if not controls:
        problems.append("index.html has no form controls")
    for tag, attributes in controls:
        control_id = re.search(r'\bid="([\w-]+)"', attributes)
        if control_id is None:
            problems.append(f"{tag} control has no id")
            continue
        name = control_id.group(1)
        if re.search(r'type="hidden"', attributes):
            continue
        labelled = any(f'for="{name}"' in label for label in labels) or any(
            f'id="{name}"' in label for label in labels
        )
        if not labelled and not re.search(r"aria-(label|labelledby)=", attributes):
            problems.append(f"control {name} has no label")

    buttons = re.findall(r"<button\b([^>]*)>(.*?)</button>", html, re.DOTALL)
    for attributes, content in buttons:
        text = re.sub(r"<[^>]+>", "", content).strip()
        button_id = re.search(r'\bid="([\w-]+)"', attributes)
        name = button_id.group(1) if button_id else text or "unnamed button"
        if not text and not re.search(r"aria-(label|labelledby)=", attributes):
            problems.append(f"button {name} has no accessible name")

    headings = [int(level) for level in re.findall(r"<h([1-6])\b", html)]
    if headings.count(1) != 1:
        problems.append(f"expected exactly one h1, found {headings.count(1)}")
    previous = 0
    for level in headings:
        if previous and level > previous + 1:
            problems.append(f"heading level jumps from h{previous} to h{level}")
        previous = level

    if not re.search(r'<a class="skip" href="#main"', html):
        problems.append("skip link does not target <main>")
    if not re.search(r'<main id="main" tabindex="-1"', html):
        problems.append("<main> is not a keyboard focus target")
    for token, label in (
        ('role="alert" aria-live="assertive"', "assertive error region"),
        ('id="projects-status"', "monorepo project status"),
        ('id="aggregate-status"', "aggregate status"),
        ('id="aggregate-result"', "aggregate result region"),
    ):
        if token not in html:
            problems.append(f"index.html is missing the {label} ({token})")
    if html.count('aria-live="polite"') < 8:
        problems.append("index.html has too few polite live regions")
    if not re.search(r'<pre[^>]*tabindex="0"[^>]*aria-label=', html):
        problems.append("static code regions are not focusable and labeled")
    if re.search(r'aria-hidden="true"[^>]*>\s*<(button|input|select|a)\b', html):
        problems.append("a focusable control is inside an aria-hidden container")


def _css_audit(css: str, problems: list[str]) -> None:
    for token, label in (
        (":focus-visible", "visible keyboard focus"),
        (".visually-hidden", "screen-reader-only utility"),
        ("prefers-reduced-motion: reduce", "reduced-motion support"),
        ("animation: none", "spinner motion override"),
        ("prefers-contrast: more", "contrast preference support"),
        ("data-contrast='high'", "high-contrast palette"),
        ("overflow-y:auto", "bounded scroll regions"),
    ):
        if token not in css:
            problems.append(f"app.css is missing the {label} ({token})")
    if len(re.findall(r"overflow-y\s*:\s*auto", css)) < 2:
        problems.append("app.css needs a sidebar and a dialog scroll region")

    palettes = _palettes(css)
    if len(palettes) < 4:
        problems.append(
            f"expected light, dark, high and preference palettes; got {list(palettes)}"
        )
    for name, palette in palettes.items():
        for label, first, second, minimum in CONTRAST_PAIRS:
            if first not in palette or second not in palette:
                continue
            ratio = contrast_ratio(palette[first], palette[second])
            if ratio < minimum:
                problems.append(
                    f"{name} palette fails {label}: {palette[first]} on "
                    f"{palette[second]} is {ratio:.2f}:1 (< {minimum}:1)"
                )


def _js_audit(js: str, problems: list[str]) -> None:
    for token, label in (
        ("function openModal", "focused dialog opening"),
        ("state.lastFocus", "focus restoration"),
        ("addEventListener('close'", "dialog close handling"),
        (".focus()", "focus restoration call"),
        ("event.target.tagName", "shortcut pause in form fields"),
        ("event.key === '?'", "keyboard help shortcut"),
        ("aria-busy", "busy state for dynamic regions"),
        ("async function loadProjects", "monorepo project refresh"),
        ("async function loadAggregate", "aggregate refresh"),
        ("$('#aggregate-run').onclick", "aggregate action"),
        ("aria-label=\"${tr('aria.aggregateDetails'", "aggregate metadata label"),
        ("data-project=", "project selection markup"),
        ("const escapeHTML =", "escaped dynamic text"),
    ):
        if token not in js:
            problems.append(f"app.js is missing the {label} ({token})")
    if js.count("aria-label=") < 8:
        problems.append("app.js has too few labels on dynamic code regions")
    if not re.search(r"innerHTML\s*=\s*`[^`]*\$\{", js):
        problems.append("expected localized dynamic templates in app.js")
    for pattern in (
        r"\$\{item\.name\}",
        r"\$\{item\.path\}",
        r"\$\{item\.policy_source\}",
    ):
        for match in re.finditer(pattern, js):
            start = max(0, match.start() - 120)
            if (
                "escapeHTML(" + match.group(0)[2:-1] + ")"
                not in js[start : match.end() + 40]
            ):
                problems.append(f"dynamic {match.group(0)} is not escaped near its use")


def audit() -> list[str]:
    """Return all static accessibility findings for the shipped UI assets."""
    problems: list[str] = []
    html = HTML.read_text(encoding="utf-8")
    css = CSS.read_text(encoding="utf-8")
    js = JS.read_text(encoding="utf-8")
    if '<html lang="en">' not in html:
        problems.append("index.html has no document language")
    if "<title" not in html:
        problems.append("index.html has no document title")
    _html_audit(html, problems)
    _css_audit(css, problems)
    _js_audit(js, problems)
    return sorted(set(problems))


def main() -> int:
    problems = audit()
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}")
        print(f"Accessibility audit failed with {len(problems)} finding(s).")
        return 1
    palettes = _palettes(CSS.read_text(encoding="utf-8"))
    print(
        "PASS: static WCAG 2.2 AA audit found no findings; "
        f"checked {len(palettes)} palettes, {len(CONTRAST_PAIRS)} token pairs "
        "and all dialog, control, live-region and keyboard hooks"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
