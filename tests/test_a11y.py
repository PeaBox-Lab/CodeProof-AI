import re
from pathlib import Path

import pytest

from scripts.check_a11y import audit, contrast_ratio

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "src" / "codeproof" / "web"


def test_static_accessibility_audit_has_no_findings():
    assert audit() == []


def test_contrast_ratio_uses_wcag_formula_and_rejects_bad_colors():
    assert contrast_ratio("#000000", "#ffffff") == pytest.approx(21.0, abs=0.01)
    assert contrast_ratio("#777777", "#ffffff") == pytest.approx(4.48, abs=0.01)
    with pytest.raises(ValueError):
        contrast_ratio("red", "#ffffff")


def test_dialogs_are_named_and_restore_focus():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([\w-]+)"', html))
    dialogs = re.findall(r"<dialog\b([^>]*)>", html)
    assert len(dialogs) >= 6
    for attributes in dialogs:
        dialog_id = re.search(r'\bid="([\w-]+)"', attributes).group(1)
        labelled_by = re.search(r'aria-labelledby="([\w\s-]+)"', attributes)
        assert labelled_by or "aria-label=" in attributes
        if labelled_by:
            assert set(labelled_by.group(1).split()) <= ids
        assert f'data-close="{dialog_id}"' in html
    assert "state.lastFocus = opener || document.activeElement" in js
    assert "addEventListener('close'" in js
    assert "target.focus()" in js
    assert "['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName)" in js


def test_monorepo_ui_is_accessible_and_localized():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")
    for token in (
        'id="projects-status"',
        'id="aggregate-status"',
        'id="aggregate-result"',
        'id="aggregate-execution"',
        'id="aggregate-network"',
        'aria-describedby="aggregate-status aggregate-disabled-hint"',
        'role="log"',
    ):
        assert token in html
    assert html.count('role="status" aria-live="polite"') >= 5
    for token in (
        "data-project=",
        "escapeHTML(item.name)",
        "escapeHTML(item.path)",
        "escapeHTML(item.policy_source)",
        "aria-label=\"${tr('aria.aggregateDetails'",
    ):
        assert token in js
