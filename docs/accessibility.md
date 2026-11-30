# Accessibility & localization (v0.7.0, updated v1.6.0)

The local workspace is designed to be usable without a mouse, with assistive
technology, in low-vision settings, and in English, Spanish or French. These
features are local-only; no translation service or hosted asset is contacted.

## Keyboard

| Key | Action |
|---|---|
| `Tab` / `Shift+Tab` | Move between controls; focus has a visible outline. |
| `Skip to workspace` | First tab stop; jumps past the sidebar to `<main>`. |
| `N` | Open the scan dialog (when a scan is not already running). |
| `/` | Focus the findings search field. |
| `?` | Open the keyboard-shortcuts dialog. |
| `Esc` | Close open dialogs and return focus to the opener. |

Shortcuts deliberately pause while an input, textarea or select has focus.
Dialogs are native `<dialog>` elements, so screen readers announce them as
modal, and `showModal()` traps focus until they close.

## Screen readers

- Navigation links use `aria-current="page"` for the active page.
- Errors use `role="alert"` with `aria-live="assertive"`; background activity,
  comparison results, changed-code results and finding counts use polite live
  regions.
- Dynamic tables include visually hidden captions and labeled scroll regions.
- The refresh cycle sets `aria-busy` on `<main>` so assistive technology knows
  content is changing.
- All form controls have explicit labels, including search, filters, locale,
  contrast and consent checkboxes.
- The **Try here** command dialog labels the full command, risk flags, a
  reviewable output log and the execution consent checkbox; the run button stays
  disabled until consent is given.
- The **Change repository** dialog labels the local path and GitHub URL fields,
  lists allowed roots in text, gates cloning behind an explicit network consent
  checkbox, and exposes local and remote status messages as alert/status live
  regions. Desktop mode's **Browse** button appears only when the native folder
  dialog is available.
- The policy YAML and command output are focusable, labeled `<pre>` regions.
- The left navigation is its own bounded scroll region, so it no longer pushes
  content off-screen on short viewports; right-side tables and code blocks scroll
  horizontally inside their own panels.

## Contrast and motion

- The theme toggle switches between light and dark and persists the choice.
- The high-contrast toggle sets `data-contrast="high"`, uses a stronger palette
  and thicker focus rings, and respects `prefers-contrast: more` until the user
  explicitly chooses "normal".
- `prefers-reduced-motion: reduce` disables animations and transitions,
  including the scan spinner. No essential information depends on motion.

## Localization

```bash
codeproof serve .
```

The catalog lives in `src/codeproof/i18n.py` and is served read-only at
`/api/i18n`. It currently supports `en`, `es` and `fr`. The workspace:

1. Detects the browser language from `navigator.languages`.
2. Falls back to English for unsupported locales.
3. Lets the user override the locale with the top-bar selector and persists it.
4. Dates and times use `Intl.DateTimeFormat` with the active locale.

Tool names, severity labels, paths, messages and report evidence are **not**
translated. They are evidence from the underlying tools; changing their words
would weaken reviewability. Profile descriptions come from the engine and remain
verbatim for the same reason.

## Validation

```bash
py -3.12 -m pytest -q tests/test_i18n.py
py -3.12 scripts/check_i18n.py
```

`check_i18n.py` runs in CI and verifies:

- all locales contain the same keys with matching placeholders;
- every `data-i18n`, `data-i18n-aria`, `data-i18n-placeholder` and static JS key
  exists in the catalog;
- the skip link, live regions, locale selector, theme/contrast toggles, terminal
  dialog and shortcut dialog are present;
- reduced-motion, contrast, scrollable-sidebar and focus-visible CSS hooks are
  present.

These are automated guards, not a formal WCAG 2.2 AA certification. Manual
screen-reader testing is still recommended before publishing an accessibility
claim for a specific environment.
