# Accessibility & localization (v0.7.0, updated v1.12 candidate)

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
  regions. Its metadata panel is a polite live region, so fetched repository facts
  are announced when they arrive. **Browse** opens a keyboard-accessible folder
  dialog in both Web and Desktop; each folder is a labeled button, the current
  path is a status region, and progress/errors use live regions. Desktop adds a
  **System picker** button when the native dialog is available.
- The **History retention** number input has an explicit label and hint, and its
  **Apply** button reports the result in a polite live region shared by Web and
  Desktop. Invalid values are reported in the same region.
- The **Projects** page labels each project checkbox by nesting it in its row label, shows policy source and capability badges as text, and keeps source/count and aggregation progress/results in polite live regions. Execution and network consent checkboxes appear only when the selected projects need them, and the aggregate button is described by the status region.
- The policy YAML, command output, evidence payloads, bundle metadata, diff drafts and aggregate metadata are focusable, labeled `<pre>` regions.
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
py -3.12 -m pytest -q tests/test_i18n.py tests/test_a11y.py
py -3.12 scripts/check_i18n.py
py -3.12 scripts/check_a11y.py
```

`check_i18n.py` runs in CI and verifies:

- all locales contain the same keys with matching placeholders;
- every `data-i18n`, `data-i18n-aria`, `data-i18n-placeholder` and static JS key
  exists in the catalog;
- the skip link, live regions, locale selector, theme/contrast toggles, terminal
  dialog, shortcut dialog, project list and aggregate controls are present;
- reduced-motion, contrast, scrollable-sidebar, project-list and aggregate CSS
  hooks are present.

`check_a11y.py` is the formal static audit pass for this candidate. It runs in CI
and fails on any finding across:

- native dialog accessible names, referenced label ids, close buttons, focus
  restoration and shortcut pauses in form fields;
- labels for every static input/select/textarea and accessible names for every
  static button, plus one `h1` with no skipped heading levels;
- the skip link, `<main>` focus target, assertive error regions, polite live
  regions and labeled focusable code/data regions;
- focus-visible, screen-reader-only, reduced-motion, contrast-preference,
  high-contrast and bounded scroll-region hooks;
- WCAG contrast ratios for 12 foreground/background token pairs in all five
  shipped palettes (light, dark, system dark, high contrast and prefers-more);
- escaped dynamic project and aggregate metadata in the workspace templates.

The current tree reports no findings. This is a formal automated source audit,
not WCAG 2.2 AA certification or a substitute for manual testing with assistive
technology. Run a browser/device/AT matrix before publishing a formal
conformance claim for a specific environment.
