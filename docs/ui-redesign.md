# Workspace revamp — design, use cases & iteration roadmap (v1.19)

Date: 2026-12-12. Scope: the local web/desktop workspace (`src/codeproof/web/*`,
served by `workspace.py`). CLI, report formats, APIs, schema and gates are
unchanged. Full findings: UX audit + structure audit (summarized below);
engineering limits in [audit.md](audit.md).

## Use cases (personas)

| Persona | Job | Primary path in the revamped UI |
|---|---|---|
| Individual developer | "Did my change break lint, types, imports, or tests?" before commit | Overview verdict → *What to do next* → scan (fast) |
| Reviewer / maintainer | "What evidence supports this PR?" | Overview results + findings explorer → History compare |
| Security champion | "Known vulnerabilities or risky patterns?" | Tools readiness → security scan → severity-filtered findings |
| Release engineer | "Is this release ready by our policy?" | Policy page (gate facts) → scan (strict) → exports |
| New contributor | "What does this project expect?" | Guides personas → one-click scan dialog |
| Monorepo owner | "Which projects pass our aggregate gate?" | Projects page → aggregate selected |

## What the audit found (UX)

1. **Inverted hierarchy** — first viewport was slogan + decorative graphic;
   the verdict (score/policy) and next actions were below the fold, and all
   four stat cards weighed equally (a failed policy looked like a count).
2. **The primary action was shy** — "Run a scan" appeared in three competing
   forms, the hero one styled secondary, all starting disabled unexplained.
3. **History was four products stacked** (runs, bundle form, compare,
   changed-code) with changed-code — the pre-commit flow — last.
4. **Mixed-language UI** — many static headings bypassed the i18n catalog.
5. **Mobile lost context** — repository switcher hidden ≤800px, gate
   (required/duration) info hidden, sidebar ate the viewport.
6. **No design tokens beyond color** — ad-hoc spacing (~15 values), font
   sizes (8–37px), radii, and four panel-padding dialects; five button
   styles; priority/severity differentiation was colorless.
7. **Inconsistent empty/error states**, no retry, disabled aggregate button
   with no visible reason, cold-load blank panels.

## What the audit found (structure)

- Layering is sound; the giants are `cli.py` (2,242 lines), `workspace.py`
  (`Workspace` class + 322-line `make_server`), `reporting.py`, `core.scan`.
  Safe splits exist **behind facades** (re-exports from the original module),
  because tests monkeypatch `codeproof.cli.execute`, `codeproof.workspace.scan`,
  `codeproof.core._tool_version`, etc. Moving classes without updating patch
  targets silently detaches tests.
- Quality gates hardcode the three web files (`scripts/check_a11y.py`,
  `check_i18n.py`): palette blocks + 12 contrast token pairs, dialog/label/
  heading rules, ≥8 polite live regions, and exact JS substrings
  (`function openModal`, `state.lastFocus`, `escapeHTML(item.…)` near uses…).
  Splitting `app.js`/`app.css` therefore requires updating both scripts,
  server routes, wheel includes and `REQUIRED_ASSETS` in one commit.
- Docker is **not** useful for UI QA here (watch the audit note: slim image
  has no browser; loopback server; floating base). Screenshot QA uses the
  system Playwright/Chromium stack against a locally served workspace.

## Design principles for the revamp

1. **Verdict first.** Score/policy outcome and next actions lead; marketing
   collapses once evidence exists.
2. **One primary action, everywhere.** "New scan" is the single primary
   button style, sized ≥36px, with its keyboard hint (`N`) visible.
3. **Additive, never renaming.** Every existing id, class hook, `data-*`
   binding, i18n key and asserted JS/CSS literal survives. New styling
   arrives as `ds-*` classes alongside the old ones; new controls get new
   ids + labels + en/es/fr keys.
4. **Tokens, then components, then pages.** 4pt spacing scale, type scale,
   radii, elevation — appended to `:root` (color palettes untouched, so
   the 12 contrast pairs keep passing by construction).
5. **States are designed, not defaults.** One empty-state pattern (with a
   scan CTA on first run), distinct error vs warning alerts, disabled
   buttons explain themselves.
6. **Mobile is a layout, not a squeeze.** Repository switcher always
   visible; tables become cards; dialogs become bottom sheets.

## Information architecture (target)

- **Sidebar** (248px): brand, repository switcher, grouped nav
  (Overview · History · Projects · Policy · Tools · Guides), one-line
  local-mode note. ≤800px it compacts to a strip — repo switcher stays.
- **Topbar**: breadcrumb + utility group (theme, contrast, locale,
  shortcuts) — decluttered, no duplicate local-mode badges.
- **Overview**: verdict strip (score/policy hero metric) → *What to do
  next* (+ opt-in fix guidance) → latest results + findings explorer →
  trend + toolchain → compact hero (collapses when a report exists;
  becomes the first-run call-to-action when none does).
- **History**: tabs — *Runs · Changed code · Compare · Evidence bundles*
  (default Runs). Bundles list before the (collapsed) creation form.
- **Projects**: selected-count announcement, self-explaining disabled
  aggregate button.
- **Policy**: facts/retention card separated from the YAML viewer card.
- **Tools / Guides**: unified cards; persona chips on guides.
- **Dialogs**: same six native dialogs, consistent `ds-dialog` shell,
  bottom-sheet presentation ≤640px.

## Design system (`ds-*`, additive)

Tokens: `--space-1..10` (4px scale), `--radius-xs..xl + pill`,
`--text-xs..3xl`, leading/weight scales, `--shadow-sm/lg`,
`--sidebar-w`, `--topbar-h`, `--control-h`, `--touch-target`.
Components: `.ds-btn` (primary/secondary/ghost × sm/default/lg),
`.ds-card`, `.ds-pill` (+ pass/fail/warn/info/neutral), `.ds-stat`
(+ `--verdict`), `.ds-panel__head/body`, `.ds-toolbar`, `.ds-field`,
`.ds-consent-card`, `.ds-empty-state`, `.ds-alert`, `.ds-table`
(card mode ≤640px), `.ds-tabs`, `.ds-disclosure`, `.ds-sticky-bar`.

## Retention contract (non-negotiable)

All 140 static ids, 6 dialogs (`data-close` pairing), `[data-page]`
routing, every dynamic `data-*` binding, live-region/aria contracts,
localStorage keys, `pywebview` bridges, `/api/*` routes and payloads,
en/es/fr catalog parity, and every literal asserted by
`scripts/check_a11y.py` / `check_i18n.py` / `tests/test_a11y.py` /
`tests/test_i18n.py`. New i18n keys land in all three locales at once.

## Iteration roadmap

| Iter | Scope | Gate |
|---|---|---|
| 0 | This doc + roadmap renumber (UI revamp becomes v1.19.0; suppressions move to v1.20) | docs only |
| 1 | **UI revamp in the existing 3 web files**: tokens, `ds-*` components, HTML reorder (nav, hero demotion, History tabs, policy retention card), additive JS (tabs, clear-filters, compare swap, selected-count/hints, profile chips, consent-preserving profile switch), i18n additions | pytest + a11y/i18n/packaging scripts; screenshot QA (desktop/mobile/dark) committed under `docs/ui-revamp-screenshots/` |
| 2 | Independent QA agent review of iteration 1 (hooks/features diff audit) + fix pass | gates re-run |
| 3 | Python facade splits, one commit each: (3a) `reporting.py` per-format modules behind facade, (3b) latest-run helper + `make_server` → `workspace_server.py` with wrapper (`Workspace` stays; patch targets preserved), (3c) `core.py` context-helper extraction with re-exports | full CI set after each |
| 4 | Only if iteration 1 proves the single-file assets untenable: split `app.js`/`app.css` with the 5-place lockstep update (routes, tags, wheel includes, `REQUIRED_ASSETS`, check scripts) | full CI set |

Explicitly not touched: HTTP routes/auth/CSP/request models, report schema
1.1 + migration, SARIF containment, viewer `@@tokens@@`, extension API +
registry singleton + lazy imports, CLI names/options/exit codes, SQLite
schema, checksum formats, desktop bridge.
