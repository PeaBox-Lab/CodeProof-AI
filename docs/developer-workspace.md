<!-- coderabbit-ai-generated:v1 -->

# CodeProof Developer Workspace

## Start here

```bash
pip install -e ".[checkers]"
codeproof serve .        # web workspace
codeproof desktop .      # same workspace in a native window (optional .[desktop] extra)
codeproof serve . --repo-root ~/projects --clones-dir ~/codeproof-clones
```

Open **http://127.0.0.1:8765/** for the web launch, or choose **Desktop** in
`start-windows.bat` / `start-linux.sh` for a native window. Both modes serve the
same UI and API: the desktop command starts the same loopback server and loads
the same local assets, so scans, history, policies, reports, accessibility
controls and suggested commands behave identically. The repository-scoped engine
is also shared with the CLI and GitHub Action. The workspace uses Python's
standard library HTTP server and SQLite; there is no frontend build step or hosted
service dependency. All CSS, scripts and fonts are local. Dates follow the browser
locale and stored timestamps use UTC.

`--repo-root` is repeatable and adds folders that the UI may switch to; without
it the startup folder, the user home directory and the clone folder are allowed.
`--clones-dir` changes where GitHub clones are stored.

Use `codeproof quickstart --preset balanced` for the shortest path from install to first report, or `codeproof doctor` to check availability. Add `pip install 'codeproof-ai[audit]'` for dependency auditing of `requirements.txt`, `poetry.lock`, `Pipfile.lock`, or `uv.lock`. The CLI and existing static reports remain supported. `--format all` still generates the original JSON, Markdown and HTML files; `--format sarif` explicitly generates codeproof-report.sarif, and `codeproof export saved.json --format sarif` renders it without rerunning checks.

## Developer workflows and product use cases

| Audience / problem | Workflow | Evidence delivered |
|---|---|---|
| Python developers catching errors before commit | Fast feedback preset: syntax, Ruff and mypy plus required gates | Tool statuses, structured findings, file locations and raw output |
| Reviewers evaluating a pull request | Code quality preset: syntax, lint, types, pytest and Bandit plus required gates | Weighted score, required-check result, downloadable report and SARIF |
| Maintainers tracking regressions | Scan history and baseline/current comparison | Score difference and new/resolved normalized findings, with a warning if check sets/weights/thresholds differ |
| Security champions triaging Python code | Security preset: syntax, Bandit, Semgrep and pip-audit plus required gates | Security-pattern and dependency findings; unavailable tools remain visible |
| Release engineers applying shared standards | Repository policy preset and Quality policy page | The existing policy, explicit threshold, required gates and repeatable scan evidence |
| New contributors learning a repository's quality workflow | Tool readiness, installation guidance, use-case guides and downloadable YAML | Clear setup steps and one scan dialog instead of remembering CLI options |
| Teams moving evidence between CI tools | Export JSON, Markdown, HTML or SARIF 2.1.0 | Portable snapshots; SARIF exports normalized findings only, not raw-only diagnostics |

The product is a Python verification workspace. It does not write application code, prove correctness, measure test coverage, offer an AI chat model, or certify compliance. Generated tests in the CLI check symbol exposure and should be reviewed before running.

## Interface and behavior

- Repository switcher: the sidebar repository button opens a dialog for a validated local folder or a public HTTPS GitHub URL. **Browse** is a server-backed directory listing available in Web and Desktop, bounded to 200 entries and confined to allowed roots; Desktop also offers the native system picker. A metadata panel reads a candidate folder before switching: git branch and short commit, policy threshold and required checks, up to 5,000 counted source/test files, and whether a custom `.codeproof.yml` exists. GitHub previews are parse-only and show the branch, clone URL and destination without contacting the network. Clones are bounded to 180 seconds with 8 KB of captured output, use no shell or credential prompt, and open the scan dialog after switching. Each root has its own `.codeproof/workspace/history.sqlite3` and policy.
- Repository overview: actual score, check counts, findings and policy outcome; no simulated statistics.
- Next actions: a prioritized to-do list derived from the selected completed report, with saved evidence, expected effect and full commands that `cd` into the repository root. **Try here** runs one allowlisted command after explicit consent in a bounded in-app terminal; desktop mode also offers **Open terminal**, which shows the full command in a new window without running it. Building the plan runs no checks and the CLI equivalent is `codeproof next REPORT.json` (`docs/next-actions.md`).
- Fix guidance: hidden until **Show fix guidance** is selected. It lists suggested steps, citations to saved check output and review-only diff drafts for a narrow import allowlist. The CLI equivalent is `codeproof insights REPORT.json --root .` (`docs/insights.md`).
- Apply a fix: an insight with a mechanical unused-import draft offers **Apply this fix** behind an explicit consent checkbox. Submission is token/Origin-gated (`POST /api/fix`), serialized against scans/repository changes, and runs the identical engine as `codeproof fix --apply` for that single draft — clean-tree precondition (the API never passes `--allow-dirty`), drift checks, receipt, and Ruff verification. The button applies only the clicked draft, never the whole report.
- Quality trend: latest 12 completed runs with scores and timestamps. Different presets can measure different check sets; compare their configurations before treating a trend as improvement.
- Findings explorer: search message/rule/file, filter by tool/severity, and page through 25 rows at a time. Check evidence includes commands, structured findings, diagnostics and execution time.
- Scan dialog: four presets, threshold 0–100, workers 1–8, explicit code-execution/network opt-ins, and a **Changed files only** option (with optional Staged) that scopes static checks to files changed vs HEAD — the same scoping as CLI `codeproof scan --changed`, with consent evaluated after scoping and the scoped policy recorded in the report. Existing required checks are included and disabled required checks still fail policy. Mypy plugins and package resolution can execute code, so their profiles require execution consent. A contained local Semgrep rule file or directory does not request network consent; `auto`, registry, URL and multi-config values still do.
- Run history: statuses include running, complete, error and interrupted; a failing policy is a completed scan with a failed policy outcome. Reports survive application restarts.
- Comparison: tool, rule, path, line and message identify a normalized finding. Location shifts may count as new/resolved. Up to 100 changes per group are rendered. Raw-only errors are outside finding comparison. Reports now record bounded `execution_context` facts (Python version, platform and SHA-256 rule/policy digests), and comparisons warn when environment, rule digests or checker versions differ; identical check sets alone do not establish identical execution conditions.
- Toolchain, policy downloads, quick-start command cards and severity-gate display support onboarding and terminal/CI use. Browser changes apply only to that scan and never overwrite .codeproof.yml. The CLI equivalents are `codeproof quickstart`, `codeproof next`, `codeproof insights`, `codeproof projects`, `codeproof aggregate`, `codeproof pack`, `codeproof bundle`, `codeproof compare`, `codeproof changed`, `codeproof history`, `codeproof export`, `codeproof annotate`, `codeproof templates`, `codeproof policy`, `codeproof cache` and `codeproof verify-viewer`. Repeated scans can opt into `codeproof scan --cache`; the workspace shows cache status in policy facts and always lists cached results in report limitations. The history page compares runs with grouped new/resolved/moved findings, scopes findings to a local git diff, and exports run summaries as JSON. Its Evidence bundles panel creates, inspects, verifies and downloads checksum-bearing snapshots from completed runs with the same engine as `codeproof bundle` (`docs/evidence-bundles.md`). Policy templates and self-contained HTML exports are documented in `docs/team-workflows.md`. The workspace also includes keyboard shortcuts (`N`, `/`, `?`, `Esc`), a skip link, labeled live regions, high-contrast and reduced-motion support, and an en/es/fr locale selector with browser-locale date formatting (`docs/accessibility.md`). Installed adapters named in `plugins:` appear in the tool list, and their execution/network flags feed the scan consent prompts; `codeproof plugins` lists them from the CLI (`docs/extensions.md`).
- Monorepo projects: the **Projects** page lists manifest or marker-discovered projects with their policy source, weight and required execution/network consent without running repository code. Selecting projects and choosing **Aggregate selected projects** starts the same engine as `codeproof aggregate`; the result shows per-project policy outcomes, limitations and downloadable JSON/Markdown/HTML. One aggregate, scan or repository change runs at a time; consent and bounded input are enforced server-side (`docs/monorepos.md`).
- Responsive navigation with a bounded, independently scrolling sidebar; readable right-side tables, code and command blocks in light/dark/high-contrast themes; native dialogs, keyboard focus styles, live status messaging, locale-sensitive timestamps and no external asset requests keep the app useful across devices and networks (`docs/accessibility.md`).

## Local scale and storage

History is stored in `.codeproof/workspace/history.sqlite3`, ignored by Git. The oldest runs are deleted beyond the configured retention limit (default 50 runs, 1–500). Set the initial limit with `codeproof serve . --retention N` or `codeproof desktop . --retention N`, or change it in the **Quality policy** panel; lowering it prunes older runs immediately. Keep exported reports elsewhere if longer retention is needed. History reads summary columns rather than loading every report payload. Evidence bundles are separate snapshots in `.codeproof/bundles/` and are not pruned by history retention; manage them explicitly. The last workspace aggregate is restored from `.codeproof/reports/codeproof-workspace-report.json`; older aggregate documents are not kept by the UI. Browser caching follows the active retention limit. Check execution uses the existing bounded pool of up to eight workers.

One active scan, aggregate, repository change and local command are admitted per server process; conflicting submissions receive HTTP 409. There is no unbounded execution queue. One server can switch between allowed repositories, but history remains separated by root. A restart marks unfinished records interrupted; it does not resume or cancel orphan subprocess trees. Existing per-tool timeouts still apply, and subprocess output is drained into bounded tail buffers before retention. The opt-in `scripts/benchmark_scale.py` probe records 5,000-file timings and parent/grandchild cancellation markers; it is not a load test and does not prove that nested descendants can never escape. No throughput improvement or distributed execution is claimed.

## Access and deployment

The default bind address is loopback. The API starts on a pinned repository and may switch only to configured local roots; requests cannot supply arbitrary shell commands. Mutations require a per-session token, matching Origin when present, and a permitted Host. Downloads are attachments and untrusted report text is escaped. Requests are limited to 64 KB and connections have a 15-second timeout. Assets use a restrictive content-security policy. The optional local command endpoint accepts only saved action indices, recomputes an allowlisted argv, runs in the pinned repository with a 60-second timeout and 20 KB output cap, and cancels the child process tree on timeout. Repository switch, browse, preview and bundle mutation endpoints require the same token and Origin check. Bundle reads are bounded and read-only; bundle names, artifact paths and checksum validation are confined to the repository. `/api/projects` is read-only; `POST /api/aggregate` requires the same token and Origin check plus explicit execution/network consent derived from each selected project's effective policy. Aggregate downloads are bounded, escaped attachments, and a restart restores only the last completed workspace report. Local paths are strictly resolved inside allowed roots; browsing lists only real, non-hidden subdirectories and never follows directory symlinks; previews read policy text and bounded git/file metadata without running repository code. Cloning accepts only validated HTTPS GitHub URLs with no shell or credential prompt and bounded output/time. Desktop mode adds only a native window, optional system folder picker and terminal-display bridge; it shares the same server, policy and feature set.

For a trusted development reverse proxy, specify its exact hostname using `--allowed-host` and use `--host 0.0.0.0` only when that proxy is appropriately restricted; both `serve` and `desktop` print a warning for non-loopback binds. The workspace token prevents cross-site scan submission; it is not user authentication. This release is a local single-user app. The Policy page also lists configured suppressions (with expiry state and latest-report applied/expired counts) read-only; suppressions are managed in `.codeproof.yml` like the rest of the policy. Public team deployment requires user authentication, authorization, isolated execution workers, shared storage/queues, quotas, observability and a separate deployment review.

## Product expansion priorities

1. Validate adoption with the four developer workflows and improve onboarding from real feedback; richer pytest and mypy normalization is already delivered.
2. Report provenance for source revision, tool versions, effective policy and bounded execution conditions is delivered, history retention is configurable from both CLI and GUI, evidence bundles are available in the Web/Desktop history panel, monorepo aggregation is available in the Web/Desktop Projects page, and a formal static accessibility audit runs in CI.
3. Add measured process/output limits and process-tree cancellation before raising concurrency or introducing incremental caching.
4. Add localization using an explicit translation catalog and validate keyboard/screen-reader workflows; English and browser-locale date formatting are delivered now.
5. Build a hosted team edition only after defining tenant isolation, identity, billing, data residency and operating budgets. Corporate visual design alone does not establish enterprise security or compliance.
