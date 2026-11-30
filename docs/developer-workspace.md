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

- Repository switcher: the sidebar repository button opens a dialog for a validated local folder or a public HTTPS GitHub URL. Desktop mode adds a native folder picker. Clones are bounded to 180 seconds with 8 KB of captured output, use no shell or credential prompt, and open the scan dialog after switching. Each root has its own `.codeproof/workspace/history.sqlite3` and policy.
- Repository overview: actual score, check counts, findings and policy outcome; no simulated statistics.
- Next actions: a prioritized to-do list derived from the selected completed report, with saved evidence, expected effect and full commands that `cd` into the repository root. **Try here** runs one allowlisted command after explicit consent in a bounded in-app terminal; desktop mode also offers **Open terminal**, which shows the full command in a new window without running it. Building the plan runs no checks and the CLI equivalent is `codeproof next REPORT.json` (`docs/next-actions.md`).
- Fix guidance: hidden until **Show fix guidance** is selected. It lists suggested steps, citations to saved check output and review-only diff drafts for a narrow import allowlist. The CLI equivalent is `codeproof insights REPORT.json --root .` (`docs/insights.md`).
- Quality trend: latest 12 completed runs with scores and timestamps. Different presets can measure different check sets; compare their configurations before treating a trend as improvement.
- Findings explorer: search message/rule/file, filter by tool/severity, and page through 25 rows at a time. Check evidence includes commands, structured findings, diagnostics and execution time.
- Scan dialog: four presets, threshold 0–100, workers 1–8, and explicit code-execution/network opt-ins. Existing required checks are included and disabled required checks still fail policy. Mypy plugins and package resolution can execute code, so their profiles require execution consent.
- Run history: statuses include running, complete, error and interrupted; a failing policy is a completed scan with a failed policy outcome. Reports survive application restarts.
- Comparison: tool, rule, path, line and message identify a normalized finding. Location shifts may count as new/resolved. Up to 100 changes per group are rendered. Raw-only errors are outside finding comparison. Complete environment/rule snapshots are not yet recorded, so identical check sets do not establish identical execution conditions.
- Toolchain, policy downloads, quick-start command cards and severity-gate display support onboarding and terminal/CI use. Browser changes apply only to that scan and never overwrite .codeproof.yml. The CLI equivalents are `codeproof quickstart`, `codeproof next`, `codeproof insights`, `codeproof projects`, `codeproof aggregate`, `codeproof pack`, `codeproof bundle`, `codeproof compare`, `codeproof changed`, `codeproof history`, `codeproof export`, `codeproof annotate`, `codeproof templates`, `codeproof policy`, `codeproof cache` and `codeproof verify-viewer`. Repeated scans can opt into `codeproof scan --cache`; the workspace shows cache status in policy facts and always lists cached results in report limitations. The history page compares runs with grouped new/resolved/moved findings, scopes findings to a local git diff, and exports run summaries as JSON. Policy templates and self-contained HTML exports are documented in `docs/team-workflows.md`. The workspace also includes keyboard shortcuts (`N`, `/`, `?`, `Esc`), a skip link, labeled live regions, high-contrast and reduced-motion support, and an en/es/fr locale selector with browser-locale date formatting (`docs/accessibility.md`). Installed adapters named in `plugins:` appear in the tool list, and their execution/network flags feed the scan consent prompts; `codeproof plugins` lists them from the CLI (`docs/extensions.md`).
- Responsive navigation with a bounded, independently scrolling sidebar; readable right-side tables, code and command blocks in light/dark/high-contrast themes; native dialogs, keyboard focus styles, live status messaging, locale-sensitive timestamps and no external asset requests keep the app useful across devices and networks (`docs/accessibility.md`).

## Local scale and storage

History is stored in `.codeproof/workspace/history.sqlite3`, ignored by Git. The oldest run is deleted when admitting a run beyond the 50-run retention limit. Keep exported reports elsewhere if longer retention is needed. History reads summary columns rather than loading every report payload. Browser caching is capped at 50 reports. Check execution uses the existing bounded pool of up to eight workers.

One active scan, repository change and local command are admitted per server process; conflicting submissions receive HTTP 409. There is no unbounded execution queue. One server can switch between allowed repositories, but history remains separated by root. A restart marks unfinished records interrupted; it does not resume or cancel orphan subprocess trees. Existing per-tool timeouts still apply. Subprocess output is still buffered in memory before truncation; large-repository and load benchmarks remain follow-up work. No throughput improvement or distributed execution is claimed.

## Access and deployment

The default bind address is loopback. The API starts on a pinned repository and may switch only to configured local roots; requests cannot supply arbitrary shell commands. Mutations require a per-session token, matching Origin when present, and a permitted Host. Downloads are attachments and untrusted report text is escaped. Requests are limited to 64 KB and connections have a 15-second timeout. Assets use a restrictive content-security policy. The optional local command endpoint accepts only saved action indices, recomputes an allowlisted argv, runs in the pinned repository with a 60-second timeout and 20 KB output cap, and cancels the child process tree on timeout. Repository switch endpoints require the same token and Origin check, resolve local paths strictly inside allowed roots, and clone only validated HTTPS GitHub URLs with no shell or credential prompt and bounded output/time. Desktop mode adds only a native window, folder picker and terminal-display bridge; it shares the same server, policy and feature set.

For a trusted development reverse proxy, specify its exact hostname using `--allowed-host` and use `--host 0.0.0.0` only when that proxy is appropriately restricted. The workspace token prevents cross-site scan submission; it is not user authentication. This release is a local single-user app. Public team deployment requires user authentication, authorization, isolated execution workers, shared storage/queues, quotas, observability and a separate deployment review.

## Product expansion priorities

1. Validate adoption with the four developer workflows, improve onboarding from real feedback, and add richer normalization for pytest and mypy.
2. Add report provenance for source revision, tool versions and effective policy; improve comparison equivalence checks and configure retention.
3. Add measured process/output limits and process-tree cancellation before raising concurrency or introducing incremental caching.
4. Add localization using an explicit translation catalog and validate keyboard/screen-reader workflows; English and browser-locale date formatting are delivered now.
5. Build a hosted team edition only after defining tenant isolation, identity, billing, data residency and operating budgets. Corporate visual design alone does not establish enterprise security or compliance.
