# Next actions: from evidence to a to-do list

A report tells you what happened. **Next actions** tells you what to do about it,
without pretending that a score is a proof of correctness.

Starting in v1.0.0, every saved report carries a deterministic action plan. The
same engine powers:

- `codeproof next REPORT.json` (human or `--json` output);
- the short summary printed by `scan` and `quickstart` (`--no-next` hides it);
- the **What to do next** panel in `codeproof serve .`;
- the Markdown and self-contained HTML exports;
- the GitHub job summary written by `codeproof annotate --summary`.

## Contract

`codeproof next` exits **0** when it can read a report, **2** for an unreadable
report or an invalid `--limit`. It never gates a build and never reruns a check.

The JSON object has schema version `1.0`:

```json
{
  "schema_version": "1.0",
  "headline": "Policy blocked by 1 severity finding(s), not just the score (50/80).",
  "policy_passed": false,
  "score": 50,
  "threshold": 80,
  "severity_gate": "high",
  "generated_at": "2026-01-01T00:00:00+00:00",
  "source": "schema 1.1 report from CodeProof 1.0.0",
  "note": "Derived from saved evidence; this command ran no checks and changed no files.",
  "counts": {"severity_blockers": 1, "required_blockers": 2, "actions": 5},
  "actions": [
    {
      "priority": "block",
      "title": "Resolve 1 finding(s) at or above 'high'",
      "why": "The severity gate blocks policy independently of the weighted score.",
      "evidence": ["ruff · S1 · src/app.py:4: risky pattern"],
      "commands": ["ruff check src/app.py"],
      "command_details": [
        {
          "command": "ruff check src/app.py",
          "argv": ["ruff", "check", "src/app.py"],
          "execution": false,
          "network": false,
          "install": false
        }
      ],
      "impact": "Clears the severity block; the weighted score is unchanged."
    }
  ]
}
```

Each action has one of four priorities:

| Priority | Meaning |
|---|---|
| `block` | A severity finding or required check currently blocks policy. |
| `score` | An optional failed check or score gap lowers the weighted result. |
| `setup` | A check is missing or no check contributed evidence. |
| `review` | Gates passed; a human should still review remaining findings. |

Actions are ordered by priority, then by required-check weight. Evidence is
copied from the saved findings and bounded; commands are suggestions derived from
the check name and the finding path. Tool names, rules and messages remain
verbatim — this layer never reclassifies a finding or invents a diagnosis.

## Safety and limits

- No code is executed, no file is changed, and no network call is made to build
  an action plan.
- A finding path is neutralized before it is placed in a suggested command:
  shell metacharacters are removed, newlines are collapsed, and a leading `-`
  is prefixed with `./` so it cannot be read as an option.
- Suggested commands may still need project-specific flags. They are prompts for
  a developer to review, not automatic fixes.
- The plan describes the saved snapshot. If the repository changed after the
  scan, run a new scan; the plan does not claim to reflect current source state.
- A passing plan means **the configured checks passed**. It is not a
  correctness, security or compliance certification.

## Running a suggested command locally (v1.5.0)

`command_details` is an additive field next to the original `commands` list. It
carries the neutral argv and three honesty flags (`execution`, `network`,
`install`). The browser workspace adds `full_command`, a copyable line that
first `cd`s into the repository root. The CLI, reports and GitHub summary still
render the original relative command text.

In the workspace, **Try here** opens a dialog that names the full command and any
risk flags, and requires an explicit consent checkbox before anything runs. The
`POST /api/command` body contains only a run id plus action/command indices; the
server recomputes the plan from the saved report and never accepts a
caller-supplied command string. Each run:

- resolves an allowlisted executable (`python -m ...`, `ruff`, `mypy`, `pytest`,
  `bandit`, `semgrep`, `codeproof`, `pip-audit`) from the generated argv;
- runs in the pinned repository root with a 60-second timeout and 20 KB of
  captured output, cancelling the child process tree on timeout;
- requires the same per-session token and Origin check as scans, and serializes
  command runs per workspace process;
- returns stdout, stderr and exit code for review. It never applies a fix.

Desktop mode adds **Open terminal**: the native bridge recomputes the same
command and opens a new terminal window showing it for review. That command is
not auto-run; copy it and press Enter when you are ready. Web mode keeps the
in-app terminal and Copy actions only.

Additive fields may appear in later minor releases. Existing fields keep their
names and meaning; removing or changing them requires a major version.
