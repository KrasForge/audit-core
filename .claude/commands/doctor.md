---
description: Report which external audit tools are installed, grouped by phase (audit-core tools_report)
argument-hint: (no argument)
---

Report external-tool availability for audit-core using the **audit-core** MCP tools. Run this **first** — it tells you how much of each phase will actually execute vs. degrade.

Run `tools_report`. It probes the ~60 optional external tools (Slither, Aderyn, Mythril, Foundry/forge, Echidna, Medusa, Halmos, Heimdall, sol2uml, semgrep, …) and returns a ✓/✗ table grouped by the phase that invokes each, with a one-line `→ install:` hint for every **missing** tool.

Present the table grouped by phase with a one-line summary per phase (e.g. "Phase 3 static analysis: 4/6 available"). Call out **load-bearing** gaps: a missing Slither/Aderyn/Mythril/Semgrep thins triage; missing Foundry/Echidna/Medusa thins fuzzing; missing Halmos/Mythril thins formal/symbolic. Every audit-core tool degrades gracefully when its binary is absent, so nothing breaks — this just sets expectations.

On an offline runner, `runner_doctor` answers the stronger question: it builds, analyses and proves a small hostile project without a network and tries to leave the sandbox.

To actually **install** the load-bearing gaps, run `bash scripts/install-audit-toolchains.sh` (idempotent + best-effort; `--analysis` for just the static-analysis / fuzzing / formal set) and use each missing tool's `→ install:` hint for anything it doesn't cover, then re-run `tools_report` to confirm. (Phase 0's `/scope` pre-flight runs this report → install → re-verify loop automatically.) For a non-EVM target, also run the pack's `<pack>-doctor` (see `/pack-audit`).
