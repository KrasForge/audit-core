---
description: Report which external audit tools are installed, grouped by phase (audit-core tools_report)
argument-hint: (no argument)
---

Report external-tool availability for audit-core using the **audit-core** MCP tools. Run this **first** — it tells you how much of each phase will actually execute vs. degrade.

Run `tools_report`. It probes the ~40 optional external tools (Slither, Aderyn, Mythril, Foundry/forge, Echidna, Medusa, Halmos, Heimdall, sol2uml, semgrep, …) and returns a ✓/✗ table grouped by phase.

Present the table grouped by phase with a one-line summary per phase (e.g. "Phase 3 static analysis: 4/6 available"). Call out **load-bearing** gaps: a missing Slither/Aderyn thins triage; missing Foundry/Echidna/Medusa/Halmos thins dynamic analysis. Every audit-core tool degrades gracefully when its binary is absent, so nothing breaks — this just sets expectations. For a non-EVM target, also run the pack's `<pack>-doctor` (see `/pack-audit`).
