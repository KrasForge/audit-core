---
name: audit
description: Run audit-core's complete end-to-end smart-contract security audit through phases 0-9 from a competition URL, repository URL, or local target. Use for `$audit`, a full audit, or the complete audit pipeline; use the phase-specific skills for a single phase.
---

# Full smart-contract audit

Read and follow the canonical [`/audit` playbook](../../commands/audit.md) in full.

For Codex:

- Treat the target and options supplied with `$audit` as the playbook's `$ARGUMENTS`.
- Treat references to invoking `/audit` as invoking this `$audit` skill.
- Use the named phase skills and audit-core MCP tools as directed by the playbook.
- The user's `$audit` invocation explicitly requests the playbook's phase-lead and specialist
  delegation. Preserve its dependency-ordered waves and do not run dependent phases in parallel.

The playbook is the source of truth for phase order, evidence gates, tool coverage, PoC
requirements, severity timing, reporting, and stopping conditions. Do not replace it with a
shortened audit flow.
