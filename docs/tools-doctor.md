# External-tool availability report (`tools`)

The framework orchestrates ~40 *optional* external tools (Slither, Aderyn,
Mythril, Foundry, Echidna, Medusa, Heimdall, sol2uml, …) that degrade
gracefully when missing — so how much of each phase actually runs depends
silently on what is installed. `tools` makes that visible.
It pairs with `validate`: one checks the artefacts, the other the environment.
(The `doctor` command is a separate cross-artefact consistency linter — see
[`doctor.md`](doctor.md).)

## What it does

Probes each tool in the registry with `which` and prints a ✓/✗ table grouped by
category, followed by a per-phase availability summary
(`Phase 3 — Automated triage: 4/11 tools available`). The registry
(`src/audit_core/tools_report.py`) is the single source of truth — each entry is
`{name, binary, category, phases}`, where the phases are derived from where the
binary's `which(...)` probe lives in the phase modules and the category follows
the README "External Tools" table.

## Commands

| Command | Purpose |
|---|---|
| `audit-core tools` | Print the ✓/✗ availability table |
| `audit-core tools --json` | Emit the same data as JSON |
| MCP `tools_report` | Structured report for an agent (distinct from `check_external_server_env`, which checks MCP-server env vars) |

## Output

```
Static analysis  (1/11)
  ✓ Slither                  slither              phases 1,3,4
  ✗ Aderyn                   aderyn               phases 3
  ...
Per-phase availability:
  Phase 3 — Automated triage: 4/11 tools available
  ...
Total: 12/64 external tools installed
```

The `--json` / MCP form returns `{tools[], phaseSummary[], available, total}`,
where each tool record is `{name, binary, category, phases, available}`.

## Notes

The report is advisory: a missing tool is not an error, it just narrows what a
phase can do. Nothing here runs the tools — it only probes `PATH`.
