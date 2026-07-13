# Tool surface

audit-core exposes the same pipeline as a CLI and as an MCP server. Pick tools by phase;
don't try to enumerate them.

## CLI

The `audit-core` console script has 130+ subcommands (most with a short alias), plus the
per-ecosystem pack subcommands (`<pack>-*`). Every source-level detector is a `*-scan`
subcommand that folds into `p3_automated_triage/static-analysis.json`; `scan-all` runs
them all. Cross-cutting subcommands include `run` (the automated 0→3 sweep), `doctor`
(tool availability), `validate` (artifact integrity), `fork-delta`, and `sarif`.

```bash
audit-core <subcommand> ./target [--output-dir DIR] [--skip-tools]
```

## MCP server

`audit-core-mcp` (or `python -m audit_core.mcp_server`) exposes ~180 tools named
`mcp__audit-core__*`. Start it with `--output-dir` and optionally pre-gated with
`--phase p3` / `AUDIT_CORE_MCP_PHASES=p3`. Needs `src/` on `PYTHONPATH` or an editable
install.

Three controls keep an agent-driven run efficient:

### Phase gating — keep the surface small
Every tool is tagged by phase. Call **`set_phase("pN")`** (`p0`..`p10`, `core`, or `all`)
to narrow the visible set to the phase you're in. Phase 3 is the fat phase — its ~53
`*_scan` producers split into `p3-scan:{core,erc,aa,crypto}` sub-groups you opt into only
for a targeted re-run; `scan_all` stays visible. `list_tool_groups` shows the groups;
nothing is removed, it's one `set_phase` away.

### Terse returns — save context
Every tool writes its artifact to disk **and** returns a result. In terse mode (set by
`AUDIT_CORE_MCP_TERSE=1`, on by default in this repo's `.mcp.json`), a tool returns a
compact digest — counts plus an `audit://<name>` resource URI — instead of echoing the
full JSON. Read the full artifact via that resource only when you need finding-level
detail. Call `set_verbosity("full")` to get full JSON inline.

### The skeleton — save code-reading tokens
The p1 **`skeleton`** tool emits `p1_fingerprinting/skeleton.md`: every contract/module,
its declarations, and every function/modifier signature with the body elided to
`{ /* N lines */ }` — the whole control surface at ~10–20% of the raw-source tokens.
Orient on it, then open a function's full body only when you need it. Covers Solidity plus
the brace-based packs (Rust, Cairo, Move, Sway, Aiken, TON FunC + Tact).

## Graceful degradation

Every tool no-ops with a `skippedReason` when its binary is absent. A skipped tool is
normal, not a failure — surface it and keep going. `audit-core doctor` (MCP:
`tools_report`) shows a ✓/✗ table of what's installed, grouped by phase.

## Reading artifacts

Artifacts are plain JSON files under `audit-output/`, readable directly, and also exposed
as MCP resources at `audit://<filename>` (e.g. `audit://fingerprint.json`). `list_artifacts`
enumerates what's been written.
