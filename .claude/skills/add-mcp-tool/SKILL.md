---
name: add-mcp-tool
description: Use when adding a new audit-core MCP tool / CLI subcommand that wraps a phase orchestrator function — keeps CLI↔MCP parity, the phase group, and terse-return handling. For source-level `*_scan` detectors, use the `add-detector` skill instead; this skill is for the non-detector phase tools (producers like trust-boundaries, severity-calibration, report-write).
---

# Add an MCP tool (with CLI parity)

Expose a phase orchestrator function as a new `mcp__audit-core__*` tool **and** its
mirrored `audit-core <sub>` CLI subcommand, so every capability is reachable both
ways and the two surfaces stay in lockstep.

**Scope check first.** If the thing you're adding is a source-level detector
(a `*_scan` producer that folds into `p3_automated_triage/static-analysis.json`),
STOP and use the **`add-detector`** skill — that path is table-driven
(`_SCAN_SPECS` / `_SCAN_TOOL_SPECS`) and has its own golden-fixture contract.
This skill is for the **non-scan** phase tools: producers like `trust_boundaries`,
`severity_calibration`, `report_write` that call a `run_*` orchestrator, load
upstream artifacts, and write one phase artifact.

## Ground truth (read these to match the real patterns)

- `src/audit_core/mcp_server.py` — the `@mcp.tool()` wrappers. Study a simple
  non-scan one (`trust_boundaries` ~L1187, `severity_calibration` ~L3604,
  `report_write` ~L3708) plus the helpers `_resolve` / `_upstream` /
  `_write_and_return` / `_digest` / `_terse_result` (~L41–163).
- `src/audit_core/cli.py` — the mirrored subcommand: `_cmd_trust_boundaries`
  (~L1953) handler + its `sub.add_parser("trust-boundaries", …)` /
  `set_defaults(func=…)` registration (~L6401), and the `_load_json` / `_emit`
  helpers (~L20–55).
- `src/audit_core/mcp_phases.py` — `group_for` reads the `Phase N` marker in the
  docstring to bucket the tool into its phase group (`p0`..`p10`, else `core`).
- `src/audit_core/phase_inputs.py` — `load_phase_artifacts`: the shared upstream
  loader both entrypoints route through so their input sets can't drift.
- `tests/test_cli_mcp_scan_parity.py`, `tests/test_phase_inputs.py`,
  `tests/test_readme_counts.py` — the parity + count guards you must keep green.
- Docs: [`../../../docs/contributing.md`](../../../docs/contributing.md)
  ("Adding an MCP tool / CLI subcommand"),
  [`../../../docs/mcp-reference.md`](../../../docs/mcp-reference.md),
  [`../../../docs/tool-surface.md`](../../../docs/tool-surface.md)
  (the CLI ↔ MCP parity guarantee).

## Procedure

### 1. Implement / locate the phase orchestrator

The real work lives in `src/audit_core/phases/pN_<phase>/`, **not** in the
wrappers. Find (or write) the `run_<thing>(...)` function that takes the repo +
upstream dicts and returns an artifact dataclass with `.to_dict()`. The MCP tool
and CLI handler are both thin wrappers around this one function.

### 2. Add the `@mcp.tool()` wrapper in `mcp_server.py`

Match the existing shape exactly:

```python
@mcp.tool()
async def my_producer(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase N.x — one-line summary of what it produces."""   # ← Phase N marker
    from audit_core.phases.pN_<phase>.my_producer import run_my_producer

    r, o = _resolve(repo, output_dir)
    pN = o / "pN_<phase>"
    upstream = _upstream(o, "pM_<earlier>", "some-artifact.json")   # load inputs
    result = run_my_producer(r, upstream, output_dir=pN)
    return await _write_and_return(pN / "my-artifact.json", result.to_dict(), ctx)
```

- **Docstring must open with `Phase N …`** — `mcp_phases.group_for` regex-matches
  that to place the tool in group `pN`. No marker → it falls to `core` (always
  visible), which is usually wrong for a phase producer.
- **Load upstream with `_upstream(o, "<phase_dir>", "<name>.json")`** (returns
  `{}` on miss — graceful degradation, don't crash).
- **Return through `_write_and_return`** — never write + return by hand. It
  writes the JSON, renders the `.md` sibling, notifies subscribers, and in terse
  mode returns `{summary, resource: "audit://<name>.json", artifact}` instead of
  the full dict. That's the terse-return contract; bypassing it breaks it.

### 3. Add the mirrored CLI subcommand in `cli.py`

Two edits, both in `build_parser`'s vicinity:

- **Registration** — `sub.add_parser("my-producer", aliases=[…], help="Phase N.x — …")`,
  add `repo`, `--output-dir`, and one `--flag` per upstream input (use
  `dest="snake_case"` for dashed flags), then `p.set_defaults(func=_cmd_my_producer)`.
- **Handler** — `_cmd_my_producer(args)`: resolve `repo` / `output_dir`, load
  inputs via `_load_json(explicit, primary, fallback, label)`, call the **same**
  `run_my_producer`, and write with `_emit(path, out, markdown=…)`.

**Name parity is mandatory:** MCP `snake_case` ⇄ CLI `dash-case`
(`my_producer` ⇄ `my-producer`). `build_parser(include_packs=False)` must count
the new subcommand — the count guard introspects the parser, not the source.

### 4. Route upstream inputs through `phase_inputs`

So the CLI handler and MCP tool consume the **same** artifact set, resolve inputs
via `phase_inputs.load_phase_artifacts` (each side passes its own `reader` +
`overrides`). `tests/test_phase_inputs.py` asserts they don't drift.

### 5. Confirm terse-return + artifact-resource behavior

Sanity-check that the tool writes its `.json` under `audit-output/pN_<phase>/`,
renders the `.md`, and that a terse-mode call returns the digest + `audit://…`
URI (not the full JSON). Full JSON is one `set_verbosity("full")` away.

### 6. Add a test; keep parity + counts green

- Add a test exercising the orchestrator and/or the wrappers.
- Adding a tool bumps the registered surface, so update the headline counts —
  README (`N MCP tools`, `N CLI subcommands`), AGENTS.md (`N subcommands`), and
  `docs/tool-surface.md` (`N core subcommands`, `N tools`) — or
  `tests/test_readme_counts.py` fails. **Use the `sync-references` skill** to
  recompute and patch those counts from the live surface.
- `tests/test_cli_mcp_scan_parity.py` covers the `*_scan` family specifically;
  `test_phase_inputs.py` covers input parity.
- A new tool also changes its phase's skill checklist — **regenerate it**:
  `PYTHONPATH=src python .claude/skills/_generate_phase_checklists.py` and commit
  the updated `.claude/skills/pN-*/checklist.md`, or `tests/test_phase_checklists.py`
  fails.
- And the phase-order gate's committed surface — **regenerate that too**:
  `PYTHONPATH=src python scripts/gen_phase_surface.py`, or
  `tests/test_phase_surface.py` fails. It is a separate generated file from the
  checklists (`src/audit_core/phase_surface.py`), and it is the one that is easy
  to miss because nothing else points at it.
- Three more literal counts move with the surface and each has its own guard:
  `docs/phases/pN-*.md`'s "The pN surface is **N tools**" claim
  (`tests/test_pN_docs_review.py`), and — if you added an `_Artefact` model —
  the class count in `tests/test_models.py` and in `docs/artifacts.md`.

### 7. Gate

```bash
python -m pytest -q -p no:cacheprovider
ruff check .
```

Both must be clean (CI also runs `mypy`). Then tick the PR checklist's
**CLI ↔ MCP parity** and **docs updated** boxes in `contributing.md`.

## Checklist

- [ ] Orchestrator `run_*` lives under `phases/pN_<phase>/`.
- [ ] `@mcp.tool()` added; docstring opens with `Phase N …`; returns via
      `_write_and_return`.
- [ ] Mirrored CLI subcommand + `_cmd_*` handler; names in `snake` ⇄ `dash` parity.
- [ ] Upstream inputs loaded via `phase_inputs.load_phase_artifacts` (both sides).
- [ ] Terse digest + `audit://…` resource verified.
- [ ] Test added; counts synced (`sync-references` skill) if totals changed.
- [ ] Phase-skill checklists regenerated (`_generate_phase_checklists.py`).
- [ ] `pytest` + `ruff` green.
