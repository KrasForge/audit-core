---
name: sync-references
description: Use after adding or removing a CLI subcommand, an MCP tool, an `_Artefact` model, or an external-tool `ToolSpec` to regenerate the CLI/MCP/artifact/external-tool reference docs and re-check the headline counts guarded by test_readme_counts.py. Triggers whenever the generated reference docs (`docs/cli-reference.md`, `docs/mcp-reference.md`, `docs/artifacts.md`, `docs/external-tools.md`) or the stated tool/subcommand/artifact counts in `README.md` / `AGENTS.md` / `docs/` risk drifting from the live registered surface.
---

# Sync the generated reference docs

`audit-core` restates its size in several places — "N CLI subcommands",
"N MCP tools", "N top-level `_Artefact` classes" — and ships three exhaustive
reference docs. All of it is derived from the live code but written by hand, so
adding or removing a subcommand, an MCP tool, or an artifact model silently makes
the docs and headline counts wrong. `tests/test_readme_counts.py` fails CI when
the counts drift. This skill regenerates the ground-truth extracts and tells you
exactly what to update.

## When to run

Run this whenever you (or a diff you're reviewing) **add or remove**:

- a **CLI subcommand** — a new `add_parser(...)` / table-driven registration in
  `audit_core.cli.build_parser` (or a pack's `cli.register`),
- an **MCP tool** — a new `@mcp.tool()` in `audit_core.mcp_server`,
- an **`_Artefact` model** — a new top-level dataclass subclassing `_Artefact`
  in `audit_core.models`,
- an **external tool** — a `ToolSpec` added to, removed from, or re-tagged in
  `audit_core.tools_report.TOOLS`.

Any of these shifts a count and/or leaves a reference doc stale.

## Workflow

1. **Regenerate the extracts** (needs `src` importable):

   ```bash
   PYTHONPATH=src python .claude/skills/sync-references/generate_references.py --out /tmp/refs
   ```

   The script introspects the *live* registries — never source-literal counts —
   and does not touch the committed docs. It writes three markdown-ready extract
   files to `--out` (default: a fresh temp dir):

   - `cli_extract.md` — every distinct subparser (aliases folded), core vs. pack,
     with each command's args,
   - `mcp_extract.md` — every MCP tool grouped by its `_GROUP_MAP` phase gate,
   - `artifacts_extract.md` — every `_Artefact` class with its fields.

   **The external-tool registry is different: it is *written*, not extracted.**
   `docs/external-tools.md`'s "registry, by category" tables and every count on
   that page are generated in place from `tools_report.py::TOOLS`, the way each
   phase skill's `checklist.md` is:

   ```bash
   PYTHONPATH=src python .claude/skills/sync-references/generate_external_tools.py
   PYTHONPATH=src python .claude/skills/sync-references/generate_external_tools.py --check
   ```

   Only the marker-delimited regions are touched; the hand-written prose
   (degradation contract, `tools` vs `doctor`, installer walkthrough, MCP data
   sources) is left alone. `tests/test_external_tools_doc.py` fails when the
   committed doc is stale. A new tool needs a `role=` on its `ToolSpec` — the
   one-line "what it does" the table renders. (#3383)

2. **Read the COUNT SUMMARY it prints** — the authoritative numbers:
   - core CLI subcommands = `build_parser(include_packs=False)` distinct
     subparsers (the README's "N CLI subcommands"),
   - with-packs total (`include_packs=True`) and packs-alone,
   - MCP tool count and the per-phase `_GROUP_MAP` group counts,
   - `_Artefact` class count.

3. **Read the DRIFT CHECK** — it greps `README.md`, `AGENTS.md`, and `docs/*.md`
   for every stated count phrase and flags any number that no longer matches the
   live surface (`DRIFT` lines name the exact file and phrase). If it prints
   "no drift", only the reference-doc *bodies* need updating, not the counts.

4. **Update the docs from the extracts** — the script deliberately does **not**
   edit them; do it by hand so the prose/grouping stays curated:
   - [`../../../docs/cli-reference.md`](../../../docs/cli-reference.md) — reconcile
     the command tables against `cli_extract.md` (core + pack sections) and fix
     the "N subcommands" / "N core + N ecosystem-pack" / "N tools" headline.
   - [`../../../docs/mcp-reference.md`](../../../docs/mcp-reference.md) — reconcile
     the per-group tool tables against `mcp_extract.md` and the "N tools" +
     per-group counts.
   - [`../../../docs/artifacts.md`](../../../docs/artifacts.md) — add/remove the
     class entry against `artifacts_extract.md` and fix the
     "N top-level `_Artefact` classes" count.
   - Then update every headline count the DRIFT CHECK flagged, wherever it lives
     (`README.md`, `AGENTS.md`, `CLAUDE.md`, `docs/tool-surface.md`,
     `docs/cli-reference.md`, `docs/mcp-reference.md`, …).

5. **Re-run to confirm zero drift, then run the guard test:**

   ```bash
   PYTHONPATH=src python .claude/skills/sync-references/generate_references.py --out /tmp/refs   # expect "no drift"
   python -m pytest tests/test_readme_counts.py
   ```

   `test_readme_counts.py` recomputes the CLI/MCP counts from the same live
   registries and asserts `README.md` / `AGENTS.md` / `docs/tool-surface.md`
   contain them. `tests/test_p3_docs_review.py` runs the whole drift check
   (every phrasing, across `README.md`, `AGENTS.md`, `CLAUDE.md` and `docs/*.md`)
   and fails on any `DRIFT` line, so a green `pytest tests/` means the counts are
   back in sync.

## Notes

- The extract files are throwaway inputs for the update — regenerate them, don't
  commit them. Commit only the edited `docs/`, `README.md`, `AGENTS.md`, etc.
- The script degrades loudly: if an entry point (`build_parser`, the MCP tool
  manager, `_GROUP_MAP`, or `_Artefact`) can't be imported or its internals
  moved, it prints a clear `ERROR:` and exits non-zero instead of emitting wrong
  numbers.
- CLI ↔ MCP parity: the MCP surface is one tool per **core** subcommand, so the
  pack subcommands (CLI-only, bridged through `pack_bridge`) are why the CLI
  total exceeds the MCP total. See
  [`../../../docs/contributing.md`](../../../docs/contributing.md) for the wider
  "update the docs when you change the surface" contribution rules.
