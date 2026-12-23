---
name: sync-references
description: Use after adding or removing a CLI subcommand, an MCP tool, or an `_Artefact` model to list the live surface and find stated counts that no longer match it. Triggers when `tests/test_readme_counts.py` or `tests/test_p3_docs_review.py` fails.
---

# Check the stated counts against the code

`README.md`, `AGENTS.md`, `CLAUDE.md` and the wiki in `openwiki/` state how many
subcommands, MCP tools and detectors there are. Adding or removing one makes
those numbers wrong, and CI fails.

1. List the live surface and check the counts:

   ```bash
   PYTHONPATH=src python .claude/skills/sync-references/generate_references.py --out /tmp/refs
   ```

   It prints the counts and a `DRIFT` line for each wrong one. In `/tmp/refs` it
   writes every subcommand, MCP tool and artifact schema. Do not commit those files.
2. Correct the numbers in `README.md`, `AGENTS.md` and `CLAUDE.md` by hand.
3. Correct the wiki with OpenWiki (the `openwiki` skill or `openwiki --update`),
   not by hand: it keeps the evidence for each statement.
4. Run step 1 again until it reports no drift, then
   `python -m pytest tests/test_readme_counts.py tests/test_p3_docs_review.py`.

External tools need no list: `audit-core tools` prints the registry in
`src/audit_core/tools_report.py`.
