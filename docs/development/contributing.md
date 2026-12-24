---
type: guide
title: Contributing
description: How to set up a development environment, which rules the tests enforce, and the steps to add a detector, an MCP tool, a pack or a wiki page.
tags: [contributing, development, testing, detectors, packs]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-28ddba772cb2f5703103c85b
    resource: repo://.claude/skills/add-detector/SKILL.md
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-5584e76405097ba433b40153
    resource: repo://src/audit_core/mcp_server.py
  - id: openwiki-source-2c4b65c4713d22dd8ffbf428
    resource: repo://src/audit_core/pack_api.py
  - id: openwiki-source-c1c3e5f2cffbf2421252dfee
    resource: repo://src/audit_core/phases/p3_automated_triage/oracle_scan.py
  - id: openwiki-source-f0a6e7dc03522b2682f88655
    resource: repo://tests/conftest.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Contributing

```bash
pip install -e ".[dev]"
ruff check .
mypy src
pytest -q
```

CI runs the same on Python 3.11 to 3.13, plus one job with the simulation extras and one that compares the logic engines through Logos. The coverage of the suite must not fall below 85 %.

The tests need no external program. Where one would be needed, the test uses a fake or skips. The [phase gate](../pipeline/phases.md#the-phase-order-gate) is off in the tests, except where it is tested.

## Rules the tests hold you to

- **Pure core.** The analysis takes text and returns values. Reading and writing is a thin layer around it.
- **Say what you did not do.** Return a `skippedReason` when a tool is absent. An empty list means "looked and found nothing".
- **Both doors.** A new CLI command has an MCP tool and the reverse.
- **One writer.** Write files through `artifact_io`, never with `.write_text`.
- **One runner.** Start programs through `runner.run`, so that the sandbox applies.
- **Declared inputs.** A step that reads artifacts has a row in `phase_inputs.py` with a gate mode. An `apply_*` step has one in `prerequisites.py`.
- **True numbers.** Counts in the documentation are compared with the running program.

## Adding a source-level detector

First ask whether an existing detector should learn this. Then let the scaffold write the start:

```bash
python .claude/skills/add-detector/scaffold_detector.py my_check --domain core --write
```

1. **Module.** `phases/p3_automated_triage/my_check_scan.py` with `scan_findings`, `scan_repo` and `fold_into_static_analysis`. Use `strip_noncode` before you match. Look for the dangerous place first, then for a missing guard.
2. **CLI and MCP.** One row in `_SCAN_SPECS` (`cli.py`) and one in `_SCAN_TOOL_SPECS` (`mcp_server.py`). The scaffold prints both.
3. **Group.** The description starts with "Phase 3". If it belongs to ERC, smart accounts or cryptography, add its name to `_P3_SCAN_DOMAINS`.
4. **Aggregate.** Add it to `_PASSES` in `scan_all.py` if it stays silent on correct code. If not, list it as standalone in `phase_surface.py` with the reason.
5. **Test.** A vulnerable example that must be reported and a safe one that must not. The safe one is the more important.
6. **Weak input.** Empty text, broken text and a repository without Solidity must not raise.

Then regenerate the checklists with `python .claude/skills/_generate_phase_checklists.py` and update the counts in the README and [Source-level detectors](../pipeline/detectors.md).

## Adding an MCP tool

For everything that is not such a detector:

1. Write the function in its phase module. It returns a dataclass from `models.py`.
2. Add the tool in `mcp_server.py`. Its description starts with "Phase N", which decides its [group](../architecture/tool-surfaces.md#phase-gating). Return through `_write_and_return`, which marks, writes and shortens the result.
3. Add the command in `cli.py`.
4. Load the inputs through `load_phase_artifacts` in both, and declare them in `phase_inputs.py`.
5. If the tool belongs to what a phase owes, run `python scripts/gen_phase_surface.py`.

A task for the agent becomes a pair of `prepare_*` and `apply_*`. The second never overwrites what a person decided.

## Adding an ecosystem pack

Packs live in [audit-packs](https://github.com/KrasForge/audit-packs), and the work happens there.

1. Create `active/<pack>/` and copy the structure of `solana`.
2. Describe it in `audit_packs/registry.py`. The patterns that recognise a passed and a failed test decide what counts as proof. Check them against real output.
3. Add the entry point in the group `audit_core.packs`, and run `python scripts/lock.py`.
4. Here, only add its name to `ACTIVE_PACKS` or `COLD_PACKS` in `pack_api.py`.

The skill `add-pack` has the details, and [Ecosystem packs](../integrations/ecosystem-packs.md) describes the contract.

## Benchmarks

`benchmarks/` compares the detectors with contests whose bugs are known. CI runs it weekly and compares with the last release. If you change a detector, look at both sides: more known bugs found, and no more noise.

## This wiki

The pages in `openwiki/` are written with [OpenWiki](https://github.com/langchain-ai/openwiki). Each statement that matters is recorded with the lines of code that support it, so a change in the code shows which pages to check. Start an update with the OpenWiki skill or `openwiki --update`. Do not edit the records by hand.

Write short sentences, put the answer first, and use the names that the code uses.
