---
type: guide
title: Quickstart
description: What audit-core is, how to run a first audit from the command line or an agent, and which wiki page answers which question.
tags: [quickstart, overview, cli, mcp]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:59:36.718Z
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-773e4935b1a687ae96b26af5
    resource: repo://src/audit_core/output_location.py
  - id: openwiki-source-723fd4aa5aede2d38b642924
    resource: repo://src/audit_core/phase_closure.py
  - id: openwiki-source-96fdcb9ba1644ff7677b5823
    resource: repo://src/audit_core/run_pipeline.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Quickstart

audit-core runs the mechanical work of a smart-contract audit. It reads a repository, goes through eleven phases (p0 to p10), and writes JSON files after each one. A person or an agent reads those files, makes the judgments, and hands them back.

audit-core calls no language model. The reasoning comes from you or from the agent that drives it.

## Run a first audit

You need Python 3.11 or later.

```bash
git clone https://github.com/KrasForge/audit-core && cd audit-core
pip install -e .
audit-core tools                  # which external tools are installed
audit-core run ./target           # phases 0 to 3, without a person
```

The results are in `<repo>-audit-output/`, beside the target and not inside it. A scan of the target can therefore never read audit-core's own output.

`run` covers only phases 0 to 3. The later phases need decisions, so you or an agent take them one at a time. `run` also leaves out four phase 0 steps, because only a person knows the answers: `engagement-source`, `intake`, `engagement-terms` and `scope-signoff`.

With Claude Code, open the repository and type `/audit ./target`. See [Claude Code setup](integrations/claude-code.md).

## Three things to know first

- **Empty does not mean clean.** A tool that did not run says so in `skippedReason`. A tool that ran on incomplete input marks its output `incomplete`. Read these before you trust a short list of findings.
- **Phases run in order.** A tool of a later phase is refused while an earlier phase has open tools. `phase_status` lists what is open. See [the phase-order gate](pipeline/phases.md#the-phase-order-gate).
- **A finding needs a proof.** Without an exploit that ran and passed three gates, a finding stays unproven. See [Proof gates and the sandbox](pipeline/proof-and-sandbox.md).

## Where to read on

| Question | Page |
|---|---|
| How do the parts fit together? | [Architecture overview](architecture/overview.md) |
| What does phase N do and write? | [The eleven phases](pipeline/phases.md) |
| What do the detectors find? | [Source-level detectors](pipeline/detectors.md) |
| How is a severity decided? | [Severity and confidence](pipeline/severity-model.md) |
| How does the report come about? | [Reporting and disclosure](pipeline/reporting.md) |
| Why was my call refused? | [Troubleshooting](operations/configuration.md#troubleshooting) |
| What does an artifact promise its reader? | [Artifacts and their contracts](architecture/artifacts.md) |
| How do I connect an agent? | [CLI and MCP tool surfaces](architecture/tool-surfaces.md) |
| Which tools should I install? | [External tools](integrations/external-tools.md) |
| Can it audit Solana, Move or Cairo? | [Ecosystem packs](integrations/ecosystem-packs.md) |
| How do I add a detector? | [Contributing](development/contributing.md) |
