---
type: architecture
title: Architecture overview
description: The layers of audit-core, how one finding travels from detection to report, what is deterministic and what the agent decides, and a glossary.
tags: [architecture, overview, data-flow, glossary]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-fe15b250b7ab9bf64b80f480
    resource: repo://src/audit_core/dedup.py
  - id: openwiki-source-2515ba4335b7c8d4a5d15574
    resource: repo://src/audit_core/lineage.py
  - id: openwiki-source-4b763bae1b889fa68fa4571e
    resource: repo://src/audit_core/phase_inputs.py
  - id: openwiki-source-440c7a5550d5195d5b0afb90
    resource: repo://src/audit_core/phases/p3_automated_triage/triage_workflow.py
  - id: openwiki-source-e4096fb0a73a584ab6be35ed
    resource: repo://src/audit_core/phases/p4_manual_review/finding_proposals.py
  - id: openwiki-source-4b37e0afdcfa29ad25482ed9
    resource: repo://src/audit_core/phases/p7_severity_triage/severity_proposals.py
  - id: openwiki-source-0ae8a60310a30017b71f8b50
    resource: repo://src/audit_core/phases/p8_reporting/report_proposals.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Architecture overview

audit-core is a pipeline of small programs that share files. Each program reads JSON artifacts of earlier phases, does one analysis, and writes its own artifact. Nothing important lives in memory between two steps, so an audit can stop and resume at any point.

```
 person or agent ──► CLI  ─┐
                           ├─► phase modules ──► runner ──► external tools (sandboxed)
 agent ──► MCP server ─────┘        │
                                    ▼
                        <repo>-audit-output/p0 … p10
```

## The layers

| Layer | Job | Where |
|---|---|---|
| Entry points | Parse a call, check that it may run now, record it in the ledger | `cli.py`, `mcp_server.py` |
| Phase modules | The analysis itself | `phases/p0_scoping` to `phases/p10_monitoring` |
| Contracts | What each phase must find on disk, and what happens when it does not | `phase_inputs.py`, `prerequisites.py`, `phase_closure.py` |
| Shared models | Dataclasses for the artifacts | `models.py`, `artifact_io.py` |
| Runner | The one place that starts external programs | `runner.py`, `confinement.py` |
| Logic layer | Rules, abstract interpretation, properties, solvers | `logic/`, `specir.py`, `logos_client.py` |

The command line and the MCP server are two doors to the same rooms. Both read the phase inputs from one table in `phase_inputs.py`, and a parity test keeps them equal. See [CLI and MCP tool surfaces](tool-surfaces.md).

## Deterministic core, reasoning outside

audit-core never calls a language model. Where a judgment or a piece of prose is needed, it uses a **prepare/apply pair**:

1. `prepare_*` writes a list of tasks with the evidence for each. No model is called.
2. The connected agent, or a person, answers the tasks.
3. `apply_*` checks the answers and merges them into the artifact. It does not overwrite what a person has already decided.

The pattern covers invariant expressions (p2), findings (p4), invariant repairs (p5), exploit fields and refutations (p6), severities (p7), report text (p8) and fix verdicts (p9). One optional external model returns probabilities instead of text; [Jev](../integrations/jev.md) describes its limits.

## The path of one finding

1. **p3** detectors and analyzers write raw hits to `static-analysis.json`. Triage sorts them into confirmed leads, suspicious items and dismissed ones.
2. **p4** review records findings in `findings.json`, each with its review lane.
3. **p6** builds an exploit. Only a finding with a proof reaches `validated-findings.json`.
4. **p7** rates it with the rules of the platform.
5. **p8** writes it up.
6. **p9** checks the fix, and **p10** turns the broken property into a monitor.

Two mechanisms follow the finding along the way. Findings from different phases that share file, function and classification are merged, and the merged ids are kept in `mergedFrom`. A `lineage` list on the finding records each transition, so a finding that was dropped, or whose severity changed without a reason, can be reported.

## Pure functions inside, effects at the edge

An analysis is a pure function that takes text and returns values. A thin wrapper around it reads files and writes the artifact. `rounding_scan.py` is the reference example. This is why most tests need neither a repository nor an installed tool.

## Glossary

| Term | Meaning |
|---|---|
| Artifact | A JSON file that a phase writes for later phases |
| Phase ledger | `phase-ledger.json`: which tool ran, was skipped, degraded or waived |
| `skippedReason` | Why a tool did nothing, for example a missing binary |
| `incomplete` stamp | A mark on an artifact that was made without all of its inputs |
| Lane | One review perspective in p4, for example accounting or access control |
| Locus | The place of a finding: file and function |
| Carve-out | A checked record that explains why a finding needs no exploit |
| Receipt | Evidence that a pack's proof ran, bound to the finding, the test source and the log |
| Pack | Support for one non-EVM ecosystem, shipped separately |
| Terse mode | A tool returns a digest and a link instead of the whole artifact |
