---
name: p1-fingerprint
description: Phase 1 fingerprinting of a smart-contract audit target — framework, ERCs/token standards, actors, value flow, attack surface, dependencies, and the token-cheap source skeleton, synthesised into a risk-oriented system map. Use when fingerprinting a target or when you need the exhaustive Phase-1 tool checklist. Runs the full applicable p1 surface, routed by what the target is, not a hand-picked few.
---

# Phase 1 — Fingerprinting

Build a risk-oriented map of the system: what it is, who can do what, where value moves,
and which code to read first.

## Run

1. `set_phase("p1")`.
2. `environment_setup`, then `skeleton` — **read `p1_fingerprinting/skeleton.md` before any
   source** (the whole control surface at ~10–20% of the tokens).
3. `surface_scan`, then route by what you find: value-moving → value/token/reentrancy/
   composability scans + `value_flow_completeness` (negative-space: sinks with no drain,
   locks never cleared, write-only mappings); upgradeable → storage-layout + `erc_compliance`;
   deps/coverage → `dependency_scan` / coverage; structure/lineage → graph / selectors / `fork_delta`.
4. Delegate synthesis to the **`fingerprint-analyst`** lead (fans out to value-flow /
   access-model / dependency / fork-lineage specialists); `/fingerprint` drives this flow.

## Completeness

Run **every** branch whose precondition the target meets — the routing is not a menu to
pick one from (a value-moving upgradeable protocol with ERCs runs the value, upgradeable,
*and* structure branches). See [`checklist.md`](checklist.md) for the exhaustive p1 tool
list (MCP + external binaries with install hints). A tool is left unrun only when genuinely
N/A (record why) or its binary is absent (auto-`skippedReason`); close by reconciling
**run / N/A / skipped**. Full playbook: [`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md).

## Phases run in order

One phase at a time, and each finishes before the next begins. The phase-order
gate enforces this at the tool boundary, but only against *skipping* a phase —
it has no notion of a phase being IN PROGRESS in another session, so nothing
stops a later phase opening alongside a running one. Do not recommend or start a
later phase "in parallel" with this one; the parallelism this pipeline wants is
fanning out lanes and specialists WITHIN a phase.

The cost is not theoretical. A p6 that starts before p5 finishes does not fail:
`exploit_prep` declares p5's `test-results.json` with `gate: "degrade"`, so it
self-stamps `degraded`, `degraded` is accounted for, and the phase closes on a
run that never saw p5's counterexamples.

And a waiver is never the way past a phase that has not finished. It is for a
tool that does not apply to this target. Waiving another session's open tools
closes out its in-flight work, and it is not told. (#3590)
