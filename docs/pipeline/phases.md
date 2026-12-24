---
type: workflow
title: The eleven phases
description: What each audit phase p0 to p10 does, what it writes, who leads it, how the phase-order gate works, and which steps must run in a fixed order.
tags: [pipeline, phases, phase-gate, workflow]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:59:36.718Z
sources:
  - id: openwiki-source-f2dd61a42ad8d499ba86d6d1
    resource: repo://src/audit_core/engagement_mode.py
  - id: openwiki-source-723fd4aa5aede2d38b642924
    resource: repo://src/audit_core/phase_closure.py
  - id: openwiki-source-3f6b4a41cbd2d589be011df1
    resource: repo://src/audit_core/phase_specialists.py
  - id: openwiki-source-ffe4739273bfb42b797454cc
    resource: repo://src/audit_core/phase_surface.py
  - id: openwiki-source-ba71d778864d32e988400c79
    resource: repo://src/audit_core/phases/p10_monitoring/monitor_placement.py
  - id: openwiki-source-7d22c1af0c12a7bbf11fd48e
    resource: repo://src/audit_core/phases/p4_manual_review/lane_convergence.py
  - id: openwiki-source-d38b54aea4ca123aaefc3f84
    resource: repo://src/audit_core/phases/p5_dynamic_analysis/handler_coverage.py
  - id: openwiki-source-cea94ae5b98c8b4b89c8512c
    resource: repo://src/audit_core/phases/p5_dynamic_analysis/invariant_repairs.py
  - id: openwiki-source-be34015d25f52aa99a539fe4
    resource: repo://src/audit_core/phases/p6_exploit_development/chora_sweep.py
  - id: openwiki-source-4b37e0afdcfa29ad25482ed9
    resource: repo://src/audit_core/phases/p7_severity_triage/severity_proposals.py
  - id: openwiki-source-6d0e943002d16b426482218c
    resource: repo://src/audit_core/phases/p8_reporting/engagement_gates.py
  - id: openwiki-source-43dc071da99554838615e8e8
    resource: repo://src/audit_core/reaudit_delta.py
  - id: openwiki-source-90d596062d4ae1bc7249ef53
    resource: repo://src/audit_core/reaudit_trigger.py
  - id: openwiki-source-96fdcb9ba1644ff7677b5823
    resource: repo://src/audit_core/run_pipeline.py
generated: { by: "claude-code", at: "2026-12-23T23:59:36.718Z" }
---

# The eleven phases

An audit goes from scoping to monitoring. Each phase has a folder in the output tree and a lead subagent.

| Phase | Question | Main artifacts | Command | Lead |
|---|---|---|---|---|
| [p0](#p0-scoping) | What exactly is audited? | `scope.json`, `target-profile.json`, `provenance.json` | `/scope` | `scope-analyst` |
| [p1](#p1-fingerprinting) | What does the code consist of? | `skeleton.json`, `attack-surface.json`, `value-flow.json`, `actors.json` | `/fingerprint` | `fingerprint-analyst` |
| [p2](#p2-threat-modeling) | What could go wrong? | `threat-model.json`, `invariants.json`, `state-machine-analysis.json` | `/threat-model` | `threat-modeler` |
| [p3](#p3-automated-triage) | What do the tools report? | `static-analysis.json`, `triage.json` | `/triage` | `triage-analyst` |
| [p4](#p4-manual-review) | What do reviewers find? | `findings.json`, `exploit-candidates.json`, `untested-invariants.json` | `/review` | `manual-reviewer` |
| [p5](#p5-dynamic-analysis) | Which properties break when the code runs? | `invariant-suite.json`, `test-results.json` | `/dynamic` | `dynamic-analyst` |
| [p6](#p6-exploit-development) | Can it be exploited? | `validated-findings.json`, `exploit-chains.json` | `/exploit` | `exploit-dev` |
| [p7](#p7-severity) | How bad is it? | `triaged-findings.json` | `/severity` | `severity-analyst` |
| [p8](#p8-reporting) | How is it told? | `report.json`, `disclosure.json` | `/report` | `report-writer` |
| [p9](#p9-remediation) | Is it fixed? | `remediation.json` | `/remediate` | `remediation-verifier` |
| [p10](#p10-monitoring) | Would we notice it in production? | `monitoring.json` | `/monitor` | `monitoring-engineer` |

`audit-core run` covers p0 to p3 without a person. `/audit` drives p0 to p9.

The full list of tools per phase is in the `checklist.md` of the phase's skill, which is generated from the program.

## The phase-order gate

**No tool of a phase may run while an earlier phase has an open tool.** A tool is closed when the ledger has one of these for it:

| Status | Meaning |
|---|---|
| `ran` | It finished and wrote its artifact |
| `skipped` | Its program, or an ability of that program, is absent, and it said so |
| `degraded` | It covered only a part, because input was incomplete or some of its analyzers died |
| `waived` | A person recorded that it does not apply here, with a reason |

A tool that was never called, or that raised an error, stays open. So does a tool whose own analyzers all failed. The ledger is `phase-ledger.json`, and both the CLI and the MCP server write it.

`phase-status` lists what is open. `phase-waive` closes a tool, and needs a reason. Two kinds of waiver exist, "does not apply" and "I am overriding the order", so that a reader can tell them apart.

Some tools are closed without a call:

- The **engagement mode** waives what an engagement of that kind does not need. A `bounty` needs no client terms and no monitoring. See [engagement modes](../operations/configuration.md#engagement-modes).
- The **target** rules tools out, but only when a complete artifact says so. A Foundry project owes no Hardhat coverage, for example.

Both are computed at each reading and not stored. If the scope grows, the tool is open again.

"Closed" does not mean "decided something". A campaign that aborts before its first comparison did run. The status therefore also counts tools that ran and decided nothing.

`--allow-open-phases` and `AUDIT_CORE_PHASE_GATE=off` switch the gate off for one call. The phase stays open for the next one. `AUDIT_CORE_DIAGNOSTIC=1` is for a scratch run that isolates a fault in the framework: each artifact is marked `diagnostic`, so nobody takes it for a result.

## p0 Scoping

Decides what is in scope and how far the source can be trusted.

- `scope-recon` finds the contracts and separates them from tests and libraries.
- `provenance-check` compares the source with its history and, where possible, with what is deployed.
- `target-profile` names the type of protocol. `sbom` lists the dependencies.
- `deployment-set` lists the chains and instances.
- `engagement-source`, `intake`, `engagement-terms` and `scope-signoff` hold what only the client knows. In a `formal` engagement they are owed.

The results of the client gates travel into the report. They do not block it.

## p1 Fingerprinting

Builds maps that later phases read instead of the source.

- `skeleton` writes each contract's declarations and signatures without bodies. An agent reads this first.
- `surface-scan`, `control-plane-scan` and `value-flow-scan` list entry points, privileged roles and the paths of value.
- `fork-delta` finds the project this one was forked from and puts the changed code first.
- `graph-analysis` builds the call and inheritance graphs.
- Composability tools look at read-only reentrancy, unusual tokens, Permit2 and return values.

## p2 Threat modeling

Turns the maps into claims that can be checked.

- `trust-boundaries` and `threat-outputs` build `threat-model.json`.
- `spec-reconstruction` writes invariants from documents and code. `prepare_invariant_expressions` and `apply_invariant_expressions` then give them a form a machine can check.
- `state-machine-analysis` finds life cycles, and `design-model-check` checks them. See [the logic layer](../architecture/logic-layer.md#model-checking-the-design).
- `review-planning` selects the lanes for p4. `mitigation-cutset` finds the smallest set of fixes that blocks all known attack paths.

## p3 Automated triage

Runs the analyzers and detectors, then sorts the result.

1. `standard-static-analyzers` runs Slither, Aderyn and others that are installed.
2. `scan-all` runs the curated [source-level detectors](detectors.md).
3. `triage-workflow` sorts and removes duplicates. `correlate` and `known-exploits` add context, and `triage-output` writes the result.

| Detectors | How they are closed |
|---|---|
| Curated | One call of `scan_all` closes all of them |
| Standalone (not in `scan_all`) | Run or waive each: `code_hygiene_scan`, `conservation_scan`, `effect_scan`, `interval_scan`, `pause_coverage_scan`, `process_defect_scan`, `spec_conformance_scan`, `taint_scan`, `vyper_scan` |
| Demoted | `pragma_scan`. It runs by name, and no phase waits for it |

Triage decides what is read first. It does not decide what is true.

## p4 Manual review

Several reviewers read the same code, each with one question in mind: access control, accounting, oracles, ordering and so on. The lanes work without seeing each other.

- `lane-briefing` gives each lane its leads with file and line, taken from this target.
- `add_finding`, `add_suspicious_site`, `add_untested_invariant` and `promote_to_exploit_candidate` record results. Lanes that run in parallel write their own shards, which `merge_lane_shards` joins.
- `surface-sweep` lists every consequence of each entry point, so that a reviewer does not stop at the first one.
- `lane-convergence` counts how many different lanes found the same place. It counts lanes and not findings: five notes from one lane are one opinion.

## p5 Dynamic analysis

Runs the code. All of it happens in the [sandbox](proof-and-sandbox.md#the-sandbox).

- `derive-invariants` fits templates for this type of protocol to the target. `consolidate-invariants` collects them with those of p2 and p4.
- `invariant-suite` compiles the invariants into fuzz and formal tests. An expression that `solc` rejects gets two corrections through `prepare_invariant_repairs` and `apply_invariant_repairs`. After that it is dropped, with every attempt kept.
- A campaign whose calls nearly all revert has not tested anything. Handlers below the floor are marked `LOW_COVERAGE_HANDLER`, and a campaign below it fails.
- `mutation-test` and `invariant-kill-rate` ask whether the tests would notice a bug.
- `halmos-check`, `formal-verify` and `invariant-discharge` try to prove instead of sample.

## p6 Exploit development

Tries to turn a candidate into a proof.

- `exploit-prep` writes a test scaffold for each candidate. A person or agent completes it.
- `exploit-validation` runs it and applies the [three proof gates](proof-and-sandbox.md#a-finding-needs-a-proof).
- `validated-findings` keeps what passed.
- `prepare_refutations` and `apply_refutations` go the other way. They take conclusions such as "harmless" and try to break them.
- `exploit-chains` joins findings into sequences, and `economic-modeling` asks whether an attack pays.

### Bad debt over many blocks

A late oracle, an auction that starts too high and liquidators who wait can each be harmless. Together, over many blocks, they can leave a lending market with bad debt. `chora-sweep` looks for this with [Chora](https://github.com/KrasForge/Chora), which simulates the market thousands of times.

It applies if the target has a price oracle together with collateral factors or liquidations, or if it has a bonding curve. You must fill in the market's values from the code and the chain. Without them the command writes `chora-market.template.json`, lists what is missing, and stops. It never guesses a value.

| Status | Meaning |
|---|---|
| `reproduced` | Chora's Foundry test passed on the target's own contracts. This is a candidate |
| `model_result` | Only the model shows it. This is a lead and not a finding |
| `none` | The simulation found no bad debt for these values |
| `needs-market`, `not-applicable`, `not-run`, `failed` | Nothing was examined, and the reason is given |

The test is written into the target's `test/` folder. Chora itself receives only the market's values and never the target's code.

## p7 Severity

Rates each finding by the rules of the platform. See [Severity and confidence](severity-model.md).

The order matters here (#1959): `severity_triage` must run before `prepare_severity_decisions` and `apply_severity_decisions`. It writes the finding records in `triaged-findings.json`, and the decisions are merged into those records. Without them, no proposal would match.

A person can also decide, with [signed decisions](severity-model.md#a-person-decides-modulos-reviewer-inbox) from Modulo.

## p8 Reporting

Assembles the report, checks it, and prepares submissions and the disclosure plan. See [Reporting and disclosure](reporting.md).

## p9 Remediation

Checks the client's fixes on a branch.

1. `remediation-check` replays the exploits and reruns the tests on the fixed code.
2. `remediation-review` classifies each fix, looks for the same pattern elsewhere, and scans the changed files again. It separates a repair of the cause from a compensating control.
3. `prepare_rootcause_verdicts` and `apply_rootcause_verdicts` record the judgment on the cause.
4. `remediation-finalize` records the status of each finding, the remaining risk and the sign-off.

`autofix-patch` offers mechanical fixes as patches.

## p10 Monitoring

Makes the audited properties watchable in production.

- `monitoring-setup` derives monitors, the first draft of the incident plan and the triggers for a new audit.
- `invariant-monitor` and `exploit-monitor` turn invariants and exploits into event patterns. `monitor-compile` translates them for monitoring services.
- `monitor-placement` selects monitors under a budget. The cost is an estimate from the type of monitor, and each row says so.
- `reaudit-delta` compares two versions. It includes the callers of changed code and decides per change: nothing to do, review of the difference, full audit, or new scoping. It names the command to run and starts nothing.
