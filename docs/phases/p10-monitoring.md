# Phase 10: Monitoring

Deep-dive companion to the [`## p10` section of the playbook](../phases.md). Phase 10 turns
everything the audit learned about how this system fails into **live defenses for a
deployed target**: a post-deployment monitor set, an incident-response (IR) runbook, and
continuous re-audit triggers. It is the one phase whose subject is not source in a repo but
a contract already holding value on-chain. The audit's invariants therefore become on-chain
assertions, its privileged actors become watched call sites, and its findings become
patterns to alarm on if they recur. **Phase 10 is a loop, not a terminus.** Every upgrade
and incident re-enters it, and a value-flow or upgrade-model change re-enters
[Phase 0](../phases.md).

**Position:** after [p9](p9-remediation.md). **p10 Monitoring** is the end of the pipeline

---

## What it does

1. **Derive the monitor set.** Read the deployed baseline (`remediation.json`) plus the
   threat model and value flow, and turn them into concrete monitors: privileged-action,
   abnormal value-movement, oracle-deviation, invariant-violation, failed-critical-path-tx
   and proxy or bytecode-change alerts. Each carries a trigger, a threshold and a named
   owner.
2. **Scaffold the tooling.** Emit runnable Forta, OZ Defender, Tenderly and CI stubs
   plus the IR runbook under `scaffolds/`, so an operator deploys artefacts rather than a
   wishlist.
3. **Finalise the human-owned fields**: ownership and on-call, the IR runbook covering the
   pause drill, escalation tree and war-room, bug-bounty scope and payout tiers, and the
   calibrated thresholds. Then sign off IR-readiness.
4. **Arm the re-audit loop.** Wire diff-detection against the audited baseline and classify
   every on-chain change into a re-scope decision: no-op, targeted diff-aware audit, re-scope
   or full re-audit, each with the phase to re-enter. `reaudit_delta` records the
   deterministic default per change in `changeDecisions`; override it where you know better. Watch the governance and timelock queue, not just executed upgrades.

The framework generates the scaffolds. **You** are the reasoning layer that ties each
monitor to a real invariant, assigns an owner, and decides when a change re-opens the
audit.

---

## Inputs

| From | Artifact | Used for |
|---|---|---|
| [p9](p9-remediation.md) | `remediation.json` | Deployed baseline + coverage source: which findings are fixed, which residual risks to watch |
| [p2](p2-threat-modeling.md) | `threat-model.json`, `invariants.json` | Trust boundaries + the invariants to turn into live on-chain assertions |
| [p1](../phases.md) | `actors.json`, `value-flow.json`, `fingerprint.json` | Privileged roles to watch, where value moves, contract surface |
| [p6](p6-exploit-development.md) | `exploit-chains.json`, `validated-findings.json` | The demonstrated attacks whose call sequences become detection patterns (10.7) |
| [p8](p8-reporting.md) | `report.json` | Findings worth a live-variant monitor, deployment addresses for Sentinel configs |
| none | deployed addresses + chains | The live targets to point monitors at (ask the user) |

Phase 10 consumes `p9_remediation/remediation.json` as the terminal baseline and pulls
context from p1, p2 and p8. Deployed addresses and chains are not in any artifact, so
solicit them before the monitors can be more than placeholders.

---

## Methodology

Phase 10 is split into three tiers, `10A → 10B → 10C`, mirrored by the source modules under
`src/audit_core/phases/p10_monitoring/`. The split is a **trust boundary**. 10A and 10B
generate artefacts mechanically, and 10C is where auditor judgment lands: owners,
thresholds and IR drills.

**10A: automated monitor derivation** (`automated_monitoring.py`, `PHASE = "10A"`).
Consumes `remediation.json` plus actors, value-flow, invariants, report and fingerprint,
and derives an auditor-owned `monitoring.json` holding the alert `Monitor` set, an IR
skeleton, the continuous re-audit loop and a bug-bounty operating record. Monitors come
from:

- **privileged actions**, one per privileged/admin/trusted/owner actor in the actor model.
- **value movements & oracle deviations**, from the value-flow and pricing surface.
- **invariant violations**, the p2 invariants turned into watched properties (capped so the
  live plan stays actionable).
- **finding live-variants**, a monitor per exploitable report finding (`critical` / `high` /
  `medium` only, since lower/informational findings are not "a vector to expect a live variant
  of", capped at 10).
- **proxy / bytecode changes**, upgrade and implementation-swap watchers.

**10B: semi-automated scaffolding** (`semi_automated_monitoring.py`, `PHASE = "10B"`).
Turns each abstract monitor into a real, runnable artefact under
`<output_dir>/scaffolds/`, and folds a `MonitorScaffold` record into `monitoring.json`:

| Sub-step | Emits |
|---|---|
| 10B.1 | **Forta** detector stubs: value-movement / oracle-deviation agents |
| 10B.2 | **OZ Defender Sentinel**: privileged-action config JSON + autotask, plus an EIP-1967 upgrade Sentinel matching `Upgraded(address)` / `AdminChanged(address,address)` |
| 10B.3 | **Runtime invariant watchers**: from the p2 invariants, tied back to the p5 harness |
| 10B.4 | **Tenderly** alert rules: threshold / failed-tx JSON |
| 10B.5 | **Re-audit CI workflow**: a GitHub Action running the diff-aware re-audit |

`_sentinel_targets(scope, report)` sources the Sentinel's on-chain addresses from
`scope.chains[].addresses` and `report.deployment.addresses`. Without those it falls back to
a `0xYOUR_CONTRACT` placeholder. 10B **generates artefacts only**: ownership, alert triage
and bounty submission-triage all belong to 10C.

**10C: manual finalisation** (`manual_monitoring.py`, `PHASE = "10C"`). Populates the
human-owned fields the earlier tiers leave empty:

- **10C.1 ownership**, `owner` / on-call / runbook links per monitor (a monitor with no
  owner is not active).
- **10C.2 incident response**, pause-drill date, escalation tree, war-room channel.
- **10C.3 bug bounty**, scope + payout tiers, with the disclosed `report.json` findings
  seeded as a `known-reported` out-of-scope dedup baseline (defaults: `critical` `$100k+`,
  `high` `$25k-$100k`, SLA `acknowledge 24h` / `validate 72h` / `payout 30d`).
- **10C.4 threshold calibration**, replace generic `> X%` placeholders with real values.
- plus the re-audit sign-off that flips `status` to `monitoring-active`.

Running orthogonally, `reaudit_delta` buckets findings against a `--baseline` as
`new` / `changed` / `still-open` / `newly-fixed`, scoped to the git diff and its
reverse-dependency closure, writing `reaudit-delta.json`.

---

## Tools

`set_phase("p10")` narrows the surface to these seven. Full schemas are in the
[MCP reference › p10](../mcp-reference.md), and the CLI names in the
[CLI reference › p10](../cli-reference.md).

| Tool | Tier | What it does |
|---|---|---|
| `monitoring_setup` | 10A | Derive the operated monitor set (coverage, owners, on-call, thresholds) from `remediation.json` into `monitoring.json` |
| `invariant_monitor` | 10.6 | Lower each p2 invariant to a per-block runtime monitor firing on its violation, into `monitor-patterns.json` |
| `exploit_monitor` | 10.7 | Lower each demonstrated p6 exploit to its correlated on-chain signature, into `monitor-patterns.json` |
| `monitor_compile` | 10.8 | Compile those patterns to Forta / OZ Defender / Tenderly configurations, into `compiled-monitors.json` |
| `monitor_scaffold` | 10B | Emit runnable Forta / OZ Defender / Tenderly / CI scaffolds + the IR runbook under `scaffolds/` |
| `monitor_finalize` | 10C | Populate ownership, IR, bounty, thresholds. IR-readiness sign-off, then finalizes `monitoring.json` |
| `reaudit_delta` | none | Diff-aware re-audit: bucket findings vs a baseline. Classify each change (on-chain records via `changes`, plus each changed file) against `scope.json` `inScope` as no-op, diff-aware-audit, re-scope or full-reaudit with a `reAuditPhase`, writing `reaudit-delta.json` |

The CLI mirrors these one-to-one: `monitoring-setup`/`ms`, `invariant-monitor`/`inv-monitor`,
`exploit-monitor`/`exp-monitor`, `monitor-compile`/`mcompile`, `monitor-scaffold`/`mscaf`,
`monitor-finalize`/`mfin` and `reaudit-delta`/`rd`. `monitor-derive`/`md-mon` exposes the
10A monitor-derivation step on its own.

**10.6 to 10.8 are a chain, and they are where the audit's own work becomes a live
defense.** 10A derives its monitors from the artifacts; these three lower the properties the
audit actually proved. An invariant `P` holds in every reachable state, so its violation is
exactly the shape a monitor watches for; a demonstrated exploit's call sequence is exactly
the event sequence a detector matches. Each emitted monitor cites the invariant, chain or
finding it came from, so the production check cannot drift from what the audit assumed.
Only an invariant carrying a machine-checkable `expression` lowers; a prose-only one is
reported in `skipped` with that reason, because an unwatchable property is a coverage gap,
not an absent one. Generating a backend config never needs credentials. Whether each
backend can be *deployed* to from the current environment is recorded per backend in
`deployability`, with the env var to set.

---

## Outputs

All under `audit-output/p10_monitoring/` (`.json` + a `scaffolds/` directory). Field-level
schemas: [artifacts › p10](../artifacts.md).

| File / dir | Class | Load-bearing fields |
|---|---|---|
| `monitoring.json` | `Monitoring` | `monitoringPlan` (monitors + owners + thresholds), `incidentResponse`, `continuousAudit`, `bugBounty`, `invariantCoverage`, `scaffolds`, `findingTraceability`, `status` |
| `monitor-patterns.json` | `MonitorPatterns` | `sources` (per-origin outcome), `patterns` (the CEP patterns, each citing the property it enforces), `skipped` (what could not be lowered, and why) |
| `compiled-monitors.json` | `CompiledMonitors` | `monitors` (one backend config per pattern per backend), `deployability` (per backend: the credential env var), `unlowered`, `statefulHandlers` |
| `reaudit-delta.json` | (element type) | `scope`, the findings-delta buckets, and `changeDecisions`: per change `change`, `kind`, `action`, `reAuditPhase`, `reason` |
| `bounty-dedup.json` | (plain JSON) | Written by `monitor-finalize` only when `bounty-submissions.json` sits beside `monitoring.json`: per submission, the audited findings it may duplicate, ranked, for the agent to confirm |
| `scaffolds/` | `MonitorScaffold` files | The emitted stubs (below) |

**With the typed-decision model (`TYPESAFE_API_KEY` set).** Each 10.x judgement in
[jev-integration §3.10](../jev-integration.md) is answered from the code and stamped beside the
value it fed, with the heuristic value kept as `heuristicValue`: monitor severity and threshold
tier, which invariants, events and known findings become monitors (the drops are listed under
`monitoringPlan.jev`), pause coverage, escalation class and runbook applicability (under
`incidentResponse.jev`), the exploit monitor's declared event, placement coverage and cost, the
per-change `action` / `reAuditPhase`, renumbered-finding pairing (`pairedByIdentity`,
`outOfRescannedScope`, `mergedOrRenamed`) and bounty dedup. Without the key every artifact is
byte-identical to a run without the model, and `bounty-dedup.json` records the `skippedReason`
and no dedup record.

The emitted scaffolds:

| Scaffold | Tier | Target |
|---|---|---|
| Forta detector stubs | 10B.1 | value-movement / oracle-deviation agents |
| OZ Defender Sentinel | 10B.2 | privileged-action config + autotask, EIP-1967 upgrade Sentinel |
| Runtime invariant watchers | 10B.3 | p2 invariants to live assertions (ties to p5 harness) |
| Tenderly alert rules | 10B.4 | threshold / failed-tx JSON |
| Re-audit CI workflow | 10B.5 | GitHub Action running the diff-aware re-audit |
| Derived monitor configs | 10B.8 | One file per `compiled-monitors.json` config, plus a stateful-handler `.js` for a cross-event pattern |

---

## Subagent team

The `/monitor` command delegates to a three-agent team so the reading-heavy IR and re-audit
design happens off the main thread. See [subagents › p10](../subagents.md).

| Agent | Role |
|---|---|
| ★ `monitoring-engineer` (lead) | Design the monitor set, fan out, consolidate into `monitoring.json` |
| `ir-runbook-engineer` | IR runbook: pause drill, escalation tree, war-room procedure, pre-simulated on-chain responses |
| `reaudit-trigger-analyst` | Continuous diff-detection against the audited baseline. Classify each on-chain change into a re-scope decision |

The lead derives the monitors and owns the final artifact. `ir-runbook-engineer` builds the
response side, and `reaudit-trigger-analyst` arms the loop.

---

## Running it

- **Slash command:** `/monitor <repo>`, which starts `set_phase("p10")`, asks for the
  deployed addresses + chains, then runs the 10A, 10B, 10C sequence and `reaudit_delta`.
- **CLI:** `audit-core monitoring-setup <repo>`, then `monitor-scaffold`, then `monitor-finalize`,
  with `audit-core reaudit-delta --baseline <ref>` for the re-audit loop.

```bash
# Phase 10, MCP-driven (inside a Claude Code session)
set_phase("p10")
monitoring_setup(repo="/path/to/target")                    # 10A → monitoring.json
invariant_monitor(repo="/path/to/target")                   # 10.6 → monitor-patterns.json
exploit_monitor(repo="/path/to/target")                     # 10.7 → monitor-patterns.json
monitor_compile(repo="/path/to/target")                     # 10.8 → compiled-monitors.json
monitor_scaffold(repo="/path/to/target")                    # 10B → scaffolds/ (+ IR runbook)
reaudit_delta(repo="/path/to/target", baseline="<audited-commit>")   # → reaudit-delta.json
monitor_finalize(repo="/path/to/target")                    # 10C → finalizes monitoring.json

audit-core monitor-scaffold /path/to/target --output-dir /path/to/target/audit-output  # CLI
```

Both the CLI and MCP `monitor_scaffold` thread the p8 `report.json` into the scaffolder,
so the Defender Sentinel configs are stamped with the real deployment addresses
(`report.deployment.addresses` / `scope.chains[].addresses`) instead of the
`0xYOUR_CONTRACT` placeholder. Terse returns are on by default: each tool writes its artifact
and returns a compact digest. Read the full `monitoring.json` via its `audit://` resource
only when you need monitor-level detail.

---

## What good looks like

- Every monitor has a named owner and an on-call path, since a monitor with no owner is
  not one.
- The p2 invariants are live on-chain assertions, not generic "large transfer" alerts.
- The IR runbook is **exercised**: a rehearsed pause drill with a measured time-to-pause, a
  concrete escalation tree, and pre-simulated pause/rescue/hotfix/freeze responses.
- The governance/timelock queue is watched, not just executed upgrades, so a malicious
  proposal is caught while still queued.
- Re-audit triggers are armed against the audited baseline, each on-chain change routed to
  no-op / targeted diff-audit / full re-scope.

---

## Gotchas

- **Scaffolds are operator-edited before deploy.** 10B emits *runnable stubs*, not a deployed
  monitoring stack. The operator fills in webhook secrets, autotask logic, and RPC endpoints.
  Treat `scaffolds/` as a starting point, and run outward-facing output through the redaction
  guard (`audit_core.redact`) first.
- **Monitors are placeholders until addresses are known.** Without the deployed addresses the
  Sentinel configs carry a `0xYOUR_CONTRACT` placeholder. Solicit the real addresses/chains
  before calling the monitor set active.
- **Payout tiers scale with TVL.** The `$100k+` / `$25k-$100k` defaults are a starting rubric.
  The real numbers track the live deployment's value-at-risk, and the platform is the
  operator's to name (asserting one invents a program the protocol may not run).
- **A monitor with no owner is not a monitor.** Assign one in 10C before flipping `status` to
  `monitoring-active`.
- **Phase 10 is a loop, not a terminus.** Every upgrade and incident re-enters it. A
  value-flow or upgrade-model change re-enters [Phase 0](../phases.md). `reaudit_delta` exists
  to make that routing explicit.

---

## See also

- [The playbook › p10](../phases.md), the consolidated per-phase tool table.
- [MCP reference › p10](../mcp-reference.md), [CLI reference › p10](../cli-reference.md), full
  tool/subcommand surface.
- [Artifacts › p10](../artifacts.md), the `Monitoring` schema + `reaudit-delta.json`.
- [Subagents › p10](../subagents.md), the `monitoring-engineer` lead fanning out to `ir-runbook-engineer` / `reaudit-trigger-analyst`.
- Neighbour: [Phase 9, Remediation](p9-remediation.md) (Phase 10 is the last phase, with no next).
