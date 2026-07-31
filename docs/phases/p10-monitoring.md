# Phase 10 — Monitoring

Deep-dive companion to the [`## p10` section of the playbook](../phases.md). Phase 10 turns
everything the audit learned about how this system fails into **live defenses for a
deployed target**: a post-deployment monitor set, an incident-response (IR) runbook, and
continuous re-audit triggers. It is the one phase whose subject is not source in a repo but
a contract already holding value on-chain. The audit's invariants therefore become on-chain
assertions, its privileged actors become watched call sites, and its findings become
patterns to alarm on if they recur. **Phase 10 is a loop, not a terminus.** Every upgrade
and incident re-enters it, and a value-flow or upgrade-model change re-enters
[Phase 0](../phases.md).

**Position:** [p9](p9-remediation.md) → **p10 Monitoring** (end of pipeline)

---

## What it does

1. **Derive the monitor set** — read the deployed baseline (`remediation.json`) plus the
   threat model and value flow, and turn them into concrete monitors: privileged-action,
   abnormal value-movement, oracle-deviation, invariant-violation, failed-critical-path-tx
   and proxy or bytecode-change alerts. Each carries a trigger, a threshold and a named
   owner.
2. **Scaffold the tooling** — emit **runnable** Forta, OZ Defender, Tenderly and CI stubs
   plus the IR runbook under `scaffolds/`, so an operator deploys artefacts rather than a
   wishlist.
3. **Finalise the human-owned fields** — ownership and on-call, the IR runbook covering the
   pause drill, escalation tree and war-room, bug-bounty scope and payout tiers, and the
   calibrated thresholds. Then sign off IR-readiness.
4. **Arm the re-audit loop** — wire diff-detection against the audited baseline and classify
   every on-chain change into a re-scope decision: no-op, targeted diff-audit, or full
   re-scope. Watch the governance and timelock **queue**, not just executed upgrades.

The framework generates the scaffolds. **You** are the reasoning layer that ties each
monitor to a real invariant, assigns an owner, and decides when a change re-opens the
audit.

---

## Inputs

| From | Artifact | Used for |
|---|---|---|
| [p9](p9-remediation.md) | `remediation.json` | Deployed baseline + coverage source — which findings are fixed, which residual risks to watch |
| [p2](p2-threat-modeling.md) | `threat-model.json`, `invariants.json` | Trust boundaries + the invariants to turn into live on-chain assertions |
| [p1](../phases.md) | `actors.json`, `value-flow.json`, `fingerprint.json` | Privileged roles to watch; where value moves; contract surface |
| [p8](p8-reporting.md) | `report.json` | Findings worth a live-variant monitor; **deployment addresses** for Sentinel configs |
| — | deployed addresses + chains | The live targets to point monitors at (**ask the user**) |

Phase 10 **consumes** `p9_remediation/remediation.json` as the terminal baseline and pulls
context from p1, p2 and p8. Deployed addresses and chains are not in any artifact, so
solicit them before the monitors can be more than placeholders.

---

## Methodology

Phase 10 is split into three tiers, `10A → 10B → 10C`, mirrored by the source modules under
`src/audit_core/phases/p10_monitoring/`. The split is a **trust boundary**. 10A and 10B
generate artefacts mechanically, and 10C is where auditor judgment lands: owners,
thresholds and IR drills.

**10A — automated monitor derivation** (`automated_monitoring.py`, `PHASE = "10A"`).
Consumes `remediation.json` plus actors, value-flow, invariants, report and fingerprint,
and derives an auditor-owned `monitoring.json` holding the alert `Monitor` set, an IR
skeleton, the continuous re-audit loop and a bug-bounty operating record. Monitors come
from:

- **privileged actions** — one per privileged/admin/trusted/owner actor in the actor model;
- **value movements & oracle deviations** — from the value-flow and pricing surface;
- **invariant violations** — the p2 invariants turned into watched properties (capped so the
  live plan stays actionable);
- **finding live-variants** — a monitor per exploitable report finding (`critical` / `high` /
  `medium` only — lower/informational findings are not "a vector to expect a live variant of";
  capped at 10);
- **proxy / bytecode changes** — upgrade and implementation-swap watchers.

**10B — semi-automated scaffolding** (`semi_automated_monitoring.py`, `PHASE = "10B"`).
Turns each abstract monitor into a **real, runnable** artefact under
`<output_dir>/scaffolds/`, and folds a `MonitorScaffold` record into `monitoring.json`:

| Sub-step | Emits |
|---|---|
| 10B.1 | **Forta** detector stubs — value-movement / oracle-deviation agents |
| 10B.2 | **OZ Defender Sentinel** — privileged-action config JSON + autotask; plus an EIP-1967 upgrade Sentinel matching `Upgraded(address)` / `AdminChanged(address,address)` |
| 10B.3 | **Runtime invariant watchers** — from the p2 invariants, tied back to the p5 harness |
| 10B.4 | **Tenderly** alert rules — threshold / failed-tx JSON |
| 10B.5 | **Re-audit CI workflow** — a GitHub Action running the diff-aware re-audit |

`_sentinel_targets(scope, report)` sources the Sentinel's on-chain addresses from
`scope.chains[].addresses` and `report.deployment.addresses`. Without those it falls back to
a `0xYOUR_CONTRACT` placeholder. 10B **generates artefacts only**: ownership, alert triage
and bounty submission-triage all belong to 10C.

**10C — manual finalisation** (`manual_monitoring.py`, `PHASE = "10C"`). Populates the
human-owned fields the earlier tiers leave empty:

- **10C.1 ownership** — `owner` / on-call / runbook links per monitor (a monitor with no
  owner is not active);
- **10C.2 incident response** — pause-drill date, escalation tree, war-room channel;
- **10C.3 bug bounty** — scope + payout tiers, with the disclosed `report.json` findings
  seeded as a `known-reported` out-of-scope dedup baseline (defaults: `critical` `$100k+`,
  `high` `$25k–$100k`; SLA `acknowledge 24h` / `validate 72h` / `payout 30d`);
- **10C.4 threshold calibration** — replace generic `> X%` placeholders with real values;
- plus the **re-audit sign-off** that flips `status` to `monitoring-active`.

Running orthogonally, **`reaudit_delta`** buckets findings against a `--baseline` as
`new` / `changed` / `still-open` / `newly-fixed`, scoped to the git diff and its
reverse-dependency closure → `reaudit-delta.json`.

---

## Tools

`set_phase("p10")` narrows the surface to these four. Full schemas are in the
[MCP reference › p10](../mcp-reference.md), and the CLI names in the
[CLI reference › p10](../cli-reference.md).

| Tool | Tier | What it does |
|---|---|---|
| `monitoring_setup` | 10A | Derive the operated monitor set (coverage, owners, on-call, thresholds) from `remediation.json` → `monitoring.json` |
| `monitor_scaffold` | 10B | Emit runnable Forta / OZ Defender / Tenderly / CI scaffolds + the IR runbook under `scaffolds/` |
| `monitor_finalize` | 10C | Populate ownership, IR, bounty, thresholds; IR-readiness sign-off → finalizes `monitoring.json` |
| `reaudit_delta` | — | Diff-aware re-audit — bucket findings vs a baseline; classify each change → no-op / targeted diff-audit / full re-scope → `reaudit-delta.json` |

The CLI mirrors these one-to-one: `monitoring-setup`/`ms`, `monitor-scaffold`/`mscaf`,
`monitor-finalize`/`mfin` and `reaudit-delta`/`rd`. `monitor-derive`/`md-mon` exposes the
10A monitor-derivation step on its own.

---

## Outputs

All under `audit-output/p10_monitoring/` (`.json` + a `scaffolds/` directory). Field-level
schemas: [artifacts › p10](../artifacts.md).

| File / dir | Class | Load-bearing fields |
|---|---|---|
| `monitoring.json` | `Monitoring` | `monitoringPlan` (monitors + owners + thresholds), `incidentResponse`, `continuousAudit`, `bugBounty`, `invariantCoverage`, `scaffolds`, `findingTraceability`, `status` |
| `reaudit-delta.json` | (element type) | Per-change re-scope classification vs the audited baseline |
| `scaffolds/` | `MonitorScaffold` files | The emitted stubs (below) |

The emitted scaffolds:

| Scaffold | Tier | Target |
|---|---|---|
| Forta detector stubs | 10B.1 | value-movement / oracle-deviation agents |
| OZ Defender Sentinel | 10B.2 | privileged-action config + autotask; EIP-1967 upgrade Sentinel |
| Runtime invariant watchers | 10B.3 | p2 invariants → live assertions (ties to p5 harness) |
| Tenderly alert rules | 10B.4 | threshold / failed-tx JSON |
| Re-audit CI workflow | 10B.5 | GitHub Action running the diff-aware re-audit |

---

## Subagent team

The `/monitor` command delegates to a three-agent team so the reading-heavy IR and re-audit
design happens off the main thread. See [subagents › p10](../subagents.md).

| Agent | Role |
|---|---|
| ★ `monitoring-engineer` (lead) | Design the monitor set, fan out, consolidate into `monitoring.json` |
| `ir-runbook-engineer` | IR runbook — pause drill, escalation tree, war-room procedure, pre-simulated on-chain responses |
| `reaudit-trigger-analyst` | Continuous diff-detection against the audited baseline; classify each on-chain change into a re-scope decision |

The lead derives the monitors and owns the final artifact. `ir-runbook-engineer` builds the
response side, and `reaudit-trigger-analyst` arms the loop.

---

## Running it

- **Slash command:** `/monitor <repo>` — starts `set_phase("p10")`, asks for the deployed
  addresses + chains, then runs the 10A → 10B → 10C sequence and `reaudit_delta`.
- **CLI:** `audit-core monitoring-setup <repo>` → `monitor-scaffold` → `monitor-finalize`,
  with `audit-core reaudit-delta --baseline <ref>` for the re-audit loop.

```bash
# Phase 10, MCP-driven (inside a Claude Code session)
set_phase("p10")
monitoring_setup(repo="/path/to/target")                    # 10A → monitoring.json
monitor_scaffold(repo="/path/to/target")                    # 10B → scaffolds/ (+ IR runbook)
reaudit_delta(repo="/path/to/target", baseline="<audited-commit>")   # → reaudit-delta.json
monitor_finalize(repo="/path/to/target")                    # 10C → finalizes monitoring.json

audit-core monitor-scaffold /path/to/target --output-dir /path/to/target/audit-output  # CLI
```

Both the CLI and MCP `monitor_scaffold` thread the **p8 `report.json`** into the scaffolder,
so the Defender Sentinel configs are stamped with the real deployment addresses
(`report.deployment.addresses` / `scope.chains[].addresses`) instead of the
`0xYOUR_CONTRACT` placeholder. Terse returns are on by default: each tool writes its artifact
and returns a compact digest — read the full `monitoring.json` via its `audit://` resource
only when you need monitor-level detail.

---

## What good looks like

- Every monitor has a **named owner** and an on-call path — a monitor with no owner is not one;
- the p2 invariants are live **on-chain assertions**, not generic "large transfer" alerts;
- the IR runbook is **exercised** — a rehearsed pause drill with a measured time-to-pause, a
  concrete escalation tree, and pre-simulated pause/rescue/hotfix/freeze responses;
- the governance/timelock **queue** is watched, not just executed upgrades, so a malicious
  proposal is caught while still queued;
- re-audit triggers are **armed against the audited baseline**, each on-chain change routed to
  no-op / targeted diff-audit / full re-scope.

---

## Gotchas

- **Scaffolds are operator-edited before deploy.** 10B emits *runnable stubs*, not a deployed
  monitoring stack — the operator fills in webhook secrets, autotask logic, and RPC endpoints.
  Treat `scaffolds/` as a starting point, and run outward-facing output through the redaction
  guard (`audit_core.redact`) first.
- **Monitors are placeholders until addresses are known.** Without the deployed addresses the
  Sentinel configs carry a `0xYOUR_CONTRACT` placeholder — solicit the real addresses/chains
  before calling the monitor set active.
- **Payout tiers scale with TVL.** The `$100k+` / `$25k–$100k` defaults are a starting rubric;
  the real numbers track the live deployment's value-at-risk, and the platform is the
  operator's to name (asserting one invents a program the protocol may not run).
- **A monitor with no owner is not a monitor.** Assign one in 10C before flipping `status` to
  `monitoring-active`.
- **Phase 10 is a loop, not a terminus.** Every upgrade and incident re-enters it; a
  value-flow or upgrade-model change re-enters [Phase 0](../phases.md). `reaudit_delta` exists
  to make that routing explicit.

---

## See also

- [The playbook › p10](../phases.md) — the consolidated per-phase tool table.
- [MCP reference › p10](../mcp-reference.md) · [CLI reference › p10](../cli-reference.md) — full tool/subcommand surface.
- [Artifacts › p10](../artifacts.md) — the `Monitoring` schema + `reaudit-delta.json`.
- [Subagents › p10](../subagents.md) — the `monitoring-engineer` → `ir-runbook-engineer` / `reaudit-trigger-analyst` team.
- Neighbour: [Phase 9 — Remediation](p9-remediation.md) (Phase 10 is the last phase — no next).
