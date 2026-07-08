# Phase 10 — Monitoring Internal Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        rem["remediation.json"]
        rpt["report.json"]
        tm["threat-model.json"]
        inv["invariants.json"]
        vf["value-flow.json"]
        fp["fingerprint.json"]
        scope["scope.json"]
    end

    subgraph "10.2 Live Monitoring Operation"
        S10_2["10.2 Live Monitoring Operation"]
        S10_2_lm["Alert ownership · on-call<br/>Anomaly / invariant monitors<br/>Forta · Tenderly · OZ Defender/Sentinel<br/>Custom watchers"]
    end

    subgraph "10.1 Incident-Response Runbook"
        S10_1["10.1 Incident-Response Runbook"]
        S10_1_ir["Pause drill · escalation tree<br/>War-room · on-chain response<br/>Post-incident review"]
    end

    subgraph "10.3 Continuous & Re-Audit Loop"
        S10_3["10.3 Continuous & Re-Audit Loop"]
        S10_3_ca["Diff detection<br/>Change classification<br/>Re-scope decision"]
    end

    subgraph "10.4 Bug-Bounty Program Operation"
        S10_4["10.4 Bug-Bounty Program Operation"]
        S10_4_bb["Scope · payout tiers<br/>Triage SLAs<br/>Dedup vs known issues"]
    end

    subgraph "Phase 10 Output"
        mon["monitoring.json"]
    end

    %% Input routing
    rem -->|operationalReadiness.monitoring| S10_2
    inv --> S10_2
    vf --> S10_2
    tm --> S10_2

    rem -->|emergencyProcedures · keyManagement| S10_1
    fp --> S10_1
    rpt --> S10_1

    rem -->|deployment baseline| S10_3
    scope --> S10_3
    fp --> S10_3

    rpt -->|dedup source| S10_4
    rem -->|fixes dedup source| S10_4
    tm --> S10_4

    %% Operational flow — monitoring feeds IR, both feed the artifact
    S10_2 -->|monitor fires| S10_1
    S10_2 -->|upgrade monitor| S10_3
    S10_4 -->|live exploit| S10_1

    S10_2 --> mon
    S10_1 --> mon
    S10_3 --> mon
    S10_4 --> mon

    %% Feedback into the methodology
    S10_1 -.->|post-incident pattern| kc["Phase 9.4 Knowledge Capture"]
    S10_4 -.->|novel finding| kc
    S10_3 -.->|value-flow / upgrade diff| reaudit["Phase 0 — re-scope<br/>(diff-aware audit)"]

    subgraph "Final Outputs"
        out_mon["monitoring.json<br/>(living deliverable)"]
        out_loop["Re-audit delta<br/>(re-enters Phase 0)"]
    end

    mon --> out_mon
    reaudit --> out_loop

    click reaudit "../0.%20scoping/0.%20scoping.md" "Phase 0 — Scoping"
    click kc "../9.%20remediation/9.4%20knowledge%20capture.md" "Phase 9.4 — Knowledge Capture"
```

---

**Pipeline position:** Phase 10 consumes **`remediation.json`** (from [Phase 9](../9.%20remediation/pipeline-phase9.md)) and produces **`monitoring.json`**. Unlike earlier phases it is a **loop**: the continuous re-audit sub-section (10.3) re-enters [Phase 0](../0.%20scoping/0.%20scoping.md) on every value-flow/upgrade diff, and post-incident / bounty findings feed back into [Phase 9.4 Knowledge Capture](../9.%20remediation/9.4%20knowledge%20capture.md). The full `monitoring.json` schema is in [10.2 live monitoring operation](10.2%20live%20monitoring%20operation.md).
