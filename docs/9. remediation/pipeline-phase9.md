# Phase 9 — Remediation Internal Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        rpt["report.json"]
        tf["triaged-findings.json"]
        vf["validated-findings.json"]
        tr["test-results.json"]
        fp["fingerprint.json"]
        scope["scope.json"]
        tm["threat-model.json"]
    end

    subgraph "9.1 Remediation Review"
        S9_1["9.1 Remediation Review"]
        S9_1_rr["Verify each fix addresses<br/>root cause, not symptom<br/>Check for regression<br/>Re-run PoCs"]
    end

    subgraph "9.2 Deployment Verification"
        S9_2["9.2 Deployment Verification"]
        S9_2_dv["Bytecode match · Constructor args<br/>Proxy storage slots<br/>Permissions · Timelock config"]
    end

    subgraph "9.3 Operational Readiness"
        S9_3["9.3 Operational Readiness"]
        S9_3_or["Monitoring setup<br/>Circuit breakers<br/>Key management"]
        S9_3_ir["Incident Response Runbook<br/>(authored in Phase 10.1)"]
    end

    subgraph "9.4 Knowledge Capture"
        S9_4["9.4 Knowledge Capture"]
        S9_4_kc["Lessons learned<br/>Pattern library updates<br/>Checklist amendments"]
    end

    subgraph "9.5 Scanner Taxonomy Maintenance"
        S9_5["9.5 Scanner Taxonomy Maintenance"]
        S9_5_st["Update custom rules<br/>FP / FN calibration"]
    end

    subgraph "Phase 9 Output"
        rem["remediation.json"]
    end

    %% Input routing
    rpt --> S9_1
    tf --> S9_1
    vf --> S9_1
    tr --> S9_1

    scope --> S9_2
    fp --> S9_2

    fp --> S9_3
    tm --> S9_3

    %% Sequential core flow
    S9_1 --> S9_2 --> S9_3 --> rem

    %% Knowledge capture runs in parallel post-remediation
    S9_1 --> S9_4
    S9_1 --> S9_5

    %% Knowledge feeds back to future audits
    S9_4 -.->|future audits| scope
    S9_5 -.->|scanner updates| tm

    subgraph "Final Outputs"
        out_rem["remediation.json<br/>(engagement deliverable)"]
        out_kc["Updated knowledge base<br/>(feeds future Phase 0)"]
    end

    rem --> out_rem
    S9_4 --> out_kc

    %% Continues into Phase 10 — Monitoring
    subgraph "Continues → Phase 10 — Monitoring"
        P10["Phase 10 — Post-Deployment Monitoring,<br/>Incident Response & Continuous Audit<br/>→ monitoring.json"]
    end

    out_rem -->|remediation.json| P10
    S9_3_ir -.->|runbook operated in| P10

    %% Dangling IR-runbook reference now resolves to the Phase 10.1 doc
    click S9_3_ir "../10.%20monitoring/10.1%20incident-response%20runbook.md" "Phase 10.1 — Incident-Response Runbook"
    click P10 "../10.%20monitoring/10.%20monitoring.md" "Phase 10 — Monitoring"
```

---

**Pipeline continuation:** Phase 9 no longer terminates the audit. `remediation.json` flows into **[Phase 10 — Post-Deployment Monitoring, Incident Response & Continuous Audit](../10.%20monitoring/pipeline-phase10.md)**, which produces `monitoring.json`. The incident-response runbook referenced by the 9.3 node above is authored in [Phase 10.1](../10.%20monitoring/10.1%20incident-response%20runbook.md).
