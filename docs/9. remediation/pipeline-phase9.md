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
        S9_3_or["Monitoring setup<br/>Incident response plan<br/>Circuit breakers<br/>Key management"]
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
        out_rem["remediation.json<br/>(final deliverable)"]
        out_kc["Updated knowledge base<br/>(feeds future Phase 0)"]
    end

    rem --> out_rem
    S9_4 --> out_kc
```
