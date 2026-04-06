# Phase 7 — Severity Triage Internal Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        vf["validated-findings.json"]
        tr["test-results.json"]
    end

    subgraph "7.1 Impact Categories"
        S7_1["7.1 Impact Categories"]
        S7_1_ic["Fund loss · Protocol insolvency<br/>Griefing · Governance capture<br/>Oracle manipulation · Data corruption"]
    end

    subgraph "7.2 Triage Questions"
        S7_2["7.2 Triage Questions"]
        S7_2_q["Precondition matrix<br/>Attacker capability required<br/>Window of opportunity"]
    end

    subgraph "7.3 Platform Calibration"
        S7_3["7.3 Platform Severity Calibration"]
        S7_3_pc["Map to platform rubric<br/>(Code4rena, Sherlock, Immunefi)"]
    end

    subgraph "7.4 Edge Cases"
        S7_4["7.4 Edge-Case Severity"]
        S7_4_ec["Borderline findings<br/>Reclassification arguments"]
    end

    subgraph "7.5 Final Triage Output"
        S7_5["7.5 Final Triage Output"]
        tf["triaged-findings.json"]
        S7_5 --> tf
    end

    %% Input routing
    vf --> S7_1
    tr --> S7_1

    %% Sequential flow
    S7_1 --> S7_2 --> S7_3 --> S7_4 --> S7_5

    %% Each step enriches the finding record
    S7_1 -.->|impactCategory| S7_5
    S7_2 -.->|likelihood, preconditions| S7_5
    S7_3 -.->|platformSeverity| S7_5
    S7_4 -.->|adjustments| S7_5

    subgraph "Downstream Consumers"
        out_tf["triaged-findings.json → 8.1, 9.1"]
    end

    tf --> out_tf
```
