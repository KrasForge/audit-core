# Phase 5 — Dynamic Analysis Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        scope["scope.json"]
        fp["fingerprint.json"]
        tm["threat-model.json"]
        inv["invariants.json"]
        prov["provenance.json"]
        findings["findings.json"]
        ss["suspicious-sites.json"]
        ec["exploit-candidates.json"]
        ui["untested-invariants.json"]
    end

    %% ───────────────────────────────────────
    %% 5A — Automated Test Prep (unattended)
    %% ───────────────────────────────────────
    subgraph "5A — Automated Test Prep"
        A1["5A.1 Existing Test Suite Execution"]
        A2["5A.2 Automated Invariant Discovery"]
        A3["5A.3 Differential Test Scaffold Generation"]
    end

    scope --> A1
    fp --> A1
    fp --> A2
    tm --> A2
    ui --> A2
    fp --> A3
    prov --> A3

    A1 --> tp["test-prep.json"]
    A2 --> tp
    A3 --> tp

    %% ───────────────────────────────────────
    %% 5B — Semi-Automated Testing (auditor + tools)
    %% ───────────────────────────────────────
    subgraph "5B — Semi-Automated Testing"
        B1["5B.1 Invariant Handler Scaffolding"]
        B2["5B.2 Fuzzing Campaign Orchestration"]
        B3["5B.3 Adversarial Mock Generation"]
        B4["5B.4 Invariant Triage"]
        B5["5B.5 Result Aggregation"]
    end

    tp --> B1
    fp --> B1
    inv --> B1
    tp --> B2
    tm --> B2
    findings --> B2
    tp --> B3
    fp --> B3
    tm --> B3
    tp --> B4
    tm --> B4

    B1 --> tw["test-workspace.json"]
    B2 --> tw
    B3 --> tw
    B4 --> tw

    %% ───────────────────────────────────────
    %% 5C — Manual Dynamic Analysis (auditor)
    %% ───────────────────────────────────────
    subgraph "5C — Manual Dynamic Analysis"
        direction TB
        subgraph "Core Testing Lanes"
            C1["5C.1 Targeted Unit & Integration Tests"]
            C2["5C.2 Fork Testing"]
            C3["5C.3 Foundry Invariant Testing"]
            C4["5C.4 Manual Invariant Discovery"]
        end
        subgraph "Deep Testing Lanes"
            C5["5C.5 Deep Stateful Fuzzing"]
            C6["5C.6 Differential Testing"]
            C7["5C.7 Formal Verification"]
        end
        subgraph "Adversarial & Workflow"
            C8["5C.8 Adversarial Harnesses"]
            C9["5C.9 Invariant-Driven Workflow"]
        end
        subgraph "Test-Quality & Scalability"
            C10["5C.10 Mutation Testing"]
            C11["5C.11 Dynamic Gas / DoS Testing"]
        end
    end

    tw --> C1
    tw --> C2
    tw --> C3
    tw --> C4
    tw --> C5
    tw --> C6
    tw --> C7
    tw --> C8
    tw --> C10
    tw --> C11

    %% Phase inputs routed directly to lanes that need them
    findings --> C1
    tm --> C1
    ec --> C2
    tm --> C2
    ss --> C3
    findings --> C3
    tm --> C4
    ss --> C5
    findings --> C5
    findings --> C7
    tm --> C7
    ec --> C8
    tm --> C8
    fp --> C10
    tm --> C10
    fp --> C11
    findings --> C11
    tm --> C11

    %% All lanes feed 5C.9 aggregation
    C1 --> C9
    C2 --> C9
    C3 --> C9
    C4 --> C9
    C5 --> C9
    C6 --> C9
    C7 --> C9
    C8 --> C9
    C10 --> C9
    C11 --> C9

    %% 5C.9 feeds back to 5B.5
    C9 --> B5

    subgraph "Phase 5 Outputs"
        tr["test-results.json"]
        out_f["findings.json (updated)"]
        out_ui["untested-invariants.json (updated)"]
    end

    B5 --> tr
    B5 --> out_f
    B5 --> out_ui

    subgraph "Downstream Consumers"
        d_tr["test-results.json → 6.1, 7.1, 8.1"]
        d_f["findings.json → 6.x (PoC seeds)"]
    end

    tr --> d_tr
    out_f --> d_f

    feedback["Feedback → Phase 4<br/>(test violations needing<br/>manual confirmation)"]
    B5 -.-> feedback
```
