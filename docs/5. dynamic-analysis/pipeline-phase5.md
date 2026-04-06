# Phase 5 — Dynamic Analysis Internal Pipeline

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

    subgraph "5.1 Unit & Integration Testing"
        S5_1["5.1 Unit & Integration Testing"]
        S5_1_1["5.1.1 PoC Templates"]
        S5_1_2["5.1.2 Fork Testing Setup"]
        S5_1_3["5.1.3 Coverage Analysis"]
        S5_1_4["5.1.4 Property Assertions"]
        S5_1_5["5.1.5 Mutation Testing"]
        S5_1 --> S5_1_1 & S5_1_2 & S5_1_3 & S5_1_4 & S5_1_5
    end

    subgraph "5.2 Fork Testing"
        S5_2["5.2 Fork Testing"]
    end

    subgraph "5.3 Foundry Invariant Testing"
        S5_3["5.3 Foundry Invariant Testing"]
    end

    subgraph "5.4 Invariant Discovery"
        S5_4["5.4 Invariant Discovery"]
    end

    subgraph "5.5 Deep Stateful Fuzzing"
        S5_5["5.5 Deep Stateful Fuzzing<br/>(Echidna, Medusa, Ityfuzz)"]
    end

    subgraph "5.6 Differential / Preview-vs-Execution"
        S5_6["5.6 Differential Testing"]
    end

    subgraph "5.7 Formal Verification"
        S5_7["5.7 Formal Verification<br/>(Certora, Halmos, Kontrol)"]
    end

    subgraph "5.8 Adversarial Harnesses"
        S5_8["5.8 Adversarial Harnesses"]
    end

    subgraph "5.9 Aggregation"
        S5_9["5.9 Invariant-Driven Workflow<br/>(aggregation)"]
        tr["test-results.json"]
        S5_9 --> tr
    end

    %% Input routing
    scope --> S5_1
    fp --> S5_1
    tm --> S5_1
    findings --> S5_1

    scope --> S5_2
    fp --> S5_2
    tm --> S5_2
    ec --> S5_2

    tm --> S5_3
    fp --> S5_3
    findings --> S5_3
    ss --> S5_3

    tm --> S5_4
    fp --> S5_4
    ui --> S5_4

    tm --> S5_5
    fp --> S5_5
    findings --> S5_5
    ss --> S5_5

    fp --> S5_6
    inv --> S5_6
    prov --> S5_6
    findings --> S5_6

    tm --> S5_7
    fp --> S5_7
    findings --> S5_7

    fp --> S5_8
    tm --> S5_8
    ec --> S5_8

    %% All subphases feed 5.9
    S5_1 --> S5_9
    S5_2 --> S5_9
    S5_3 --> S5_9
    S5_4 --> S5_9
    S5_5 --> S5_9
    S5_6 --> S5_9
    S5_7 --> S5_9
    S5_8 --> S5_9

    %% 5.9 also updates upstream files
    S5_9 -.->|violations promote to| findings
    S5_9 -.->|discovered invariants update| ui

    subgraph "Phase 5 Outputs"
        out_tr["test-results.json → 6.1, 7.1, 8.1"]
        out_fb["findings.json updated<br/>(violations from tests)"]
    end

    tr --> out_tr

    %% Feedback loop
    feedback["Feedback → Phase 4<br/>(test violations needing<br/>manual confirmation)"]
    S5_9 -.-> feedback
```
