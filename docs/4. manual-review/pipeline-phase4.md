# Phase 4 — Manual Review Internal Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        vf["value-flow.json"]
        fp["fingerprint.json"]
        act["actors.json"]
        as["attack-surface.json"]
        tm["threat-model.json"]
        inv["invariants.json"]
        tri["triage.json"]
        recon["recon.json"]
        scope["scope.json"]
        prov["provenance.json"]
        tp["target-profile.json"]
    end

    subgraph "Manual Review Lanes"
        S4_1["4.1 Value-Flow Tracing"]
        S4_2["4.2 Accounting Review"]
        S4_3["4.3 Authorization Review"]
        S4_4["4.4 External Dependency Review"]
        S4_5["4.5 Economic / Game-Theoretic"]
        S4_6["4.6 Lifecycle & State Review"]
        S4_7["4.7 Upgradeability Review"]
        S4_8["4.8 Async Composition Analysis"]
        S4_9["4.9 Differential Review"]
        S4_10["4.10 Attack-Driven Analysis"]
        S4_11["4.11 Off-Chain Operator Review"]
        S4_12["4.12 MEV / Sequencing / Ordering"]
        S4_13["4.13 Gas / DoS / Scalability"]
        S4_14["4.14 Coverage-Gap Review"]
    end

    %% Input routing to lanes
    vf --> S4_1
    tm --> S4_1
    inv --> S4_1
    tri --> S4_1

    vf --> S4_2
    fp --> S4_2
    tm --> S4_2
    inv --> S4_2
    tri --> S4_2

    act --> S4_3
    fp --> S4_3
    tm --> S4_3
    inv --> S4_3
    tri --> S4_3

    as --> S4_4
    fp --> S4_4
    tm --> S4_4
    tri --> S4_4

    fp --> S4_5
    as --> S4_5
    vf --> S4_5
    tm --> S4_5
    inv --> S4_5
    recon --> S4_5

    fp --> S4_6
    tm --> S4_6
    inv --> S4_6

    fp --> S4_7
    act --> S4_7
    tm --> S4_7
    inv --> S4_7
    scope --> S4_7

    as --> S4_8
    fp --> S4_8
    tm --> S4_8

    as --> S4_9
    fp --> S4_9
    prov --> S4_9
    tp --> S4_9

    fp --> S4_10
    as --> S4_10
    tp --> S4_10
    tm --> S4_10

    act --> S4_11
    tm --> S4_11

    fp --> S4_12
    tm --> S4_12

    fp --> S4_13
    tm --> S4_13

    as --> S4_14
    tm --> S4_14
    tri --> S4_14

    subgraph "Phase 4 Outputs"
        findings["findings.json<br/>(all lanes append)"]
        ss["suspicious-sites.json"]
        ec["exploit-candidates.json"]
        ui["untested-invariants.json"]
    end

    %% All lanes → findings.json
    S4_1 --> findings
    S4_2 --> findings
    S4_3 --> findings
    S4_4 --> findings
    S4_5 --> findings
    S4_6 --> findings
    S4_7 --> findings
    S4_8 --> findings
    S4_9 --> findings
    S4_10 --> findings
    S4_11 --> findings
    S4_12 --> findings
    S4_13 --> findings
    S4_14 --> findings

    %% 4.14 produces supplementary outputs
    S4_14 --> ss
    S4_14 --> ec
    S4_14 --> ui

    subgraph "Downstream Consumers"
        out_f["findings.json → 5.x, 6.1"]
        out_ss["suspicious-sites.json → 5.3, 5.5"]
        out_ec["exploit-candidates.json → 5.2, 5.8"]
        out_ui["untested-invariants.json → 5.4"]
    end

    findings --> out_f
    ss --> out_ss
    ec --> out_ec
    ui --> out_ui

    %% Feedback loop from Phase 5
    feedback["Phase 5 test violations<br/>feed back into findings.json"]
    feedback -.->|feedback loop| findings
```
