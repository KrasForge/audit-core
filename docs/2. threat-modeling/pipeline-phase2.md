# Phase 2 — Threat Modeling Internal Pipeline

```mermaid
graph TD
    subgraph "Phase 1 Inputs"
        fp["fingerprint.json"]
        act["actors.json"]
        vf["value-flow.json"]
        as["attack-surface.json"]
        recon["recon.json"]
    end

    subgraph "Phase 0 Inputs"
        tp["target-profile.json"]
    end

    subgraph "2.1 Threat Modeling"
        S2_1["2.1 Threat Modeling"]
        S2_1_1["2.1.1 Trust Boundaries<br/><small>+ L2/chain, transient, CREATE2</small>"]
        S2_1_2["2.1.2 Boundary Analysis<br/><small>+ flash loan, read-only reentr, DoS</small>"]
        S2_1_3["2.1.3 Environment Assumptions<br/><small>+ chainChecks, EIP-1153, PUSH0</small>"]
        S2_1_4["2.1.4 Tooling Selection"]
        S2_1_5["2.1.5 STRIDE for Contracts"]
        S2_1_6["2.1.6 Attack-Tree Construction"]
        S2_1_7["2.1.7 Adversary-Capability Taxonomy"]
        S2_1_1 --> S2_1_2 --> S2_1_3
        S2_1_4 -.->|supports| S2_1_1
        S2_1_5 -.->|per-element lens| S2_1_2
        S2_1_6 -.->|top-down goals| S2_1_2
        S2_1_7 -.->|weakest actor / capital| S2_1_1
    end

    subgraph "2.2 Review Planning"
        S2_2["2.2 Review Planning & Prioritization<br/><small>+ DoS/griefing vectors</small>"]
        S2_2_q["reviewQueue[], traceSpecs[]"]
        S2_2 --> S2_2_q
    end

    subgraph "2.3 Spec Reconstruction"
        S2_3["2.3 Spec Reconstruction<br/><small>+ flash loan, rounding, state machine</small>"]
        S2_3_inv["flowSpecs[], specDriftFindings[]"]
        S2_3 --> S2_3_inv
    end

    subgraph "2.4 Aggregation"
        S2_4["2.4 Threat Modeling Outputs<br/><small>+ escalation paths, accumulation</small>"]
        tm["threat-model.json"]
        inv["invariants.json"]
        S2_4 --> tm
        S2_4 --> inv
    end

    %% Phase 1 → 2.1
    fp --> S2_1
    act --> S2_1
    as --> S2_1
    recon --> S2_1

    %% Phase 0 → 2.1
    tp --> S2_1

    %% 2.1 outputs feed 2.2 and 2.3
    S2_1_3 --> S2_2
    S2_1_3 --> S2_3

    %% Phase 1 → 2.2
    fp --> S2_2
    act --> S2_2
    as --> S2_2
    tp --> S2_2

    %% Phase 1 → 2.3
    fp --> S2_3
    vf --> S2_3
    act --> S2_3
    as --> S2_3
    recon --> S2_3

    %% All subphases → 2.4 aggregation
    S2_1_3 --> S2_4
    S2_2_q --> S2_4
    S2_3_inv --> S2_4

    subgraph "Phase 2 Outputs"
        out_tm["threat-model.json → 3.1, 3.2, 4.x, 5.x, 6.1"]
        out_inv["invariants.json → 4.1–4.8, 5.3, 5.4"]
    end

    tm --> out_tm
    inv --> out_inv
```
