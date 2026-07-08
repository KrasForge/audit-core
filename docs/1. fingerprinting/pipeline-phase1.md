# Phase 1 — Fingerprinting Internal Pipeline

```mermaid
graph TD
    subgraph "Phase 0 Inputs"
        scope[scope.json]
        prov[provenance.json]
    end

    subgraph "1.1 Environment Setup"
        S1_1[1.1 Environment Setup]
        S1_1_3["1.1.3 L2/Chain-Specific Check"]
        env[environment.json]
        S1_1 --> env
        S1_1_3 --> env
    end

    subgraph "1.2 Five-Pass Code Read + Deep-Dives"
        S1_2_1["1.2.1 Pass 1: Surface Scan"]
        S1_2_2["1.2.2 Pass 2: Control-Plane"]
        S1_2_3["1.2.3 Pass 3: Value-Flow"]
        S1_2_4["1.2.4 Pass 4: Dependencies"]
        S1_2_5["1.2.5 Pass 5: Test Scan"]
        S1_2_6["1.2.6 ERC/Interface Conformance"]
        S1_2_7["1.2.7 Assembly/Yul Inventory"]
        S1_2_1 --> S1_2_2 --> S1_2_3 --> S1_2_4 --> S1_2_5
        S1_2_1 --> S1_2_6
        S1_2_1 --> S1_2_7
    end

    subgraph "1.3 Bytecode-Only"
        S1_3["1.3 Bytecode Fingerprinting"]
    end

    subgraph "1.4 Fingerprinting Questions"
        S1_4["1.4 Q1–Q20"]
    end

    subgraph "1.5 Coverage"
        S1_5["1.5 Coverage Analysis"]
    end

    subgraph "1.6 Recon"
        S1_6["1.6 Documentation & Ecosystem Recon"]
        S1_6_6["1.6.6 Live On-Chain State Recon"]
        S1_6_7["1.6.7 Off-Chain Infra Fingerprinting"]
    end

    subgraph "1.7 Visualization"
        S1_7["1.7 Architecture Visualization"]
        S1_7_5["1.7.5 Graph Analysis"]
        S1_7 --> S1_7_5
    end

    subgraph "Phase 1 Outputs"
        fp[fingerprint.json]
        act[actors.json]
        vf[value-flow.json]
        as[attack-surface.json]
        recon[recon.json]
        viz[visualizations.json]
        ga[graph-analysis.json]
    end

    %% Phase 0 → 1.1
    scope --> S1_1
    prov --> S1_1

    %% 1.1 → 1.2 passes
    env --> S1_2_1
    scope --> S1_2_1
    scope --> S1_2_4

    %% 1.2 passes + deep-dives → fingerprint.json
    S1_2_1 --> fp
    S1_2_2 --> fp
    S1_2_3 --> fp
    S1_2_4 --> fp
    S1_2_5 --> fp
    S1_2_6 --> fp
    S1_2_7 --> fp

    %% 1.3 → fingerprint.json
    scope --> S1_3
    S1_3 --> fp

    %% fingerprint.json → Q1–Q20 → split outputs
    fp --> S1_4
    S1_4 --> act
    S1_4 --> vf
    S1_4 --> as

    %% 1.5 coverage
    fp --> S1_5
    env --> S1_5
    S1_5 --> as

    %% 1.6 recon
    scope --> S1_6
    fp --> S1_6
    prov --> S1_6
    S1_6 --> recon

    %% 1.6.6 live on-chain state → environment.json
    scope --> S1_6_6
    fp --> S1_6_6
    S1_6_6 --> env

    %% 1.6.7 off-chain infra → actors.json
    scope --> S1_6_7
    fp --> S1_6_7
    S1_6_7 --> act

    %% 1.7 visualization
    S1_7 --> viz

    %% 1.7.5 graph analysis
    viz --> S1_7_5
    fp --> S1_7_5
    act --> S1_7_5
    as --> S1_7_5
    vf --> S1_7_5
    S1_7_5 --> ga
```
