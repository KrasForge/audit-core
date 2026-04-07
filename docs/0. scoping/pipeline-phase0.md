# Phase 0 — Scoping Internal Pipeline

```mermaid
graph TD
    subgraph "External Inputs"
        client[Client / Competition Page]
    end

    subgraph "0.1 Engagement Scoping"
        S0_1["0.1 Engagement Scoping"]
        scope["scope.json"]
        S0_1 --> scope
    end

    subgraph "0.2 Code Provenance Check"
        S0_2["0.2 Code Provenance Check"]
        prov["provenance.json"]
        S0_2 --> prov
    end

    subgraph "0.3 Target Selection"
        S0_3["0.3 Competition / Bounty Target Selection"]
        tp["target-profile.json"]
        S0_3 --> tp
    end

    subgraph "0.4 Scope Document Template"
        S0_4["0.4 Scope Document Template"]
    end

    %% External → 0.1
    client --> S0_1

    %% 0.1 → 0.2 (scope defines what to verify)
    scope --> S0_2

    %% 0.1 → 0.3 (scope informs target selection)
    client --> S0_3

    %% 0.4 provides the schema for scope.json
    S0_4 -.->|schema| scope

    subgraph "Phase 0 Outputs → Phase 1"
        out_scope["scope.json → 1.1, 1.2, 1.5, 1.6, 3.1, 9.2"]
        out_prov["provenance.json → 1.2, 1.6, 4.9, 9.2"]
        out_tp["target-profile.json → 2.1, 2.2"]
    end

    scope --> out_scope
    prov --> out_prov
    tp --> out_tp
```
