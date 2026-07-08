# Phase 0 — Scoping Internal Pipeline

```mermaid
graph TD
    subgraph "External Inputs"
        client[Client / Competition Page]
    end

    subgraph "0.9 Client Intake & Readiness Gate"
        S0_9["0.9 Client Intake"]
        intake["intake.json"]
        S0_9 --> intake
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

    subgraph "0.5 Effort Estimation"
        S0_5["0.5 Effort Estimation (SLOC × complexity)"]
        eff["effort-estimate.json"]
        S0_5 --> eff
    end

    subgraph "0.6 Deployment Enumeration"
        S0_6["0.6 Deployment-Chain & Instance Enumeration"]
        depset["deployment-set.json"]
        S0_6 --> depset
    end

    subgraph "0.7 SBOM & Lockfile Ingestion"
        S0_7["0.7 SBOM & Lockfile Ingestion"]
        sbom["sbom.json"]
        S0_7 --> sbom
    end

    subgraph "0.8 Rules of Engagement"
        S0_8["0.8 Rules of Engagement & Legal Logistics"]
        terms["engagement-terms.json"]
        S0_8 --> terms
    end

    %% External → intake → 0.1
    client --> S0_9
    intake --> S0_1

    %% 0.1 → 0.2 (scope defines what to verify)
    scope --> S0_2

    %% 0.1 → 0.3 (scope informs target selection)
    client --> S0_3

    %% Extended sub-phases consume scope
    scope --> S0_5
    scope --> S0_6
    scope --> S0_7
    scope --> S0_8

    %% 0.6 back-fills chains/addresses into scope
    depset -.->|back-fills chains/addresses| scope
    %% 0.7 consumes provenance pins; 0.8 consumes the effort/window estimate
    prov --> S0_7
    eff --> S0_8

    %% 0.4 provides the schema for scope.json; consumes the extended artifacts
    S0_4 -.->|schema| scope
    depset --> S0_4
    sbom --> S0_4
    terms --> S0_4

    subgraph "Phase 0 Outputs → downstream"
        out_intake["intake.json → 0.1, 0.4"]
        out_scope["scope.json → 1.1, 1.2, 1.5, 1.6, 3.1, 9.2"]
        out_prov["provenance.json → 1.2, 1.6, 4.9, 9.2"]
        out_tp["target-profile.json → 2.1, 2.2"]
        out_eff["effort-estimate.json → 0.8, 0.9, 2.2, 4"]
        out_depset["deployment-set.json → 0.4, 1.2.1, 1.3, 9.2"]
        out_sbom["sbom.json → 0.2, 0.4, 1.2.4"]
        out_terms["engagement-terms.json → 0.4, 8, 9"]
    end

    intake --> out_intake
    scope --> out_scope
    prov --> out_prov
    tp --> out_tp
    eff --> out_eff
    depset --> out_depset
    sbom --> out_sbom
    terms --> out_terms
```
