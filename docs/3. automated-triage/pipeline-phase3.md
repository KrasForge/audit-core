# Phase 3 — Automated Triage Internal Pipeline

```mermaid
graph TD
    subgraph "Phase 0 Inputs"
        scope["scope.json"]
    end

    subgraph "Phase 1 Inputs"
        fp["fingerprint.json"]
        as["attack-surface.json"]
    end

    subgraph "Phase 2 Inputs"
        tm["threat-model.json"]
    end

    subgraph "3.1 Static Analysis"
        S3_1["3.1 Static Analysis"]
        S3_1_1["3.1.1 Standard Analyzers<br/>(Slither, Aderyn, Wake, Solhint)"]
        S3_1_2["3.1.2 Custom Pattern Matching<br/>(Semgrep, custom Slither)"]
        S3_1_3["3.1.3 Bytecode / EVM Analysis<br/>(heimdall, Panoramix, whatsabi)"]
        S3_1_4["3.1.4 Visualization & Architecture<br/>(sol2uml, Surya)"]
        sa["static-analysis.json"]
        S3_1_1 --> sa
        S3_1_2 --> sa
        S3_1_3 --> sa
        S3_1_4 -.->|architecture views| sa
    end

    subgraph "3.2 Triage Protocol"
        S3_2["3.2 Triage Protocol"]
        S3_2_1["3.2.1 Triage Workflow"]
        S3_2_2["3.2.2 Cross-Referencing"]
        S3_2_3["3.2.3 False Positive Classification"]
        S3_2_4["3.2.4 Triage Output"]
        tri["triage.json"]
        S3_2_1 --> S3_2_2 --> S3_2_3 --> S3_2_4
        S3_2_4 --> tri
    end

    %% Inputs → 3.1
    scope --> S3_1
    fp --> S3_1
    as --> S3_1
    tm --> S3_1

    %% 3.1 → 3.2
    sa --> S3_2

    %% Phase 2 informs triage cross-referencing
    tm --> S3_2_2
    fp --> S3_2_2

    subgraph "Phase 3 Outputs"
        out_sa["static-analysis.json<br/>(raw scanner results)"]
        out_tri["triage.json → 4.x, 5.x<br/>(confirmedLeads, suspicious, dismissed)"]
    end

    sa --> out_sa
    tri --> out_tri
```
