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
        tm["threat-model.json<br/>(riskClusters, hypotheses, invariants)"]
    end

    subgraph "3.1 Static Analysis"
        S3_1["3.1 Static Analysis"]
        S3_1_1["3.1.1 Standard Analyzers<br/>(Slither, Aderyn, Wake, Solhint)"]
        S3_1_2["3.1.2 Custom Pattern Matching<br/>(Semgrep, custom Slither)<br/>+ dos-griefing, flash-loan,<br/>accumulation, metamorphic rules"]
        S3_1_3["3.1.3 Bytecode / EVM Analysis<br/>(heimdall, Panoramix, whatsabi)"]
        S3_1_4["3.1.4 Visualization & Architecture<br/>(sol2uml, Surya)"]
        sa["static-analysis.json"]
        S3_1_1 --> sa
        S3_1_2 --> sa
        S3_1_3 --> sa
        S3_1_4 -.->|architecture views| sa
    end

    subgraph "3.2 Triage Protocol (Tiers 3B + 3C)"
        S3_2["3.2 Triage Protocol"]
        S3_2_1["3B: 3.2.1 Triage Workflow<br/>(SARIF correlation + dedup<br/>+ severity normalization<br/>+ taint/reachability)"]
        S3_2_5["3B: 3.2.5 Symbolic-Execution Triage<br/>(counterexample / timeout /<br/>unreachable disposition)"]
        S3_2_2["3B: 3.2.2 Cross-Referencing<br/>(+ hypothesis & invariant matching)"]
        S3_2_3["3C: 3.2.3 False Positive Classification<br/>(taint/reachability confirm-vs-dismiss)"]
        S3_2_4["3C: 3.2.4 Triage Output"]
        tri["triage.json"]
        S3_2_5 --> S3_2_1
        S3_2_1 --> S3_2_2 --> S3_2_3 --> S3_2_4
        S3_2_4 --> tri
    end

    subgraph "3.3 Coverage Analysis"
        S3_3["3.3 Coverage Analysis"]
        S3_3_cov["forge coverage / hardhat coverage<br/>(line, branch, function)"]
        S3_3_lcov["LCOV per-function zero-coverage"]
        S3_3_gambit["3.3.1 Gambit mutation testing<br/>(mutation kill rate)"]
        S3_3_gas["3.3.2 Forge gas snapshot<br/>(gas-cost outliers)"]
        cov["coverage-analysis.json"]
        S3_3_cov --> cov
        S3_3_lcov --> cov
        S3_3_gambit --> cov
        S3_3_gas --> cov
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

    %% Inputs → 3.3
    fp --> S3_3
    as --> S3_3

    %% 3.3 feeds triage (zero-coverage promotes findings)
    cov -.->|zero-coverage files| S3_2_2

    subgraph "Phase 3 Outputs"
        out_sa["static-analysis.json<br/>(raw scanner results + toolAvailability)"]
        out_tri["triage.json → 4.x, 5.x<br/>(confirmedLeads, suspicious, dismissed<br/>+ severity, dasp10Category)"]
        out_cov["coverage-analysis.json → 4.x, 5.x<br/>(zeroCoverage, lowBranch, mutationScore)"]
    end

    sa --> out_sa
    tri --> out_tri
    cov --> out_cov
```
