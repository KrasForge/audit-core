# Phase 8 — Reporting Internal Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        tf["triaged-findings.json"]
        scope["scope.json"]
        fp["fingerprint.json"]
        tm["threat-model.json"]
        tr["test-results.json"]
        vf["validated-findings.json"]
    end

    subgraph "8.1 Report Structure"
        S8_1["8.1 Report Structure"]
        S8_1_rs["Executive summary<br/>Methodology<br/>Findings table<br/>Appendices"]
    end

    subgraph "8.2 Finding Packaging"
        S8_2["8.2 Finding Packaging"]
        S8_2_fp["Title · Severity · Description<br/>Impact · PoC · Recommendation<br/>References"]
    end

    subgraph "8.3 Platform Packaging"
        S8_3["8.3 Platform Packaging"]
        S8_3_pp["Format for Code4rena /<br/>Sherlock / Immunefi /<br/>private engagement"]
    end

    subgraph "8.4 Submission Strategy"
        S8_4["8.4 Submission Strategy"]
        S8_4_ss["Timing · Ordering<br/>Grouping · Dedup awareness"]
    end

    subgraph "8.5 Dispute Handling"
        S8_5["8.5 Dispute Handling"]
        S8_5_dh["Rebuttals · Escalations<br/>Evidence addenda"]
    end

    subgraph "Phase 8 Output"
        rpt["report.json"]
    end

    %% Input routing
    tf --> S8_1
    scope --> S8_1
    fp --> S8_1
    tm --> S8_1
    tr --> S8_1
    vf --> S8_1

    %% Sequential flow
    S8_1 --> S8_2 --> S8_3 --> S8_4
    S8_4 --> rpt

    %% Dispute handling is post-submission
    rpt --> S8_5
    S8_5 -.->|amendments| rpt

    subgraph "Downstream Consumers"
        out_rpt["report.json → 9.1"]
    end

    rpt --> out_rpt
```
