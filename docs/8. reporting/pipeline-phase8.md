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

    %% ───────────────────────────────────────
    %% 8A — Automated Report Prep (unattended)
    %% ───────────────────────────────────────
    subgraph "8A — Automated Report Prep"
        A1["8A.1 Report Skeleton Generation"]
        A2["8A.2 Finding ID Assignment"]
        A3["8A.3 Finding Template Pre-Fill"]
        A4["8A.4 Platform Template Selection"]
        A5["8A.5 Submission Order Pre-Sort"]
    end

    scope --> A1
    fp --> A1
    tr --> A1
    tf --> A2
    tf --> A3
    scope --> A4
    tf --> A5

    A1 --> rp["report-prep.json"]
    A2 --> rp
    A3 --> rp
    A4 --> rp
    A5 --> rp

    %% ───────────────────────────────────────
    %% 8B — Semi-Automated Report Validation (auditor + tools)
    %% ───────────────────────────────────────
    subgraph "8B — Semi-Automated Report Validation"
        B1["8B.1 Report Hardening Checks"]
        B2["8B.2 Finding Completeness Validation"]
        B3["8B.3 Packaging Mistake Detection"]
        B4["8B.4 Platform Compliance Check"]
        B5["8B.5 Dispute Pre-Preparation"]
    end

    rp --> B1
    rp --> B2
    rp --> B3
    rp --> B4
    scope --> B4
    rp --> B5
    tm --> B5
    tf --> B5

    B1 --> rv["report-validation.json"]
    B2 --> rv
    B3 --> rv
    B4 --> rv
    B5 --> rv

    %% ───────────────────────────────────────
    %% 8C — Manual Report Writing (auditor)
    %% ───────────────────────────────────────
    subgraph "8C — Manual Report Writing"
        direction TB
        subgraph "Writing"
            C1["8C.1 Executive Summary & System Overview"]
            C2["8C.2 Finding Prose Polishing"]
        end
        subgraph "Submission"
            C3["8C.3 Platform-Specific Nuance"]
            C4["8C.4 Submission Timing & Tactics"]
        end
        subgraph "Post-Submission"
            C5["8C.5 Dispute Handling"]
        end
    end

    rv --> C1
    rv --> C2
    rv --> C3
    rv --> C4

    %% Phase inputs routed directly to lanes that need them
    fp --> C1
    tm --> C1
    vf --> C2
    scope --> C4

    %% 8C outputs
    C4 --> rpt["report.json"]
    rpt --> C5
    C5 -.->|amendments| rpt

    subgraph "Downstream Consumers"
        out_rpt["report.json → 9.1"]
    end

    rpt --> out_rpt
```
