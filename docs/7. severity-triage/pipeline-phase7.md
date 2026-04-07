# Phase 7 — Severity Triage Internal Pipeline

```mermaid
graph TD
    subgraph "Phase Inputs"
        vf["validated-findings.json"]
        tr["test-results.json"]
        tm["threat-model.json"]
        scope["scope.json"]
    end

    %% ───────────────────────────────────────
    %% 7A — Automated Severity Prep (unattended)
    %% ───────────────────────────────────────
    subgraph "7A — Automated Severity Prep"
        A1["7A.1 Impact Categorisation"]
        A2["7A.2 Triage Pre-Fill"]
        A3["7A.3 Confidence Auto-Score"]
        A4["7A.4 Platform Rubric Lookup"]
    end

    vf --> A1
    tr --> A1
    vf --> A2
    tm --> A2
    vf --> A3
    scope --> A4

    A1 --> sp["severity-prep.json"]
    A2 --> sp
    A3 --> sp
    A4 --> sp

    %% ───────────────────────────────────────
    %% 7B — Semi-Automated Calibration (auditor + tools)
    %% ───────────────────────────────────────
    subgraph "7B — Semi-Automated Calibration"
        B1["7B.1 Severity Suggestion"]
        B2["7B.2 Chain Detection"]
        B3["7B.3 Condition Annotation"]
        B4["7B.4 Design vs Implementation Flag"]
        B5["7B.5 Calibration Mistake Check"]
    end

    sp --> B1
    vf --> B2
    vf --> B3
    vf --> B4
    sp --> B5

    B1 --> sc["severity-calibration.json"]
    B2 --> sc
    B3 --> sc
    B4 --> sc
    B5 --> sc

    %% ───────────────────────────────────────
    %% 7C — Manual Severity Judgment (auditor)
    %% ───────────────────────────────────────
    subgraph "7C — Manual Severity Judgment"
        direction TB
        subgraph "Core Judgment"
            C1["7C.1 Final Severity Judgment"]
            C2["7C.2 Assumption Validation"]
        end
        subgraph "Special Cases"
            C3["7C.3 Chain Severity Assignment"]
            C4["7C.4 Platform Overrides"]
            C5["7C.5 Edge-Case Re-Grading"]
        end
    end

    sc --> C1
    sc --> C2
    sc --> C3
    sc --> C4
    sc --> C5

    %% Phase inputs routed directly to lanes that need them
    tm --> C2
    scope --> C4

    %% 7C outputs
    C1 --> tf["triaged-findings.json"]
    C3 --> tf
    C4 --> tf
    C5 --> tf

    subgraph "Downstream Consumers"
        out_tf["triaged-findings.json → 8.1, 9.1"]
    end

    tf --> out_tf
```
