# Phase 4 — Review Pipeline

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
        ca["coverage-analysis.json"]
        syn["phase3-synthesis.json"]
    end

    %% ───────────────────────────────────────
    %% 4A — Automated Review Prep (unattended)
    %% ───────────────────────────────────────
    subgraph "4A — Automated Review Prep"
        A1["4A.1 Transfer Site Mapping"]
        A2["4A.2 Auth Surface Extraction"]
        A3["4A.3 Dependency CVE Scan"]
        A4["4A.4 Upgradeability Safety Check"]
        A5["4A.5 Gas/DoS Pattern Scan"]
        A6["4A.6 Phase 3 Synthesis Bridge"]
    end

    fp --> A1
    vf --> A1
    fp --> A2
    act --> A2
    as --> A3
    fp --> A3
    fp --> A4
    scope --> A4
    fp --> A5
    syn --> A6

    A1 --> rp["review-prep.json"]
    A2 --> rp
    A3 --> rp
    A4 --> rp
    A5 --> rp
    A6 --> rp

    %% ───────────────────────────────────────
    %% 4B — Semi-Automated Analysis (auditor + tools)
    %% ───────────────────────────────────────
    subgraph "4B — Semi-Automated Analysis"
        B1["4B.1 Accounting Equation Extraction"]
        B2["4B.2 Differential Review Prep"]
        B3["4B.3 MEV Surface Detection"]
        B4["4B.4 Coverage-Gap Aggregation"]
        B5["4B.5 Fuzz Scaffold Generation"]
        B6["4B.6 Attack Checklist Generation"]
        B7["4B.7 Off-Chain Actor Mapping"]
        B8["4B.8 Cross-Contract Accounting"]
    end

    rp --> B1
    vf --> B1
    inv --> B1
    rp --> B2
    prov --> B2
    tp --> B2
    rp --> B3
    tm --> B3
    tri --> B4
    tm --> B4
    as --> B4
    ca --> B4
    rp --> B5
    inv --> B5
    rp --> B6
    tm --> B6
    tp --> B6
    rp --> B7
    act --> B7

    B1 --> rw["review-workspace.json"]
    B2 --> rw
    B3 --> rw
    B4 --> rw
    B5 --> rw
    B6 --> rw
    B7 --> rw

    %% ───────────────────────────────────────
    %% 4C — Manual Code Review (auditor)
    %% ───────────────────────────────────────
    subgraph "4C — Manual Code Review"
        direction TB
        subgraph "Primary Lanes"
            C1["4C.1 Value-Flow Tracing"]
            C2["4C.2 Accounting Review"]
            C3["4C.3 Authorization Review"]
            C4["4C.4 External Dependency Review"]
            C15["4C.15 Business-Logic / Spec-Conformance"]
            C16["4C.16 Reentrancy / External-Call"]
        end
        subgraph "Structural Lanes"
            C5["4C.5 Economic / Game-Theoretic"]
            C6["4C.6 Lifecycle & State Review"]
            C7["4C.7 Upgradeability Review"]
            C8["4C.8 Async Composition"]
        end
        subgraph "Cross-Cutting Lanes"
            C9["4C.9 Differential Review"]
            C10["4C.10 Attack-Driven Analysis"]
            C11["4C.11 Off-Chain Operator Review"]
            C12["4C.12 MEV / Sequencing"]
            C13["4C.13 Gas / DoS / Scalability"]
            C14["4C.14 Coverage-Gap Review"]
            C17["4C.17 Oracle Manipulation"]
            C18["4C.18 Signature / Replay"]
        end
    end

    rw --> C1
    rw --> C2
    rw --> C3
    rw --> C4
    rw --> C5
    rw --> C6
    rw --> C7
    rw --> C8
    rw --> C9
    rw --> C10
    rw --> C11
    rw --> C12
    rw --> C13
    rw --> C14
    rw --> C15
    rw --> C16
    rw --> C17
    rw --> C18

    %% Phase inputs routed directly to lanes that need them
    vf --> C1
    tm --> C1
    vf --> C2
    tm --> C5
    recon --> C5
    tm --> C6
    tm --> C8
    as --> C8
    fp --> C12
    fp --> C13
    tm --> C15
    inv --> C15
    vf --> C16
    tri --> C16
    fp --> C17
    tri --> C17
    tri --> C18
    as --> C18

    subgraph "Phase 4 Outputs"
        findings["findings.json"]
        ss["suspicious-sites.json"]
        ec["exploit-candidates.json"]
        ui["untested-invariants.json"]
    end

    C1 --> findings
    C2 --> findings
    C3 --> findings
    C4 --> findings
    C5 --> findings
    C6 --> findings
    C7 --> findings
    C8 --> findings
    C9 --> findings
    C10 --> findings
    C11 --> findings
    C12 --> findings
    C13 --> findings
    C14 --> findings
    C15 --> findings
    C16 --> findings
    C17 --> findings
    C18 --> findings

    C14 --> ss
    C14 --> ec
    C14 --> ui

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

    feedback["Phase 5 test violations<br/>feed back into findings.json"]
    feedback -.->|feedback loop| findings
```
