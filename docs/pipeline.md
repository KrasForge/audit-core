# Smart Contract Audit JSON Pipeline

```mermaid
graph TD
    subgraph "Phase 0 — Scoping"
        S0_1[scope.json]
        S0_2[provenance.json]
        S0_3[target-profile.json]
    end

    subgraph "Phase 1 — Fingerprinting"
        S1_1[environment.json]
        S1_2[fingerprint.json]
        S1_3[actors.json]
        S1_4[value-flow.json]
        S1_5[attack-surface.json]
        S1_6[recon.json]
        S1_7[visualizations.json]
        S1_8[graph-analysis.json]
    end

    subgraph "Phase 2 — Threat Modeling"
        S2_1[threat-model.json]
        S2_2[invariants.json]
    end

    subgraph "Phase 3 — Automated Triage"
        S3_1[static-analysis.json]
        S3_2[triage.json]
    end

    subgraph "Phase 4 — Manual Review"
        S4_1[findings.json]
        S4_2[suspicious-sites.json]
        S4_3[exploit-candidates.json]
        S4_4[untested-invariants.json]
    end

    subgraph "Phase 5 — Dynamic Analysis"
        S5_1[test-results.json]
    end

    subgraph "Phase 6 — Exploit Development"
        S6_1[validated-findings.json]
    end

    subgraph "Phase 7 — Severity Triage"
        S7_1[triaged-findings.json]
    end

    subgraph "Phase 8 — Reporting"
        S8_1[report.json]
    end

    subgraph "Phase 9 — Remediation"
        S9_1[remediation.json]
    end

    subgraph "Phase 10 — Monitoring"
        S10_1[monitoring.json]
    end

    %% Phase 0 → Phase 1
    S0_1 --> S1_1
    S0_2 --> S1_6
    S0_3 --> S1_2

    %% Phase 1 → Phase 2
    S1_2 --> S2_1
    S1_3 --> S2_1
    S1_4 --> S2_1
    S1_5 --> S2_1
    S1_6 --> S2_1
    S1_7 --> S2_1
    S1_8 --> S2_1
    S2_1 -.->|invariants extracted| S2_2

    %% Phase 2 → Phase 3
    S2_1 --> S3_1
    S1_5 --> S3_1
    S1_8 --> S3_2
    S3_1 --> S3_2

    %% Phase 2+3 → Phase 4
    S2_1 --> S4_1
    S2_2 --> S4_1
    S1_3 --> S4_1
    S1_4 --> S4_1
    S3_2 --> S4_1
    S4_1 -.->|unfirmed sites| S4_2
    S4_1 -.->|exploit-ready| S4_3
    S4_1 -.->|coverage gaps| S4_4

    %% Phase 4 → Phase 5
    S4_1 --> S5_1
    S4_2 --> S5_1
    S4_4 --> S5_1
    S2_2 --> S5_1
    S4_3 --> S5_1
    S5_1 -.->|violations| S4_1

    %% Phase 4+5 → Phase 6
    S4_1 --> S6_1
    S5_1 --> S6_1
    S4_3 --> S6_1

    %% Phase 6 → Phase 7
    S6_1 --> S7_1
    S5_1 --> S7_1

    %% Phase 7 → Phase 8
    S7_1 --> S8_1

    %% Phase 8 → Phase 9
    S8_1 --> S9_1

    %% Phase 9 → Phase 10
    S9_1 --> S10_1
```

## Per-Phase Internal Pipelines

Each phase has a detailed internal pipeline diagram showing subphase data flow:

| Phase | Diagram |
|-------|---------|
| 0 — Scoping | [pipeline-phase0.md](0.%20scoping/pipeline-phase0.md) |
| 1 — Fingerprinting | [pipeline-phase1.md](1.%20fingerprinting/pipeline-phase1.md) |
| 2 — Threat Modeling | [pipeline-phase2.md](2.%20threat-modeling/pipeline-phase2.md) |
| 3 — Automated Triage | [pipeline-phase3.md](3.%20automated-triage/pipeline-phase3.md) |
| 4 — Manual Review | [pipeline-phase4.md](4.%20manual-review/pipeline-phase4.md) |
| 5 — Dynamic Analysis | [pipeline-phase5.md](5.%20dynamic-analysis/pipeline-phase5.md) |
| 6 — Exploit Development | [pipeline-phase6.md](6.%20exploit-development/pipeline-phase6.md) |
| 7 — Severity Triage | [pipeline-phase7.md](7.%20severity-triage/pipeline-phase7.md) |
| 8 — Reporting | [pipeline-phase8.md](8.%20reporting/pipeline-phase8.md) |
| 9 — Remediation | [pipeline-phase9.md](9.%20remediation/pipeline-phase9.md) |
| 10 — Monitoring | [pipeline-phase10.md](10.%20monitoring/pipeline-phase10.md) |
