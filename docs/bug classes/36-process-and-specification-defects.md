# 36. Process / Specification Defects

> **Status: WIRED (`process-defect`).** These are not code bugs, so there is no
> heavy *detector*; each row is *observed* by an existing pipeline phase (Phase 0
> intake, Phase 2.3 spec reconstruction, the 4.15 spec-conformance review). The
> `process-defect-scan` pass (Phase 3.1.48) turns those observations into explicit,
> first-class `process-defect` findings so a missing spec / threat model / NatSpec
> surfaces in the report instead of staying implicit in a phase gate. This file is a
> catalog-completeness entry added for parity with EEA EthTrust v3, the only one of
> the three standards that makes the machine-unauditable documentation layer explicit.

Certification-relevant defect types with no SCWE / OWASP code-bug equivalent.
Canonical bug class ID: `process-defect`. Findings are emitted at
**low / informational** (certification-style) severity — e.g. "no threat-model
documentation provided" — so they never pollute critical/high triage.

| # | Defect Type | EthTrust v3 | Touched by (phase, not a finding) |
|---|---|---|---|
| 36.1 | No business-logic specification | [Q] Document Contract Logic | Phase 0 intake gate; Phase 2.3 spec reconstruction |
| 36.2 | No system-architecture documentation | [Q] Document System Architecture | Phase 1 actors; Phase 2 threat model |
| 36.3 | No threat-model documentation | [Q] Document Threat Models | Phase 2.1 threat modeling |
| 36.4 | Implementation diverges from documentation | [Q] Implement as Documented | 4.15 spec-conformance review |
| 36.5 | Undocumented dangerous-construct use | [M] Document Special Code Use | 4.15 + the relevant construct scans (assembly / delegatecall / oracle / randomness) |
| 36.6 | Missing NatSpec on public interfaces | [Q] Annotate Code with NatSpec | Phase 2.3 spec reconstruction |

## Notes per row

- **36.1 — No business-logic specification.** Without a documented statement of intended
  behaviour, invariants can't be validated against intent — only against the code's own
  (possibly wrong) logic.
- **36.2 — No system-architecture documentation.** Roles, trust assumptions, component
  interactions, and intended usage are undocumented.
- **36.3 — No threat-model documentation.** No documented adversary model or threat
  assumptions to audit the design against.
- **36.4 — Implementation diverges from documentation.** Code behaviour contradicts the
  spec / NatSpec / docs that do exist.
- **36.5 — Undocumented dangerous-construct use.** Assembly, `delegatecall`, oracles,
  randomness, overflow-capable math, or block-data use present without the documentation
  the construct warrants.
- **36.6 — Missing NatSpec on public interfaces.** Public / external functions and events
  carry no NatSpec, so intent can't be compared to behaviour.

## Detection approach

Emitted as first-class `process-defect` findings by `process-defect-scan`
(`src/audit_core/phases/p3_automated_triage/process_defect_scan.py`, CLI
`audit-core process-defect-scan`), folded into `static-analysis.json` with
`detector = process-defect-<row>` (e.g. `process-defect-36.1`):

- **36.1–36.3** — the Phase 0 intake documentation-readiness gate's missing-artifact
  flags (spec / architecture / threat-model absent) become explicit findings. A
  `threat model` readiness item was added to the intake gate so 36.3 has a source.
- **36.4** — each `spec-drift` conformance item from the 4.15 business-logic /
  spec-conformance review lane (implementation-diverges-from-docs).
- **36.5** — a dangerous construct (inline assembly / `delegatecall` / block-data
  randomness / oracle read) used in a function with no `@dev` / `@custom` NatSpec
  documenting the special code use.
- **36.6** — public / external functions and events carrying no NatSpec.
