# 36. Process / Specification Defects

> **Status: UNIMPLEMENTED.** No first-class audit-core bug class backs these defects
> yet. Every row below is a gap (`❌`) in [`bug-class-taxonomy.md`](bug-class-taxonomy.md).
> They are not code bugs, so they are unimplemented as *detectors* by nature; each is
> touched by an existing pipeline *phase* (Phase 0 intake, Phase 2.3 spec
> reconstruction, the 4.15 spec-conformance review), but none is emitted as an explicit
> audit-core finding. This file is a catalog-completeness entry added for parity with
> EEA EthTrust v3, the only one of the three standards that makes the
> machine-unauditable documentation layer explicit.

Certification-relevant defect types with no SCWE / OWASP code-bug equivalent.
Canonical bug class ID (reserved): `process-defect`.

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

## Detection approach (planned)

Wire these as first-class `process-defect` entries so the pipeline emits an explicit
certification-style finding ("no threat-model documentation provided") rather than
leaving the fact implicit in a phase gate. Lightweight near-term steps:

- Surface the Phase 0 intake documentation-readiness gate's missing-artifact flags
  (spec / architecture / threat model absent) as findings → 36.1–36.3.
- Flag public / external functions and events missing NatSpec → 36.6.
- Cross-link the 4.15 spec-conformance review output as the evidence source for
  36.4–36.5.
