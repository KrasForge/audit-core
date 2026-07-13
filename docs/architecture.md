# Architecture

## The engine + packs model

audit-core separates a **phase engine** (the 11-phase methodology, artifact schemas,
triage/severity/report machinery, validation, rendering) from **domain packs** (the
per-ecosystem fingerprinting, tool integrations, vulnerability taxonomy, and detectors).

The 10-phase methodology is ecosystem-agnostic; only the domain layer changes:

- **Reused by every ecosystem:** scope & provenance, the threat-model flow, triage
  mechanics (confidence, correlation, hit-rate), manual-review support, severity →
  report → remediation, `validate`, `render`, `run`, and the MCP surface.
- **Provided per ecosystem (the pack):** source/artifact fingerprinting, tool
  integrations, the vulnerability taxonomy, dynamic analysis (fuzzers/provers), and the
  detectors.

EVM/Solidity is the primary target; the 10 non-EVM packs plug in through the same
interface and bridge their findings into the reused p7–p10 pipeline via `pack_bridge`.
See [ecosystem-packs.md](ecosystem-packs.md).

## Artifact flow

Each phase reads the previous phases' artifacts and writes its own. All output lands
under `audit-output/p{N}_{phase}/` as typed JSON (backed by dataclasses in
[`src/audit_core/models.py`](../src/audit_core/models.py)) plus a rendered `.md`.

```
p0 scope ──▶ p1 fingerprint ──▶ p2 threat-model ──▶ p3 triage ──▶ p4 review
   │                                                                  │
   └──────────────── artifacts feed forward ────────────────────────┤
                                                                      ▼
p10 monitor ◀── p9 remediate ◀── p8 report ◀── p7 severity ◀── p6 exploit ◀── p5 dynamic
```

Because state is on disk, the pipeline is resumable and inspectable: you can run one
phase, read its artifact, and decide what to run next. `validate` checks every artifact
against its schema and verifies cross-phase integrity (later phases reference earlier
findings/IDs consistently).

## The reasoning layer

The framework makes no LLM calls. It writes artifacts and exposes tools; an agent
sequences them and interprets the results. Three efficiency features make an agent-driven
run practical over ~180 tools and many phases:

- **Phase gating** (`set_phase`) narrows the visible tool set to the current phase.
- **Terse returns** make each tool return a compact digest + an `audit://` resource URI
  rather than echoing full JSON.
- **The `skeleton`** gives the whole control surface (every signature, bodies elided) at
  a fraction of the raw-source tokens.

See [tool-surface.md](tool-surface.md) for details, and [claude-code.md](claude-code.md)
for the shipped agent configuration.
