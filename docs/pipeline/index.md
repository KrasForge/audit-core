# Files

- [Source-level detectors](detectors.md) - The Phase 3 detector family, its shared interface, how scan_all runs it, how precision is protected and measured, and which bug classes are covered.
- [The eleven phases](phases.md) - What each audit phase p0 to p10 does, what it writes, who leads it, how the phase-order gate works, and which steps must run in a fixed order.
- [Proof gates and the sandbox](proof-and-sandbox.md) - What audit-core refuses in code, namely findings without proof, steps without their input, target code outside a sandbox, and secrets in output.
- [Reporting and disclosure](reporting.md) - How Phase 8 prepares, checks and writes the report, fills in prose through an agent, keeps internal ids and secrets out of submissions, and plans disclosure.
- [Severity and confidence](severity-model.md) - How Phase 7 derives a severity from impact, platform rules and chains, how the confidence score is composed, and how a person or agent makes the final decision.
