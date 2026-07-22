# ADR-004 — Language-oriented layer

Status: **Accepted** · Relates to: #2061 (epic), #2062–#2080, #2090–#2098 (children)

## Context

Two recurring shapes drove this epic. First, an invariant was a **Solidity
string** the library templated and gated on getters — untype-checkable,
uncomposable, and the source of the `Member not found` build-failure class
(#1803, #1819). Second, detection and the search/optimization problems around it
(exploit chains, monitor placement, dedup, severity) were **hand-coded** where
they are really algebraic terms and constraint problems. The fix is to treat the
audit's artifacts as *languages* — term IRs you transform, declarative rules, and
solver search — with the LLM reasoning layer on top.

## What landed

**A — SpecIR (invariants as terms).** A homoiconic term IR (#2062) with lowerings
to every p5 backend (#2063) and to p10 monitors (#2064) — "the property you
fuzzed is the property you watch" — type-checked emit against real getters (#2065,
retiring the build-failure class), and an algebra for cross-instance/multi-protocol
composition (#2066).

**B — declarative + cross-language detection.** SolQL-lite (#2067) ports detectors
to queries over semantic facts at parity; detector-as-data (#2068) collapses the
`*_scan` envelope to a literal; a normalized shape AST (#2069) + portable queries
(#2070) run one structural detector across ecosystems; negative-space becomes a
first-class family (#2071); autofix templates (#2098) are the rewrite dual.

**C — solver search & proof.** One ASP fact vocabulary (#2072) so chains reference
economics and attack-tree leaves jointly; a QL surface (#2080), rule lint (#2079),
rule packs + a Soufflé equivalence harness (#2078), incremental logic (#2077);
Datalog-driven review routing (#2073) and versionable severity rubrics (#2074);
homoiconic proof terms (#2075) threaded into report prose (#2076); and the
optimization capabilities — mitigation cut-set (#2090), minimal-privilege (#2091),
monitor placement (#2092), dedup set-cover (#2093), review-effort knapsack (#2094),
Pareto exploit selection (#2095), CHC access-control reachability (#2096), and
storage-slot upgrade safety (#2097).

## Design contract (held across the layer)

- **Terms and rules are data.** SpecIR, detector specs, `.dl` rules, ASP fact
  vocabularies — all inspectable, diffable, lintable, and lowerable to multiple
  backends from one source of truth.
- **Solvers accelerate, they don't gate.** Every optimization ships a pure-Python
  core (the exact algorithm at the scale a real audit produces); clingo / z3 /
  Soufflé / Comby generalize when installed, and their absence degrades with a
  reason.
- **The LLM stays on top.** The layer computes structure — the property term, the
  candidate set, the Pareto frontier, the proof — and the reasoning layer makes
  the call (severity, viability, the write-up).

## Consequences

An invariant is authored once and checked by every prover and watched by the
monitor; a structural detector runs across ecosystems; the search/optimization
questions have exact, explainable answers instead of hand-tuned heuristics; and
every logic-derived conclusion carries a replayable proof.
