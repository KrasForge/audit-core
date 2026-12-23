# ADR-004: Language-oriented layer

Status: **Accepted**. Relates to: #2061 (epic), #2062-#2080, #2090-#2098 (children)

## Context

Two recurring shapes drove this epic. First, an invariant was a Solidity
string that the library templated and gated on getters. It could not be
type-checked or composed, and it was the source of the `Member not found`
build-failure class (#1803, #1819). Second, detection and the search and
optimization problems around it (exploit chains, monitor placement, dedup,
severity) were hand-coded, when they are really algebraic terms and
constraint problems. The fix is to treat the audit's artifacts as *languages*:
term IRs you transform, declarative rules, and solver search, with the LLM
reasoning layer on top.

## What landed

**A: SpecIR (invariants as terms).** A homoiconic term IR (#2062) with lowerings
to every p5 backend (#2063) and to p10 monitors (#2064), so the property you
fuzzed is the property you watch. Emit is type-checked against real getters
(#2065), which retires the build-failure class, and an algebra handles
cross-instance and multi-protocol composition (#2066).

**B: declarative + cross-language detection.** SolQL-lite (#2067) ports
detectors to queries over semantic facts at parity. Detector-as-data (#2068)
collapses the `*_scan` envelope to a literal. A normalized shape AST (#2069) plus
portable queries (#2070) run one structural detector across ecosystems.
Negative-space becomes a first-class family (#2071), and autofix templates
(#2098) are the rewrite dual.

**C: solver search & proof.** One ASP fact vocabulary (#2072) lets chains
reference economics and attack-tree leaves jointly. On top of it: a QL surface
(#2080), rule lint (#2079), rule packs with a Soufflé equivalence harness
(#2078), and incremental logic (#2077). Datalog drives review routing (#2073) and
versionable severity rubrics (#2074). Homoiconic proof terms (#2075) thread into
report prose (#2076). The optimization capabilities are mitigation cut-set
(#2090), minimal-privilege (#2091), monitor placement (#2092), dedup set-cover
(#2093), review-effort knapsack (#2094), Pareto exploit selection (#2095), CHC
access-control reachability (#2096), and storage-slot upgrade safety (#2097).

## Design contract (held across the layer)

- **Terms and rules are data.** SpecIR, detector specs, `.dl` rules and ASP fact
  vocabularies are all inspectable, diffable and lintable, and all lower to
  multiple backends from one source of truth.
- **Solvers accelerate, they do not gate.** Every optimization ships a
  pure-Python core that runs the exact algorithm at the scale a real audit
  produces. clingo, z3, Soufflé and Comby generalize when installed, and their
  absence degrades with a reason.
- **The LLM stays on top.** The layer computes structure (the property term, the
  candidate set, the Pareto frontier, the proof), and the reasoning layer makes
  the call on severity, viability and the write-up.

## Consequences

An invariant is authored once, checked by every prover, and watched by the
monitor. A structural detector runs across ecosystems. The search and
optimization questions have exact, explainable answers instead of hand-tuned
heuristics. And every logic-derived conclusion carries a replayable proof.

## Removed since

The SpecIR algebra, detector specs, shape queries, the QL surface, the ASP vocabulary, proof terms, set-cover dedup and the declarative negative-space driver were built and tested, but nothing in the pipeline ever called them. They were deleted in December 2026.
The SpecIR monitor compiler and the policy oracle followed, after a try at connecting them: no typed property reads on-chain state, and no design property reaches the code as a runnable check.
The git history has them.
