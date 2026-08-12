# Phase 5: why 166 invariants became 3 assertions

Field notes from the TCG-VAULT (HackenProof "DualDefense") engagement, BNB Chain, Hardhat-only,
solc 0.8.27, ~2,930 nSLOC across 20 in-scope files.

This is not a report about that target. It is a list of structural defects in audit-core's
Phase-5 invariant path, each with the evidence that exposed it and a proposed fix. Every number
here was read out of the run's own artefacts, not recalled.

## The number

Three phases produced 166 invariant statements. `invariant_suite` turned **3** of them into
runnable assertions — **1.8%**. After hand-authoring on top of the same inputs, **81 of 166**
were asserted and decided — **49%**.

The gap is not that the other 163 were unassertable. It is that four separate mechanisms each
dropped a different slice, and every one of them reported success while doing so.

## Where the 166 came from, and what happened to each

| Disposition | n | Source |
|---|---|---|
| Encoded by `invariant_suite` | 3 | 1 p2, 2 `derive_invariants` |
| **Has a valid Solidity expression, generator could not bind it** | **69** | all p2 |
| Descriptive-only, no expression ever authored | 92 | 66 temporal, 20 p4, 3 derived, 2 p2, 1 findings |
| Duplicate, folded | 1 | derived |
| Dropped — generated code did not compile | 1 | temporal |
| | **166** | |

Read that table twice. The largest single group is 69 invariants that **carried working
Solidity** and were dropped anyway.

## Defect 1 — `invariant_suite` binds one contract, so a multi-contract protocol drops out

`invariant_suite` picks a single `targetType` (here `TCGVaultStakingVault`) and can only
instantiate that. The 69 dropped expressions reference `initialLaunch`, `founderNFT`,
`tcgrToken`, `converter`, `nexusToken`, `basicNFT` and `buyRouter` — because that is what a
protocol invariant looks like. Each was skipped with:

> expression names no member of the target contract and casts no instance the fixture could supply

The reason string is accurate and the behaviour is still wrong: it describes a limitation of the
generator as though it were a property of the invariant.

This is worse for exactly the targets that need it most. A single-contract target has few
cross-contract invariants to lose; a ten-contract protocol has almost nothing else.

**Fix.** Emit the harness against a *fixture interface* rather than a concrete contract: declare
the instances the expressions actually name, and generate an abstract contract with one
`_deployProtocol()` hook returning a struct of them. The auditor supplies the deployment — which
is the expensive half a generator cannot guess — and every expression that names a declared
instance compiles. Where that is too large a change, at minimum reclassify these: they are
`unbound`, not `unencodable`, and the artefact should say the fixture is missing rather than
implying the invariant was defective.

## Defect 2 — nothing ever asks Phase 4 to author an expression

Phase 2 has a `prepare_invariant_expressions` → author → `apply_invariant_expressions` cycle, and
on this run it worked extremely well: **70 of 72** p2 invariants carry a machine-checkable
expression. That is the single reason the phase could decide anything.

Phase 4's `add_untested_invariant` has no equivalent. All **20** invariants the review lanes
recorded have an empty `expression` field — including ones whose own text is an instruction to
Phase 5:

> AUTHORITY-BINDING INVARIANT (violated — this is the encodable form of F-001/F-004/F-005/F-006,
> **for p5 to fuzz**)

The lane that understood the bug best had no channel to hand it over in executable form.

**Fix.** Give Phase 4 the same prepare/apply pair. `add_untested_invariant` should accept an
optional `expression`, and a `prepare_invariant_expressions` variant should enumerate p4
invariants that lack one. The p2 cycle is proof the pattern works; it is just not wired to the
phase that produces the highest-value properties.

## Defect 3 — "descriptive only" conflates two populations that need opposite treatment

All 92 expression-less invariants get one label:

> descriptive only: no machine-checkable expression to assert

They are not one population:

- **66 temporal / design-level** — model-checker output such as *"State 'Initialized' can only be
  entered via [initialize()]"*. These are statements about an abstract model. Not encoding them
  is correct and costs nothing.
- **20 Phase-4 hand-recorded** — precise, concrete, and about the code. Not encoding them is a
  coverage hole.
- **6 assorted** — 2 p2 lifecycle entries genuinely carrying no expression, 3 derived, 1
  findings-derived.

An auditor who trusts the label discards all 92 together, and loses the 20 that mattered. On this
run those 20 contained the encodable forms of four confirmed findings.

**Fix.** Split the reason into `no-expression-authored` (a gap: someone should write one) versus
`not-a-state-predicate` (correctly out of scope), and report them as separate counts in
`coverage`. The distinction is already derivable from `sources[].artifact`.

## Defect 4 — the generated suite is abstract, so `forge test` never runs it

The 3 invariants that *were* encoded landed in an abstract `ConsolidatedInvariants` with a
`_deployTarget()` hook and no concrete subclass anywhere in the tree. `forge test` instantiates
nothing abstract, so those 3 were neither passing nor failing. They were **unrun**, and no
artefact said so — `invariant_suite` reported `buildVerified: true`.

Binding them took ten lines. The framework should write those ten lines, or fail loudly.

**Fix.** Either emit a concrete `<Name>Bound` subclass with a `_deployTarget()` that reverts with
a clear "implement me" message — so the suite is red until bound, not silently absent — or have
`test_results` detect that a generated suite contributed zero executed tests and report it as
`unrun` rather than counting it as clean.

## Defect 5 — a generator wrote non-compiling Solidity into the audited tree

`differential_harness` emitted `abi.encodeWithSignature("", )` — empty signature, empty argument
list — while reporting `generated: true`. That broke `forge build` for the **entire project**,
including every other Phase-5 tool and the target's own consumers.

It also constructed the system under test with `address(0)` for constructor parameters the target
explicitly rejects, so both arms of the differential would have reverted identically and the
oracle would have reported parity between two reverts.

Two lessons, both general:

1. A generator that cannot resolve its subject must emit **nothing** and record a
   `skippedReason`. Interpolating an empty string into a template is the failure.
2. Generated code goes into the audited tree, so a syntax error there is not a local failure —
   it is a denial of service against every other tool that compiles that tree. Generated suites
   should be compile-checked in isolation before being written, or written outside the build path
   until they compile.

Filed and fixed during the run. Post-fix the lane compiles but still decides nothing on this
target (3 tests fail on `ZeroAddress()` before comparing anything), and the artefact now says
`"not decided: every generated test failed before it compared anything, NOT clean"` where it
previously said `"no divergence"`. That correction is the important part.

## The vacuity problem: a pass is not evidence

This is the finding with the widest reach, and it was found by accident.

Of the 70 p2 expressions, **17 are state predicates**. The natural fixture — deploy the system,
assert — evaluates them all at an all-zeros state. Measured on the run's own fixture:
`stakingVault.totalSupply() == 0`, `totalAssets() == 0`, converter balance `0`,
`tcgrToken.totalSupply() == 0`. So:

```solidity
// econ-share-price, as authored
totalSupply() == 0 || convertToAssets(1e18) >= 1e18
```

The left disjunct is true, so the assertion after it **is never evaluated**. Same shape in
`inv-vault-exit-always`, `inv-presale-claim-liveness`, `lc-terminal-tge`, `inv-vesting-tge-tenth`.
Others reduce to `0 >= 0`, `0 <= 0`, or `0 <= cap`.

Seventeen green properties, none of which asked anything.

Driving the protocol to a reachable live state first (founder mint → presale buy → finalize →
claim → stake → fund → referral) and re-asserting the same 17 turned them into real decisions:
16 held, and **1 new violation appeared** that no other lane had found. The properties were
correct all along; the fixture was the bug.

**Fix.** Two cheap mechanisms:

1. **Non-triviality guards.** A generated state predicate should assert its own antecedent is
   non-trivial before asserting the property — `assertGt(totalSupply(), 0, "left disjunct would
   short-circuit")`. A property that cannot clear its guard is reported as *not evaluated*, which
   is the honest verdict.
2. **Flag short-circuiting disjunctions at emit time.** `A == 0 || P` is a pattern a generator can
   recognise. When `A == 0` holds in the fixture state, the property is vacuous by construction
   and should be surfaced, not counted as passing.

## Non-vacuity should be a first-class measurement

`mutation_test` scores the *target's* suite and `invariant_kill_rate` scores audit-core's
*generated* invariants. Neither answers the question that matters after hand-authoring: **do my
own passing properties discriminate?**

Twelve mutants were seeded by hand at the exact guards the passing properties claim to cover
(delete an access check, delete a cap, delete a soulbound guard), then the covering tests were run
and a `[FAIL]` counted as a kill. Result: **10 killed, 2 survived.**

The two survivors were the payoff. Both were properties written as
`assertFalse(ok)` on a zero-balance holder — which passes whether the guard exists or not, because
the balance check reverts either way. Rewriting them to assert the *specific* revert selector
made both kill. Two properties that looked green were worth nothing, and only a seeded mutant
found that.

The other two non-kills were honest coverage limits rather than vacuity, and the distinction is
worth reporting separately: a 600M hard cap is unreachable when a 4% per-wallet cap binds first at
4 actors, and a 490-mint cap is unreachable at fuzz depth 48.

**Fix.** Add a `property_discrimination` pass: given a set of properties and the guards they name,
seed a mutant per guard, run only the covering tests, and report killed / survived-vacuous /
survived-unreachable. Unlike corpus recall this needs no labelled ground truth, so it is
measurable on any target. `invariant_kill_rate` already has most of the machinery.

## External fuzzer integration

Three findings, all reusable:

**Echidna does not understand `StdInvariant`.** Pointed at a Foundry invariant contract it fuzzes
that contract's own public functions — which are the `invariant_*` views — so the handler is never
driven and **every property reports "passing" over one unchanging state**. This is a vacuous pass
that looks like a clean campaign. A separate target whose public functions *are* the protocol
actions is required. Once written, Echidna independently reproduced two findings the Foundry lane
had found, which is worth having.

**Cheatcode portability decides whether the lane runs at all.** The fixture used
`vm.getNonce` and `vm.computeCreateAddress`; Echidna implements neither and aborted in `setUp`
with `BadCheatCode`. Replacing both with plain-Solidity CREATE derivation (`keccak256(0xd6, 0x94,
deployer, nonce)` plus a one-CREATE probe to recover the nonce) and swapping `startPrank`/
`stopPrank` for repeated `prank` made one fixture work under Foundry *and* Echidna. Generated
fixtures should prefer the portable forms by default.

**crytic-compile cannot resolve a harness on a dual-framework layout.** Both Medusa and Echidna
route through it; on a repo that is Hardhat with a Foundry harness bolted on and a non-default
test directory, Medusa reported `"<Contract> was specified in the target contracts but was not
found in the compilation artifacts"` for a contract demonstrably present in the export. Medusa
decided nothing on this run for that reason alone.

## What behaved well and should not regress

Several tools refused to produce a number rather than produce a meaningless one. That is the
correct behaviour and it is worth naming so a future change does not "fix" it:

- **`mutation_test`** refused to score against a red baseline: *"a mutation score against a red
  suite is meaningless."* On an audit harness the baseline is red **by design**, because the
  failing tests are the findings.
- **`invariant_kill_rate`** reported `invariantKillRate: null` with a reason, not `0`.
- **`consolidate_invariants`** stated the problem in its own notes: *"only 74 of 166 … so a
  generated harness can assert almost nothing. An absence of fuzz violations is UNKNOWN."*
- **`test_workspace`** raised `familyGapSuspected: true` with `assertingHarnesses: 0` and an
  explicit warning that an absence of violations is unverified.
- **`invariant_discharge`** classified all 6 derived candidates `contingent` (0 tautologies,
  0 contradictions), which is the check that stops a vacuous candidate reaching the harness.
- **`incentive_sim`** harnesses early-return behind `WIRED_TO_TARGET = false` and log that they
  are unwired, rather than asserting over the engine's own constants.

The framework's diagnosis of this problem is consistently better than its remedy. Every warning
above was correct; none of them changed the outcome, because nothing downstream acts on them.

**Fix.** Make `familyGapSuspected` and a low `machineCheckable / total` ratio *blocking* signals
for phase closure, the way the phase-order gate blocks on unaccounted tools. A phase that can
assert 1.8% of its properties should not close silently.

## Cross-cutting: the deployment fixture is the real cost

Seven of ten inter-contract edges on this target were `immutable` and mutually circular (token
needs governance token, governance token needs token; vault needs NFT, NFT needs vault). No
setter can close those loops, so the fixture required predicting addresses and performing ten
consecutive CREATEs with nothing else deploying in between. None of the constructors validate
their arguments, so a single intervening `new` shifts every later nonce and the system deploys
"successfully" while permanently bricked.

This is common in launch-style protocols and it is the single biggest blocker to any generated
harness. A reusable helper — predict N addresses, assert each deployment landed where predicted,
fail loudly on a nonce shift — would be worth more to Phase 5 than several detectors.

## Reproduction

Engagement artefacts: `<target>-audit-output/p5_dynamic_analysis/`. The numbers above come from
`invariants-consolidated.json` (`coverage`, `bySource`, `byEvidence`), `invariant-suite.json`
(`encoded`, `skipped[].reason`), `test-workspace.json` (`harnessCoverage`), and
`test-results.json`.

Hand-authored harness for comparison: 13 Solidity files, ~2,000 lines, 218 tests. The bulk is the
fixture and the handler; the properties themselves were mostly transcription from Phase 2's
expressions, which is precisely the part a generator should have done.
