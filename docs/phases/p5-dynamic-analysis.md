# Phase 5: Dynamic analysis

Make the invariants *executable*. Turn the properties Phase 2 derived and the hunches Phase 4
recorded into harnesses that compile and run, drive the fuzzers/provers against them, and triage the
counterexamples into confirmed findings. This is where "the protocol should always hold X" stops
being prose and becomes a runnable assertion a fuzzer can try to break.

**Position:** after [p4](p4-manual-review.md), before [p6](p6-exploit-development.md)

## What it does

Phase 5 exists to close the gap between a *stated* property and a *tested* one. The earlier phases
produce a list of invariants and untested properties, and this phase does three things with them:

- **Encodes them as runnable harnesses.** Each invariant becomes a concrete assertion over the
  protocol's real getters, wrapped in a Foundry invariant suite with bounded handlers that drive
  the in-scope entry points. The suite must `forge build` and target the right contracts/selectors.
  A harness that does not compile proves nothing.
- **Drives the fuzzers and provers.** The baseline property-fuzzing campaign is Foundry's own
  built-in invariant fuzzer. `forge test` over the generated `invariant_*` suite is stateful
  property fuzzing (the same engine class as Echidna/Medusa) and needs only `forge`, so it runs
  wherever the target is a Foundry project. [Echidna](../external-tools.md) and Medusa are
  *enhancement* fuzzers layered on the same handlers when their binaries are present; symbolic/formal
  engines (Halmos, solc SMTChecker, Certora, Scribble) and robustness passes (mutation, gas-DoS, fork)
  hammer the encoded properties looking for a breaking sequence or a proof. Echidna/Medusa/Halmos
  being absent is not "no property-fuzzing campaign." The Foundry baseline still runs.
- **Measures how much the tests actually exercise.** Coverage and mutation analysis answer the
  question a green run cannot: did the suite *reach* the code, or is "all tests pass" hiding an
  unaudited, merely-untested path? A surviving mutant or a coverage hole means "green" ≠
  "unaudited-but-passing."

The output is a set of executable properties, a list of counterexamples triaged into real findings
(each with its minimal reproducing sequence), and an honest coverage account: which invariants got
exercised and which tools were absent.

## Inputs

Phase 5 is invariant-driven. It consumes the properties and evidence the earlier phases produced:

- **Invariants & untested properties**, `p2_threat_modeling/invariants.json` (stated / inferred /
  broken / untested) plus the `untested-invariants.json` recorded during Phase 4 review. These are
  the properties the harnesses encode.
- **Findings & suspicious sites**, `p4_manual_review/findings.json` and `suspicious-sites.json`. A
  suspicious site that couldn't be confirmed by reading is a prime candidate for a fuzz campaign
  that either breaks it or clears it.
- **Actors & value-flow**, `p1_fingerprinting/actors.json` and `value-flow.json` seed *realistic*
  handler setup: which actors call which entry points, where value custody sits, and which token
  weirdnesses (fee-on-transfer, rebasing, weird decimals, callbacks) the mocks must reproduce.
- **The existing test suite**, `test_prep` runs and analyses the project's own tests as a baseline
  before adding anything.

## Methodology

The ordered approach runs from authoring the suite to measuring what it exercised. The harness
engineer runs first, because everything downstream drives its output. The drivers then fan out
in parallel, and each degrades gracefully when its binary is absent. See [external tools](../external-tools.md) for
the binaries behind each step.

1. **Suite prep & baseline**, `test_prep` detects the framework (forge / hardhat / ape), runs the
   existing suite, discovers candidate invariants, and scaffolds differential
   tests, writing `test-prep.json`.
2. **Invariant harness generation**, `gen_invariants` emits a runnable Foundry invariant suite
   (`Handler.sol` + `Invariants.t.sol`) under `<repo>/test/audit-core/`, seeded from the protocol's
   real actors, functions, and discovered invariants. `--run` executes it immediately; otherwise the
   Phase-5 collector (`test_results`) runs it as the baseline campaign (see step 4).
3. **Handlers & adversarial mocks**, `test_workspace` builds bounded actor handlers (`deal` /
   `prank` / `bound` over in-scope entry points) and hostile counterparty mocks (fee-on-transfer,
   rebasing, callback, weird-decimal tokens), plus the fuzz-campaign scaffolds, writing
   `test-workspace.json`.
4. **Fuzzing campaigns**, the baseline is Foundry's built-in invariant fuzzer: `test_results`
   runs `forge test` over the generated suite automatically when the target is a Foundry project and
   `forge` is on PATH (needs none of Echidna/Medusa/Halmos), folding any violation into
   `test-results.json`. Echidna / Medusa layer on deeper campaigns over the same handlers when
   present. Tune run length/depth, then minimise and triage each counterexample.
5. **Formal / symbolic**, `halmos_check` (bounded symbolic proof over Foundry tests),
   `certora_prep` (CVL spec + prover),
   `scribble_arm` (spec-annotation to runtime assertions), and `formal_verify` (runs the
   available EVM formal tools and merges one verdict, SMTChecker among them). A proof
   *closes* a property; a counterexample *breaks* it. The standalone `smtcheck` tool moved
   to [Phase 3](p3-automated-triage.md): what it emits is per-line triage, not a property
   discharge.
6. **Mutation testing**, `mutation_test` seeds faults (via `vertigo-rs`, `gambit`, or
   `universalmutator`) and re-runs the suite; a surviving mutant is a fault the tests did not
   catch, a direct measure of suite adequacy (`mutationScore`).
   `invariant_kill_rate` drives the **same** mutant plan against the *generated* invariant
   harness instead, so the number it produces is about audit-core's derivation layer rather
   than the target's tests. Unlike corpus recall it needs no labelled bugs, so it is
   measurable on any target; a mutant no invariant kills is a coverage gap in the
   **derivation** (add a family or a manual invariant), and a `gate` block names which
   derivation methods carry a measured kill-rate (#3372).
7. **Gas & DoS**, `gas_dos_test` finds unbounded-loop / griefing hotspots, scaling curves, and gas
   regressions against a block gas limit.
8. **Fork testing**, `fork_test` binds real mainnet addresses and replays scenarios against live
   state (needs `--rpc-url`); `incentive_sim` runs agent-strategy / equilibrium simulation for
   economically-driven properties.

   **`incentive_sim` is p5-driven but p2-enumerated.** It runs the same
   enumerate-then-drive relationship p2's invariants have with the fuzz campaign: a
   class-22 template enters the search because the **p2 threat model** named its bug
   class, or because the p1 fingerprint category / value-flow suggested it. Each
   surfaced strategy records which route let it in (`activatedBy`), and the artefact
   totals them (`enumeratedBy`). A run whose `threat-model` count is zero exercised
   only surfaces the protocol's *type* suggests — a p2 gap to close before routing the
   4.5 economic lane, not a p5 result. (#3547)
9. **Coverage analysis**, measure line/branch coverage over the in-scope surface so a green run is
   reported against *what it actually reached*, not the whole codebase.
10. **Aggregate**, `test_results` collects violations, proven properties, coverage delta, and the
    rolled-up mutation/gas/fork sub-results into `test-results.json`, the phase's handoff to p6.

## Tools

The p5 MCP tool group (snake_case) mirrors the CLI subcommands (kebab-case). See the
[MCP reference](../mcp-reference.md) and [CLI reference](../cli-reference.md) for the full surface.
Every formal/robustness tool no-ops with a `skippedReason` when its binary is absent.

| Tool | CLI alias | What it does |
|---|---|---|
| `test_prep` | `tp` | Existing-suite analysis, invariant discovery, differential scaffolds, writes `test-prep.json` |
| `gen_invariants` | none | Emit a runnable Foundry invariant suite under `<repo>/test/audit-core/` (`--run` to execute + ingest) |
| `temporal_invariants` | `tinv` | Lower the p2 design-level temporal properties onto the code: a safety predicate that binds to public accessors becomes a ground assertion, a liveness/reachability property becomes a handler-maintained aggregate over a bounded horizon, prose is carried for review. Feeds `consolidate_invariants`. Writes `temporal-invariants.json` |
| `test_workspace` | `twk` | Handler scaffolds, fuzz campaigns, adversarial mocks, writes `test-workspace.json` |
| `interface_contracts` | `ifc` | The assumption inventory as `(component, assume, guarantee)` triples: discharge the internal callees, surface the rest as residual trust assumptions, writes `interface-contracts.json` |
| `bridge_contracts` | `brc` | The cross-chain bridge interface as an assume-guarantee pair; each destination assumption the source never guarantees is reported and handed to the two-instance harness, writes `bridge-interface-contracts.json` |
| `halmos_check` | none | Generate + run Halmos symbolic property tests |
| `certora_prep` | none | Scaffold a Certora CVL spec + conf and run the prover |
| `scribble_arm` | none | Derive Scribble annotations + run `scribble --arm` |
| `formal_verify` | none | Run the available EVM formal tools and merge one verdict (`--tools`, `--engine`) |
| `mutation_test` | `mt` | Mutation testing (test-suite adequacy), writes `mutation-results.json` (`--max-per-file`) |
| `invariant_kill_rate` | `ikr` | Mutation kill-rate of the **generated** invariants (the derivation layer's score, not the suite's), writes `invariant-kill-rate.json` (`--max-mutants`, `--skip-tools`) |
| `gas_dos_test` | `gdt` | Dynamic gas & DoS testing, writes `gas-dos.json` (`--block-gas-limit`, `--gas-regression-tolerance`) |
| `fork_test` | `ft` | Mainnet-fork harness + scenarios, writes `fork-testing.json` (`--rpc-url`, `--fork-block`) |
| `incentive_sim` | none | Incentive / agent-strategy simulation, writes `incentive-simulation.json` (`--params`) |
| `scenario_seeds` | `seeds` | Compile the p2 attack scenarios into ordered fuzz seed sequences + a deterministic replay suite, writes `scenario-seeds.json` |
| `differential_harness` | `diffh` | Weird-token differential: the same sequence against a compliant and a non-compliant ERC20, replaying the `scenario_seeds` sequences, writes `differential-harness.json` |
| `metamorphic` | `meta` | Metamorphic relations (split-equivalence, order-independence, replay-idempotence, accrual-order), opt-in via `--enable`, writes `metamorphic.json` |
| `test_results` | `tr` | Aggregate all lanes, writes `test-results.json` (`--scan-dir`, repeatable) |

## Outputs

All artifacts land under `audit-output/p5_dynamic_analysis/` as `.json` (+ rendered `.md`). See
[artifacts](../artifacts.md) for the full schema of every file.

| File | Class | Purpose (key fields) |
|---|---|---|
| `test-results.json` | `DynamicAnalysisResults` | Suite-run outcomes, `violations` (counterexamples), `provenProperties`, rolled-up mutation/gas/fork summaries, `degraded` flag, the p6 handoff |
| `mutation-results.json` | `MutationResults` | `mutants` / `survivors`, `killed` / `survived`, `mutationScore`, `byFile` |
| `gas-dos.json` | `GasDosResults` | `hotspots`, `scalingResults`, `gasRegression`, `blockGasLimit` |
| `fork-testing.json` | `ForkTesting` | `boundAddresses`, `scenarios` (`ForkScenario`), `rpcRequired`, harness path |
| `incentive-simulation.json` | `IncentiveSimResults` | `strategies` (`IncentiveStrategy`), `protocolType`, `templatesEvaluated`, `enumeratedBy` (which route enumerated each template, #3547) |
| `formal-verification.json` | none | Merged verdict from the available formal/symbolic tools (`formal_verify`) |

Suite prep & workspace (the intermediate artifacts the drivers consume):

| File | Class | Purpose (key fields) |
|---|---|---|
| `test-prep.json` | `SuitePrep` | `existingSuiteResults`, `discoveredInvariants`, `differentialScaffolds` |
| `test-workspace.json` | `SuiteWorkspace` | `handlerScaffolds`, `fuzzCampaigns`, `adversarialMocks`, `triagedInvariants`, `invariantHarnesses` (paths) |

The generated suite (`Handler.sol` + `Invariants.t.sol`) lives under `<repo>/test/audit-core/`, real project test code you run with `forge`, not an `audit-output/` artifact.

## Subagent team

Delegate the reading-heavy and build-heavy work to the p5 team so the main thread stays lean. See
[subagents](../subagents.md) for each brief and its least-privilege tool scope. The lead runs the
harness engineer first, then fans the drivers out in parallel.

| Agent | Role |
|---|---|
| ★ `dynamic-analyst` | **Lead**: sequences the harness engineer, fans out the drivers, and triages counterexamples into findings |
| `invariant-harness-engineer` | Derived invariants become a compiling, runnable Foundry invariant + handler suite with realistic handlers and adversarial mocks |
| `fuzzing-engineer` | Echidna / Medusa / Foundry invariant campaigns; tune, then triage counterexamples |
| `formal-verifier` | Halmos / SMTChecker / Certora / Scribble on critical properties; interpret proofs and counterexamples |
| `mutation-coverage-analyst` | Surviving mutants, coverage gaps, gas-DoS, fork tests, so "green" ≠ "unaudited-but-passing" |

The harness engineer, fuzzing engineer, and formal verifier are the only p5 agents that hold
`Edit` / `Write` (they author test code); the others read and drive. The lead hands confirmed breaks
to `/exploit` and important-but-untested properties back to `/review`.

## Running it

The `/dynamic <repo>` slash command starts `set_phase("p5")` to narrow the visible tool surface,
then delegates harness authoring and counterexample triage to `dynamic-analyst`. Run Phases 2 and 4
first for a seeded run. Without invariants and findings there is little to make executable.

```
/dynamic ./target-protocol
```

Equivalent CLI / MCP surface for the core sequence:

```bash
# CLI
audit-core test-prep ./target-protocol
audit-core gen-invariants ./target-protocol --run     # emits + runs the Foundry suite
audit-core mutation-test ./target-protocol
audit-core test-results ./target-protocol
```

```
# MCP (Claude Code)
set_phase("p5")
test_prep(repo="./target-protocol")
gen_invariants(repo="./target-protocol", run=True)
test_workspace(repo="./target-protocol")
test_results(repo="./target-protocol")
```

Read `test-prep.json`, `test-workspace.json`, and `test-results.json` after the run; with terse
returns on (default in this repo) read the full artifact via its `audit://<name>` resource only
when you need violation-level detail. Carry confirmed issues into exploit development (`/exploit`).

## What good looks like

- **Invariants encoded as runnable harnesses**, a suite that `forge build`s clean and targets the
  right contracts/selectors, with bounded handlers over the real entry points and adversarial mocks
  for the token weirdness the protocol must tolerate.
- **A harness proven to catch breaks**, a deliberately-seeded violation *is* caught before any
  green run is trusted; a suite that trivially passes is worthless.
- **Counterexamples triaged into findings**, each violation minimised to its shortest breaking
  sequence, confirmed to be a real breach (not a harness artifact), and recorded for p6.
- **Mutation / coverage showing the tests exercise the code**, a stated `mutationScore`, killed vs
  surviving mutants, and coverage over the in-scope surface, so "all tests pass" is backed by
  evidence the tests actually *reached* the code.
- **An honest degradation account**, which invariants got exercised, which properties are still
  unfuzzed, and which tools were absent (skipped, not silently passed).

## Gotchas

- **A non-compiling or trivially-passing harness is worthless.** Verify `forge build` succeeds and
  that a deliberately-seeded violation IS caught before trusting a green run. A suite that never
  fails is not evidence of correctness.
- **Distinguish a real break from a bad harness.** A violation can come from a wrong assertion, an
  unrealistic setup, or an out-of-scope precondition rather than a protocol bug. Confirm the breach
  is reachable under realistic actor/token assumptions before recording it.
- **Green ≠ safe.** All-tests-pass with low coverage or surviving mutants means the code is
  *untested*, not *audited*. Report the coverage delta and mutation score, not just the pass/fail.
- **Needs real binaries.** Fuzzers and provers (Echidna, Medusa, Halmos, Certora, Scribble, the
  SMTChecker, the mutation engines) each no-op with a `skippedReason` when absent. That is normal,
  but surface it: a "skipped Halmos" is not a "proven property." Run `/doctor` (`tools_report`) first
  to set expectations.
- **Campaigns are long-running.** Fuzz depth, mutation runs, and fork replays cost wall-clock time;
  a shallow campaign that finds nothing is weaker evidence than its depth suggests. Tune and say so.
- **Fork tests need an RPC.** `fork_test` and RPC-backed `incentive_sim` degrade without
  `--rpc-url`; a private endpoint pulled into an artifact is a secret. Never let it reach a report.

## See also

- [Phase 4, Manual review](p4-manual-review.md), the prior phase; supplies findings, suspicious sites, and untested invariants
- [Phase 6, Exploit development](p6-exploit-development.md), the next phase; consumes `test-results.json`
- [The playbook](../phases.md), the p5 section and the full 11-phase overview
- [MCP reference](../mcp-reference.md), [CLI reference](../cli-reference.md), the complete p5 tool surface
- [Artifacts](../artifacts.md), schemas for every file this phase reads and writes
- [Subagents](../subagents.md), the `dynamic-analyst` team briefs and tool scopes
- [External tools](../external-tools.md), Foundry, Echidna, Medusa, Halmos, Certora, Scribble, SMTChecker, and the mutation engines
