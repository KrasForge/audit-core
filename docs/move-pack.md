# Move (Aptos / Sui) pack

The Move pack audits Move packages across the two major Move chains. Aptos is
the base (account / global-storage model); Sui is a first-class sub-pack whose
object-centric ownership changes the bug surface materially. It is a
self-contained module tree under `src/audit_core/move_lang/`, seamed from the
EVM phases and attached to the CLI with a single `register()` call.

## Supported inputs

- An Aptos or Sui Move package (a directory of `.move` sources, usually under
  `sources/`).
- The pack detects the target chain (aptos / sui / generic) from imports and
  usage, or you can force it with `--chain`.

## Commands

| Command | Purpose |
|---|---|
| `move-init [output]` | Scaffold the `move/` output tree with blank artefact templates. |
| `move-fingerprint <package>` | Parse the package into `fingerprint.json` (modules, functions, structs, abilities, resources, acquires, Sui objects). |
| `move-detect <package>` | Run the static detectors into `findings.json`. |
| `move-doctor` | Report which pack tools are available on PATH. |
| `move-build <package> --chain aptos/sui [--test]` | Compile or test the package. |
| `move-analyze <package>` | Run move-analyzer diagnostics. |
| `move-prove <package> [--gen-specs]` | Generate Move Prover specs or run the dynamic prover. |
| `move-fuzz <package> --chain aptos/sui` | Run the test harness; ingest failures. |
| `move-threat-model <package>` | Build the p2 threat model into `threat-model.json`. |
| `move-prover <package>` | p5 formal layer: invariant-driven Move Prover specs into `move-prover.json` (see below). |
| `move-exploit-gen <package>` | Turn `findings.json` into Move exploit-PoC scaffolds and `exploit-prep.json`. |
| `move-run <package>` | One-command pipeline that chains the phases below (see below). |
| `move-taxonomy` | List the vulnerability taxonomy. |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent.

## One-command run (`move-run`)

`move-run <package>` drives the whole pack end-to-end in one invocation, so you
do not have to run each phase command by hand:

```
audit-core move-run <package> [--chain aptos/sui] [--output-dir DIR] [--skip-tools] [--bridge]
```

It runs, in order:

1. `init` - scaffold the `move/` output tree.
2. `fingerprint` - write `fingerprint.json`.
3. `threat-model` - write `threat-model.json`.
4. `detect` - write `findings.json`.
5. `exploit-gen` - write `exploit-prep.json` (reads `findings.json`).
6. `move-prover` - the p5 formal layer, reusing the `threat-model.json`
   invariants, into `move-prover.json`.
7. `bridge` (only with `--bridge`) - fold `findings.json` into
   `validated-findings.json` via the shared `pack_bridge`, so pack findings flow
   into the reused p7→p10 engine pipeline.

Each step is isolated: a failing step is logged to stderr and the run continues,
so one missing tool never aborts the pipeline. External toolchains are skipped by
default (`--skip-tools` is on for `move-run`, and the prover degrades gracefully
when its binary is absent).

All artefacts are written under `<output-dir>/move/` (default
`<package>/audit-output/move/`). A `run-summary.json` is written and printed with
the steps completed/failed, the artefacts on disk, finding counts by severity,
and which pack tools are available on PATH.

## Artefacts

Written under `<output>/move/`:

- `scope.json` - protocol, chain, addresses, modules, in/out of scope.
- `fingerprint.json` - modules, function signatures, structs and abilities,
  Aptos resources and acquires edges, Sui objects and their ownership.
- `findings.json` - detector findings with per-severity counts.
- `threat-model.json` - p2 threat model: actors, trust boundaries, invariants,
  and environment assumptions (see below).
- `exploit-prep.json` - p6 exploit-PoC candidates, one per finding, plus the
  `exploits/` Move unit-test stubs they point at (see below).
- `move-prover.json` - p5 formal-verification result (availability, per-invariant
  summary, prover findings), plus the `prover/specs.spec.move` scaffold it points
  at (see below).
- Tool artefacts: `move-analyzer.json`, `prover.json`, `specs.spec.move`,
  `fuzz.json`.

These are registered with the `validate` engine (a clean tree passes; corrupted
shapes flag), covering both Aptos and Sui shapes.

## Tools

Behind a `ToolSpec` visible to `move-doctor`:

- `aptos`, `sui` - build and test orchestration.
- `move-analyzer` - language-server diagnostics.
- `move-prover` (via `aptos move prove`) - formal verification, the pack's
  headline step.
- `move-prove` (via `move prove`) - the p5 invariant-driven formal layer.

## Taxonomy and detectors

| Category | Detector | Chain |
|---|---|---|
| capability-leak | public function returning a capability type | both |
| arithmetic-overflow | division-before-multiply and narrowing casts | both |
| generic-type-confusion | public generic producing a type with no witness | both |
| resource-leak | global read without a matching acquires | aptos |
| public-entry-exposure | entry mutating state with no authorization | both |
| sui-object-ownership | shared object that also has the store ability | sui |
| economic-invariant | value returned with a hot-potato receipt | both |
| oracle-validation | price feed read with no staleness/confidence check | both |
| precision-loss | mul-then-div on native ints without widening to u128 | both |
| access-control | public(friend)/package mutating privileged state with no auth | both |
| upgrade-authority | module publish/upgrade reachable without authorization | aptos |
| reentrancy | borrowed state updated after an external call | both |
| dos-griefing | loop bound by a dynamic vector length with no cap | both |
| rounding-direction | conversion divides with no explicit rounding direction | both |
| vault-share-accounting | share mint with no empty-vault (inflation) branch | both |
| signature-safety | signature verify with no nonce/domain binding | both |
| token-compatibility | hardcoded decimals / Coin-standard assumption | both |
| input-validation | entry numeric input used without range/zero check | both |
| emergency-pause | withdrawal path gated by a pause flag (freeze risk) | both |
| native-value-accounting | Coin/Balance taken by value and never reconciled | both |
| mev-ordering | swap with no min-out (slippage) or deadline | both |
| witness-ownership | one-time-witness accepted without is_one_time_witness | sui |

Findings from the detectors, the wrapped tools, the Prover, and the fuzz path
all share one `Finding` shape and fold into the same triage flow.

## Threat modeling (p2)

`move-threat-model <package>` writes `threat-model.json`, the Move-native
counterpart of the EVM p2 threat-modeling outputs. It is seeded from the same
source scan as `fingerprint.json` (modules, functions, structs and abilities,
resources / acquires edges, Sui objects and their ownership) and tied back to
the taxonomy: every trust boundary and invariant carries a `category` id plus
its default severity, so a reader walks straight from a boundary into the
matching detector class.

The artefact has four sections:

- **actors** - the `signer` (authority proven by `&signer`), capability holders
  (`AdminCap` / `TreasuryCap` / …), the module publisher / upgrade authority
  (Aptos `code::publish` / Sui `UpgradeCap`), and Sui object owners. Each actor
  lists the concrete powers found in the package.
- **trustBoundaries** - `public(friend)` / `entry` exposure, Sui shared vs.
  owned objects, one-time witnesses, and the module-publish / upgrade policy.
  Each records what crosses it (`exposedVia`) and its taxonomy `category`.
- **invariants** - resource conservation (no implicit copy / drop), acquires
  correctness (Aptos), Coin/Balance value conservation, capability non-leak, and
  Sui object ownership integrity. Each carries a stable `id`, a `category`, and
  `evidence` pulled from the fingerprint.
- **assumptions** - environment assumptions (trusted upgrade key, guarded global
  storage, guarded shared objects, non-copyable capabilities) with the
  consequence of each being broken.

Chain detection routes the content (Aptos-only invariants like acquires
correctness vs. Sui-only boundaries like one-time witnesses); `--chain`
overrides it.

## Formal verification — Move Prover (p5)

`move-prover <package>` is the invariant-driven formal layer. It reads the p2
`threat-model.json` invariants (regenerating them via the threat-model builder
when the artefact is absent) and, for each one, emits a Move `spec schema` with
`requires` / `aborts_if` / `ensures` `// TODO` fill-ins tailored to the invariant
family — resource conservation, Coin/Balance value conservation, `acquires`
correctness, capability non-leak, and Sui object-ownership integrity. The
scaffold is written to `move/prover/specs.spec.move`, ready for the auditor to
bind to concrete module functions and discharge with `move prove`.

This is distinct from the dynamic prover path (`move-prove`, which scaffolds
specs from a package's public functions and folds violations into
`prover.json`): the p5 layer is driven by the *invariants* the threat model
already identified, so the two are complementary.

- **Graceful degradation.** The `move prove` toolchain is detected via
  `shutil.which`; when it is absent the run returns `{"available": false, …}`
  with a `skippedReason` rather than failing, and the spec scaffold is still
  written so the work is not lost. `move-doctor` lists the `move-prove` tool.
- **Artefact.** `move-prover.json` records `available` / `ran` / `ok` /
  `proven`, the per-invariant summary (`id`, `category`, `chain`, `schema`),
  the `specPath`, any prover-reported violations folded into `findings`, and
  `counts` (`total` / `proven` / `violated`). Violations parsed from prover
  output become `move.prover` findings.

`--skip-tools` writes the scaffold and payload without invoking the prover;
`--chain` forces Aptos/Sui when the threat model must be regenerated.

## Exploit development (p6)

`move-exploit-gen <package>` reads `findings.json` and, for every finding, emits
a runnable Move **unit test** that constructs the vulnerable module state and
asserts the exploit, with `// TODO` fill-ins for the auditor. It is the
Move-native counterpart of the EVM p6 automated exploit prep (which produces
Foundry / Hardhat scaffolds); here the scaffold is an idiomatic Move test.

- **Test shape follows the chain.** On Aptos each stub is a `#[test_only]`
  module with a `#[test]` function; on Sui the same is wrapped around a
  `sui::test_scenario` flow so owned / shared objects thread through
  transactions (`begin` / `next_tx` / `end`). Chain detection picks the shape;
  `--chain` overrides it.
- **Attack body is templated per category.** Each finding's `category` selects a
  playbook keyed on the taxonomy — capability leak, missing `acquires` /
  resource duplication, `public entry` over-exposure, Sui object escape, the
  economic / flash-loan flow, and the rest — so the stub already sketches the
  right setup, attack steps, and assertion. DoS / pause stubs are marked
  `#[expected_failure]` (the exploit is that the victim's call aborts).

The `exploit-prep.json` payload carries protocol / chain context, `counts`
(`total`, `byCategory`, `byChain`), and one `candidates` record per finding
(`id` `MEXP-NNN`, `category`, `severity`, `strategy`, `test`, and the
`scaffoldPath` under `exploits/`). The stubs land in `<output>/move/exploits/`.
Pass `--findings <path>` to point at a specific `findings.json`; by default it is
read from `<output-dir>/move/findings.json`.

## Aptos vs. Sui

The two chains share the Move language but differ in the state model, which is
why Sui is a sub-pack rather than an afterthought.

| Aspect | Aptos | Sui |
|---|---|---|
| State model | Global storage keyed by account address | Object-centric; objects owned/shared/immutable |
| Resource access | `borrow_global` / `move_to` with `acquires` | Objects passed in per transaction |
| Key bug surface | acquires correctness, capability leaks, entry auth | object ownership, `share_object` + `store` wrapping, transfer mistakes |
| Fingerprint focus | resources and acquires edges | Sui objects, `UID`, ownership from transfer ops |
| Build / test | `aptos move compile` / `aptos move test` | `sui move build` / `sui move test` |

Detectors are tagged with the chain they apply to; the `sui-object-ownership`
detector only runs for Sui (or generic) packages, and `resource-leak` targets
the Aptos global-storage model. Chain detection routes a package to the right
subset automatically, and `--chain` overrides it.
