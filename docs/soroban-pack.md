# Soroban / Stellar pack

The Soroban pack brings the audit methodology to Stellar's Soroban smart
contracts. It is a self-contained module tree under `src/audit_core/soroban/`
that supplies its own fingerprinting, taxonomy, detector registry, tool doctor,
and artefact templates. Soroban contracts are Rust compiled to Wasm, so the pack
is modelled on the generic `rust_wasm` and `solana` packs — the closest existing
templates. It is deliberately seamed from the EVM phases so it can later move
behind the domain-pack interface without a rewrite (see
`domain-pack-architecture.md` and `multi-ecosystem-roadmap.md`).

The pack fingerprints, runs the static detector suite, and validates. The
concrete detectors reason over the parsed `#[contractimpl]` model (see the
Detectors section below).

## Supported inputs

- A Soroban contract crate or a Cargo workspace (Rust source). The source scan
  recognises `#[contract]` types, `#[contractimpl]` blocks, `require_auth`
  sites, tiered `env.storage()` usage, upgrade and cross-contract calls.
- No external tools are required; the fingerprint degrades gracefully on a
  non-Soroban directory to a partial artefact.

## Commands

All commands are registered by the pack through a single `register()` call and
share the `audit-core` entry point.

| Command | Purpose |
|---|---|
| `soroban-init [output]` | Scaffold the `soroban/` output tree with blank artefact templates. |
| `soroban-fingerprint <program>` | Scan source into `fingerprint.json` (contracts, exported functions, storage tiers, auth usage, `soroban-sdk` version, events, upgradeability). |
| `soroban-build <program>` | Build the contract Wasm (`stellar contract build` / `cargo build --target wasm32-unknown-unknown`) into `build.json` (skips gracefully without the toolchain). |
| `soroban-cargo-audit <program>` | Scan crate dependencies against the RustSec advisory DB into `cargo-audit.json`. |
| `soroban-threat-model <program>` | Build the p2 threat model (actors, trust boundaries, invariants, assumptions) into `threat-model.json`. |
| `soroban-detect <program>` | Run the static detectors into `findings.json`. |
| `soroban-exploit-gen <program>` | Generate per-category Soroban `testutils` exploit PoC stubs into `exploits/` and an `exploit-prep.json` index. |
| `soroban-kani <program>` | Generate Kani (p5) proof harnesses from the p2 invariants and run `cargo kani` into `kani.json` (+ harnesses under `kani/`). |
| `soroban-run <program>` | Run the whole pipeline (fingerprint → build → cargo-audit → threat-model → detect → exploit-gen → Kani prover → findings bridge) with one command. |
| `soroban-taxonomy` | List the Soroban vulnerability taxonomy. |
| `soroban-doctor` | Report which pack tools are available on PATH. |

## Artefacts

Written under `<output>/soroban/`:

- `scope.json` - protocol, network, contract ids, in/out of scope.
- `fingerprint.json` - contract type name(s), exported `#[contractimpl]`
  functions (with per-function `hasEnv` / `requiresAuth`), storage tiers used,
  `require_auth` usage, `soroban-sdk` version, events, upgradeability flags,
  cross-contract call count, crate dependencies.
- `threat-model.json` - actors, trust boundaries, invariants, assumptions (see
  the Threat modeling section).
- `findings.json` - detector findings with per-severity counts (`findings`,
  `detectorsRun`, `toolsRun`, `counts`).
- `exploit-prep.json` - the p6 exploit-PoC index (`protocol`, `framework`,
  `candidates`, `generated`, `counts`), with the generated stubs under
  `exploits/` (see the Exploit development section).
- `kani.json` - the p5 Kani prover index (`tool`, `pack`, `available`, `ran`,
  `ok`, `skippedReason`, `harnessDir`, `harnesses`, `findings`), with the
  generated proof harnesses under `kani/` (see the Formal verification section).

These share the seamed-pack `findings.json` shape validated by the shared
`_check_pack` engine (bad severity, non-object finding entries, container swaps
are flagged).

## Threat modeling (p2)

`soroban-threat-model <program>` produces `threat-model.json`, the Soroban
manifestation of the EVM phase-2 threat-modeling outputs. It is seeded from the
fingerprint (recovered `#[contractimpl]` functions, `require_auth` sites,
storage tiers, the upgrade flag, and cross-contract calls) plus a light
raw-source scan, so it degrades gracefully and needs no external tools. Every
trust boundary and invariant carries a `soroban/taxonomy.py` `category` id and
its `severity` is taken from that category (a single source of truth with the
detector that would falsify it). The artefact has four sections:

- **Actors** - the parties that hold privilege in Soroban's authorization
  model: authorized `Address` callers (the `require_auth` / `require_auth_for_args`
  principals), the contract admin (when admin / owner state is present), the
  Wasm upgrade authority (when `update_current_contract_wasm` is reachable), and
  custom-account `__check_auth` signers (when the contract implements
  account abstraction).
- **Trust boundaries** - external code / data the contract crosses, each tied to
  a taxonomy id with a `present` flag from the fingerprint: cross-contract
  invocations and the SEP-41 token contract (`unsafe-cross-contract`), the
  instance / persistent / temporary storage tiers and their TTL / archival
  semantics (`storage-ttl-archival`), the Wasm upgrade path (`upgrade-authority`),
  and - when detected - an oracle price source (`unsafe-cross-contract`).
- **Invariants** - the properties an exploit must break, each
  `{"id", "statement", "category", "severity", "applies"}` where `category` is a
  taxonomy id and `applies` is a fingerprint-driven relevance flag: token value
  conservation and i128 arithmetic bounds (`unchecked-arithmetic`),
  auth-on-every-mutation (`missing-require-auth`), storage-entry liveness / TTL
  (`storage-ttl-archival`), admin-gated configuration (`admin-access-control`),
  and no unauthorized Wasm upgrade (`upgrade-authority`).
- **Assumptions** - the environment assumptions the invariants rely on
  (`require_auth` semantics, storage TTL bumping, release-build overflow checks,
  and - conditionally - the upgrade gate), each with a best-effort
  `enforcedInCode` flag.

The artefact is validated by the shared seamed-pack `_check_pack` shape engine
against `templates/threat-model.json`.

## Taxonomy

The pack registers this set of Soroban bug classes; detectors reference these
ids so findings carry a stable category tag. The first block is Soroban-specific;
the second brings the pack to parity with the common Rust-family detector core
(shared with the ink!/CosmWasm/rust_wasm packs), tuned for soroban_sdk idioms.

| Category | Severity | Summary |
|---|---|---|
| missing-require-auth | high | State/value change on behalf of an address without `require_auth` / `require_auth_for_args`. |
| storage-ttl-archival | medium | Persistent/temporary storage written without extending TTL, so an entry can expire or archive. |
| unchecked-arithmetic | medium | Amount/balance arithmetic without checked / saturating handling. |
| unsafe-cross-contract | high | Cross-contract call to a caller-controlled / unvalidated contract id, or unchecked return value. |
| upgrade-authority | high | `update_current_contract_wasm` reachable without an auth gate, or an unversioned migration. |
| admin-access-control | high | Privileged function with no admin identity check. |
| input-validation | medium | External arguments used without bounds / non-zero / self-transfer validation. |
| unsafe-storage-key | medium | Storage keyed on a raw attacker-influenceable scalar rather than a typed `DataKey`, so keys can collide. |
| reentrancy | high | Storage written after a token transfer / cross-contract invoke (checks-effects-interactions violated). |
| oracle-validation | high | Price/oracle feed read (e.g. Reflector `lastprice`) with no staleness / confidence check. |
| rounding-direction | medium | Amount-like integer division with no explicit rounding direction; truncation can favour the user. |
| vault-share-accounting | high | Shares derived from a raw token balance with no first-depositor / inflation guard. |
| token-compatibility | medium | Hardcoded token decimals / scalar instead of reading `decimals()`. |
| dos-griefing | medium | Loop over a caller-controlled collection with no length bound. |
| emergency-pause | medium | Fund-moving contract with no pause / guardian / circuit-breaker mechanism. |
| signature-safety | high | Custom `ed25519`/`secp256k1` signature verified without nonce / ledger / expiration binding (replay). |
| mev-ordering | medium | Swap/trade with no minimum-output / slippage bound or deadline (sandwichable). |
| governance-flashloan | high | Voting power read from a spot token balance rather than a snapshot / lock (flash-loan governance). |
| native-value-accounting | high | Deposit-shaped custody entrypoint with no withdrawal path, so funds are trapped. |
| weak-randomness | high | Randomness-driven decision seeded from ledger timestamp/sequence with no VRF / commit-reveal marker. |
| precision-loss | medium | Truncating `as uN`/`as iN` cast on an amount-like `i128` value with no checked `try_from`/`try_into`. |
| storage-growth | medium | Exported function appends one caller-controlled element to a persistent collection per call with no size cap. |
| division-by-zero | medium | Amount-like division with no `checked_div` / non-zero guard in the enclosing function. |

## Detectors

Each detector registers itself on import of `audit_core.soroban.checks`; the
suite runs behind `soroban-detect`. Detectors are heuristic and read the parsed
`#[contractimpl]` model (functions, params, bodies, `require_auth` sites); every
regex match is guarded so a hit is a lead, not a verdict.

| Detector id | Category | Severity | Flags |
|---|---|---|---|
| `soroban.missing-require-auth` | missing-require-auth | high | An exported function that writes storage / moves value with no `require_auth` on the acting address. |
| `soroban.storage-ttl-archival` | storage-ttl-archival | medium | Persistent/temporary storage `set`/`get` in a function with no `extend_ttl`, so the entry can expire and read as absent. |
| `soroban.unchecked-arithmetic` | unchecked-arithmetic | medium (low if release `overflow-checks` on) | Raw `+`/`-`/`*` on amount-like `i128` values without `checked_`/`saturating_` math. |
| `soroban.unsafe-cross-contract` | unsafe-cross-contract | high | A `Client::new` / `invoke_contract` call targeting a caller-supplied `Address` argument with no validation. |
| `soroban.upgrade-authority` | upgrade-authority | high | `update_current_contract_wasm` reachable in a function with no `require_auth` gate. |
| `soroban.admin-access-control` | admin-access-control | high | A privileged setter (`set_*`, `pause`/`unpause`, ...) mutating admin state with no auth / admin-identity check. |
| `soroban.input-validation` | input-validation | low | An amount-like integer argument used with no zero / range check. |
| `soroban.unsafe-storage-key` | unsafe-storage-key | medium | Storage keyed on a raw non-`Address` argument rather than a typed `DataKey`, inviting key collisions. |
| `soroban.reentrancy` | reentrancy | high | A storage write following a token `transfer` / `invoke_contract` in the same function. |
| `soroban.oracle-validation` | oracle-validation | high | A `lastprice`/`get_price` read in a function with no `timestamp`/staleness guard. |
| `soroban.rounding-direction` | rounding-direction | medium | Amount-like `/` division with no `mul_div`/`div_ceil`/rounding correction. |
| `soroban.vault-share-accounting` | vault-share-accounting | high | Share math reading a raw `.balance(&...)` with no first-deposit (`== 0`) guard. |
| `soroban.token-compatibility` | token-compatibility | medium | Hardcoded `pow(n)` / `decimals = n` scaling instead of a dynamic `.decimals()` read. |
| `soroban.dos-griefing` | dos-griefing | medium | A `for`/`while`/`.iter()` loop with no `.len()` / `.take()` / limit bound. |
| `soroban.emergency-pause` | emergency-pause | medium | A fund-moving function with no pause/guardian marker anywhere in the source. |
| `soroban.signature-safety` | signature-safety | high | `ed25519_verify`/`secp256k1_verify` with no nonce/ledger/expiration binding. |
| `soroban.mev-ordering` | mev-ordering | medium | A swap-shaped function (`swap`/`trade`/`exchange`) with no `min_out`/slippage bound or deadline. |
| `soroban.governance-flashloan` | governance-flashloan | high | A vote-shaped function deriving power from a spot `.balance(&...)` read with no snapshot/lock. |
| `soroban.native-value-accounting` | native-value-accounting | high | A deposit-shaped function that transfers tokens into the contract while it exposes no withdrawal path. |
| `soroban.weak-randomness` | weak-randomness | high | A winner/shuffle/lottery-shaped function seeded from `env.ledger().timestamp()`/`.sequence()` with no VRF/commit-reveal marker. |
| `soroban.precision-loss` | precision-loss | medium | A truncating `as uN`/`as iN` cast on an amount-like value with no checked `try_from`/`try_into`. |
| `soroban.storage-growth` | storage-growth | medium | A `push_back`/`push_front` onto a persistent-backed collection with no `.len()`/`MAX_`/limit cap check. |
| `soroban.division-by-zero` | division-by-zero | medium | Amount-like `/` division with no `checked_div`/non-zero guard anywhere in the function. |

## Exploit development (p6)

`soroban-exploit-gen <program>` is the Soroban manifestation of the EVM
phase-6 automated exploit prep (which emits Foundry test skeletons). It reads
the pack `findings.json` (or an explicit findings list, else it recomputes via
the detectors), groups the findings by taxonomy `category`, and emits one
runnable **Soroban test** stub per category under `<output>/soroban/exploits/`
plus an `exploit-prep.json` index.

Each stub is built on `soroban_sdk::testutils`: it stands up an `Env::default()`,
registers the contract under test (`env.register_contract(None, Contract)`),
builds its generated `Client`, and — for the authorization-gap categories —
leaves `env.mock_all_auths()` toggled **OFF** so a call that should require
`require_auth` succeeds without a signature, which *is* the exploit. The
per-category playbook keys the setup / attack / assertion `// TODO` fill-ins:

- `missing-require-auth` - call the state mutator with NO auth mocked and assert
  it still succeeds.
- `upgrade-authority` - drive an unauthorized `update_current_contract_wasm` from
  a non-authority caller.
- `admin-access-control` - call a privileged setter from a non-admin address.
- `storage-ttl-archival` - advance the ledger past an entry's TTL and read the
  archived / expired entry back as absent.
- `unchecked-arithmetic` - overflow an unchecked `i128` amount past its bound.
- any other category - a generic scaffold seeded from the taxonomy summary.

The stubs are scaffolds, not working exploits: each `panic!`s until the auditor
fills in the TODOs. The `exploit-prep.json` payload carries `protocol`,
`framework` (`soroban-test`), the `candidates` (each with its category, taxonomy
title, severity, and generated `stub` path), the `generated` file list, and
per-severity `counts`. It shares the seamed-pack shape validated by `_check_pack`.

## Formal verification - Kani (p5)

`soroban-kani <program>` turns the p2 threat-model *invariants* into
[Kani](https://model-checking.github.io/kani/) bounded-model-checking proof
harnesses and runs `cargo kani` over them. It reuses the shared Rust-family
generator (`audit_core.rust_wasm.kani`) that Solana, CosmWasm, and ink! also
consume, so the pack carries no Kani-specific logic of its own: it reads the
`invariants` from `soroban/threat-model.json` (regenerating them via
`soroban-threat-model` when the artefact is absent) and calls the shared
`run_kani(..., pack="soroban")`.

Each invariant is classified into one of four harness kinds -
`arithmetic-no-overflow`, `balance-conservation`, `monotonic-supply`,
`no-panic-on-valid-input` - by matching keywords across its id, category, and
statement, then rendered as a `#[kani::proof]` skeleton with `// TODO(soroban)`
fill-ins for the contract-specific state construction. The harnesses are p5
scaffolds: a real proof needs the contract's own state wired in where the TODO
markers sit.

Outputs, written under `<output>/soroban/`:

- `kani.json` - the run index: whether `cargo-kani` was `available`, whether it
  `ran`/`ok`, a `skippedReason`, the `harnessDir`, the per-invariant `harnesses`
  (id, kind, fn name, file), and any `findings`. A failed Kani verification
  becomes a `soroban.kani` `formal-verification` finding.
- `kani/*.rs` - one generated proof harness per invariant.

Like the other wrapped tools it degrades gracefully: when the `cargo-kani`
binary is absent (or `--skip-tools` is passed) the harnesses are still written
and `kani.json` records `available: false` rather than hard-failing the run.

## Tools

Wrapped external tools, each behind a `ToolSpec` visible to `soroban-doctor`:

- `stellar` - build/deploy/inspect Soroban contracts (Stellar CLI).
- `cargo` - build the contract Wasm and run the Rust toolchain.
- `kani` - bounded model checking of contract invariants.

Each degrades gracefully when the binary is absent, so a run never hard-fails on
a missing dependency.

## One-command run (`soroban-run`)

`soroban-run <program>` chains the individual pack commands into a single
pipeline so a whole Soroban audit's automated artefacts can be produced in one
invocation. It runs the phases in dependency order:

1. **init** - scaffold `<output>/soroban/` with the blank artefact templates
   (`--force` overwrites existing files).
2. **fingerprint** - `fingerprint.json`.
3. **threat-model** - `threat-model.json`.
4. **detect** - `findings.json` (the static detector suite).
5. **exploit-gen** - `exploit-prep.json` (+ stubs under `exploits/`).
6. **Kani prover** - `kani.json` (+ harnesses under `kani/`), reusing the shared
   `run_kani`. It defaults to harness-only generation (external `cargo kani` is
   skipped); pass `--no-skip-tools` to actually invoke the prover.
7. **bridge** - when `findings.json` exists, fold it through
   `audit_core.pack_bridge.bridge_findings` into `validated-findings.json`, the
   engine-consumable shape that flows into the reused p7 → p10 pipeline.

Every step is isolated: a failing phase is logged to stderr and the pipeline
continues, so a partial run still writes whatever artefacts succeeded. All
outputs land under `<output-dir>/soroban/` (default `<program>/audit-output`,
overridable with `--output-dir`).

On completion a JSON **summary** is printed to stdout with the `program`, the
resolved `outputDir`, the `artefacts` written, the finding `counts` by severity,
the `toolsAvailable` on PATH, and any per-step `errors`.

```console
$ audit-core soroban-run ./my-contract
{
  "program": ".../my-contract",
  "outputDir": ".../my-contract/audit-output/soroban",
  "artefacts": ["exploit-prep.json", "findings.json", "fingerprint.json", ...],
  "counts": {"high": 2, "medium": 1, "low": 0, "info": 0},
  "toolsAvailable": ["cargo"],
  "errors": []
}
```

## Engine vs. Soroban-pack boundary (seam note)

Nothing below the line is EVM-specific; nothing above it is imported by the EVM
phases. The pack attaches to the CLI with one `register()` call at the pack seam
in `src/audit_core/cli.py`; removing that call removes the whole pack.

Reused from the engine (unchanged by the pack):

- the audit methodology and its phase ordering,
- the `validate` seamed-pack shape engine (`_check_pack`),
- the process/runner utilities (`audit_core.runner`),
- the CLI entry point.

Provided by the pack (the domain layer):

- fingerprinting: `source.py`, `fingerprint.py`,
- taxonomy: `taxonomy.py`,
- detectors: `detectors.py` (contract + registry) and `checks/`,
- tools: `toolspec.py`,
- artefact templates: `templates/` and `artefacts.py`.

Shared with the other Rust-family packs (Solana, CosmWasm, ink!), not EVM:

- `audit_core.rust_wasm` (crate fingerprinting). Soroban consumes it; the module
  carries no Soroban-specific logic.
