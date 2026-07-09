# Cairo / Starknet pack

The Cairo pack audits Starknet contracts written in Cairo. Cairo 1 runs over a
STARK-provable VM where every value is a `felt252` field element, so arithmetic
and overflow semantics differ from EVM; Starknet also has native account
abstraction and L1<->L2 messaging. It is a self-contained module tree under
`src/audit_core/cairo/`, seamed from the EVM phases and attached to the CLI with
a single `register()` call. Trail of Bits maintains real Cairo analyzers
(Caracal for Cairo 1, amarna for Cairo 0), so the tooling story here is strong.

## Supported inputs

- A Cairo package (a directory of `.cairo` sources).
- A Starknet contract ABI (`target/**/*.contract_class.json` or a path passed
  with `--abi`); functions and selectors are read from the ABI when present and
  from the source scan otherwise.
- The pack detects the edition (cairo1 / cairo0), or you can force it with
  `--edition`.

## Commands

| Command | Purpose |
|---|---|
| `cairo-init [output]` | Scaffold the `cairo/` output tree with blank artefact templates. |
| `cairo-fingerprint <contract>` | Parse ABI + source into `fingerprint.json` (class hash, selectors, functions, l1_handlers, storage vars, events). |
| `cairo-detect <contract>` | Run the static detectors into `findings.json`. |
| `cairo-threat-model <contract>` | Build the p2 threat model (actors, trust boundaries, invariants, assumptions) into `threat-model.json`. |
| `cairo-doctor` | Report which pack tools are available on PATH. |
| `cairo-build <contract>` | Build with scarb (Sierra/CASM, ABI). |
| `cairo-caracal <contract>` | Run Caracal (Cairo 1) static analysis. |
| `cairo-amarna <contract>` | Run amarna (Cairo 0) static analysis. |
| `cairo-snforge-gen <contract>` | Generate a snforge fuzz + invariant harness from the ABI. |
| `cairo-exploit-gen <contract>` | Scaffold a starknet-foundry exploit PoC per finding category into `exploit-prep.json` (see below). |
| `cairo-dynamic <contract>` | Run snforge + Caracal; fold results into `dynamic.json`. |
| `cairo-taxonomy` | List the vulnerability taxonomy. |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent.

## Artefacts

Written under `<output>/cairo/`:

- `scope.json` - protocol, network, edition, contracts, class hashes.
- `fingerprint.json` - class hash, contracts, functions and selectors,
  external functions, l1_handlers, events, structs, storage vars.
- `findings.json` - detector findings with per-severity counts.
- `threat-model.json` - p2 threat model: actors, trust boundaries, invariants,
  and environment assumptions (see below).
- `exploit-prep.json` - p6 exploit scaffolding: one PoC candidate per finding
  category plus per-severity counts (see below). The generated snforge stubs
  land under `<output>/cairo/exploits/`.
- Tool artefacts: `caracal.json`, `amarna.json`, `dynamic.json`.

These are registered with the `validate` engine (a clean tree passes; corrupted
shapes flag).

## Tools

Behind a `ToolSpec` visible to `cairo-doctor`:

- `scarb` - build (Sierra/CASM, ABI).
- `caracal` - Trail of Bits static analyzer for Cairo 1.
- `amarna` - Trail of Bits static analyzer for Cairo 0.
- `snforge` - Starknet Foundry fuzz / invariant testing.

## Taxonomy and detectors

| Category | Detector |
|---|---|
| felt-overflow | felt252 arithmetic and unchecked try_into casts |
| l1l2-message-replay | l1_handler mutating state with no nonce/processed guard |
| l1-handler-auth | l1_handler acting without checking from_address |
| account-abstraction | __validate__ without a signature check / __execute__ without __validate__ |
| storage-collision | manual storage access or duplicate storage var names |
| reentrancy | state write after an external call_contract with no guard |
| library-call-upgrade | replace_class / library_call on a caller-supplied class hash with no auth |
| oracle-validation | Pragma/Empiric oracle price consumed with no staleness/confidence check |
| arithmetic-precision | u256/felt252 division with no proof the divisor is non-zero |
| access-control | external fn mutating privileged storage with no caller/ownership check |
| upgrade-authority | replace_class callable with no owner gate (code + storage-layout swap) |
| reentrancy-callback | state update after a callback into an external contract with no guard |
| dos-griefing | loop over an attacker-growable length that can exceed the step limit |
| rounding-direction | share/amount mul-div with no explicit rounding direction |
| vault-share-accounting | shares derived from the vault's raw token balance (inflation attack) |
| signature-safety | ECDSA signature verified with no nonce or domain/chain-id binding |
| token-compatibility | hardcoded 18-decimal scaling instead of reading token decimals() |
| input-validation | external address parameter stored with no zero-address check |
| emergency-pause | withdrawal path gated behind a pause flag (pausing bricks exits) |
| native-value-accounting | ETH/STRK pulled in with no internal accounting (trapped funds) |
| mev-ordering | swap with no min-out slippage bound or deadline |
| governance-flashloan | voting weight from a spot balance rather than a snapshot/lock |

Findings from the detectors, the wrapped tools, and the snforge run all share
one `Finding` shape and fold into the same triage flow.

## Threat modeling (p2)

`cairo-threat-model <contract>` builds a Starknet-specific p2 threat model into
`threat-model.json`. It is seeded from the fingerprint (`fingerprint.py` /
`abi.py`) plus a source scan (`source.py`), and every trust boundary and
invariant is tied to a taxonomy id so the model lines up with the detectors that
later probe it. The artefact has four parts.

**Actors** — the Starknet principals, keyed off the identity primitive that
names each:

- `caller` (untrusted) — every entry point is reachable by an arbitrary
  `get_caller_address`.
- `owner/admin` (trusted) — the principal behind `assert_only_owner` /
  `stored owner == get_caller_address`, seeded when an ownership guard or a
  privileged entry point is present.
- `l1-sender` (semi-trusted) — the L1 contract whose message drives an
  `#[l1_handler]` (its `from_address`), seeded when l1_handlers exist.
- `aa-validator` (semi-trusted) — the account-abstraction `__validate__` /
  `__execute__` gate.

**Trust boundaries** — where an untrusted value crosses in, each carrying its
taxonomy `category`:

- class-hash call (`library_call` / `call_contract`) → `library-call-upgrade`.
- L1<->L2 messaging → `l1l2-message-replay`.
- upgrade path (`replace_class`) → `upgrade-authority`.
- oracle (Pragma / Empiric) → `oracle-validation`.

**Invariants** — the four core Starknet properties, each tied to a taxonomy id
and carrying an `applies` flag that records whether the contract exhibits the
relevant surface:

- `felt-arith-bounds` (`felt-overflow`) — value math stays in u256 bounds; no
  felt252 wrap; range-checked casts.
- `storage-layout-stable` (`storage-collision`) — storage layout survives a
  `replace_class` upgrade.
- `message-nonce-monotonic` (`l1l2-message-replay`) — each L1->L2 message is
  consumed exactly once; the replay nonce advances monotonically.
- `no-unauthorized-replace-class` (`upgrade-authority`) — `replace_class` is
  only reachable behind an owner / upgrader gate.

**Assumptions** — the environment / trust assumptions implied by the detected
boundaries (trusted L1 bridge, honest fresh oracle, authorized upgrader,
uncompromised owner key, signature-verifying `__validate__`), plus the
always-present assumption that the sequencer does not censor or reorder
adversarially.

## Exploit development (p6)

`cairo-exploit-gen <contract>` turns the pack's detector findings into runnable
proof-of-concept scaffolds, mirroring the EVM `p6_exploit_development` phase. It
reads `findings.json` (from `<output>/cairo/`, or runs the detectors when the
artefact is absent), groups the findings by taxonomy category, and emits one
**starknet-foundry (`snforge`)** test stub per category into
`<output>/cairo/exploits/`. The `exploit-prep.json` summary records the
candidates and per-severity counts.

Each stub is a compiling Cairo skeleton that `declare`s and `deploy`s the
contract, impersonates an attacker with `start_cheat_caller_address`, drives the
vulnerable entrypoint, and leaves the exploit assertion as a `// TODO` — so
`snforge test` has a structured starting point. The attack narrative is
category-specific and tied to the taxonomy, e.g.:

- `upgrade-authority` → unauthorized `replace_class` from a non-owner caller.
- `library-call-upgrade` → class-hash hijack via `library_call` / `replace_class`.
- `l1l2-message-replay` → deliver the same L1->L2 message twice and assert the
  double-credit.
- `l1-handler-auth` → invoke an `#[l1_handler]` with a spoofed `from_address`.
- `access-control` → call a privileged entrypoint with no `get_caller_address`
  guard from an arbitrary address.
- `account-abstraction` → `__validate__` accepting an invalid signature.
- `reentrancy` / `reentrancy-callback`, `oracle-validation`, `vault-share-accounting`,
  `governance-flashloan`, and the remaining taxonomy ids each get a tailored
  recipe; unmapped categories fall back to a generic "drive the flagged
  entrypoint" stub.

Each PoC candidate carries its representative site (the highest-severity finding
in the group), every flagged site as an inline comment, the chosen attack
strategy, and the relative path to its stub. The artefact is registered with the
`validate` engine alongside the other pack outputs.

## Gotchas

### felt252 arithmetic

`felt252` is a field element: arithmetic is modulo the STARK prime, with no
overflow abort. Treating a `felt252` as a bounded integer (adding balances,
subtracting amounts) is unsound, and comparisons like `<` are not defined the
way they are for `u256`. Value math should use `u256`. Casting a `felt252` down
to a sized integer with `try_into().unwrap()` panics or truncates on
out-of-range input. The `felt-overflow` detector flags both.

### The entry-point selector

A Starknet entry-point selector is `starknet_keccak(name)`: Keccak-256 of the
function name, masked to 250 bits (`keccak.py` provides the Keccak; the pack
masks it). It is not the 4-byte EVM selector, and it is derived from the name
only, not the full signature.

### L1<->L2 messaging

L1 can send messages consumed on L2 by `#[l1_handler]` entry points, and L2 can
post messages to L1. Two recurring bugs: an l1_handler that does not verify
`from_address` (the L1 sender, its first argument), letting any L1 contract
trigger it; and one that credits state without recording a nonce, so a replayed
message double-credits. The `l1-handler-auth` and `l1l2-message-replay`
detectors target these.

### Account abstraction

Every Starknet account is a contract with `__validate__` (which must verify the
transaction signature) and `__execute__`. A `__validate__` that returns
`VALIDATED` without checking a signature, or an `__execute__` with no paired
`__validate__`, is an authorization hole; the `account-abstraction` detector
flags them.

### Upgrades

`replace_class_syscall` swaps the contract's code and `library_call_syscall`
delegates to another class. If the class hash is caller-supplied and unchecked,
an attacker hijacks the contract; the `library-call-upgrade` detector flags an
upgrade path that takes a `ClassHash` argument with no authorization guard.
