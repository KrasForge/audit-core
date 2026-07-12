# Precompile / on-chain-verifier crypto-guard safety

The advanced-crypto rows (taxonomy 9.19-9.20, 9.26-9.29, 16.4/16.5/16.8) each split
into a *soundness* half — "is this the **correct** pairing equation / Fiat-Shamir
transform / trusted setup" — that stays a manual `4.19` review, and a *mechanical*
missing-guard half with a concrete, matchable shape around the EVM crypto precompiles
and on-chain verifiers. A Phase 3 source-level pass (`precompile-crypto-scan`), scoped
to files where the precompile / verifier surface is present, covers the mechanical half
in the same style as `oracle-guard-scan` / `lowlevel-scan` and maps to the
`signature-replay` / `zk-proof-forgery` bug classes. It fires only when the guard is
absent; correctly-guarded verifiers stay quiet.

## Detectors

- `bn254-unchecked-precompile-success`: a BN254 (alt_bn128, EIP-196/197) precompile —
  `ecAdd` (0x06) / `ecMul` (0x07) / `ecPairing` (0x08) — is called without checking the
  returned success flag. On empty or mis-sized input the precompile returns
  `success = 0` and a zeroed output buffer, which is then trusted as a valid result (the
  "empty-input `true`" proof). Revert on `iszero(success)`.
- `bn254-pairing-not-enforced`: a pairing whose result is never required to equal 1 — an
  `ecPairing` outcome of 0 (the pairing does not hold) is not reverted, so an invalid
  proof passes. Require the pairing output word `== 1`.
- `bn254-point-not-validated`: a `G1` / `G2` point consumed with no on-curve /
  field-membership check. The `ecAdd` / `ecMul` precompiles do not validate their
  inputs, so an off-curve or `>=` field-prime coordinate is accepted.
- `verifyproof-return-ignored`: a `verifyProof` / `verifyTx` call whose boolean return is
  discarded. A verifier that returns `false` instead of reverting lets an invalid proof
  through silently — wrap the call in `require(...)`.
- `bls-subgroup-check-missing`: a BLS12-381 (EIP-2537) `G1` / `G2` point consumed with no
  subgroup / on-curve check (nor a proof-of-possession gate). The add/mul precompiles do
  not perform the subgroup check for you, so a small-subgroup or off-curve point is
  accepted — enabling rogue-key / signature forgery.
- `p256-signature-not-validated`: a P-256 / RIP-7212 (0x100) verify with no low-s /
  malleability check nor public-key validation, and typically a silent-accept fallback
  that treats an absent precompile as success.
- `webauthn-challenge-not-bound`: a WebAuthn `isValidSignature` / verify that never binds
  the challenge (nor origin / type / RP-ID hash) from `clientDataJSON`, so a signature
  over attacker-chosen client data is accepted.
- `zk-proof-no-nullifier`: a ZK proof gating a spend / withdraw / claim consumed with no
  nullifier → the same valid proof is replayable to double-spend.
- `zk-input-not-context-bound`: a ZK public input not bound to on-chain context
  (chainId / nullifier / msg.sender) → a proof produced for one chain or caller is
  accepted on another.

## Why it matters

The EVM crypto precompiles are deliberately thin: `ecAdd` / `ecMul` / `ecPairing` and the
EIP-2537 BLS operations do **not** validate that their input points are on-curve or in
the correct subgroup, and they signal invalid input by returning a `success = 0` flag
rather than reverting. A verifier that trusts the (zeroed) output buffer without checking
that flag, or that never enforces the pairing result `== 1`, accepts a trivially-crafted
"proof". On the application side, a ZK integration that verifies a proof but never records
a nullifier — or never binds the public inputs to the current chain / caller — turns one
valid proof into an unlimited or cross-chain replay.

## Safe patterns

- BN254: capture and `require(success)` on every precompile staticcall; `require` the
  pairing output word `== 1`; check each coordinate `<` the field modulus and on-curve
  before use.
- BLS12-381: subgroup-check every input `G1` / `G2` point; gate aggregate registration on
  a verified proof-of-possession.
- P-256 / WebAuthn: enforce low-s, validate the public key, fail closed when the
  precompile is absent; bind the WebAuthn challenge, type, origin and RP-ID hash.
- ZK: record and reject a used nullifier before releasing funds; mix `block.chainid` /
  `msg.sender` into the public inputs the verifier checks.

The soundness tail — the correctness of the pairing equation itself, Fiat-Shamir, and the
trusted setup — stays in the manual `4.19` review lane.

## Command

`audit-core precompile-crypto-scan <repo>` (MCP `precompile_crypto_scan`); part of
`scan-all`.
