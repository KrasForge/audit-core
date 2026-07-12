# Fiat-Shamir transcript-completeness (weak Fiat-Shamir / "Frozen Heart")

Taxonomy row 16.7. A non-interactive proof system replaces the verifier's random
challenges with hashes of a *transcript* (the Fiat-Shamir transform). Soundness
depends on the transcript absorbing **every value the prover controls** — all
public inputs and every prover commitment / round message — *before* the
challenge that must depend on it is drawn. The classic break (the "Frozen Heart"
class) is that a public input or a round message is left out of the challenge
hash, so the prover can grind or choose that challenge and forge a proof.

Groth16 has **no** Fiat-Shamir transform (its challenges live in the trusted
setup), so it is out of scope. PLONK, Halo2, Nova and Bulletproofs all use a
Fiat-Shamir transcript and are in scope.

A Phase 3 source-level pass (`fiat-shamir-scan`), scoped to files where a
Fiat-Shamir proving system *and* a challenge / transcript concept are present,
covers the semi-automatable half of 16.7 and maps to the `zk-proof-forgery` bug
class. It complements the `4.19` expert review and the 5.12 ZK circuit-analysis
lane. A verifier whose transcript is complete stays quiet.

## Detectors

- `fiat-shamir-incomplete-transcript`: for a **reconstructable** transcript (a
  challenge-derivation function with a concrete `keccak` / Poseidon absorb), a
  public input or a prover commitment / round message declared on the proof is
  not referenced in the challenge-derivation region — i.e. it is not absorbed
  before its challenge is squeezed. A value the prover controls that is not
  bound by the challenge lets the prover grind or choose that challenge and
  forge a proof. Absorb every public input and every commitment into the
  transcript before the challenge that must depend on it.
- `fiat-shamir-review-checklist`: the Fiat-Shamir surface is present but the
  transcript **cannot be statically reconstructed** — the challenge is squeezed
  by an opaque external transcript object / library, with no concrete hash
  visible in this file. Rather than a false pass, the pass emits a lower-
  confidence checklist listing the expected absorbs (all public inputs + every
  commitment) for hand verification in the `4.19` / 5.12 lane.

## Why it matters

If a public input is omitted from the transcript, the challenge is independent of
it, so a single proof validates for *any* public input the prover later
substitutes. If a prover commitment / round message is omitted, the prover can
pick that message after seeing the challenge (or grind the challenge until a
forged message works), which is exactly the interaction the Fiat-Shamir transform
is supposed to prevent. Both collapse the proof system's soundness.

## Safe pattern

Derive every challenge from a transcript that has already absorbed all public
inputs and all prior-round commitments — e.g. `beta = H(publicInputs ‖ A ‖ B ‖
C)`, then `alpha = H(beta ‖ Z)`, then `zeta = H(alpha ‖ T1 ‖ T2 ‖ T3)` — so each
challenge is a hash of everything it must bind, in round order.

## Command

`audit-core fiat-shamir-scan <repo>` (MCP `fiat_shamir_scan`); part of
`scan-all`.
