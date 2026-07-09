# 16. ZK / Circuit Verifier

Canonical bug class IDs: `zk-underconstrained`, `zk-proof-forgery`

Bugs rooted in zero-knowledge circuits and their on-chain verifiers. The
pipeline ships circuit tooling (Picus, Ecne, circomspect, halo2-analyzer,
simbolik under 5.7.5–5.7.9) but this class is the taxonomy home that ties those
tools — and the on-chain integration review — to concrete failure modes. See
the Phase-5 [ZK circuit analysis lane](../5.%20dynamic-analysis/5C/5.12%20zk%20circuit%20analysis.md)
for tool-to-bug mapping and the Phase-4 [cryptographic primitives review](../4.%20manual-review/4C/4.19%20cryptographic%20primitives%20review.md)
for the on-chain verifier half.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 16.1 | Under-constrained signals | A missing or too-weak constraint lets a prover satisfy the circuit for a statement that should be invalid — the core soundness bug that forges a "valid" proof | ✅ | Picus / Ecne under-constraint detection (5.12) |
| 16.2 | Nondeterministic / aliased witness | A signal is not uniquely determined, so multiple distinct witnesses satisfy one public input → alternate / malleable proofs | ✅ | Picus determinism check (5.12) |
| 16.3 | Missing range / bit-decomposition check | A value used as N-bit is never range-constrained, so an out-of-range field element wraps modulo the prime and bypasses a bound | ✅ | circomspect lint / Ecne (5.12) |
| 16.4 | Unbound public input | A public input is not committed in the constraint system, or not bound to on-chain context (chainId, contract, nullifier) — the proof is reusable or forgeable | ❌ | Manual / LLM — crypto-primitives lane (4.19) |
| 16.5 | Proof malleability / replay | No nullifier consumed and no domain binding, so a valid proof is replayed across txs or chains | ❌ | Manual / LLM — crypto-primitives lane (4.19) |
| 16.6 | Verifier-key / trusted-setup mismatch | The deployed verifying key is wrong, tampered, or not the one the circuit was compiled against; ceremony parameters unverified | ❌ | Manual — deployment verification (9.2) |
| 16.7 | Fiat–Shamir weakness | The transcript omits a public value, letting a prover grind or choose challenges (weak Fiat–Shamir) | ❌ | Manual / LLM |
| 16.8 | On-chain verifier integration | `verifyProof` return value ignored, wrong public-input array length/ordering, or precompile gas assumptions — a false proof is treated as valid | ❌ | Manual / LLM — crypto-primitives lane (4.19) |

## Detection Approach for Gaps

**16.1–16.3 — Circuit soundness (tool-assisted):** Run Picus / Ecne to prove each output signal is uniquely determined (catches under-constrained and nondeterministic signals); run circomspect for range-check and signal-assignment lints. Any signal the solver reports as free is a soundness hole — a prover can pick it. See 5.12.

**16.4 — Unbound public input:** Confirm every value the statement depends on (recipient, amount, chainId, contract address, nullifier) is a *committed* public input, not just passed to the verifier. A public input the circuit doesn't constrain lets an attacker reuse one honest proof with different effect. Auditor/LLM-driven in the 4.19 lane.

**16.5 — Proof malleability / replay:** Check that each proof consumes a unique nullifier and that the statement binds a domain (chainId, contract). Without it, a valid proof replays.

**16.6 — Verifier-key / trusted-setup mismatch:** Cross-check the on-chain verifying key against the key exported from the circuit build, and verify the ceremony transcript. Covered at deployment verification (9.2).

**16.7 — Fiat–Shamir weakness:** Verify the challenge is derived from a transcript that includes *all* public inputs and prior messages. A missing value lets the prover grind challenges.

**16.8 — On-chain verifier integration:** Confirm the contract reverts on `verifyProof == false`, passes public inputs in the exact order/length the verifier expects, and does not assume a fixed precompile gas cost. Auditor/LLM-driven in the 4.19 lane.
