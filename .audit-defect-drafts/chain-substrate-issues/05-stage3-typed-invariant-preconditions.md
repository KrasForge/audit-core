**Stage 3 of #EPIC.** Use the typed vocabulary that already exists.

### Observation
`invariantViolated` is **already a typed `provides`** ("this finding produces the state: X is violated"), authored on 30 of 30 poc-verified findings over a closed 13-ID vocabulary owned by p2/p5. The missing half is the *requires* side, which is prose.

The vocabulary already clusters correctly without any NLP:
- `noDoubleMintInOneBlock` / `noMintThenUnlockInOneBlock` / `noUnlockThenLockInOneBlock` -> CAND-003, CAND-022, CAND-028
- `invariant_spec_thirdPartyCannotMoveReward` -> CAND-010, CAND-019, CAND-023
- `invariant_spec_minterCannotBlockExit` -> CAND-001, CAND-009, CAND-017

### Change
Add **`requiresBroken`**: which invariant IDs must already be violated, drawn from the same closed set. Author it through the existing prepare -> author -> apply pass.

### Caveat
Shared-invariant is a *sibling* relation, not a chain: two findings breaking the same invariant are alternatives, not steps. It gives clustering; `requiresBroken` is what gives ordering.

### Acceptance
At least 90% of poc-verified findings carry a non-empty `requiresBroken` **or** an explicit "none (self-contained)". Empty must be a recorded decision, never a default.

Effort: M.
