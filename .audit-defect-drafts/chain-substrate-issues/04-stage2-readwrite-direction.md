**Stage 2 of #EPIC.** Give edges a direction, with no new authoring.

### Change
Parse function symbols out of each finding's `callSequence` and its locus, then derive
- `provides` = state variables **written** by those functions
- `requires` = state variables **read** on the impact path

Edge `A -> B` iff `writes(A) INTERSECT reads(B)` is non-empty.

### Availability
22 of 30 poc-verified findings already name real functions in `callSequence`: `unlock` 14, `lock` 13, `mintToAddress` 9, `burnToAddress` 5, `sweep` 4.

CAND-008's `callSequence` is already the chain, annotated:
```
unlock()                                  // globalBurnedAmount -= B, globalRatio collapses
mintToAddress(E, attacker, block.number)  // priced against the collapsed ratio
lock(self, 1 wei)                         // globalBurnedAmount += B, ratio restored
```

### Implementation notes
Use slither's `variables-written` / `variables-read` printers (already wrapped in this repo). **Do not** reach for full taint - see the `taint_scan` decidability history.

### Acceptance (mechanical, not outcome-based)
Hand-verify derived read/write sets against ~10 functions in the target source. A correct derivation that still omits any particular known chain **passes**.

Effort: M. Changes what the tool decides - needs regression tests and a fresh baseline. Do not land mid-audit.
