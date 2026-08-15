**Stage 4 of #EPIC.** Decide composition by execution instead of inference. This is the one that actually fixes `linkage`.

### Problem
222 of 257 transitions are `unconstrained`, and all 19 "verified" ones sit at the terminal hop - verified only because the destination happened to have an authored precondition string. `verified` is a label, not a measurement.

### Change
All 30 poc-verified findings ship a runnable Foundry test across 18 files. Compose the **PoCs**, not the prose: run A's `callSequence`, `vm.snapshotState()`, run B's exploit body from that state, assert B's condition still fires.

- `verified` iff the composed test executes and B's assertion fires
- `refuted` iff it fails
- `unconstrained` **only** if not attempted

### Prerequisite (PoC-authoring convention)
Tests need a separable `setUp` / `attack` / `assert` structure so a body can be replayed from foreign state.

### Acceptance
A chain is publishable only at 100% executed transitions.

### Prior art
This is exactly how the F-049 x C1 composition question was settled in this audit - `vm.snapshotState()` / `revertToState` across three variants from one frozen state, producing a measured refutation (hard cap, saturating) rather than an opinion.

Effort: L. Highest value.
