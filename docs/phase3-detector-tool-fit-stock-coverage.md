# Phase 3 detector tool-fit — stock slither / slitherin coverage evaluation

_Resolves the investigation child (#1934) of the Phase-3 detector tool-fit
initiative (#1925)._

Before you write **any** bespoke slither detector, confirm that stock `slither`
or `slitherin` does not already cover the check. Wiring a built-in behind a
compile gate is cheaper than a plugin, and it avoids a double-emit.
**Overriding constraint:** every stock and built-in detector runs only when the
target *compiles*, so each one is **additive to the Python floor** in
`src/audit_core/phases/p3_automated_triage/`, and never a replacement for it.

## Findings

| Python pass / shape | Stock coverage | Decision |
|---|---|---|
| `taint.py` `_propagate` fixpoint + alias guessing | Stock slither `data_dependency` (`is_tainted` / `is_dependent`, SSA SlithIR interprocedural taint) | **No plugin.** Design a dual-backend seam: slither when the target compiles, `taint.py` when not. `taint.py` is currently unwired, so this is future work — do not build a bespoke taint detector. |
| `access_scan` (c) `unprotected-setter` | `slitherin` **may ship** a missing-ACL-setter detector | **Check `slitherin` before building.** If present, wire it compile-gated; keep `access_scan` as the offline floor. |
| `access_scan` `tx.origin` shape | Stock slither built-in (`tx-origin`) | **Wire the built-in** (compile-gated); keep the Python shape offline. No bespoke detector. |
| `slippage_scan` `spoofable-slippage` | None exactly; a bespoke SlithIR-taint detector (`is_tainted(swap_arg, spot_source)`, oracle reads as sanitizer) would drop `_MAX_HOPS=4` | **Low marginal gain.** The Python already resolves same-file helpers; slither only adds the cross-imported-file blind spot. Prefer the semgrep taint-mode rule half over a bespoke plugin. Not built here. |
| `proxy_scan` `arbitrary-delegatecall` | Stock slither `controlled-delegatecall` | **Wire the built-in** (compile-gated); keep `proxy_scan` offline. No bespoke detector. |
| `storage_scan` `uninitialized-storage-pointer` | Stock slither `uninitialized-storage` | **Keep Python only.** Per #1917, this is a *compile error* on solc ≥ 0.5, so slither cannot observe it on modern code — the Python single-file pass is the only layer that sees it. |

## What this authorizes downstream

The genuinely additive bespoke plugins, the ones with no stock coverage, are what
the sibling issues build:

- **read-only reentrancy** (#1932) — stock `reentrancy-eth` and
  `reentrancy-no-eth` already cover the *cross-function* case, so only the
  read-only variant is new.
- **unsynced-accumulator** and **callback-auth** dataflow (#1933) — bespoke, with
  no stock or slitherin equivalent.

The stock built-ins identified above are the cheap wins: `tx-origin`,
`controlled-delegatecall`, and the missing-ACL-setter detector if `slitherin`
ships it. Wire them into the compile-gated stock-slither pass rather than
reimplementing them, and let the cross-source dedup pass (#1935) collapse any
overlap with the Python floor.

## Net

Three of six candidate checks need **no new code**, because stock built-ins cover
them: `tx-origin`, `controlled-delegatecall`, and `data_dependency` as the future
taint backend. One, the `slitherin` ACL setter, needs a *confirmation* before
wiring. Two stay in Python — `slippage` cross-file and `storage`
uninitialized-pointer — because slither adds little or literally cannot see them.
Only the read-only reentrancy check and the two accumulator and callback dataflow
checks justify bespoke plugins, which is exactly the scope of #1932 and #1933.
