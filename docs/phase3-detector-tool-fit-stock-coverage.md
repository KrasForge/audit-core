# Phase 3 detector tool-fit — stock slither / slitherin coverage evaluation

_Resolves the investigation child (#1934) of the Phase-3 detector tool-fit
initiative (#1925)._

Before writing **any** bespoke slither detector, confirm stock `slither` /
`slitherin` does not already cover the check. Wiring a built-in (compile-gated)
is cheaper than a plugin and avoids double-emit. **Overriding constraint:** every
stock / built-in detector runs only when the target *compiles*, so each is
**additive to — never a replacement for — the Python floor** in
`src/audit_core/phases/p3_automated_triage/`.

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

- The genuinely-additive bespoke plugins (no stock coverage) that the sibling
  issues build:
  - **read-only reentrancy** (#1932) — stock `reentrancy-eth` / `reentrancy-no-eth`
    already cover the *cross-function* case; only the read-only variant is new.
  - **unsynced-accumulator** and **callback-auth** dataflow (#1933) — bespoke,
    no stock/slitherin equivalent.
- The stock built-ins identified above (`tx-origin`, `controlled-delegatecall`,
  and — if `slitherin` ships it — the missing-ACL-setter detector) are the cheap
  wins: wire them into the compile-gated stock-slither pass rather than
  reimplementing, and let the cross-source dedup pass (#1935) collapse any
  overlap with the Python floor.

## Net

Three of six candidate checks need **no new code** (stock built-ins:
`tx-origin`, `controlled-delegatecall`, and `data_dependency` as the future
taint backend); one (`slitherin` ACL setter) needs a *confirmation* before
wiring; two (`slippage` cross-file, `storage` uninitialized-pointer) stay Python
because slither adds little or literally cannot see them. Only the read-only
reentrancy and the two accumulator/callback dataflow checks justify bespoke
plugins — which is exactly the scope of #1932 and #1933.
