---
title: "p1: `economicParams.caps` and `.thresholds` are dead fields — never appended to, always `[]`, and rendered as report sections anyway"
labels: bug
---

## What happened

Every `value_flow_scan` run emits `economicParams.thresholds: []` and `economicParams.caps: []`,
and `value-flow.md` renders both as empty "Thresholds" and "Caps" sections. Not because the target
has none — because nothing can ever write them.

Observed on `DelegatedStaking.sol` (Web3Bugs 043 covalent-contest), which has both: a cap
(`maxCapMultiplier`, bounding a validator's delegated stake) and a threshold
(`validatorMinStakedRequired`, the minimum stake for a validator to stay enabled).

## Root cause

`src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:2684-2708`:

```python
def _build_economic_params(results: list[_FileScanResult]) -> EconomicParams:
    fee_rates: list[str] = []
    thresholds: list[str] = []          # line 2686
    caps: list[str] = []                # line 2687
    hardcoded: list[str] = []
    magic: list[str] = []

    for r in results:
        for f in r.fee_vars:
            if f not in fee_rates:
                fee_rates.append(f)
        for c in r.bps_constants:
            if c not in hardcoded:
                hardcoded.append(c)
        for m in r.magic_numbers:
            if m not in magic:
                magic.append(m)

    return EconomicParams(
        feeRates=fee_rates,
        thresholds=thresholds,          # line 2704
        caps=caps,                      # line 2705
        hardcodedConstants=hardcoded,
        magicNumbers=magic[:30],
    )
```

`thresholds` and `caps` are declared, never appended to, and returned empty. The loop at 2691-2700
populates the other three fields only. There is no `_FileScanResult` field they could be drawn from:
the dataclass has no threshold or cap member, and no pattern in the module collects one.

Confirmed there is exactly one write site in the whole tree:

```
$ grep -rn "thresholds=\|caps=" src/ | grep -v p6_exploit_development
src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:2704:        thresholds=thresholds,
src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:2705:        caps=caps,
```

(The `thresholds` / `caps` in `p6_exploit_development/protocol_params.py` are a different, working
class — `find_named_constants` genuinely populates those.)

Both fields are nonetheless published:

- `src/audit_core/models.py:1235` declares `thresholds` on `EconomicParams`.
- `src/audit_core/json/p1_fingerprinting/value-flow.json:50-51` ships both in the artefact template.
- `src/audit_core/render.py:965-966` renders `("thresholds", "Thresholds")` and `("caps", "Caps")`
  as report sections.

## Repro

Run `value_flow_scan` against any target, however many caps and thresholds it declares:

```
value_flow_scan(repo="<any target>", output_dir="<out>")
```

`economicParams.thresholds` and `economicParams.caps` are `[]` in every case.

## Expected

Either populate both — a threshold is the `min*` / `*Required` / `*Floor` family and a cap is the
`max*` / `*Ceiling` / `*Limit` / `*Cap` family, matched the same way `FEE_PATTERN`
(`value_flow_scan.py:156`) and `BPS_CONSTANT_PATTERN` (line 353) already match their vocabularies —
or drop them from `models.py`, the `value-flow.json` template, `render.py:965-966` and
`docs/artifacts.md`.

Populating is the better direction. Caps and thresholds are the economic parameters p6's
`economic_modeling` reasons about, and p2's boundary analysis wants the bounds a protocol claims to
enforce.

## Why it matters

Empty is indistinguishable from clean. A reader of `value-flow.md` sees a "Caps" heading with
nothing under it and concludes the protocol declares no caps — on a contract whose
`maxCapMultiplier` is load-bearing enough that changing it is an `onlyOwner` privileged action with
its own event (`MaxCapMultiplierChanged`).

This is the same defect class as #3550 / #2959 / #2962 (a renderer reading keys no producer emits)
and the unwritten `scope.severityRubric` field, except here the producer emits the key and the value is
structurally unreachable.

Low severity on behaviour: nothing downstream branches on it. It costs a reader attention on every
run and it silently withholds a real economic surface from p6.

## Existing test coverage

None asserts either field is ever non-empty. Cheapest regression fixture: one assert that
`_build_economic_params` over a source declaring `uint256 public maxDeposit;` and
`uint256 public minStake;` returns non-empty `caps` and `thresholds`.
