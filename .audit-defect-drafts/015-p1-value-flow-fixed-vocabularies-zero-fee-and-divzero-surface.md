---
title: "p1: `value_flow_scan`'s fee and division-by-zero patterns are closed identifier lists that cannot see `commission*`, `v.totalShares` or `/uint256(x)`"
labels: bug
---

## What happened

On `DelegatedStaking.sol` (Web3Bugs 043 covalent-contest), `value-flow.json` reported
`feeExtractionPoints: []` and `roundingStrategy.divisionZeroRisks: []`. Both surfaces exist in the
contract.

## Fee extraction

The contract's fee mechanism is a validator commission: `commissionRate` (a per-validator rate the
owner can change), `commissionPaid` (computed on every reward accrual) and
`commissionAvailableToRedeem` (the accrued balance a validator withdraws). Three named variables,
two events (`ValidatorCommissionRateChanged`, `CommissionRewardRedeemed`), and a division site at
line 148:

```solidity
uint128 commissionPaid = uint128(uint256(tokensGivenToValidator) * uint256(v.commissionRate) / divider);
```

`src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:156-160`:

```python
FEE_PATTERN = re.compile(
    r"\b(fee|fees|feeRate|feePercent|feeBps|protocolFee|managementFee"
    r"|performanceFee|withdrawFee|depositFee|swapFee|flashFee"
    r"|treasuryFee|platformFee|exitFee|entryFee)\b",
    re.MULTILINE,
)
```

Sixteen literal alternatives, none of them `commission`. `commission` is the standard word for a
validator's or manager's cut across staking, restaking and liquid-staking protocols, so this is not
an exotic miss. `economicParams.feeRates` is fed from the same `fee_vars`
(`value_flow_scan.py:2692`), so it is empty for the same reason.

## Division by zero

`src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:341-345`:

```python
DIVISION_ZERO_RISK_PATTERN = re.compile(
    r"/\s*(totalSupply|totalShares|totalWeight|totalStaked|totalDeposits"
    r"|totalAssets|totalDebt|length|count|numTokens|supply)",
    re.MULTILINE,
)
```

The pattern requires a bare identifier from a fixed list, with only whitespace between `/` and the
name. The contract's four risky divisions defeat it in three distinct ways:

```solidity
// line 150 and 458 — member access: `/ v.totalShares`, so `v` follows the slash
v.exchangeRate += uint128(uint256(tokensGivenToValidator - commissionPaid) * divider / v.totalShares);

// line 127 — cast-wrapped: `uint256` follows the slash, not the identifier
globalExchangeRate += uint128(uint256(allocatedTokensPerEpoch) * divider * uint256(currentEpoch - lastUpdateEpoch)/uint256(totalGlobalShares));

// line 448 — name not in the list: `totalGlobalShares`, not `totalShares`
uint128 newGlobalExchangeRate = uint128((uint256(allocatedTokensPerEpoch) * divider/totalGlobalShares)*(currentEpoch - lastUpdateEpoch)) + globalExchangeRate;
```

`v.totalShares` reaching zero is a real division-by-zero on this contract: `totalShares` is the
denominator of the validator exchange rate, and it is decremented on unstake.

## Repro

```
value_flow_scan(repo="<043_covalent-contest/code>", output_dir="<out>")
```

`feeExtractionPoints`, `economicParams.feeRates` and `roundingStrategy.divisionZeroRisks` are all
`[]`.

## Expected

Neither pattern can be complete, and that is fine — but both are matching a *shape* through a
*vocabulary*, and the shape is cheap to match directly:

- `DIVISION_ZERO_RISK_PATTERN` should accept a member-access or cast-wrapped denominator
  (`/\s*(?:uint\d*\s*\(\s*)?(?:\w+\s*\.\s*)?(<names>)`), and the name list should include the
  `total\w+` family rather than eleven fixed spellings of it. A denominator that is any state
  variable is the general case; the name list is a precision filter on top of it.
- `FEE_PATTERN` should include `commission\w*` and, more usefully, the `\w*[Ff]ee\b` /
  `\w*[Cc]ommission\b` suffix forms, so `validatorFee` and `commissionRate` match without a new
  alternative per protocol.

If a surface is deliberately left unmatched, that belongs in `coverageLimitation`. Today both fields
publish `[]` with nothing saying the vocabulary is closed, so empty reads as clean.

## Why it matters

`feeExtractionPoints` is the input the accounting review lane and p2's value-conservation invariants
use to find where value leaves the accounting model to a privileged party. On a staking contract
whose only fee *is* a commission, an empty list removes the fee-accounting bug class from the audit's
attention.

`divisionZeroRisks` on a share-accounting contract is the denominator-goes-to-zero class — the
first-depositor and last-withdrawer shapes. Reporting `[]` there is the vacuous-pass problem: the
field is present, the value is empty, and no reader can tell the pass looked and found nothing from
the pass being unable to see the syntax in front of it.

Filed separately from the value-node visibility bug (#3625) and the dead `caps`/`thresholds` fields
(#3627) because the cause is different — these two producers *do* run and *do* report, they just
match against closed identifier lists.

## Existing test coverage

Cheapest regression fixture, two asserts against the existing patterns:

```python
assert FEE_PATTERN.search("uint128 commissionRate;")
assert DIVISION_ZERO_RISK_PATTERN.search("x = a * d / v.totalShares;")
assert DIVISION_ZERO_RISK_PATTERN.search("x = a * d / uint256(totalGlobalShares);")
```
