# 3. Arithmetic & Precision

Canonical bug class IDs: `accounting`

Rule categories: `defi-math`, `accumulation`, `erc4626`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 3.1 | Integer overflow / underflow | Pre-0.8.0 unchecked overflow; post-0.8.0 explicit `unchecked{}` blocks | ✅ | `accounting` (SWC-101); Slither `unchecked-transfer` |
| 3.2 | Rounding error / precision loss | Division before multiplication, wrong rounding direction, dust accumulation | ✅ | `defi-math` + `accumulation` categories; value-flow `rounding_sites` |
| 3.3 | First depositor / vault inflation attack | Attacker donates to inflate share price, rounding steals from next depositor | ✅ | `erc4626` rule category; boundary analysis `donation-attack` |
| 3.4 | Unsafe casting / truncation | `uint256` → `uint128` silently truncates; `int256` → `uint256` loses sign | ✅ | Value-flow scan (1.2.3) `UNSAFE_CAST_PATTERN` detects raw narrowing casts; `SAFE_CAST_PATTERN` excludes SafeCast usage; surfaced in `RoundingStrategy.unsafeCasts` |
| 3.5 | Phantom overflow in intermediate product | `a * b / c` where `a * b` overflows even though `a * b / c` fits in `uint256` | ✅ | Value-flow scan (1.2.3) `PHANTOM_OVERFLOW_PATTERN` detects `a * b / c` without `mulDiv`/`FullMath`; surfaced in `RoundingStrategy.phantomOverflowSites` |
| 3.6 | Division by zero | Denominator can be zero in edge cases (empty pool, zero total supply, first/last user) | ✅ | Value-flow scan (1.2.3) `DIVISION_ZERO_RISK_PATTERN` detects division by `totalSupply`, `totalShares`, `totalStaked`, `length`, etc.; surfaced in `RoundingStrategy.divisionZeroRisks` |
| 3.7 | Accumulator rounding drift | Reward-per-token index accumulates rounding error over many small updates | ✅ | `accumulation` rule category |
| 3.8 | Counter-transfer variable mismatch | Storage counter decremented by variable A but transfer uses different variable B — accounting divergence | ✅ | `accounting` rule category; Semgrep `counter-transfer-variable-mismatch` |

## Detection Approach for Gaps

No open detection gaps remain in this bug class.
