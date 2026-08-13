---
title: "p1: an `IERC20*.sol` import alone makes `erc_compliance` grade a non-token as a broken ERC-20 — the #3233 consumer guard has no ERC-20 or ERC-721 anchor"
labels: bug
---

## What happened

`DelegatedStaking.sol` (Web3Bugs 043 covalent-contest) is a staking contract. It is not a token, it
implements no ERC, and it inherits only `OwnableUpgradeable`. Its only relationship to ERC-20 is
that it *uses* one:

```solidity
import "@openzeppelin/contracts-upgradeable/token/ERC20/IERC20Upgradeable.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/utils/SafeERC20Upgradeable.sol";

contract DelegatedStaking is OwnableUpgradeable{
    using SafeERC20Upgradeable for IERC20Upgradeable;
    IERC20Upgradeable constant CQT = IERC20Upgradeable(0xD417144312DbF50465b1C641d016962017Ef6240);
```

`erc-compliance.json` reported:

```json
{
  "detectedStandards": ["ERC-20"],
  "ercConformance": [{
    "ercStandard": "ERC-20",
    "contract": "DelegatedStaking",
    "conformant": false,
    "missingSelectors": ["totalSupply","balanceOf","transfer","transferFrom","approve","allowance"],
    "missingEvents": ["Transfer","Approval"],
    "deviations": [],
    "detail": "selector/event/behaviour deviations detected"
  }]
}
```

Eight fabricated non-conformance items against a contract that never claimed to be a token.

## Root cause

Five steps, all in `src/audit_core/phases/p1_fingerprinting/erc_compliance.py`.

**1. An import counts as a declaration.** `_declares_standard`, line 104:

```python
or re.search(rf"""import[^;]*["'][^"']*\b(?:{token_re})\.sol""", source)
```

with `_ERC_BASE_TOKENS["ERC-20"] = r"I?ERC20\w*"` (line 76). `IERC20Upgradeable.sol` matches.

**2. Detection is forced to threshold.** `detect_standards`, lines 158-161:

```python
declares = bool(token and _declares_standard(source_text, token))
if declares:
    hits = max(hits, _MIN_MATCHES_FOR_STANDARD)     # (#2661)
```

**3. The #2656 ERC-20 discriminator is disabled by the same import.** Lines 169-172:

```python
if "ERC-20" in detected and not any(
    p.search(source_text) for p in _ERC20_DISCRIMINATORS
) and not _declares_standard(source_text, _ERC_BASE_TOKENS["ERC-20"]):
    detected.remove("ERC-20")
```

The contract has none of the three discriminating ERC-20 signals, so the guard would have removed
the detection — but the trailing `and not _declares_standard(...)` re-enables it on the import.

**4. The implementer gate passes on the import too.** `implements_standard`, lines 141-143:

```python
token = _ERC_BASE_TOKENS.get(standard)
if token and _declares_standard(code, token):
    return True
```

**5. The load-bearing gap — the #3233 consumer guard has no ERC-20 anchor.** `_INTERFACE_ANCHORS`,
lines 774-778:

```python
_INTERFACE_ANCHORS: dict[str, tuple[str, ...]] = {
    "ERC-4626": ("convertToShares", "convertToAssets", "totalAssets"),
    "ERC-1155": ("balanceOfBatch", "safeBatchTransferFrom"),
    "ERC-2612": ("permit",),
}
```

No `ERC-20` key, no `ERC-721` key. So in `build_erc_conformance`, lines 966-972:

```python
anchors = _INTERFACE_ANCHORS.get(standard, ())
if (
    anchors
    and not any(_fn_present(source, a) for a in anchors)
    and not _inherits_base(source)
):
    return None
```

`anchors` is `()`, so the whole condition short-circuits false and the guard never runs for ERC-20 or
ERC-721. **The #3233 "withhold the diff from a consumer rather than guess" fix was implemented for
three standards and not for the two most common ones.**

The #1814 inheritance softener at line 999 does not cover for it either: `_inherits_base` (line 892)
returns `False` because `OwnableUpgradeable` is classified a mixin by `_is_mixin_base` (line 915,
`_KNOWN_MIXIN_BASES` lines 898-905) — correctly, but it means execution falls through to line 1016
and asserts non-conformance from absence.

## Repro

```
$ PYTHONPATH=src python3 -c "
from audit_core.phases.p1_fingerprinting.erc_compliance import (
    detect_standards, implements_standard, build_erc_conformance, _inherits_base)
t = open('contracts/DelegatedStaking.sol').read()
print(detect_standards(t))
print(implements_standard('ERC-20', t), _inherits_base(t))
print(build_erc_conformance('ERC-20', t, 'DelegatedStaking'))
"
['ERC-20']
True False
ErcConformance(ercStandard='ERC-20', contract='DelegatedStaking', conformant=False,
  missingSelectors=['totalSupply','balanceOf','transfer','transferFrom','approve','allowance'],
  missingEvents=['Transfer','Approval'], deviations=[],
  detail='selector/event/behaviour deviations detected')
```

Minimal form:

```python
src = ('import "@openzeppelin/contracts-upgradeable/token/ERC20/IERC20Upgradeable.sol";\n'
       'contract S is OwnableUpgradeable { function stake(uint256 a) external {} }')
build_erc_conformance("ERC-20", src, "S")   # should be None, returns 8 fabricated items
```

## Expected

`build_erc_conformance("ERC-20", <a consumer>, ...)` returns `None`, and the orchestrator records the
standard as `not-applicable` through `unchecked_conformance` (line 1029) so it still cannot read as
clean.

Two candidate fixes, not mutually exclusive:

- Add anchors for the two missing standards, e.g.
  `"ERC-20": ("totalSupply", "balanceOf", "allowance", "transfer")` and the ERC-721 equivalent, so
  the existing line-966 guard covers all five standards it was written for.
- Separate "imports the interface" from "declares the standard" in `_declares_standard` (line 104).
  The import branch was added by #2661 for `contract MyNFT is ERC721` where the base supplies the
  selectors. An import with **no matching base in the inheritance clause** is a consumer, and the
  two cases are distinguishable from the same source text.

## Why it matters

Eight fabricated conformance failures on a contract that implements no ERC. `ercConformance` feeds
the p3 ERC detector routing and the p4 `spec-conformance-reviewer` lane, so a reviewer is pointed at
"this ERC-20 is missing `transfer`" on a staking contract. It also inflates `ercsDetected` in
`fingerprint.json`, which is one of the inputs that routes the conditional review lanes.

This is the mirror image of #2656 and #3233 — both of which fixed exactly this shape for other
standards.

## Existing test coverage

Close, but it misses. `tests/test_erc_compliance.py:495` `test_erc721_is_not_misdetected_as_erc20`
asserts `detect_standards` is `[]` for a `StakingRewards` contract exposing `totalSupply` and
`balanceOf` — the same shape as this target, but **with no import line**, which is exactly what flips
the verdict. `tests/test_erc_compliance.py:1015`
`test_conformance_is_withheld_from_consumers_not_guessed` covers only ERC-4626 and ERC-2612, the two
standards that have anchors.

Cheapest regression fixture: one assert, added next to the existing test at line 1015.

```python
assert build_erc_conformance(
    "ERC-20",
    'import "@openzeppelin/contracts-upgradeable/token/ERC20/IERC20Upgradeable.sol";\n'
    'contract S is OwnableUpgradeable { function stake(uint256 a) external {} }',
    "S",
) is None
```
