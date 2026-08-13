---
title: "p1: both value-flow producers require an explicit visibility keyword on a scalar state variable, so a default-visibility contract reports a zero value surface"
labels: bug
---

## What happened

`DelegatedStaking.sol` (Web3Bugs 043 covalent-contest, one file, 378 nSLOC, a share-accounting
staking contract) declares all eleven of its mutable scalar state variables with **no visibility
keyword**, which Solidity reads as `internal`:

```solidity
contract DelegatedStaking is OwnableUpgradeable{
    uint128 validatorCoolDown;
    uint128 delegatorCoolDown;
    uint128 maxCapMultiplier;
    uint128 validatorMinStakedRequired;
    uint128 allocatedTokensPerEpoch;
    uint128 rewardsLocked;
    uint128 endEpoch;
    uint128 totalGlobalShares;
    uint128 lastUpdateEpoch;
    uint128 globalExchangeRate;
    uint128 validatorsN;
```

Both Phase-1 value-flow producers saw none of them.

`value_flow_completeness` returned:

```json
{
  "status": "undecided",
  "nodesAnalyzed": 0,
  "nodeFunnel": { "declarationsSeen": 0, "nodesKept": 0 },
  "notes": "value-flow completeness decided nothing: this contract keeps no internal accounting
            state in scope; its value surface is external custody ..."
}
```

`value_flow_scan` returned `valueCustody.ledgers: []`, `valueCustody.custodiedAssets: []` and
`custodyNote: "no value-holding state variable was found."`

The assertion "this contract keeps no internal accounting state in scope" is false. The contract's
entire accounting model — global shares, per-validator exchange rate, locked rewards, epoch
bookkeeping — is exactly that state.

## Root cause

The scalar state-variable regex makes the visibility keyword **mandatory**, and there are two
independent copies of it. They are not shared.

`src/audit_core/phases/p3_automated_triage/stuck_value_scan.py:101-103` — imported by
`value_flow_completeness.py:52` and reached through `value_holding_names`
(`stuck_value_scan.py:287`) from `value_flow_completeness.py:518-522`:

```python
_VISIBILITY = r"(?:public|private|internal|external)"          # line 87

_SCALAR_DECL_RE = re.compile(
    rf"\buint\d*\s+{_VISIBILITY}\s+{_DECL_MODIFIERS}(\w+)\s*(?:=[^;]*)?;",
)
```

`_VISIBILITY` is interpolated bare — no `?`. The comment at lines 98-100 states the intent
outright: "The explicit visibility keyword is what distinguishes a state variable from a local
(locals never carry one), keeping the pass off in-function temporaries."

`src/audit_core/phases/p1_fingerprinting/custody_structure.py:49-50` — used at
`custody_structure.py:189` (`find_ledgers`), reached from `value_flow_scan.py:2313`
(`extract_custody`):

```python
_SCALAR_DECL = re.compile(
    r"\b(uint\d*|int\d*)\s+(?:public|internal|private)\s+(?:immutable\s+)?(\w+)\s*;",
)
```

Also mandatory. So the same defect has to be fixed twice.

Note the *mapping* regex in each module already makes visibility optional
(`stuck_value_scan.py:95` uses `(?:{_VISIBILITY}\s+)?`, `custody_structure.py:46` uses
`(?:public|internal|private)?`). Only the scalar form requires it.

## The fix already exists elsewhere in the tree

`src/audit_core/phases/p1_fingerprinting/storage_slot_map.py:76-81` solves the same
state-var-versus-local problem without the visibility requirement, by anchoring structurally:

```python
_STATE_VAR_RE = re.compile(
    r"(?:^|(?<=[;{}]))\s*"
    r"(?P<type>mapping\s*\([^;]*?\)|[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)"
    r"\s+(?:public\s+|internal\s+|private\s+|override\s+)*"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;",
    re.MULTILINE)
```

Visibility is a `*`-quantified optional group, and `(?:^|(?<=[;{}]))` plus `_blank_member_bodies`
(line 235) does the local-versus-state disambiguation instead. On the same file this pattern reads
all eleven scalars correctly. That is both the fix template and the proof the requirement is
unnecessary.

## Repro

```
$ PYTHONPATH=src python3 -c "
from audit_core.phases.p3_automated_triage.stuck_value_scan import value_holding_names
from audit_core.phases.p1_fingerprinting.custody_structure import extract_custody
t = open('contracts/DelegatedStaking.sol').read()
print(value_holding_names(t))
print(extract_custody([('contracts/DelegatedStaking.sol', t)])['ledgers'])
"
[]
[]
```

With `public` injected on the eleven scalar declarations and nothing else changed,
`value_holding_names` returns ten of them. (The eleventh, `globalExchangeRate`, is separately and
correctly dropped by `_ACCUMULATOR_CAMEL_RE`, `stuck_value_scan.py:73`.)

## Why it matters

`value_flow_completeness` is the negative-space producer: its whole job is to say what mechanism is
missing. On this target it reported `status: "undecided"` with a `notes` string asserting a positive
fact about the contract — "keeps no internal accounting state in scope" — that the funnel could not
have established, because `declarationsSeen` was 0. The honest reading of a 0-node funnel is "the
node filter matched nothing", and the artefact says something stronger.

Downstream, `value_flow_scan.valueCustody.ledgers` is what p2 and the accounting review lane use to
find the ledger to reason about. An empty `ledgers` on a share-accounting staking contract removes
the subject of the audit's central bug class.

Default visibility on state variables is common in pre-0.8-era and hand-rolled Solidity, and this
target is a real Code4rena contest codebase, not a synthetic one.

## Existing test coverage

None would have caught it. Every fixture in `tests/test_value_flow_completeness.py` (`_LEND`, line
14 onward) and `tests/test_stuck_value_scan.py` declares visibility on every state variable.

Cheapest regression fixtures:

```python
assert value_holding_names("contract C { uint256 totalStaked; }") == ["totalStaked"]
assert find_ledgers("contract C { uint256 totalStaked; }", "C.sol") != []
```

plus dropping `public` from one line of the existing `_LEND` fixture and asserting
`nodeFunnel.declarationsSeen > 0`.
