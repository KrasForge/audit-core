---
title: "p1: the value-ledger mapping regexes require a `uint`/`int` value type, so a `mapping(K => Struct)` ledger is invisible to both value-flow producers"
labels: bug
---

## What happened

`DelegatedStaking.sol` (Web3Bugs 043 covalent-contest) keeps its entire per-validator and
per-delegator accounting in one mapping to a struct:

```solidity
mapping(uint128 => Validator) validators;   // id -> validator instance

struct Validator {
    ...
    uint128 globalShares;
    uint128 totalShares;
    uint128 delegated;
    uint128 exchangeRate;
    uint128 commissionAvailableToRedeem;
    mapping(address => Staking) stakings;
    mapping(address => Unstaking[]) unstakings;
}
```

Neither `value_flow_completeness` nor `value_flow_scan` recorded it. `valueCustody.ledgers` is `[]`
and the completeness funnel reports `declarationsSeen: 0`.

## Root cause

Both mapping regexes gate on the mapping's **value type** being a `uint`/`int`, so a mapping to a
struct never matches. This is separate from #3625 (the mandatory-visibility scalar bug): the
mapping regexes already treat visibility as optional, and adding a visibility keyword to
`validators` does not make it visible.

`src/audit_core/phases/p3_automated_triage/stuck_value_scan.py:93-96`:

```python
_MAPPING_DECL_RE = re.compile(
    r"\bmapping\s*\([^;{}]*?=>\s*uint\d*\s*\)[\s)]*"
    rf"(?:{_VISIBILITY}\s+)?{_DECL_MODIFIERS}(\w+)\s*;",
)
```

The deciding fragment is `=>\s*uint\d*\s*\)`.

`src/audit_core/phases/p1_fingerprinting/custody_structure.py:42-47`:

```python
_MAPPING_DECL = re.compile(
    r"\bmapping\s*\(\s*([\w.]+)\s*=>\s*"
    r"(?:mapping\s*\(\s*([\w.]+)\s*=>\s*)?"
    r"(uint\d*|int\d*)\s*\)\s*\)?\s*"
    r"(?:public|internal|private)?\s*(?:immutable\s+)?(\w+)\s*;",
)
```

The deciding group is `(uint\d*|int\d*)`.

The `stuck_value_scan.py:91-92` comment says "The value type must be a uint (it holds value)",
which is true of the value type in a `mapping(address => uint256)` ledger and false as a general
rule: `mapping(id => Position)` and `mapping(user => Account)` are the standard shape once a ledger
carries more than one number per key, and they hold value just as directly.

## Repro

```
$ PYTHONPATH=src python3 -c "
from audit_core.phases.p3_automated_triage.stuck_value_scan import _MAPPING_DECL_RE
from audit_core.phases.p1_fingerprinting.custody_structure import _MAPPING_DECL
src = 'contract C { struct P { uint256 amount; } mapping(address => P) public positions; }'
print([m.group(1) for m in _MAPPING_DECL_RE.finditer(src)])
print([m.groups() for m in _MAPPING_DECL.finditer(src)])
"
[]
[]
```

## Suggested direction

Resolve struct-valued mappings against the struct's own members: a `mapping(K => S)` is a value
ledger when `S` declares at least one `uint`/`int` member. `custody_structure` already has the
machinery — `storage_slot_map._struct_spans` (line 280) parses struct bodies with
`declared_layout`, and `custody_structure` computes key paths, so a struct-member key path
(`validators[id].totalShares`) is expressible in the existing `Ledger` shape.

Withholding rather than guessing is also acceptable, but it has to be *recorded*. Today the drop is
silent: the mapping is not counted in `nodeFunnel.declarationsSeen`, so nothing in the artefact says
a ledger was seen and skipped.

## Why it matters

`nodeFunnel` (#3560) exists so a reader can tell "the rules found nothing" from "nothing reached the
rules". A struct-valued ledger falls into the second case and is reported as neither: it is dropped
before the funnel counts it, so `declarationsSeen: 0` reads as "this contract declares no value
state" on a contract whose primary ledger is a struct mapping.

The accounting review lane and p2's invariant derivation both read `valueCustody.ledgers` to find
the conservation subject. On this target that list is empty, so the share-accounting invariants
have nothing to bind to.

## Existing test coverage

None. No fixture in `tests/test_value_flow_completeness.py`, `tests/test_stuck_value_scan.py` or the
custody-structure tests declares a struct-valued mapping.

Cheapest regression fixture: add
`struct P { uint256 amount; } mapping(address => P) public positions;` to the existing `_LEND`
fixture and assert `positions` appears in `nodeFunnel.declarationsSeen` (or in `valueCustody.ledgers`
for the `value_flow_scan` side).
