---
title: "p1: `visualizations.json` states two contradictory storage layouts for the same contract — `storageSlotMap` says slot 0, `storageMaps` says slot 101 — and `unresolved: 0` hides it"
labels: bug
---

## What happened

One `visualizations.json`, one contract, two different answers to "where does
`DelegatedStaking.validatorCoolDown` live".

`storageSlotMap` (written by `storage_slot_map`) says slot 0:

```json
{ "kind": "constant", "owner": "validatorCoolDown", "address": "slot 0",
  "line": 11, "span": 1, "slot": "0", "offset": 0 }
```

`storageMaps` (written by `storage_layout_viz`, backed by `slither --print variable-order`) says
slot 101, and shows why:

```
| Initializable._initialized          | bool        | 0   | 0  | Storage |
| ContextUpgradeable.__gap            | uint256[50] | 1   | 0  | Storage |
| OwnableUpgradeable._owner           | address     | 51  | 0  | Storage |
| OwnableUpgradeable.__gap            | uint256[49] | 52  | 0  | Storage |
| DelegatedStaking.validatorCoolDown  | uint128     | 101 | 0  | Storage |
...
| DelegatedStaking.validators         | mapping(uint128 => DelegatedStaking.Validator) | 107 | 0 | Storage |
```

101 is correct. The inherited OpenZeppelin chain occupies slots 0-100. `storageSlotMap` numbers the
contract's own state from 0 to 6.

`storage_layout_viz.py:1630-1636` says the symbolic map "is computed here rather than preserved so
the two producers never disagree about which one owns the field". They own different fields and
disagree about the answer.

## Root cause

Inherited-base resolution exists (#3559) but cannot reach a base that is not in scope.

`src/audit_core/phases/p1_fingerprinting/storage_slot_map.py:511-517`:

```python
if index and m.group(2) in index:
    layout, missing = inherited_layout(m.group(2), index)
    for base in missing:
        if base not in unresolved_bases:
            unresolved_bases.append(base)
else:
    layout = declared_layout(body)
```

`inherited_layout._collect` (lines 464-475) prepends a base **only if `base in index`**, otherwise it
records the name in `unresolved` and continues with the derived contract's own declarations starting
at 0:

```python
for base in bases:
    if base in index:
        out += _collect(base, depth + 1)
    elif base not in unresolved:
        unresolved.append(base)
return out + declared_layout(body)
```

`contract_index` (lines 401-422) is built from `gather_sources(Path(repo), scope)`
(`run_storage_slot_map`, line 655), which collects in-scope sources only. `node_modules/@openzeppelin/**`
is never in it, so `OwnableUpgradeable` is unresolvable on every upgradeable target whose OZ
dependency lives in `node_modules` or `lib` — which is all of them.

## The summary hides it

The per-contract record is honest: `unresolvedBases: ["OwnableUpgradeable"]` is present in the
artefact, emitted by `ContractSlots.to_dict` (lines 170-171).

The top-level summary is not. `SlotMap.unresolved` (lines 190-191) counts only opaque *assembly*
slots, and `SlotMap.notes` (lines 197-206) mentions only those:

```json
"unresolved": 0,
"notes": "12 storage access(es) across 1 contract(s) reduced to a symbolic slot"
```

`ContractSlots.unresolvedBases`' own docstring (lines 155-157) states the contract this breaks:
"`unresolved: 0` has to mean 'every access was resolved', never 'every access I chose to look at'."
A reader of the summary has no signal that every slot number below it is offset by 101.

## Which consumers are affected

Checked, because a relative-versus-absolute error only matters where something does arithmetic on it.

**Not affected — the upgrade-safety diff.** `diff_slot_maps` (line 601) runs everything through
`_assembly_slots` (lines 582-598), which keeps only accesses whose `owner` starts with `"assembly "`.
Declared slots are filtered out before the comparison, and `storage_layout_viz.py:1486` folds only
that assembly drift into the safe/unsafe verdict. The declared-layout diff comes from a separate
solc/forge layout, not from `storageSlotMap`.

**Affected — `slot_alias_scan` (p3), and worse than the artefact suggests.**
`src/audit_core/phases/p3_automated_triage/slot_alias_scan.py:135-155`, `_assembly_in_declared`,
compares an assembly slot against every declared region:

```python
for target in declared:
    verdict = may_alias(access, target)
```

An assembly literal is **absolute** — `sstore(0x02, v)` reduces to `constant_slot(owner, 2)` at
`storage_slot_map.py:364` — while `target` is relative. And `slot_alias_scan.py:249` calls

```python
rows.extend(contract_slots(str(path), raw))
```

with **no `index` argument at all**, so its declared slots are relative even when the base source
*is* available. Unexercised on this target (no assembly), but it is a live comparison of an absolute
number against a relative one, in the detector whose entire premise is that the two coincide.

## Repro

```
storage_layout_viz(repo="<upgradeable target with OZ in node_modules>", output_dir="<out>")
storage_slot_map(repo="<same>", output_dir="<out>")
```

Then compare `visualizations.json → storageSlotMap.contracts[0].accesses[0].slot` against the slot
for the same variable in `visualizations/slither-variable-order.txt`, or against
`forge inspect <Contract> storageLayout`.

## Expected

Pick one and make the artefact say which:

- Resolve the inherited chain. `gather_sources` excludes dependencies deliberately, but the *bases*
  of an in-scope contract are needed to number its storage, so a base-only dependency read (or
  consuming solc's `storageLayout`, which `storage_layout_diff` already parses) would make the map
  absolute.
- Or keep the map relative and label it: mark the accesses relative when `unresolvedBases` is
  non-empty, and reflect that in `SlotMap.notes` and `SlotMap.unresolved` so the summary stops
  reading clean. A relative map with a stated base offset is useful; a relative map presented as
  absolute is not.

Separately, `slot_alias_scan.py:249` should pass a `contract_index` built over its own source set, so
its declared regions are at least as resolved as p1's.

## Also in this file, latent

`storage_layout_viz.py:1623-1626`:

```python
if upgradeable:
    for sm in storage_maps:
        sm.upgradeBaseline = True
```

`upgradeBaseline` is stamped on **every** storage map from a property of the target, not from the
content of the map. A sol2uml diagram or a Hardhat inspector entry gets labelled an upgrade baseline
because the target happens to be upgradeable. On this run the entry it stamped was a genuine
baseline, so no harm — but the same blanket assignment is what #3166 fixed one layer down, at the
per-runner return sites (lines 514 and 557).

## Existing test coverage

`tests/test_p1_mochi_recon.py:138` `test_inherited_state_is_flattened` builds an index that
**contains** the base, so it exercises the resolved path only; line 163 asserts just that an
unresolved name is recorded, not what happens to the slot numbers around it.

Cheapest regression fixture: the same test with the base omitted from `sources`, asserting either
that `SlotMap.notes` names the unresolved base or that the accesses are marked relative.
