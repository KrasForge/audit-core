---
title: "p1: `control_plane_scan` mints an `_rescuer` actor and a trust boundary from a function *name*, without ever checking for an access-control modifier"
labels: bug
---

## What happened

`actors.json` for `DelegatedStaking.sol` (Web3Bugs 043 covalent-contest):

```json
{
  "name": "_rescuer",
  "trustLevel": "",
  "powers": ["emergency fund movement: recoverunstaking"],
  "enforcedBy": {},
  "type": "emergency-discovered"
}
```

and a matching entry in `trustBoundaries`:

```
"privileged to emergency fund movement (recoverunstaking)"
```

`recoverUnstaking` is a **permissionless delegator function**. `contracts/DelegatedStaking.sol:259`:

```solidity
// restake unstaked tokens
function recoverUnstaking(uint128 amount, uint128 validatorId, uint128 unstakingId) public{
    Unstaking storage us = validators[validatorId].unstakings[msg.sender][unstakingId];
    require(us.amount >= amount, "Unstaking has less tokens");
    _stake(validatorId, amount, false);
    us.amount -= amount;
```

No modifier, no auth check, no privileged caller. It operates only on `msg.sender`'s own unstaking
record. The same artefact correctly lists `recoverUnstaking` under the `delegator` actor's powers —
so the run asserts both that it is a delegator action and that it is privileged emergency fund
movement.

## Root cause

`src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:224-235`, `_rescue_function_names` —
the complete filter:

```python
declared = {fn for r in scan_results for fn in r.state_changing_functions}
return sorted({
    fn for r in scan_results for fn in r.emergency_functions
    if "pause" not in fn
    and (not declared or fn in declared)
    and not _SIG_RECOVERY_RE.search(fn)
})
```

Three predicates: not a pause token, declared and state-changing, not signature recovery. **No
access-control predicate anywhere.**

`recoverUnstaking` reaches the set through `EMERGENCY_PATTERN` (lines 83-85), whose `recover\w*`
branch matches it:

```python
EMERGENCY_PATTERN = re.compile(
    r"\b(\w*pause\w*|emergency\w*|rescue\w*|sweep\w*|recover\w*)\b", re.IGNORECASE
)
```

and `_SIG_RECOVERY_RE` (lines 185-189) excludes only cryptographic recovery —
`ecrecover|tryrecover|recover\w*(?:signature|signer|address)|^recover(?:ed|ing|s)?$` — which
`recoverunstaking` does not match.

The actor is then minted at lines 900-902:

```python
if holder is None:
    holder = Actor(name="_rescuer", type="emergency-discovered")
    actor_map["_rescuer"] = holder
```

with the power string built at 903-906, and the trust boundary at lines 1058-1062.

## The data needed to fix it is already on the record it reads

`_FileScanResult.guarded_functions` is populated for this file with all seven `onlyOwner` pairs, and
`_build_actors` uses it twenty lines later at line 914 to attribute the pause power. The rescue
filter simply never consults it.

Reproduced:

```
$ PYTHONPATH=src python3 -c "
from pathlib import Path
from audit_core.phases.p1_fingerprinting.control_plane_scan import _scan_file, _rescue_function_names
r = _scan_file(Path('contracts/DelegatedStaking.sol'), 'contracts/DelegatedStaking.sol')
print(r.emergency_functions)
print(r.guarded_functions)
print(_rescue_function_names([r]))
"
['recoveredunstake', 'recover', 'recoverunstaking']
[('depositRewardTokens', 'onlyOwner'), ('takeOutRewardTokens', 'onlyOwner'),
 ('addValidator', 'onlyOwner'), ('setAllocatedTokensPerEpoch', 'onlyOwner'),
 ('setMaxCapMultiplier', 'onlyOwner'), ('setValidatorCommissionRate', 'onlyOwner'),
 ('setValidatorMinStakedRequired', 'onlyOwner')]
['recoverunstaking']
```

## Expected

An emergency fund-movement power is claimed only for a function the code actually restricts: one
carrying a modifier from `MODIFIER_ACTORS`, an `onlyX` modifier
(`FUNC_WITH_ONLY_MOD_PATTERN`, line 245), an `onlyRole(...)` guard
(`FUNC_WITH_ROLE_PATTERN`, line 252), or an in-body `msg.sender` authorization check.

An unguarded `recover*` / `sweep*` / sweep-shaped function is still worth reporting — a
permissionless function that moves value is a finding in its own right — but as an **unprotected
entry point**, which `missingAuthFunctions` already exists to carry. It is not a privileged actor.

The #3306 direction was right and stopped one step short: it filtered out `internal pure` ECDSA
helpers and prose words, then still took every surviving name as evidence of privilege. "Declared and
state-changing" is not "restricted".

## Why it matters

This is the failure mode #3306 was filed for, on a different input. A fabricated privileged actor
does not stay in p1:

- p2 inherits it into the privilege matrix and the trust model as a real principal, with an attack
  tree branch beneath it.
- The phantom boundary "privileged to emergency fund movement" invites a reviewer to hunt an admin
  drain path that does not exist, in a contract whose real `onlyOwner` surface is seven config
  setters and two reward-token movements.
- It is asserted with `enforcedBy: {}` and `trustLevel: ""`, so nothing in the artefact signals that
  the claim rests on a substring match.

The direction of the error matters too: on this contract it manufactures privilege where there is
none, and the genuine finding on that line — a permissionless state-changing function that moves
accounting state — is filed as its opposite.

## Existing test coverage

`tests/test_control_plane_review.py:164` `test_signature_recovery_helpers_are_not_a_fund_movement_power`
covers the ECDSA-helper false positive (#3306), and `:192`
`test_real_rescue_function_still_surfaces_when_declared` covers a genuine `emergencywithdraw` /
`rescuetokens`. Neither fixture has a state-changing, name-matching, **unguarded** function, so
neither would have caught this.

Cheapest regression fixture, alongside the two existing ones:

```python
res = _FileScanResult(
    path="V.sol",
    emergency_functions=["recoverunstaking"],
    state_changing_functions=["recoverunstaking"],
    guarded_functions=[],
)
actors = ...  # _build_actors over [res]
assert not any(a.name == "_rescuer" for a in actors)
assert not any("emergency fund movement" in b for b in boundaries)
```
