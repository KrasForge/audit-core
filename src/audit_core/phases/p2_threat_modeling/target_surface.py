"""The members a target actually exposes, and when that answer is trustworthy.

Two p2 producers write formulas naming target members — `spec_reconstruction`
pre-populates an invariant ``expression``, `design_model_check` harvests state
variables out of those expressions — and both shipped names the target does not
have. On an index/basket protocol with no ERC-4626 surface, ``acc-3`` carried
``target.convertToAssets(target.totalSupply()) <= target.totalAssets()``, and the
model's emitted safety property became ``[](convertToAssets >= totalSupply)``: a
formula over two symbols with no referent. (#3408, #3410)

Checking is cheap, but only against a source that enumerates **all** public
members. The distinction this module exists to hold is:

* ``attack-surface.json`` lists *entry* functions — the mutating externals. It is
  authoritative about what is reachable and says nothing about what exists, so a
  view accessor like ``totalAssets()`` is legitimately absent from it. Using it
  to establish the member set would reject every real accessor.
* the fingerprint's recovered ABI (from a deployed address or a build artefact)
  and its public-function list do enumerate everything.

So the fingerprint *establishes* the set and the attack surface only *widens* it.
With no fingerprint the answer is an empty set, which means **unknown** — and a
caller must withhold rather than delete, because "we could not check" is not
"the member does not exist".
"""

from __future__ import annotations


def _abi_members(fingerprint: object) -> set[str]:
    """Members from a source that enumerates all of them, or an empty set."""
    if not isinstance(fingerprint, dict):
        return set()
    members: set[str] = set()
    for af in fingerprint.get("abiFingerprints") or []:
        if not isinstance(af, dict):
            continue
        for entry in af.get("recoveredABI") or []:
            if isinstance(entry, dict) and entry.get("name"):
                members.add(str(entry["name"]))
    for fn in fingerprint.get("publicFunctions") or []:
        if isinstance(fn, str) and fn:
            members.add(fn.split("(")[0].strip())
    return {m for m in members if m}


def _entry_functions(attack_surface: object) -> set[str]:
    if not isinstance(attack_surface, dict):
        return set()
    out: set[str] = set()
    for entry in attack_surface.get("attackSurface") or []:
        if not isinstance(entry, dict):
            continue
        for fn in entry.get("entryFunctions") or []:
            name = str(fn or "").split("(", 1)[0].strip()
            if name:
                out.add(name)
        target = str(entry.get("target") or "")
        if target and not target.endswith((".sol", ".rs", ".vy")):
            out.add(target.rsplit(".", 1)[-1])
    return out


def target_members(
    fingerprint: object = None, attack_surface: object = None,
) -> set[str]:
    """Every member the target is known to expose; empty means **unknown**.

    Never treat an empty result as "the target has no members" — see the module
    docstring for why the attack surface alone cannot establish the set.
    """
    known = _abi_members(fingerprint)
    if not known:
        return set()
    return known | _entry_functions(attack_surface)


def unknown_members(expression: str, members: set[str], pattern) -> list[str]:
    """Names *expression* uses that *members* does not have; ``[]`` when unknown.

    *pattern* is the compiled regex that extracts member names from the caller's
    expression dialect, so the two producers can differ on syntax without
    differing on the rule.
    """
    if not expression.strip() or not members:
        return []
    named = set(pattern.findall(expression))
    return sorted(named - members) if named else []
