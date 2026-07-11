"""Lock-in for the p2 invariants -> p5 harness contract (#1254).

The p2 ``InvariantEntry`` carries the invariant text only in ``description`` (it
has no ``expression``/``solidity``/``check`` field). ``invariants_from_artefacts``
used to read only those nonexistent keys, so every p2 invariant fell through to a
non-asserting ``// TODO`` stub — a harness that can never fail, giving false
formal-verification assurance. These tests pin that a ``description`` which is a
checkable Solidity expression over ``target`` now becomes a real assertion, while
a prose description still stubs (it would not compile if asserted verbatim).
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    generate_invariants,
    invariants_from_artefacts,
)


def _suite(artefact: dict) -> str:
    invs = invariants_from_artefacts(artefact)
    return generate_invariants("Vault", "src/Vault.sol", invs)


def test_checkable_description_becomes_real_assertion():
    # An InvariantEntry whose `description` is a self-contained Solidity boolean
    # expression over the deployed target must be asserted, not stubbed.
    artefact = {"accounting": [
        {"id": "acc-solvency",
         "description": "target.totalAssets() >= target.totalDebt()"},
    ]}
    s = _suite(artefact)
    assert (
        'assertTrue(target.totalAssets() >= target.totalDebt(), "acc-solvency");'
        in s
    )
    # ... and the non-asserting stub marker is not emitted for it.
    assert "// TODO: encode invariant: target.totalAssets()" not in s


def test_prose_description_still_stubs():
    # A natural-language description references no in-scope symbol, so asserting
    # it verbatim would not compile: it must stay an explicit reviewer stub.
    artefact = {"authorization": [
        {"id": "auth-upgrade",
         "description": "Only authorised admin can upgrade implementation"},
    ]}
    s = _suite(artefact)
    assert (
        "// TODO: encode invariant: "
        "Only authorised admin can upgrade implementation" in s
    )
    assert "assertTrue(" not in s


def test_explicit_expression_field_still_asserts():
    # Producers that do supply an explicit `expression` key keep working.
    artefact = {"invariants": [
        {"id": "x", "expression": "target.a() > 0", "description": "a positive"},
    ]}
    s = _suite(artefact)
    assert 'assertTrue(target.a() > 0, "x");' in s
