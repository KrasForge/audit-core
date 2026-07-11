"""Lock-in tests for generic token-smell over-emission (#988).

The weird-ERC20 smells ``balanceOf(`` / ``.transfer(`` / ``transferFrom(``
grep-hit nearly every ERC20-touching contract, so the fee-on-transfer /
missing-return / rebasing patterns used to select (``reason=smell``) on almost
every run regardless of relevance. They are now gated on fingerprint relevance:
selected only when the run is genuinely token-relevant.
"""

from __future__ import annotations

from audit_core.phases.p2_threat_modeling.findings_corpus import match_corpus

# The generic weird-ERC20 patterns whose smells fire on any token call.
GENERIC_TOKEN_IDS = {
    "fee-on-transfer-accounting",
    "missing-return-value",
    "rebasing-balance-assumption",
}

# A source that merely uses the standard ERC20 surface — this is what makes the
# generic smells fire everywhere.
TOKEN_TOUCHING_SOURCES = [
    ("src/Thing.sol", "token.transferFrom(from, to, amount);"),
    ("src/Thing.sol", "uint256 bal = token.balanceOf(user);"),
    ("src/Thing.sol", "token.transfer(to, amount);"),
]


def _ids(matches):
    return {m.pattern.id for m in matches}


def test_unrelated_contract_no_longer_selects_generic_token_smells():
    # A non-token run (governance category, no ERC20 in the fingerprint) that
    # happens to call token methods must NOT pull in the generic token patterns.
    matches = match_corpus({"category": "governance"}, TOKEN_TOUCHING_SOURCES)
    assert GENERIC_TOKEN_IDS.isdisjoint(_ids(matches))


def test_token_relevant_run_still_selects_generic_token_smells_with_sites():
    # A genuinely token-relevant run (ERC20 detected) still selects all three,
    # with their smells localised to concrete sites.
    matches = match_corpus({"ercsDetected": ["ERC20"]}, TOKEN_TOUCHING_SOURCES)
    selected = {m.pattern.id: m for m in matches}
    for pid in GENERIC_TOKEN_IDS:
        assert pid in selected, f"{pid} should still select for a token run"
        assert selected[pid].sites, f"{pid} should localise to sites"
