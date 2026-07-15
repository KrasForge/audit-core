"""Lock-in tests for generic token-smell over-emission (#988).

The weird-ERC20 smells ``balanceOf(`` / ``.transfer(`` / ``transferFrom(``
grep-hit nearly every ERC20-touching contract, so the fee-on-transfer /
missing-return / rebasing patterns used to select (``reason=smell``) on almost
every run regardless of relevance. They are now gated on fingerprint relevance:
selected only when the run is genuinely token-relevant.
"""

from __future__ import annotations

from audit_core.phases.p2_threat_modeling.findings_corpus import _as_set, match_corpus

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


# -- #1841: empty-string list axis must not select the whole corpus ----------


def test_as_set_list_branch_filters_empty_strings():
    # #1841: an empty string in a list axis must be dropped, exactly like the
    # scalar branch drops "". Otherwise "" survives into the category set and
    # _is_relevant's two-way substring test ("" in cat) matches every pattern.
    assert _as_set(["lending", ""]) == {"lending"}
    assert _as_set([""]) == set()
    assert _as_set(["  ", "\t"]) == set()  # whitespace-only dropped too
    # Well-formed values (incl. ints, mixed case) are unchanged.
    assert _as_set(["Lending", "GOVERNANCE"]) == {"lending", "governance"}
    assert _as_set([712]) == {"712"}


def test_as_set_str_branch_consistent_with_list_branch():
    # Both branches now drop empty / whitespace-only scalars identically.
    assert _as_set("") == set()
    assert _as_set("   ") == set()
    assert _as_set("lending") == {"lending"}


def test_empty_list_category_selects_nothing():
    # #1841: [""] used to make every corpus pattern "relevant", so with no
    # sources the ENTIRE corpus came back (each reason="fingerprint"). It must
    # now behave like an empty axis: nothing relevant, nothing selected.
    assert match_corpus({"categories": [""]}, []) == []
    assert match_corpus({"protocolType": [""]}, []) == []
    # The scalar form was already safe; assert the two paths agree.
    assert match_corpus({"category": ""}, []) == []


def test_empty_string_in_list_does_not_widen_selection():
    # #1841: an extra "" alongside a real category must not add any patterns.
    base = _ids(match_corpus({"category": "defi-vault"}, []))
    with_empty = _ids(match_corpus({"categories": ["defi-vault", ""]}, []))
    assert base, "defi-vault should select at least one pattern"
    assert with_empty == base


def test_grep_smell_line_numbering_ignores_form_feed():
    # #1841 (nit): a form-feed must not be treated as a line boundary. Line
    # numbers follow \n-based numbering (like editors/tools); splitlines() would
    # over-split on \f and report the wrong line for the localised site.
    text = "first line\nsecond\fint p = feed.latestRoundData();"
    matches = match_corpus({"category": "nft"}, [("Oracle.sol", text)])
    stale = next(m for m in matches if m.pattern.id == "stale-oracle-answer")
    assert stale.sites
    assert stale.sites[0].line == 2  # \n-based; splitlines() would report 3
