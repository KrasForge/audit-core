"""Tests for fork-delta risk ranking (#229)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import (
    ForkHunk,
    rank_hunks,
    review_order,
    risk_tags,
    score_hunk,
)


def _hunk(kind: str, snippet: str, start: int = 10) -> ForkHunk:
    return ForkHunk(file="src/Pair.sol", start_line=start, end_line=start + 2,
                    kind=kind, snippet=snippet)


def test_risk_tags_detects_value_and_external_call():
    tags = risk_tags("payable(to).call{value: amount}('')")
    assert "value" in tags
    assert "external-call" in tags


def test_risk_tags_ignores_line_comment():
    # "transfer" in the trailing comment must not trigger the value tag
    assert risk_tags("uint x = y + 1; // transfer note") == ("math",)


def test_value_hunk_outranks_cosmetic():
    value = _hunk("added", "function drain(address to, uint value) external { payable(to).transfer(value); }")
    cosmetic = _hunk("modified-constant", "string public constant name = 'Uniswap V2 Fork';", start=5)
    ranked = rank_hunks([cosmetic, value])
    assert ranked[0].hunk is value
    assert review_order(ranked)[0].startswith("src/Pair.sol:10-")


def test_cosmetic_hunk_has_low_score():
    cosmetic = _hunk("modified-constant", "string public constant name = 'Uniswap V2 Fork';")
    score, tags = score_hunk(cosmetic)
    assert tags == ()
    assert score < 1.5


def test_auth_change_outranks_math_only():
    auth = _hunk("modified-logic", "require(msg.sender == owner, 'not owner');")
    math = _hunk("modified-logic", "totalSupply = totalSupply + value;", start=20)
    ranked = rank_hunks([math, auth])
    assert ranked[0].hunk is auth


def test_boost_files_raises_score():
    h = _hunk("modified-logic", "x = y;")
    base, _ = score_hunk(h)
    boosted, _ = score_hunk(h, boost_files=frozenset({"src/Pair.sol"}))
    assert boosted == base + 2.0


def test_scored_hunk_to_dict_shape():
    value = _hunk("added", "payable(to).transfer(value);")
    d = rank_hunks([value])[0].to_dict()
    assert d["riskTags"] and "value" in d["riskTags"]
    assert set(d) == {
        "file", "startLine", "endLine", "kind", "snippet", "score", "riskTags",
        "noise",
    }
