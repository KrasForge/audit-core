"""Tests for corpus matching against the fingerprint and smells (#242)."""

from __future__ import annotations

from audit_core.phases.p2_threat_modeling.findings_corpus import match_corpus

VAULT_FP = {"category": "defi-vault", "ercsDetected": ["ERC20", "ERC4626"]}


def _ids(matches):
    return {m.pattern.id for m in matches}


def test_vault_fingerprint_selects_vault_patterns():
    matches = match_corpus(VAULT_FP, [])
    ids = _ids(matches)
    assert "first-depositor-inflation" in ids
    assert "vault-share-rounding" in ids
    # unrelated categories excluded when neither fingerprint nor smell match
    assert "spot-price-manipulation" not in ids
    assert "eip712-missing-chainid" not in ids


def test_erc_axis_selects_by_standard():
    matches = match_corpus({"category": "misc", "ercsDetected": ["EIP-712"]}, [])
    assert "eip712-missing-chainid" in _ids(matches)


def test_smell_selects_even_without_fingerprint():
    sources = [("src/Oracle.sol", "int p = feed.latestRoundData();")]
    matches = match_corpus({"category": "nft"}, sources)
    stale = next(m for m in matches if m.pattern.id == "stale-oracle-answer")
    assert stale.reason == "smell"
    assert stale.sites and stale.sites[0].line == 1


def test_reason_both_when_fingerprint_and_smell():
    sources = [("src/Vault.sol", "if (totalSupply == 0) { shares = assets; }")]
    matches = match_corpus(VAULT_FP, sources)
    fdi = next(m for m in matches if m.pattern.id == "first-depositor-inflation")
    assert fdi.reason == "both"
    assert fdi.sites


def test_unrelated_fingerprint_and_no_sources_selects_nothing():
    assert match_corpus({"category": "unrelated-thing"}, []) == []


def test_localisation_reports_file_and_line():
    sources = [("a.sol", "x = 1;"), ("b.sol", "token.transferFrom(a, b, c);")]
    matches = match_corpus({"ercsDetected": ["ERC20"]}, sources)
    fot = next(m for m in matches if m.pattern.id == "fee-on-transfer-accounting")
    assert any(s.file == "b.sol" and s.line == 1 for s in fot.sites)


def test_match_to_dict_shape():
    d = match_corpus(VAULT_FP, [])[0].to_dict()
    assert "reason" in d and "sites" in d and "smell" in d


def test_erc_axis_matches_hyphenated_form():
    # #979: Phase-1 emits hyphenated ERC forms (ERC-4626); the corpus stores
    # ERC4626. The ERC axis must match regardless of the hyphen.
    non_hyphen = match_corpus({"category": "zzz", "ercsDetected": ["ERC4626"]}, [])
    hyphen = match_corpus({"category": "zzz", "ercsDetected": ["ERC-4626"]}, [])
    ids_non = {m.pattern.id for m in non_hyphen}
    ids_hyph = {m.pattern.id for m in hyphen}
    assert ids_hyph  # at least one ERC-4626 pattern selected via the erc axis
    assert ids_non == ids_hyph
