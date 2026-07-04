"""Coverage: every corpus pattern selects and localises (#246)."""

from __future__ import annotations

import pytest

from audit_core.phases.p2_threat_modeling.findings_corpus import (
    load_corpus,
    match_corpus,
)
from tests.corpus_fixtures import CATEGORY_FINGERPRINTS, FIXTURES

_PATTERNS = load_corpus()
_BY_ID = {p.id: p for p in _PATTERNS}


def test_every_pattern_has_a_fixture():
    missing = [p.id for p in _PATTERNS if p.id not in FIXTURES]
    assert not missing, f"patterns without a smell fixture: {missing}"


@pytest.mark.parametrize("pid", sorted(FIXTURES))
def test_pattern_localises_to_its_fixture(pid):
    p = _BY_ID[pid]
    fp = {"category": p.category, "ercsDetected": [p.erc] if p.erc else []}
    matches = match_corpus(fp, [("F.sol", FIXTURES[pid])])
    m = next((m for m in matches if m.pattern.id == pid), None)
    assert m is not None, f"{pid} not selected for its own fixture"
    assert m.sites, f"{pid} did not localise a site"
    assert m.sites[0].file == "F.sol" and m.sites[0].line == 1


@pytest.mark.parametrize("category", sorted(CATEGORY_FINGERPRINTS))
def test_category_fingerprint_selects_its_patterns(category):
    fp = CATEGORY_FINGERPRINTS[category]
    selected = {m.pattern.id for m in match_corpus(fp, [])}
    expected = {p.id for p in _PATTERNS if p.category == category}
    assert expected, category
    assert expected <= selected, f"{category}: missing {expected - selected}"


def test_vault_fingerprint_excludes_unrelated_categories():
    selected = {m.pattern.id for m in match_corpus(CATEGORY_FINGERPRINTS["defi-vault"], [])}
    oracle_ids = {p.id for p in _PATTERNS if p.category == "oracle"}
    assert not (oracle_ids & selected)
