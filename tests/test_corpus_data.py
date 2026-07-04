"""Tests for the historical-findings corpus loader (#241)."""

from __future__ import annotations

import re

from audit_core.phases.p2_threat_modeling.findings_corpus import (
    CorpusError,
    _validate,
    load_corpus,
)


def test_corpus_loads():
    patterns = load_corpus()
    assert len(patterns) >= 8
    ids = {p.id for p in patterns}
    assert "first-depositor-inflation" in ids
    assert "eip712-missing-chainid" in ids


def test_ids_unique():
    ids = [p.id for p in load_corpus()]
    assert len(ids) == len(set(ids))


def test_every_entry_has_required_fields():
    for p in load_corpus():
        assert p.id and p.category and p.title and p.smell
        assert p.severity_prior in {"high", "medium", "low", "info"}


def test_smells_are_valid_regexes():
    for p in load_corpus():
        re.compile(p.smell)  # raises if invalid


def test_keyed_by_category_erc_pattern():
    for p in load_corpus():
        # the {category, erc, pattern} key triple is populated (erc may be blank)
        assert p.category and p.pattern


def test_validate_rejects_missing_field():
    try:
        _validate({"id": "x", "title": "t", "smell": "a", "severityPrior": "high"}, "t")
    except CorpusError as e:
        assert "category" in str(e)
    else:
        raise AssertionError("expected CorpusError for missing category")


def test_validate_rejects_bad_regex():
    try:
        _validate({"id": "x", "category": "c", "title": "t",
                   "smell": "(", "severityPrior": "high"}, "t")
    except CorpusError as e:
        assert "regex" in str(e)
    else:
        raise AssertionError("expected CorpusError for bad regex")


def test_to_dict_shape():
    d = load_corpus()[0].to_dict()
    assert {"id", "category", "title", "smell", "severityPrior",
            "erc", "pattern", "preconditions", "example"} == set(d)
