"""Incremental ≡ from-scratch equivalence gate for re-audit (#2113)."""

from __future__ import annotations

from audit_core.logic.incremental import Delta
from audit_core.reaudit_equivalence import (
    _OUTPUTS,
    _RULES,
    DiffCase,
    _diff,
    _facts,
    apply_delta,
    check_case,
    check_corpus,
    default_corpus,
    full_findings,
)


class TestApplyDelta:
    def test_add_and_remove(self):
        base = {"vuln": {("foo",)}}
        delta = Delta(added={"vuln": {("baz",)}}, removed={"vuln": {("foo",)}})
        assert apply_delta(base, delta, ["vuln"]) == {"vuln": {("baz",)}}

    def test_empty_delta_is_identity(self):
        base = {"vuln": {("foo",), ("bar",)}}
        delta = Delta(added={"vuln": set()}, removed={"vuln": set()})
        assert apply_delta(base, delta, ["vuln"]) == base


class TestDiffHasTeeth:
    def test_detects_incremental_only(self):
        m = _diff({"vuln": {("stale",)}}, {"vuln": set()}, ["vuln"])
        assert m["vuln"]["incrementalOnly"] == [("stale",)]

    def test_detects_scratch_only(self):
        m = _diff({"vuln": set()}, {"vuln": {("missed",)}}, ["vuln"])
        assert m["vuln"]["scratchOnly"] == [("missed",)]

    def test_agreement_is_empty(self):
        assert _diff({"vuln": {("x",)}}, {"vuln": {("x",)}}, ["vuln"]) == {}


class TestFullFindings:
    def test_derives_over_empty_base(self):
        found = full_findings([("a.sol", "extcall foo")], extract_facts=_facts,
                              rules_text=_RULES, outputs=_OUTPUTS)
        assert found == {"vuln": {("foo",)}}


class TestCheckCase:
    def _case(self, name, pre, post):
        return DiffCase(name, pre, post, _RULES, _OUTPUTS, _facts)

    def test_guard_flip_is_equivalent(self):
        rep = check_case(self._case(
            "guard", [("a.sol", "extcall foo")], [("a.sol", "extcall foo\nguarded foo")]))
        assert rep.ok and rep.mismatches == {}

    def test_add_and_delete_equivalent(self):
        rep = check_case(self._case(
            "churn", [("a.sol", "extcall foo"), ("b.sol", "extcall bar")],
            [("a.sol", "extcall foo"), ("c.sol", "extcall baz")]))
        assert rep.ok


class TestCorpusGate:
    def test_every_diff_incremental_equals_scratch(self):
        reports = check_corpus(default_corpus())
        failed = [r.to_dict() for r in reports if not r.ok]
        assert failed == [], f"incremental ≠ from-scratch for: {failed}"

    def test_corpus_is_nonempty_and_named(self):
        names = {c.name for c in default_corpus()}
        assert {"noop", "add-finding", "delete-file", "nonempty-to-empty"} <= names
