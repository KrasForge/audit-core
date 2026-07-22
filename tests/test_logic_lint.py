"""Lint the declarative surfaces — rules, SpecIR terms, detector specs (#2079)."""

from __future__ import annotations

from audit_core.detector_spec import DetectorSpec
from audit_core.logic.lint import (
    has_errors,
    lint_datalog,
    lint_detector_spec,
    lint_specir,
)
from audit_core.logic.rules import load as load_ruleset
from audit_core.specir import forall, ge, get, var


class TestLintDatalog:
    def test_clean_ruleset(self):
        issues = lint_datalog("reach(A, B) :- edge(A, B).", outputs={"reach"})
        assert not has_errors(issues)

    def test_undefined_predicate(self):
        # With the input vocabulary declared (none), `missing` is a typo.
        issues = lint_datalog("bad(X) :- missing(X).", inputs=set(), outputs={"bad"})
        codes = {i.code for i in issues}
        assert "undefined-predicate" in codes

    def test_body_only_predicate_is_input_by_default(self):
        # Without a declared input set, body-only predicates are EDB inputs.
        issues = lint_datalog("bad(X) :- edge(X).", outputs={"bad"})
        assert not any(i.code == "undefined-predicate" for i in issues)

    def test_unsafe_rule_is_error(self):
        # Head variable Y not bound by any body literal.
        issues = lint_datalog("p(X, Y) :- q(X).")
        assert has_errors(issues)
        assert issues[0].code == "parse-or-safety"

    def test_unused_predicate_warns(self):
        issues = lint_datalog("a(X) :- edge(X, X).\nb(X) :- edge(X, X).", outputs={"a"})
        # b is derived but never used or output → warning (not error).
        assert any(i.code == "unused-predicate" for i in issues)
        assert not has_errors(issues)

    def test_packaged_rulesets_are_clean(self):
        for name in ("taint", "review_lanes", "negative_space"):
            issues = lint_datalog(load_ruleset(name), outputs=None)
            # Packaged rules may warn (their derived preds are the outputs) but
            # must not have hard errors.
            assert not has_errors(issues), f"{name}: {[str(i) for i in issues]}"


class TestLintSpecIR:
    def test_clean_term(self):
        assert lint_specir(ge(get("v", "totalAssets"), get("v", "cap"))) == []

    def test_vacuous_quantifier_warns(self):
        # 'u' is bound but never used in the body.
        term = forall("u", "holders", ge(get("t", "a"), get("t", "b")))
        issues = lint_specir(term)
        assert any(i.code == "vacuous-quantifier" for i in issues)

    def test_used_quantifier_is_clean(self):
        term = forall("u", "holders", ge(get("t", "cap"), get("t", "balanceOf", var("u"))))
        assert lint_specir(term) == []

    def test_unresolved_accessor_against_getters(self):
        getters = {"v": {"totalAssets"}}
        issues = lint_specir(ge(get("v", "totalAssets"), get("v", "secret")), getters=getters)
        assert any(i.code == "unresolved-accessor" for i in issues)


class TestLintDetectorSpec:
    def test_clean_spec(self):
        spec = DetectorSpec(id="x", pattern=r"\btx\.origin\b", detector="d", dasp="DASP-2")
        assert lint_detector_spec(spec) == []

    def test_invalid_regex(self):
        spec = DetectorSpec(id="x", pattern=r"([unclosed", detector="d", dasp="DASP-0")
        assert any(i.code == "invalid-regex" for i in lint_detector_spec(spec))

    def test_bad_scope(self):
        spec = DetectorSpec(id="x", pattern="a", detector="d", dasp="DASP-0", scope="nope")
        assert any(i.code == "bad-scope" for i in lint_detector_spec(spec))
