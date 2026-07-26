"""Review-defect regressions for Phase 0.8 — Rules of Engagement. (#2626, #2629, #2635)

The RoE gate is the decision that blocks touching live/privileged systems until
terms are signed. Two classes of defect are covered here: the capture crashing on
untrusted upstream JSON, and — worse — the gate failing *open* because a
human-filled string was written straight into a boolean field.
"""

from __future__ import annotations

from audit_core.phases.p0_scoping.rules_of_engagement import (
    compute_roe_gate,
    run_engagement_terms,
)

_SIGNED = {
    "signedBeforeTechnicalWork": True,
    "nda": {"signed": True},
    "disclosure": {"policy": "coordinated", "securityContact": "sec@acme"},
}


# ── #2626: untrusted upstream JSON must degrade, never raise ────────────────


class TestUntrustedUpstreamShapes:
    """`scope.get("engagement", {})` returns None when the key IS present with a
    null value, so `eng.get("client")` raised AttributeError and no
    engagement-terms.json was written at all — while the sibling p0.9 module
    documents the very coercers that defend against it. (#2626)"""

    def test_null_engagement_does_not_raise(self):
        terms = run_engagement_terms(
            {"target": {"commit": "0123"}, "engagement": None,
             "inScope": ["src/C.sol"]})
        assert terms.roeGate == "fail"

    def test_null_scope_does_not_raise(self):
        assert run_engagement_terms(None).roeGate == "fail"

    def test_bare_array_scope_does_not_raise(self):
        """A client sending a bare array of in-scope paths — `_load_json`
        returns whatever `json.loads` produced, not a guaranteed dict."""
        assert run_engagement_terms(["src/C.sol"]).roeGate == "fail"

    def test_null_intake_and_effort_do_not_raise(self):
        terms = run_engagement_terms({}, None, None, None)
        assert terms.roeGate == "fail"

    def test_non_dict_intake_questionnaire_does_not_raise(self):
        terms = run_engagement_terms({}, dict(_SIGNED), {}, {"questionnaire": None})
        assert terms.roeGate == "pass"

    def test_null_authorized_contacts_does_not_raise(self):
        terms = run_engagement_terms(
            {}, dict(_SIGNED), {},
            {"questionnaire": {"authorizedContacts": None}})
        assert terms.authorizedContacts == []

    def test_non_dict_effort_does_not_raise(self):
        terms = run_engagement_terms({}, dict(_SIGNED), "not-a-dict")
        assert terms.roeGate == "pass"

    def test_engagement_client_still_seeds_the_note(self):
        """The control: a well-formed scope must still seed the client note."""
        terms = run_engagement_terms({"engagement": {"client": "Acme"}})
        assert "client: Acme" in terms.notes

    def test_authorized_contacts_still_carried(self):
        terms = run_engagement_terms(
            {}, None, None,
            {"questionnaire": {"authorizedContacts": ["a@acme", "b@acme"]}})
        assert terms.authorizedContacts == ["a@acme", "b@acme"]


# ── #2629 / #2635: the gate must not fail open on a stringy answer ──────────


class TestBooleanFieldsRejectNonBooleans:
    """`_merge` copied leaf values in with no type check, so a JSON *string* in
    a boolean field was truthy and silently flipped the RoE gate — the gate that
    blocks live/privileged testing — from "fail" to "pass" while nothing was
    actually signed. The failure then propagated: intake's blocking "signed
    terms" item reads the same field and also passed. (#2629, #2635)"""

    def test_pending_string_does_not_pass_the_gate(self):
        terms = run_engagement_terms(
            {"engagement": {"client": "Acme"}},
            {"signedBeforeTechnicalWork": "no", "nda": {"signed": "not yet"},
             "disclosure": {"policy": "coordinated", "securityContact": "x@y"}},
        )
        assert terms.roeGate == "fail"
        assert terms.blockingGaps

    def test_string_false_does_not_pass_the_gate(self):
        """The natural mistake when a YAML/CSV kickoff form becomes JSON."""
        terms = run_engagement_terms(
            {"engagement": {"client": "Acme"}},
            {"signedBeforeTechnicalWork": "false", "nda": {"signed": "no"},
             "disclosure": {"policy": "coordinated",
                            "securityContact": "sec@acme"}},
        )
        assert terms.roeGate == "fail"
        assert terms.signedBeforeTechnicalWork is False
        assert terms.nda.signed is False

    def test_unparseable_answer_is_rejected_and_reported(self):
        terms = run_engagement_terms(
            {}, {"signedBeforeTechnicalWork": "pending", **{
                k: v for k, v in _SIGNED.items()
                if k != "signedBeforeTechnicalWork"}})
        assert terms.roeGate == "fail"
        assert terms.signedBeforeTechnicalWork is False
        assert any("signedBeforeTechnicalWork" in g for g in terms.blockingGaps)

    def test_known_true_spellings_are_normalised(self):
        terms = run_engagement_terms(
            {}, {"signedBeforeTechnicalWork": "yes", "nda": {"signed": "TRUE"},
                 "disclosure": {"policy": "coordinated",
                                "securityContact": "x@y"}})
        assert terms.signedBeforeTechnicalWork is True
        assert terms.nda.signed is True
        assert terms.roeGate == "pass"

    def test_real_booleans_still_pass(self):
        """The control: the gate must still open for a properly-filled form."""
        assert run_engagement_terms({}, dict(_SIGNED)).roeGate == "pass"

    def test_numeric_one_and_zero_are_normalised(self):
        terms = run_engagement_terms(
            {}, {"signedBeforeTechnicalWork": "1", "nda": {"signed": "0"},
                 "disclosure": {"policy": "coordinated",
                                "securityContact": "x@y"}})
        assert terms.signedBeforeTechnicalWork is True
        assert terms.nda.signed is False
        assert terms.roeGate == "fail"

    def test_scalar_where_a_list_is_declared_is_refused(self):
        terms = run_engagement_terms(
            {}, {**_SIGNED, "authorizedContacts": "a@acme"})
        assert terms.authorizedContacts == []
        assert terms.roeGate == "fail"
        assert any("authorizedContacts" in g for g in terms.blockingGaps)

    def test_non_string_where_a_string_is_declared_is_refused(self):
        terms = run_engagement_terms({}, {**_SIGNED, "escalationPath": 7})
        assert terms.escalationPath == ""
        assert any("escalationPath" in g for g in terms.blockingGaps)

    def test_scalar_override_of_a_nested_dataclass_is_still_refused(self):
        """The #897 guard must survive the type-check rewrite — and now also
        surface itself as a blocking gap rather than passing silently."""
        terms = run_engagement_terms({}, {**_SIGNED, "nda": "yes"})
        assert terms.nda.signed is False
        assert terms.roeGate == "fail"

    def test_mainnet_writes_string_does_not_unlock_live_testing(self):
        """`mainnetWritesPermitted` gates the safe-harbor checks; a truthy string
        used to switch them on with nothing verified. (#2629)"""
        terms = run_engagement_terms(
            {}, {**_SIGNED, "testing": {"mainnetWritesPermitted": "maybe"}})
        assert terms.testing.mainnetWritesPermitted is False
        assert terms.roeGate == "fail"


class TestComputeRoeGateUnchanged:
    """`compute_roe_gate` itself is unchanged; pin its contract so the merge
    rewrite cannot drift it."""

    def test_signed_and_disclosed_passes(self):
        from audit_core.models import EngagementTerms
        terms = EngagementTerms()
        terms.signedBeforeTechnicalWork = True
        terms.nda.signed = True
        terms.disclosure.policy = "coordinated"
        terms.disclosure.securityContact = "sec@acme"
        assert compute_roe_gate(terms) == ("pass", [])

    def test_mainnet_writes_require_safe_harbor(self):
        from audit_core.models import EngagementTerms
        terms = EngagementTerms()
        terms.signedBeforeTechnicalWork = True
        terms.nda.signed = True
        terms.disclosure.policy = "coordinated"
        terms.disclosure.securityContact = "sec@acme"
        terms.testing.mainnetWritesPermitted = True
        gate, gaps = compute_roe_gate(terms)
        assert gate == "fail"
        assert any("safe harbor" in g for g in gaps)
