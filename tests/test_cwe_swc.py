"""Regression tests for Phase 8 — CWE/SWC taxonomy mapping (8A.6).

Covers the defects in #1780:
  * ``impactCategory`` (the p7 canonical class) must be read by
    ``derive_finding_class`` so real-pipeline findings get non-blank tags.
  * ``oracle-abuse`` maps to a data-authenticity CWE, not the numeric-precision
    CWE-1339.
  * a non-string class token degrades to "" instead of raising.
  * ``missing-access-control`` leaves SWC blank (keeps CWE-284).
"""

from __future__ import annotations

from audit_core.phases.p8_reporting.cwe_swc import (
    _CLASS_TO_TAGS,
    canonical_class,
    cwe_swc_for,
    derive_finding_class,
)

# ── #1780 Medium — impactCategory is read ────────────────────────────────

class TestImpactCategoryReachable:
    def test_impact_category_drives_class(self):
        # A p7 TriagedFinding carries the canonical class in `impactCategory`
        # and has no `classification` — it must still resolve.
        f = {"impactCategory": "oracle-abuse", "title": "some finding"}
        assert derive_finding_class(f) == "oracle-abuse"

    def test_impact_category_yields_tags(self):
        f = {"impactCategory": "oracle-abuse"}
        cwe, swc = cwe_swc_for(f)
        assert cwe == "CWE-345"
        assert swc == ""

    def test_p7_vocabulary_reachable_via_impact_category(self):
        # Classes that have no prose keyword entry were previously unreachable
        # for a TriagedFinding; via impactCategory they now tag correctly.
        for cls in ("theft", "insolvency", "dilution", "governance-capture",
                    "permanent-freeze", "misconfiguration", "information-leak",
                    "unfair-redemption", "trust-violation"):
            f = {"impactCategory": cls}
            assert derive_finding_class(f) == cls, cls
            cwe, _swc = cwe_swc_for(f)
            assert cwe, cls  # non-blank CWE

    def test_classification_takes_precedence_over_impact_category(self):
        f = {"classification": "reentrancy", "impactCategory": "oracle-abuse"}
        assert derive_finding_class(f) == "reentrancy"

    def test_blank_when_no_class_and_no_keyword(self):
        assert derive_finding_class({"title": "an ordinary finding"}) == ""


# ── #1780 Low — oracle CWE mismap ────────────────────────────────────────

class TestOracleCwe:
    def test_oracle_abuse_is_data_authenticity_cwe(self):
        cwe, _swc = cwe_swc_for({"classification": "oracle-abuse"})
        assert cwe == "CWE-345"
        assert cwe != "CWE-1339"

    def test_oracle_alias_maps_through(self):
        assert canonical_class("oracle") == "oracle-abuse"
        cwe, _swc = cwe_swc_for({"classification": "price-manipulation"})
        assert cwe == "CWE-345"


# ── #1780 Low — non-string class degrades gracefully ─────────────────────

class TestNonStringClass:
    def test_int_category_does_not_crash(self):
        # {"category": 284} previously raised AttributeError.
        assert derive_finding_class({"category": 284}) == ""
        assert cwe_swc_for({"category": 284}) == ("", "")

    def test_list_classification_does_not_crash(self):
        assert derive_finding_class({"classification": ["reentrancy"]}) == ""
        assert cwe_swc_for({"classification": ["reentrancy"]}) == ("", "")

    def test_canonical_class_non_string(self):
        assert canonical_class(284) == ""
        assert canonical_class(None) == ""

    def test_non_string_class_falls_through_to_keywords(self):
        # A non-str explicit class must not crash and must not block the prose
        # keyword fallback.
        f = {"classification": 123, "title": "classic reentrancy in withdraw"}
        assert derive_finding_class(f) == "reentrancy"


# ── #1780 Low — missing-access-control SWC over-narrow ────────────────────

class TestMissingAccessControlSwc:
    def test_swc_blank_cwe_kept(self):
        cwe, swc = cwe_swc_for({"classification": "missing-access-control"})
        assert cwe == "CWE-284"
        assert swc == ""

    def test_table_entry(self):
        assert _CLASS_TO_TAGS["missing-access-control"] == ("", "CWE-284")


# ── #1780 completion — trust-violation now tags ──────────────────────────

class TestTrustViolation:
    def test_trust_violation_tags(self):
        # #1780 completion: trust-violation is a real p7 impactCategory that had
        # no _CLASS_TO_TAGS entry (tagged blank); it now maps to CWE-863
        # (Incorrect Authorization), SWC blank — confirming the (cwe, swc) order.
        cwe, swc = cwe_swc_for({"impactCategory": "trust-violation"})
        assert cwe == "CWE-863"
        assert swc == ""

    def test_table_entry(self):
        assert _CLASS_TO_TAGS["trust-violation"] == ("", "CWE-863")


# ── Sanity: return-order + a few well-known ids ──────────────────────────

class TestReturnContract:
    def test_returns_cwe_then_swc(self):
        cwe, swc = cwe_swc_for({"classification": "reentrancy"})
        assert cwe == "CWE-841"
        assert swc == "SWC-107"

    def test_keyword_fallback_still_works(self):
        f = {"title": "Stale price used without a staleness check"}
        assert derive_finding_class(f) == "oracle-abuse"

    def test_unknown_class_blank_tags(self):
        assert cwe_swc_for({"classification": "totally-unknown"}) == ("", "")

    def test_empty_finding_blank_tags(self):
        assert cwe_swc_for({}) == ("", "")
