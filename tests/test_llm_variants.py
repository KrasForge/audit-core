"""Tests for the two --llm variants (5A.4 fuzz-utils-llm, 8B.6 llm-dispute-defense).

Both are optional, gated on a configured backend, and degrade to a no-op with the
flag off or the backend absent. The LLM is mocked (no network).
"""

from __future__ import annotations

from unittest.mock import patch

from audit_core.models import DiscoveredInvariant, DisputePrep, SuitePrep
from audit_core.phases.p5_dynamic_analysis.automated_test_prep import (
    enrich_fuzz_handlers_llm,
)
from audit_core.phases.p8_reporting.semi_automated_report_validation import (
    enrich_disputes_llm,
)

# ── 5A.4 fuzz-utils-llm ──────────────────────────────────────────────────


def _prep() -> SuitePrep:
    return SuitePrep(discoveredInvariants=[
        DiscoveredInvariant(source="template", property="sum(balances)==totalSupply",
                            confidence="high", category="accounting"),
    ])


@patch("audit_core.llm.available", return_value=False)
def test_fuzz_llm_noop_when_unavailable(_avail):
    prep = _prep()
    assert enrich_fuzz_handlers_llm(prep, {"category": "vault"}) == 0
    assert len(prep.discoveredInvariants) == 1  # unchanged


@patch("audit_core.llm.complete_json", return_value={"handlers": [
    {"property": "totalAssets never decreases without a withdraw", "category": "monotonicity",
     "confidence": "medium"},
    {"property": "only owner can pause", "category": "authorization", "confidence": "high"},
]})
@patch("audit_core.llm.available", return_value=True)
def test_fuzz_llm_appends_tagged_handlers(_avail, _cj):
    prep = _prep()
    added = enrich_fuzz_handlers_llm(prep, {"category": "vault"})
    assert added == 2
    llm_invs = [i for i in prep.discoveredInvariants if i.source == "llm"]
    assert len(llm_invs) == 2
    assert any("monotonicity" == i.category for i in llm_invs)


@patch("audit_core.llm.complete_json", side_effect=RuntimeError("LLM down"))
@patch("audit_core.llm.available", return_value=True)
def test_fuzz_llm_graceful_on_failure(_avail, _cj):
    prep = _prep()
    assert enrich_fuzz_handlers_llm(prep, {"category": "vault"}) == 0
    assert len(prep.discoveredInvariants) == 1


# ── 8B.6 llm-dispute-defense ─────────────────────────────────────────────


def _disputes() -> list[DisputePrep]:
    return [DisputePrep(assignedId="H-01",
                        likelyCounterarguments=["needs admin"],
                        rebuttalTemplates=["template rebuttal"])]


_PRE_FILLED = [{"assignedId": "H-01", "title": "Drain", "severity": "High",
                "impact": "loss", "rootCause": "missing check"}]


@patch("audit_core.llm.available", return_value=False)
def test_dispute_llm_noop_when_unavailable(_avail):
    disputes = _disputes()
    assert enrich_disputes_llm(_PRE_FILLED, disputes) == 0
    assert disputes[0].rebuttalTemplates == ["template rebuttal"]


@patch("audit_core.llm.complete_json", return_value={"defenses": [
    {"assignedId": "H-01", "rebuttal": "Severity holds: admin key is untrusted per scope."},
]})
@patch("audit_core.llm.available", return_value=True)
def test_dispute_llm_appends_rebuttal(_avail, _cj):
    disputes = _disputes()
    drafted = enrich_disputes_llm(_PRE_FILLED, disputes)
    assert drafted == 1
    assert any(r.startswith("[llm]") for r in disputes[0].rebuttalTemplates)


@patch("audit_core.llm.complete_json", side_effect=RuntimeError("LLM down"))
@patch("audit_core.llm.available", return_value=True)
def test_dispute_llm_graceful_on_failure(_avail, _cj):
    disputes = _disputes()
    assert enrich_disputes_llm(_PRE_FILLED, disputes) == 0
    assert disputes[0].rebuttalTemplates == ["template rebuttal"]


# ── orchestrator gating ──────────────────────────────────────────────────


@patch("audit_core.llm.available", return_value=True)
def test_orchestrator_flag_off_skips_llm(mock_avail):
    """With llm=False the orchestrator must not even consult the backend."""
    from audit_core.phases.p8_reporting import semi_automated_report_validation as m

    report_prep = {"preFilled": _PRE_FILLED}
    triaged = {"findings": [{"id": "H-01", "severity": "High"}]}
    m.run_semi_automated_report_validation(
        __import__("pathlib").Path("."), report_prep, triaged, {}, {},
    )
    mock_avail.assert_not_called()
