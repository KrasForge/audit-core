"""Numbers that were guessed, and gates that nothing enforced. (#3313, #3322)

The economic model computed against parametric defaults and reported the result
with the same shape as a measured one — "$2,258" for a protocol whose TVL was
never looked up. And p0 computed three engagement gates, one of which said "FAIL
— do not start the clock", after which the pipeline produced a client-shaped
report without consulting any of them again.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p6_exploit_development.economics_params import (
    apply_economics,
    emittable,
    measured_params,
    required_params,
)
from audit_core.phases.p8_reporting.engagement_gates import (
    check_scope_conformance,
    engagement_provenance,
    readiness_provenance,
)

MEASURED = {
    "tvlUsd": {"value": 4.2e7, "source": "defillama",
               "fetchedAt": "2026-07-31T00:00:00Z"},
}
FINDINGS = [
    {"id": "F-001", "file": "contracts/TransactionManager.sol"},
    {"id": "F-002", "file": "contracts/lib/LibAsset.sol"},
    {"id": "F-003", "file": "periphery/Router.sol"},
    {"id": "F-004", "file": ""},
]
SIGNOFF = {
    "signed": True, "client": "Connext", "auditor": "audit-core",
    "commit": "abc123",
    "agreedInScope": ["contracts/TransactionManager.sol", "contracts/lib/"],
}


class TestEconomicsProvenance:
    def test_a_value_without_a_source_is_rejected(self) -> None:
        """An unattributed number is indistinguishable from the default it
        replaces."""
        out = apply_economics({}, {"tvlUsd": 12345})
        assert out["applied"] == []
        assert "no source recorded" in out["rejected"][0]["reason"]

    def test_an_unknown_parameter_is_rejected(self) -> None:
        out = apply_economics({}, {"bogus": {"value": 1, "source": "x"}})
        assert out["rejected"][0]["reason"] == "not a known economics parameter"

    def test_a_sourced_value_is_stored_with_provenance(self) -> None:
        scope = apply_economics({}, MEASURED)["scope"]
        assert scope["economics"]["tvlUsd"]["source"] == "defillama"
        assert scope["economics"]["tvlUsd"]["fetchedAt"]
        assert measured_params(scope) == {"tvlUsd"}

    def test_offline_leaves_the_block_absent_not_defaulted(self) -> None:
        """An absent parameter makes the model say "undetermined"; a defaulted
        one makes it say a dollar figure it did not measure."""
        out = apply_economics({}, {})
        assert "economics" not in out["scope"]
        assert "stays ABSENT rather than defaulted" in out["note"]


class TestEmissionGate:
    def test_all_defaults_may_not_emit_a_figure(self) -> None:
        ok, reason = emittable({}, ["poolDepthUsd", "tvlUsd"])
        assert ok is False
        assert "every input is a parametric default" in reason
        assert "Report 'undetermined' instead" in reason

    def test_a_partially_measured_figure_carries_its_caveat(self) -> None:
        """The number carries its own caveat instead of the artifact carrying a
        footnote."""
        scope = apply_economics({}, MEASURED)["scope"]
        ok, reason = emittable(scope, ["poolDepthUsd", "tvlUsd"])
        assert ok is True
        assert "partially measured" in reason
        assert "poolDepthUsd still parametric defaults" in reason

    def test_a_fully_measured_figure_says_so(self) -> None:
        scope = apply_economics({}, MEASURED)["scope"]
        assert emittable(scope, ["tvlUsd"]) == (True, "every input measured from live data")

    def test_a_figure_resting_on_nothing_is_unaffected(self) -> None:
        assert emittable({}, [])[0] is True


class TestFetchPlan:
    def test_a_blocked_parameter_names_its_missing_prerequisite(self) -> None:
        """"we could not fetch it" and "nobody tried" are different."""
        plan = required_params({})
        blocked = {r["param"]: r for r in plan["requests"] if r["status"] == "blocked"}
        assert "tvlUsd" in blocked
        assert "no protocol available" in blocked["tvlUsd"]["blockedReason"]

    def test_a_named_protocol_unblocks_its_parameters(self) -> None:
        plan = required_params({"engagement": {"client": "Connext"}})
        by_param = {r["param"]: r["status"] for r in plan["requests"]}
        assert by_param["tvlUsd"] == "fetchable"

    def test_every_parameter_names_a_configured_source(self) -> None:
        for row in required_params({})["requests"]:
            assert row["source"] and row["call"]


class TestScopeConformance:
    def test_a_finding_inside_the_signed_scope_is_marked(self) -> None:
        rows = {r["findingId"]: r
                for r in check_scope_conformance(FINDINGS, SIGNOFF)["findings"]}
        assert rows["F-001"]["status"] == "in-signed-scope"
        assert rows["F-002"]["status"] == "in-signed-scope"

    def test_a_finding_outside_it_is_flagged_not_dropped(self) -> None:
        """Silently publishing it and silently dropping it are both ways to lose
        an argument the record could have settled."""
        rows = {r["findingId"]: r
                for r in check_scope_conformance(FINDINGS, SIGNOFF)["findings"]}
        assert rows["F-003"]["status"] == "outside-signed-scope"
        assert "dispute section" in rows["F-003"]["note"]

    def test_a_prefix_match_is_component_wise(self) -> None:
        """`contracts/Vault.sol` must not cover `contracts/VaultV2.sol`."""
        out = check_scope_conformance(
            [{"id": "F", "file": "contracts/VaultV2.sol"}],
            {"agreedInScope": ["contracts/Vault.sol"]},
        )
        assert out["findings"][0]["status"] == "outside-signed-scope"

    def test_no_signed_scope_is_undetermined_not_confirmed(self) -> None:
        out = check_scope_conformance(FINDINGS, {})
        assert all(r["status"] == "unknown" for r in out["findings"])
        assert "undetermined, not confirmed" in out["findings"][0]["note"]

    def test_a_signed_path_with_no_finding_is_a_stated_gap(self) -> None:
        out = check_scope_conformance(
            [{"id": "F-001", "file": "contracts/TransactionManager.sol"}], SIGNOFF,
        )
        assert out["signedButUncovered"] == ["contracts/lib/"]


class TestReadinessProvenance:
    def test_a_failed_gate_travels_with_the_report(self) -> None:
        out = readiness_provenance(
            {"readinessGate": "FAIL — do not start the clock"},
            {"roeGate": "fail", "blockingGaps": 4}, SIGNOFF,
        )
        assert out["intakeReadiness"] == "fail"
        assert out["roeGate"] == "fail"
        assert "produced under a FAILED" in out["note"]

    def test_it_does_not_veto(self) -> None:
        """Contest retrospectives and internal runs have no signed RoE; the
        defect is silence, not permissiveness."""
        out = readiness_provenance({"readinessGate": "fail"}, {}, SIGNOFF)
        assert "travels with the report rather than vetoing it" in out["note"]

    def test_the_signoff_record_reaches_the_header(self) -> None:
        out = readiness_provenance({}, {}, SIGNOFF)
        assert out["signoffRecord"]["client"] == "Connext"
        assert out["signoffRecord"]["commit"] == "abc123"

    def test_an_unsigned_scope_is_stated(self) -> None:
        out = readiness_provenance({}, {}, {"signed": False})
        assert out["scopeSigned"] is False
        assert "never signed off" in out["note"]

    def test_passing_gates_say_so(self) -> None:
        out = readiness_provenance(
            {"readinessGate": "pass"}, {"roeGate": "pass"}, SIGNOFF,
        )
        assert out["note"].startswith("engagement gates passed")


class TestEngagementBlock:
    def test_the_block_answers_which_scope_and_whether_signed(self) -> None:
        out = engagement_provenance(
            FINDINGS, signoff=SIGNOFF,
            intake={"readinessGate": "fail"}, engagement_terms={"roeGate": "fail"},
        )
        assert out["summary"]["scopeSigned"] is True
        assert out["summary"]["intakeReadiness"] == "fail"
        assert out["summary"]["outsideSignedScope"] == 1
