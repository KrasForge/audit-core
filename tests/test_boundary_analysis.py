"""Tests for Phase 2.1.2 — Boundary Analysis."""

from __future__ import annotations

import json

import pytest

from audit_core.models import BugClass, ThreatModel
from audit_core.phases.p2_threat_modeling.boundary_analysis import (
    _classify_swc,
    _clusters_from_attack_surface,
    _clusters_from_value_flow,
    _match_boundary_to_patterns,
    _match_defihacklabs,
    run_boundary_analysis,
    score_external_state_dependency_risk,
)


class TestExternalStateDependencyRisk:
    def test_fileless_lead_does_not_match_every_dep(self):
        # #969: a confirmed lead with an empty file must not link to every
        # dependency via `dep_file.endswith("")`.
        tm = {"externalStateDependencies": [
            {"file": "src/Vault.sol", "function": "getPrice",
             "externalCall": "oracle.latestAnswer", "dependencyType": "oracle",
             "inTxManipulable": True, "validationFound": False},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "reentrancy", "file": "", "line": 0,
             "reason": "unrelated reentrancy in withdraw"},
        ]}
        assert score_external_state_dependency_risk(tm, triage) == []

    def test_real_file_overlap_still_matches(self):
        tm = {"externalStateDependencies": [
            {"file": "src/Vault.sol", "function": "getPrice",
             "externalCall": "oracle.latestAnswer", "dependencyType": "oracle",
             "inTxManipulable": True, "validationFound": False},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "oracle", "file": "src/Vault.sol", "line": 10,
             "reason": "stale price"},
        ]}
        assert len(score_external_state_dependency_risk(tm, triage)) == 1

    def test_risk_sort_normalizes_case(self):
        # #1828: a capitalised "High" label must sort ahead of "medium" rather
        # than falling into the default (9) bucket via a case-sensitive lookup.
        tm = {"externalStateDependencies": [
            {"file": "src/A.sol", "function": "f", "externalCall": "x.call",
             "dependencyType": "oracle", "risk": "medium",
             "inTxManipulable": True, "validationFound": False},
            {"file": "src/B.sol", "function": "g", "externalCall": "y.call",
             "dependencyType": "oracle", "risk": "High",
             "inTxManipulable": True, "validationFound": False},
        ]}
        triage = {"confirmedLeads": [
            {"detector": "d", "file": "src/A.sol", "line": 1, "reason": "r"},
            {"detector": "d", "file": "src/B.sol", "line": 2, "reason": "r"},
        ]}
        out = score_external_state_dependency_risk(tm, triage)
        assert [e["file"] for e in out] == ["src/B.sol", "src/A.sol"]

# ── _match_boundary_to_patterns ────────────────────────────────────────────


class TestMatchBoundaryToPatterns:
    def test_oracle_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ oracle")
        assert any("Oracle" in m[0] or "oracle" in m[0].lower() for m in matches)
        assert any("price-manipulation" in m[2] for m in matches)

    def test_proxy_boundary(self):
        matches = _match_boundary_to_patterns("Proxy ↔ implementation (UUPS)")
        assert any("Upgrade" in m[0] or "upgrade" in m[0].lower() for m in matches)

    def test_callback_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ token callback ERC-777")
        assert any("reentrancy" in m[2].lower() for m in matches)

    def test_bridge_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ bridge endpoint")
        assert any("replay" in m[2] for m in matches)

    def test_keeper_boundary(self):
        matches = _match_boundary_to_patterns("Keeper ↔ protocol automation")
        assert any("liveness" in m[2] for m in matches)

    def test_governance_boundary(self):
        matches = _match_boundary_to_patterns("Governance ↔ protocol parameters")
        assert any("governance" in m[2].lower() for m in matches)

    def test_user_accounting_boundary(self):
        matches = _match_boundary_to_patterns("User ↔ protocol accounting")
        assert any("accounting" in m[2] for m in matches)

    def test_matches_crossing_data_not_just_name(self):
        # #973: a generic boundary name whose crossingData mentions a specific
        # risk (twap) must still match the detector.
        boundary = {
            "name": "Protocol ↔ external",  # generic name, no keyword
            "crossingData": ["price via twap oracle window"],
        }
        matches = _match_boundary_to_patterns(boundary)
        assert any("price-manipulation" in m[2] for m in matches)
        # The bare generic name alone matches nothing.
        assert _match_boundary_to_patterns("Protocol ↔ external") == []

    def test_vault_boundary(self):
        matches = _match_boundary_to_patterns("Strategy / vault ↔ external position")
        assert any("composability" in m[2] for m in matches)

    def test_admin_boundary(self):
        matches = _match_boundary_to_patterns("Privileged role ↔ admin configuration")
        assert any("access-control" in m[2] for m in matches)

    def test_dex_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ external DEX swap")
        assert any("mev" in m[2] for m in matches)

    def test_liquidation_boundary(self):
        matches = _match_boundary_to_patterns("Liquidator ↔ user positions")
        assert any("liquidation" in m[2] for m in matches)

    def test_no_match(self):
        matches = _match_boundary_to_patterns("completely unrelated text xyz")
        assert matches == []

    def test_async_boundary(self):
        matches = _match_boundary_to_patterns("Async boundary: epoch settlement")
        assert any("temporal" in m[2] for m in matches)

    def test_signature_boundary(self):
        matches = _match_boundary_to_patterns("Signature ↔ nonce tracking")
        assert any("signature-replay" in m[2] for m in matches)

    def test_emergency_boundary(self):
        matches = _match_boundary_to_patterns("Emergency ↔ rescue sweep")
        assert any("emergency" in m[2] for m in matches)

    def test_lending_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ external lending market")
        assert any("external-dependency" in m[2] for m in matches)

    def test_camelcase_round_keywords_match(self):
        # #1828: answeredInRound / roundId are camelCase but _boundary_text
        # lower-cases everything — the keyword comparison must lower-case too or
        # the "Oracle round completeness" cluster can never fire.
        boundary = {
            "name": "Protocol ↔ price feed",  # no bare keyword in the name
            "crossingData": ["missing answeredInRound >= roundId check"],
        }
        names = [m[0] for m in _match_boundary_to_patterns(boundary)]
        assert "Oracle round completeness" in names

    def test_whennotpaused_keyword_matches(self):
        # #1828: whenNotPaused (camelCase) must match lower-cased boundary text.
        boundary = {"name": "Token transfer boundary",
                    "crossingData": ["transfer guarded by whenNotPaused modifier"]}
        names = [m[0] for m in _match_boundary_to_patterns(boundary)]
        assert "Pausable token risk" in names

    def test_flashmint_keywords_match(self):
        # #1828: flashMint / ERC3156 / maxFlashLoan (mixed case) must match.
        boundary = {"name": "Asset boundary",
                    "crossingData": ["implements ERC3156 maxFlashLoan flashMint"]}
        names = [m[0] for m in _match_boundary_to_patterns(boundary)]
        assert "Flash-mintable token risk" in names

    def test_bare_user_does_not_tag_accounting(self):
        # #1828: a bare "user" keyword used to tag unrelated boundaries (e.g.
        # "User input ↔ panic/unwrap DoS") with an accounting cluster.
        matches = _match_boundary_to_patterns("User input ↔ panic/unwrap DoS")
        assert not any(m[2] == "accounting" for m in matches)


# ── _clusters_from_value_flow ──────────────────────────────────────────────


class TestClustersFromValueFlow:
    def test_empty(self):
        assert _clusters_from_value_flow({}) == []

    def test_external_custody(self):
        vf = {"valueCustody": {"external": ["Aave"]}}
        result = _clusters_from_value_flow(vf)
        assert len(result) == 1
        assert "custody" in result[0].name.lower() or "external" in result[0].name.lower()

    def test_mev_targets(self):
        vf = {"mevExposure": {"sandwichTargets": ["swap()"]}}
        result = _clusters_from_value_flow(vf)
        assert len(result) == 1
        assert "mev" in result[0].name.lower()

    def test_fee_extraction(self):
        vf = {"feeExtractionPoints": ["collectProtocolFee()"]}
        result = _clusters_from_value_flow(vf)
        assert len(result) == 1
        assert "fee" in result[0].name.lower()

    def test_oracle_risks_surface_cluster(self):
        # #973: previously-ignored value-flow risk lists now yield clusters.
        vf = {"oracleRisks": {"twapShortWindows": ["getPrice()"],
                              "hasOracleFallback": True}}
        result = _clusters_from_value_flow(vf)
        assert any("oracle" in c.name.lower() for c in result)
        oc = next(c for c in result if "oracle" in c.name.lower())
        assert "twapShortWindows" in oc.risks

    def test_token_surface_risks_cluster(self):
        vf = {"tokenSurface": {"feeOnTransfer": ["USDT"], "rebasing": ["stETH"]}}
        result = _clusters_from_value_flow(vf)
        assert any("token" in c.name.lower() for c in result)

    def test_mev_timing_risks_cluster(self):
        vf = {"mevExposure": {"uselessDeadlines": ["swap()"]}}
        result = _clusters_from_value_flow(vf)
        assert any("timing" in c.name.lower() or "deadline" in c.name.lower()
                   for c in result)


# ── _clusters_from_attack_surface ──────────────────────────────────────────


class TestClustersFromAttackSurface:
    def test_empty(self):
        assert _clusters_from_attack_surface({}) == []

    def test_timing_deps(self):
        surface = {"timingDeps": [{"pattern": "block.timestamp"}]}
        result = _clusters_from_attack_surface(surface)
        assert len(result) == 1
        assert "timing" in result[0].name.lower()

    def test_encoding_risks(self):
        surface = {"encodingRisks": [{"pattern": "abi.decode"}]}
        result = _clusters_from_attack_surface(surface)
        assert len(result) == 1
        assert "encoding" in result[0].name.lower()


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunBoundaryAnalysis:
    def test_empty_inputs(self, tmp_path):
        result = run_boundary_analysis(tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.riskClusters == []
        assert result.topBugClasses == []

    def test_with_boundaries(self, tmp_path):
        tm = {"trustBoundaries": [
            {"name": "Protocol ↔ oracle"},
            {"name": "Proxy ↔ implementation (UUPS)"},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        assert len(result.riskClusters) >= 2
        # #987: each bug class appears on only one boundary, so none is promoted
        # to topBugClasses (doc 2.1.2 requires recurrence across >=2 boundaries).
        assert result.topBugClasses == []

    def test_bug_class_promotion(self, tmp_path):
        # Create boundaries that match the same bug class from multiple boundaries
        tm = {"trustBoundaries": [
            {"name": "admin access control"},
            {"name": "privileged owner role"},
            {"name": "multisig pauser"},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        # access-control-bypass should appear from ≥2 boundaries
        promoted = [bc for bc in result.topBugClasses
                    if isinstance(bc, BugClass) and "boundary" in bc.rationale.lower() and "2" in bc.rationale]
        # At least one should be promoted (appears across ≥2)
        assert len(promoted) >= 1 or len(result.topBugClasses) >= 1

    def test_single_boundary_many_patterns_not_promoted(self, tmp_path):
        # #1828: one boundary tripping several patterns of the same bug class
        # (oracle + twap + multi-oracle deviation → price-manipulation x3) must
        # count as ONE boundary, so it is NOT promoted to topBugClasses.
        tm = {"trustBoundaries": [
            {"name": "Protocol ↔ oracle",
             "crossingData": ["twap observe window", "multi-oracle deviation"]},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        assert result.topBugClasses == []

    def test_bug_class_promoted_across_two_distinct_boundaries(self, tmp_path):
        # #1828: two distinct boundaries each matching price-manipulation → the
        # class is promoted with a rationale citing 2 boundaries.
        tm = {"trustBoundaries": [
            {"name": "Protocol ↔ oracle A"},
            {"name": "Protocol ↔ oracle B"},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        pm = [bc for bc in result.topBugClasses
              if bc.bugClass.startswith("price-manipulation")]
        assert len(pm) == 1
        assert "2 trust boundaries" in pm[0].rationale

    def test_defihacklabs_matches_crossing_data(self, tmp_path):
        # #1828: DeFiHackLabs matching must see the full boundary text, not just
        # the name — a generic name whose crossingData mentions oracle/price
        # should still yield the known-exploit cluster.
        tm = {"trustBoundaries": [
            {"name": "Protocol ↔ external",
             "crossingData": ["price sourced via oracle feed"]},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        names = [c.name for c in result.riskClusters]
        assert any("known exploit pattern: price-manipulation" in n for n in names)

    def test_value_flow_clusters_merged(self, tmp_path):
        vf = {"valueCustody": {"external": ["Aave"]}}
        result = run_boundary_analysis(tmp_path, {}, {}, vf, {}, {}, output_dir=tmp_path)
        assert len(result.riskClusters) >= 1

    def test_preserves_existing_fields(self, tmp_path):
        existing = {"protocol": "Foo", "trustBoundaries": [{"name": "x"}]}
        result = run_boundary_analysis(tmp_path, {}, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.protocol == "Foo"

    def test_saves_raw(self, tmp_path):
        run_boundary_analysis(tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*boundary-analysis*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        tm = {"trustBoundaries": [{"name": "Protocol ↔ oracle"}]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert "riskClusters" in loaded


# ── _match_defihacklabs ───────────────────────────────────────────────────


class TestMatchDefihacklabs:
    def test_oracle_boundary(self):
        matches = _match_defihacklabs("Protocol ↔ oracle feed")
        assert any("price-manipulation" in m[0] for m in matches)

    def test_reentrancy_boundary(self):
        matches = _match_defihacklabs("Token callback reentrancy")
        assert any("reentrancy" in m[0] for m in matches)

    def test_proxy_boundary(self):
        matches = _match_defihacklabs("Proxy ↔ implementation upgrade")
        assert any("uninitialized-proxy" in m[0] for m in matches)

    def test_vault_boundary(self):
        matches = _match_defihacklabs("User ↔ vault deposit accounting")
        assert any("donation-attack" in m[0] for m in matches)

    def test_governance_boundary(self):
        matches = _match_defihacklabs("Governance vote timelock")
        assert any("governance-attack" in m[0] for m in matches)

    def test_signature_boundary(self):
        matches = _match_defihacklabs("Permit signature nonce")
        assert any("signature-replay" in m[0] for m in matches)

    def test_bridge_boundary(self):
        matches = _match_defihacklabs("Cross-chain bridge message")
        assert any("bridge-exploit" in m[0] for m in matches)

    def test_liquidation_boundary(self):
        matches = _match_defihacklabs("Liquidation threshold")
        assert any("liquidation-exploit" in m[0] for m in matches)

    def test_dex_boundary(self):
        matches = _match_defihacklabs("DEX swap router")
        assert any("sandwich-attack" in m[0] for m in matches)

    def test_emergency_boundary(self):
        matches = _match_defihacklabs("Emergency rescue sweep")
        assert any("privilege-escalation" in m[0] for m in matches)

    def test_no_match(self):
        assert _match_defihacklabs("unrelated boundary") == []

    def test_evidence_notes_present(self):
        matches = _match_defihacklabs("oracle price feed")
        for _, note in matches:
            assert "DeFiHackLabs" in note


# ── _classify_swc ─────────────────────────────────────────────────────────


class TestClassifySwc:
    def test_reentrancy(self):
        result = _classify_swc("reentrancy")
        assert result is not None
        assert result[0] == "SWC-107"

    def test_access_control(self):
        result = _classify_swc("access-control-bypass")
        assert result is not None
        assert "SWC-100" in result[0]

    def test_upgrade_safety(self):
        result = _classify_swc("upgrade-safety")
        assert result is not None
        assert "SWC-124" in result[0]

    def test_unknown_returns_none(self):
        assert _classify_swc("unknown-bug-class") is None

    def test_all_mapped_classes(self):
        known = [
            "reentrancy", "access-control-bypass", "composability",
            "liveness", "mev-extraction", "temporal-manipulation",
            "price-manipulation", "upgrade-safety", "accounting",
            "signature-replay", "token-behaviour",
        ]
        for bc in known:
            result = _classify_swc(bc)
            assert result is not None, f"Missing SWC for {bc}"


# ── boundary analysis with DeFiHackLabs + SWC ─────────────────────────────


class TestBoundaryAnalysisNewFeatures:
    def test_swc_in_cluster_description(self, tmp_path):
        existing_tm = {"trustBoundaries": [{"name": "Protocol ↔ oracle feed"}]}
        result = run_boundary_analysis(
            tmp_path, existing_tm, {}, {}, {}, existing_tm,
            output_dir=tmp_path,
        )
        descs = [c.description for c in result.riskClusters]
        assert any("SWC" in d for d in descs)

    def test_defihacklabs_clusters_added(self, tmp_path):
        existing_tm = {"trustBoundaries": [{"name": "Token callback reentrancy"}]}
        result = run_boundary_analysis(
            tmp_path, existing_tm, {}, {}, {}, existing_tm,
            output_dir=tmp_path,
        )
        names = [c.name for c in result.riskClusters]
        assert any("known exploit pattern" in n for n in names)

    def test_swc_rides_in_the_rationale_not_the_bug_class(self, tmp_path):
        # #2531: this test used to assert the SWC id was baked INTO bugClass —
        # display metadata inside an identifier field. The id must travel in the
        # rationale so `bugClass` stays a bare, matchable identifier.
        existing_tm = {"trustBoundaries": [
            {"name": "oracle feed 1"},
            {"name": "oracle feed 2"},
        ]}
        result = run_boundary_analysis(
            tmp_path, existing_tm, {}, {}, {}, existing_tm,
            output_dir=tmp_path,
        )
        bug_classes = [bc.bugClass for bc in result.topBugClasses]
        assert not any("SWC" in bc for bc in bug_classes)
        assert any("SWC" in bc.rationale for bc in result.topBugClasses)


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_ba_subcommand_exists(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "ba", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_boundary_analysis_alias(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "boundary-analysis", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0


def _dep(file: str, risk: str) -> dict:
    return {"file": file, "function": "settleOrder", "externalCall": "oracle.read",
            "inTxManipulable": True, "validationFound": False, "risk": risk}


def _lead(file: str) -> dict:
    return {"file": file, "function": "settleOrder", "line": 1,
            "detector": "d", "reason": "settleOrder reads the oracle"}


def test_critical_external_dependency_sorts_first():
    """`environment_audit._classify_risk` returns "critical" for an unvalidated
    high-risk method, but `_RISK_ORDER` listed only high/medium/low — so
    "critical" fell into the default bucket and the single most severe
    dependency sorted *behind* every "low" one, i.e. to the bottom of a list the
    auditor reads top-down. (#2516)"""
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        score_external_state_dependency_risk,
    )
    tm = {"externalStateDependencies": [
        _dep("a.sol", "low"), _dep("b.sol", "critical"), _dep("c.sol", "high"),
    ]}
    triage = {"confirmedLeads": [_lead("a.sol"), _lead("b.sol"), _lead("c.sol")]}
    out = score_external_state_dependency_risk(tm, triage)
    assert [e["risk"] for e in out] == ["critical", "high", "low"]


def test_unknown_risk_label_still_sorts_last():
    """The control: an unrecognised label keeps the default bucket."""
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        score_external_state_dependency_risk,
    )
    tm = {"externalStateDependencies": [
        _dep("a.sol", "weird"), _dep("b.sol", "critical"),
    ]}
    triage = {"confirmedLeads": [_lead("a.sol"), _lead("b.sol")]}
    out = score_external_state_dependency_risk(tm, triage)
    assert [e["risk"] for e in out] == ["critical", "weird"]


# ── #2531 — bugClass is an identifier, not a display string ────────────────


def _two_oracle_two_signature_boundaries() -> dict:
    return {"trustBoundaries": [
        {"name": "Protocol ↔ oracle A"}, {"name": "Protocol ↔ oracle B"},
        {"name": "Signature ↔ nonce A"}, {"name": "Signature ↔ nonce B"},
    ]}


def test_promoted_bug_class_is_a_bare_identifier(tmp_path):
    """The promoted class was written as "price-manipulation [SWC-120]" —
    display metadata glued into the identifier field. The sibling promoter
    `threat_tooling.run_stride_matrix` emits it bare, so every consumer that
    keys off `bugClass` behaved differently depending on which producer won the
    dedup. (#2531)"""
    result = run_boundary_analysis(
        tmp_path, _two_oracle_two_signature_boundaries(), {}, {}, {}, {},
        output_dir=tmp_path,
    )
    promoted = {bc.bugClass for bc in result.topBugClasses}
    assert promoted == {"price-manipulation", "signature-replay"}
    # the SWC classification is not lost — it moved to the rendered rationale
    pm = next(bc for bc in result.topBugClasses
              if bc.bugClass == "price-manipulation")
    assert "2 trust boundaries" in pm.rationale
    assert "SWC-120" in pm.rationale


def test_promoted_bug_classes_select_p3_rule_categories(tmp_path):
    """Cross-phase: p3 `select_rule_categories` matches `topBugClasses` by exact
    set intersection, so the SWC-tagged form matched nothing and the oracle /
    signature custom rule packs were never activated for the whole triage
    phase. (#2531)"""
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        select_rule_categories,
    )
    result = run_boundary_analysis(
        tmp_path, _two_oracle_two_signature_boundaries(), {}, {}, {}, {},
        output_dir=tmp_path,
    )
    threat_model = {"topBugClasses": [
        {"bugClass": bc.bugClass, "rationale": bc.rationale}
        for bc in result.topBugClasses
    ]}
    selected = {c["category"] for c in select_rule_categories({}, {}, threat_model)}
    assert {"oracle", "signature"} <= selected


# ── #2532 — a recorded mitigation is not the risk it mitigates ─────────────

#: the literal boundary p1 `control_plane_scan` emits for ANY repo using a guard
_GUARD_PRESENT = "reentrancy guard to contract (nonReentrant / ReentrancyGuard present)"


def test_present_guard_boundary_raises_no_reentrancy_cluster(tmp_path):
    """Matching is presence-only, so the boundary that merely records the guard
    as present fired "Reentrancy via token callback" plus a DeFiHackLabs
    reentrancy cluster — on a protocol with no token callbacks at all. (#2532)"""
    tm = {"trustBoundaries": [
        {"name": _GUARD_PRESENT,
         "crossingData": "(from actors.json trustBoundaries)"},
    ]}
    result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
    assert result.riskClusters == []


def test_present_guard_boundary_does_not_count_toward_promotion(tmp_path):
    """The phantom boundary also counted as a distinct boundary toward the
    >=2-boundary promotion, so one real callback boundary plus the guard record
    was enough to promote reentrancy into `topBugClasses`. (#2532)"""
    tm = {"trustBoundaries": [
        {"name": "Protocol ↔ token callback ERC-777"},
        {"name": _GUARD_PRESENT},
    ]}
    result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
    assert [bc.bugClass for bc in result.topBugClasses] == []


def test_absent_guard_still_raises_the_reentrancy_cluster(tmp_path):
    """The control: a boundary saying the guard is MISSING is a real signal and
    must keep firing — the polarity filter reads the phrase's local context, it
    does not blanket-drop every mention of a guard. (#2532)"""
    tm = {"trustBoundaries": [
        {"name": "Vault ↔ strategy",
         "crossingData": ["nonReentrant missing on withdraw"]},
    ]}
    result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
    names = [c.name for c in result.riskClusters]
    assert any("Reentrancy via token callback" in n for n in names)


def test_unrelated_present_marker_is_not_suppressed(tmp_path):
    """The other control: p1 also emits "self-destruct present — … metamorphic
    risk", where "present" reports the RISK. A whole-text presence check would
    have silently dropped that cluster too. (#2532)"""
    tm = {"trustBoundaries": [
        {"name": "selfdestruct to contract "
                 "(self-destruct present: fund-loss / metamorphic risk)"},
    ]}
    result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
    names = [c.name for c in result.riskClusters]
    assert any("Deterministic deploy exploitation" in n for n in names)
