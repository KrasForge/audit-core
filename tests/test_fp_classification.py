"""Tests for Phase 3.2.3 — False Positive Classification."""

from __future__ import annotations

import json

import pytest

from audit_core.models import (
    ConfirmedLead,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.fp_classification import (
    _guard_modifier_in,
    _is_access_control_detector,
    _is_l2_target,
    _is_upgrade_detector,
    _match_text,
    _reports_missing_guard,
    _severity_band,
    _unused_return_is_safe,
    classify_context_fp,
    classify_flow_spec_fp,
    classify_static_fp,
    extract_context,
    is_test_file,
    run_fp_classification,
)

# ── helpers ────────────────────────────────────────────────────────────────

def _triage_dict(confirmed=None, suspicious=None, dismissed=None, extra=None, notes=""):
    return {
        "confirmedLeads": confirmed or [],
        "suspicious": suspicious or [],
        "dismissed": dismissed or [],
        "extraReviewTargets": extra or [],
        "notes": notes,
    }


def _suspicious(detector="det", file="src/V.sol", line=10, reason="sus"):
    return {"detector": detector, "file": file, "line": line, "reason": reason}


def _confirmed(detector="det", file="src/V.sol", line=10, cluster="", reason="r"):
    return {"detector": detector, "file": file, "line": line,
            "matchesRiskCluster": cluster, "reason": reason}


def _dismissed(detector="det", file="src/V.sol", line=10, reason="fp"):
    return {"detector": detector, "file": file, "line": line,
            "dismissalReason": reason}


# ── extract_context ────────────────────────────────────────────────────────


class TestExtractContext:
    def test_empty(self):
        ctx = extract_context({}, {})
        assert ctx["authModel"] == ""
        assert ctx["upgradeModel"] == ""
        assert ctx["compositionModel"] == ""
        assert ctx["has_access_control"] is False
        assert ctx["is_upgradeable"] is False
        assert ctx["actor_names"] == set()

    def test_full(self):
        fp = {"upgradeModel": "UUPS", "compositionModel": "Diamond"}
        actors = {
            "authModel": "AccessControl",
            "actors": [
                {"name": "Admin"},
                {"name": "Operator"},
            ],
        }
        ctx = extract_context(fp, actors)
        assert ctx["authModel"] == "accesscontrol"
        assert ctx["upgradeModel"] == "uups"
        assert ctx["compositionModel"] == "diamond"
        assert ctx["has_access_control"] is True
        assert ctx["is_upgradeable"] is True
        assert "admin" in ctx["actor_names"]
        assert "operator" in ctx["actor_names"]

    def test_not_upgradeable(self):
        for val in ("", "none", "immutable"):
            ctx = extract_context({"upgradeModel": val}, {})
            assert ctx["is_upgradeable"] is False

    def test_upgradeable(self):
        for val in ("transparent", "uups", "beacon"):
            ctx = extract_context({"upgradeModel": val}, {})
            assert ctx["is_upgradeable"] is True


# ── classify_static_fp ─────────────────────────────────────────────────────


class TestClassifyStaticFP:
    def test_reentrancy_view(self):
        r = classify_static_fp("reentrancy-eth", "src/V.sol", "view function call")
        assert r is not None
        assert "view" in r.lower()

    def test_static_fp_ignores_file_path(self):
        # #1017: a reentrancy finding in PriceView.sol must not be dismissed by
        # the ("reentrancy","view") rule via the file path — detector+reason only.
        r = classify_static_fp(
            "reentrancy-eth", "src/PriceView.sol", "reentrancy in withdraw",
        )
        assert r is None

    def test_reentrancy_guard(self):
        r = classify_static_fp("reentrancy-eth", "src/V.sol", "has nonReentrant")
        assert r is not None
        assert "nonReentrant" in r

    def test_solc_version(self):
        r = classify_static_fp("solc-version", "src/A.sol", "pragma")
        assert r is not None

    def test_naming_convention(self):
        r = classify_static_fp("naming-convention", "src/A.sol", "not mixedCase")
        assert r is not None

    def test_constable_states(self):
        r = classify_static_fp("constable-states", "src/A.sol", "can be constant")
        assert r is not None

    def test_dead_code(self):
        r = classify_static_fp("dead-code", "src/A.sol", "unused function")
        assert r is not None

    def test_assembly(self):
        r = classify_static_fp("assembly", "src/A.sol", "uses inline assembly")
        assert r is not None

    def test_similar_names(self):
        r = classify_static_fp("similar-names", "src/A.sol", "x and xx")
        assert r is not None

    def test_boolean_equal(self):
        r = classify_static_fp("boolean-equal", "src/A.sol", "x == true")
        assert r is not None

    def test_no_match(self):
        r = classify_static_fp("arbitrary-send-eth", "src/V.sol", "sends ETH")
        assert r is None


# ── classify_context_fp ────────────────────────────────────────────────────


class TestClassifyContextFP:
    def test_no_context(self):
        ctx = extract_context({}, {})
        r = classify_context_fp("missing-auth", "src/V.sol", "no auth", ctx)
        assert r is None  # No auth model → can't dismiss

    def test_access_control_with_auth_model_actor_match(self):
        # #1850: a `missing-auth` / `unprotected` detector reports the ABSENCE of
        # a guard — the actor name "admin" appearing in the text (because the
        # detector/reason names the admin function) is NOT evidence it is
        # guarded. It must NOT be dismissed as "admin-guarded".
        ctx = extract_context(
            {}, {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        )
        r = classify_context_fp("missing-auth", "src/V.sol", "admin function unprotected", ctx)
        assert r is None

    def test_access_control_actor_guard_needs_modifier_evidence(self):
        # #1850: a non-missing AC detector IS dismissed when the finding text
        # carries explicit guard-modifier evidence naming an actor.
        ctx = extract_context(
            {}, {"authModel": "roles", "actors": [{"name": "Admin"}]}
        )
        r = classify_context_fp(
            "centralization-risk", "src/V.sol",
            "setFee restricted to admin via onlyAdmin modifier", ctx,
        )
        assert r is not None
        assert "admin" in r.lower()

    def test_access_control_actor_name_alone_not_enough(self):
        # #1850: an actor name in the text without any guard-modifier token is
        # too weak to dismiss even a non-missing AC detector.
        ctx = extract_context(
            {}, {"authModel": "roles", "actors": [{"name": "Admin"}]}
        )
        r = classify_context_fp(
            "centralization-risk", "src/V.sol",
            "admin can drain funds with no guard", ctx,
        )
        assert r is None

    def test_access_control_with_ownable(self):
        ctx = extract_context({}, {"authModel": "Ownable"})
        r = classify_context_fp("centralization-risk", "src/V.sol", "onlyOwner function", ctx)
        assert r is not None
        assert "Ownable" in r

    def test_access_control_no_actor_match(self):
        ctx = extract_context({}, {"authModel": "Ownable"})
        r = classify_context_fp("missing-auth", "src/V.sol", "no mention of actors", ctx)
        assert r is None  # No actor match and no onlyowner

    def test_upgrade_detector_not_upgradeable(self):
        ctx = extract_context({"upgradeModel": "none"}, {})
        r = classify_context_fp("upgrade-issue", "src/V.sol", "upgrade problem", ctx)
        assert r is not None
        assert "non-upgradeable" in r

    def test_upgrade_detector_upgradeable(self):
        ctx = extract_context({"upgradeModel": "uups"}, {})
        r = classify_context_fp("upgrade-issue", "src/V.sol", "upgrade problem", ctx)
        assert r is None  # Is upgradeable, so it matters

    def test_low_level_call_in_diamond(self):
        ctx = extract_context({"compositionModel": "diamond"}, {})
        r = classify_context_fp("low-level-call", "src/V.sol", "trusted internal call", ctx)
        assert r is not None
        assert "diamond" in r

    def test_low_level_call_in_proxy(self):
        ctx = extract_context({"compositionModel": "proxy"}, {})
        r = classify_context_fp("delegatecall-usage", "src/V.sol", "internal dispatch", ctx)
        assert r is not None
        assert "proxy" in r

    def test_low_level_call_no_trust_signal(self):
        ctx = extract_context({"compositionModel": "diamond"}, {})
        r = classify_context_fp("low-level-call", "src/V.sol", "unknown call target", ctx)
        assert r is None  # No "trusted" or "internal" in context

    def test_initializer_unknown_upgrade_model_not_dismissed(self):
        # #1018: an empty (unknown) upgradeModel must NOT count as
        # non-upgradeable — a genuine unprotected-initializer on an
        # un-fingerprinted proxy must not be dismissed.
        ctx = extract_context({"upgradeModel": ""}, {})
        r = classify_context_fp("initializer-missing", "src/V.sol", "no initializer", ctx)
        assert r is None

    def test_initializer_known_non_upgradeable_dismissed(self):
        ctx = extract_context({"upgradeModel": "none"}, {})
        r = classify_context_fp("initializer-missing", "src/V.sol", "no initializer", ctx)
        assert r is not None
        assert "non-upgradeable" in r

    def test_context_fp_ignores_file_path(self):
        # #1016: a missing-auth finding must not be dismissed just because an
        # actor name (or "ownable") appears in the file path.
        ctx = extract_context(
            {"authModel": "ownable"},
            {"actors": [{"name": "vault"}]},
        )
        r = classify_context_fp(
            "missing-auth", "src/Vault.sol", "no access control on withdraw", ctx,
        )
        assert r is None

    def test_initializer_upgradeable(self):
        ctx = extract_context({"upgradeModel": "uups"}, {})
        r = classify_context_fp("initializer-missing", "src/V.sol", "no initializer", ctx)
        assert r is None  # Upgradeable → initializer matters


# ── is_access_control_detector ──────────────────────────────────────────


class TestIsAccessControlDetector:
    @pytest.mark.parametrize("det", [
        "missing-auth-check", "unprotected-function", "access-control-issue",
        "centralization-risk", "admin-only", "privilege-escalation",
        "suicidal-contract", "self-destruct-call", "authorization-check",
    ])
    def test_ac_detectors(self, det):
        assert _is_access_control_detector(det) is True

    @pytest.mark.parametrize("det", [
        "reentrancy-eth", "integer-overflow", "arbitrary-send",
    ])
    def test_non_ac_detectors(self, det):
        assert _is_access_control_detector(det) is False


# ── is_upgrade_detector ────────────────────────────────────────────────


class TestIsUpgradeDetector:
    @pytest.mark.parametrize("det", [
        "upgrade-issue", "initializer-missing", "uninitialized-state-var",
        "delegatecall-in-loop-x", "proxy-issue",
    ])
    def test_upgrade_detectors(self, det):
        assert _is_upgrade_detector(det) is True

    @pytest.mark.parametrize("det", [
        "reentrancy-eth", "arbitrary-send", "naming-convention",
    ])
    def test_non_upgrade_detectors(self, det):
        assert _is_upgrade_detector(det) is False


# ── is_test_file ───────────────────────────────────────────────────────


class TestIsTestFile:
    @pytest.mark.parametrize("path", [
        "test/Vault.t.sol", "tests/Test.sol", "test_vault.sol",
        "src/mocks/Mock.sol", "script/Deploy.s.sol",
    ])
    def test_test_files(self, path):
        assert is_test_file(path) is True

    @pytest.mark.parametrize("path", [
        "src/Vault.sol", "src/core/Lending.sol",
    ])
    def test_non_test_files(self, path):
        assert is_test_file(path) is False


# ── run_fp_classification (orchestrator) ───────────────────────────────


class TestRunFPClassification:
    def test_empty_inputs(self, tmp_path):
        result = run_fp_classification(_triage_dict(), {}, {}, output_dir=tmp_path)
        assert isinstance(result, Triage)
        assert result.confirmedLeads == []
        assert result.suspicious == []
        assert result.dismissed == []

    def test_passthrough_no_match(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(detector="arbitrary-send")],
            suspicious=[_suspicious(detector="arbitrary-send-eth", reason="sends ETH")],
            dismissed=[_dismissed(detector="old-fp")],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 1  # only the existing one

    def test_dismiss_static_fp(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="naming-convention", reason="not camelCase")],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1
        assert "naming" in result.dismissed[0].dismissalReason.lower() or "style" in result.dismissed[0].dismissalReason.lower()

    def test_dismiss_test_file(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(file="test/Vault.t.sol")],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1
        assert "test" in result.dismissed[0].dismissalReason.lower()

    def test_dismiss_context_upgrade_not_upgradeable(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="upgrade-issue", reason="upgrade vulnerability")],
        )
        fp = {"upgradeModel": "none"}
        result = run_fp_classification(triage, fp, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1
        assert "non-upgradeable" in result.dismissed[0].dismissalReason

    def test_keep_upgrade_if_upgradeable(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="upgrade-issue", reason="upgrade vulnerability")],
        )
        fp = {"upgradeModel": "uups"}
        result = run_fp_classification(triage, fp, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_dismiss_access_control_with_auth(self, tmp_path):
        # #1850: dismissal now requires positive guard evidence, so the finding
        # text names an actual onlyOwner guard (not just an actor name).
        triage = _triage_dict(
            suspicious=[_suspicious(
                detector="centralization-risk", file="src/V.sol",
                reason="admin setter guarded by onlyOwner modifier",
            )],
        )
        actors = {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        result = run_fp_classification(triage, {}, actors, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1

    def test_keep_unprotected_admin_finding(self, tmp_path):
        # #1850: an `unprotected-admin-function` finding must survive even when
        # an actor is literally named "admin" — dismissing it would invert the
        # finding's meaning.
        triage = _triage_dict(
            suspicious=[_suspicious(
                detector="unprotected-admin-function", file="src/V.sol",
                reason="admin function has no access control",
            )],
        )
        actors = {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        result = run_fp_classification(triage, {}, actors, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_keep_access_control_without_auth(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="missing-auth", reason="no auth")],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1

    def test_demote_confirmed_without_cluster(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(
                detector="upgrade-issue", cluster="", reason="upgrade"
            )],
        )
        fp = {"upgradeModel": "none"}
        result = run_fp_classification(triage, fp, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 0
        assert len(result.dismissed) == 1
        assert "non-upgradeable" in result.dismissed[0].dismissalReason

    def test_keep_confirmed_with_cluster(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(
                detector="upgrade-issue", cluster="upgradeability",
                reason="matches risk cluster",
            )],
        )
        fp = {"upgradeModel": "none"}
        result = run_fp_classification(triage, fp, {}, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1  # Kept because has risk cluster

    def test_existing_dismissed_preserved(self, tmp_path):
        triage = _triage_dict(
            dismissed=[_dismissed(detector="old", reason="already dismissed")],
            suspicious=[_suspicious(detector="naming-convention", reason="style")],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 2
        reasons = [d.dismissalReason for d in result.dismissed]
        assert "already dismissed" in reasons

    def test_extra_review_targets_preserved(self, tmp_path):
        triage = _triage_dict(
            extra=[{"file": "src/X.sol", "function": "foo", "reason": "extra"}],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.extraReviewTargets) == 1
        assert result.extraReviewTargets[0].file == "src/X.sol"

    def test_notes_updated_on_dismissal(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="naming-convention", reason="style")],
            notes="existing note",
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert "Phase 3.2.3" in result.notes
        assert "existing note" in result.notes

    def test_notes_unchanged_no_dismissal(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="arbitrary-send", reason="sends ETH")],
            notes="keep this",
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert result.notes == "keep this"

    def test_summary_file_written(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(detector="solc-version", reason="pragma")],
        )
        run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        summary_files = list(raw_dir.glob("phase-3.2.3-summary*"))
        assert len(summary_files) >= 1

    def test_to_dict_json_serializable(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed()],
            suspicious=[
                _suspicious(detector="naming-convention", reason="style"),
                _suspicious(detector="arbitrary-send", reason="sends ETH"),
            ],
            dismissed=[_dismissed()],
        )
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        raw = json.dumps(result.to_dict())
        loaded = json.loads(raw)
        assert "confirmedLeads" in loaded
        assert "dismissed" in loaded

    def test_mixed_scenario(self, tmp_path):
        triage = _triage_dict(
            confirmed=[
                _confirmed(detector="arbitrary-send", reason="sends ETH"),
                _confirmed(detector="upgrade-issue", cluster="", reason="upgrade"),
            ],
            suspicious=[
                _suspicious(detector="naming-convention", reason="not camelCase"),
                _suspicious(detector="arbitrary-send-eth", reason="sends ETH unchecked"),
                _suspicious(detector="solc-version", reason="version pragma"),
                _suspicious(detector="centralization-risk",
                            reason="admin setter guarded by onlyOwner"),
                _suspicious(detector="initializer-missing", reason="no init"),
            ],
            dismissed=[_dismissed(detector="old-fp", reason="previous")],
        )
        fp = {"upgradeModel": "none"}
        actors = {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        result = run_fp_classification(triage, fp, actors, output_dir=tmp_path)

        # naming-convention → dismissed (static FP)
        # solc-version → dismissed (static FP)
        # centralization-risk → dismissed (context: onlyOwner guard evidence)
        # initializer-missing → dismissed (context: not upgradeable)
        # upgrade-issue confirmed → demoted (context: not upgradeable, no cluster)
        # arbitrary-send-eth → stays suspicious (no FP match)
        # arbitrary-send confirmed → stays confirmed

        confirmed_dets = [c.detector for c in result.confirmedLeads]
        assert "arbitrary-send" in confirmed_dets

        suspicious_dets = [s.detector for s in result.suspicious]
        assert "arbitrary-send-eth" in suspicious_dets
        assert "naming-convention" not in suspicious_dets
        assert "solc-version" not in suspicious_dets

        dismissed_dets = [d.detector for d in result.dismissed]
        assert "naming-convention" in dismissed_dets
        assert "solc-version" in dismissed_dets
        assert "centralization-risk" in dismissed_dets
        assert "initializer-missing" in dismissed_dets
        assert "upgrade-issue" in dismissed_dets
        assert "old-fp" in dismissed_dets

        assert "Phase 3.2.3" in result.notes

    def test_diamond_low_level_call_dismissed(self, tmp_path):
        triage = _triage_dict(
            suspicious=[_suspicious(
                detector="low-level-call", file="src/Diamond.sol",
                reason="trusted internal dispatch",
            )],
        )
        fp = {"compositionModel": "diamond"}
        result = run_fp_classification(triage, fp, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert "diamond" in result.dismissed[0].dismissalReason


# ── CLI parser ─────────────────────────────────────────────────────────────


class TestFPClassificationCLI:
    def test_parser_has_fp_classification(self):
        import sys
        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "fp-classification", "--help"]
            from audit_core.cli import main
            main()

    def test_parser_alias(self):
        import sys
        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "fpc", "--help"]
            from audit_core.cli import main
            main()


# ── classify_flow_spec_fp ──────────────────────────────────────────────────


class TestClassifyFlowSpecFP:
    def test_empty_specs(self):
        assert classify_flow_spec_fp("det", "f.sol", "r", [], []) is None

    def test_trace_spec_external_call_match(self):
        trace_specs = [{
            "flow": "deposit → vault",
            "entry": "deposit()",
            "externalCalls": ["oracle.getPrice"],
            "risks": [],
        }]
        result = classify_flow_spec_fp(
            "unchecked-call", "Vault.sol", "unchecked call to oracle.getPrice",
            trace_specs, [],
        )
        assert result is not None
        assert "oracle.getPrice" in result
        assert "trace spec" in result

    def test_trace_spec_risk_acknowledged(self):
        trace_specs = [{
            "flow": "withdraw",
            "entry": "withdraw()",
            "externalCalls": [],
            "risks": ["reentrancy"],
        }]
        result = classify_flow_spec_fp(
            "reentrancy-eth", "Vault.sol", "reentrancy guard missing",
            trace_specs, [],
        )
        assert result is not None
        assert "reentrancy" in result
        assert "acknowledged" in result

    def test_flow_spec_edge_case_match(self):
        flow_specs = [{
            "flow": "liquidation",
            "edgeCases": ["zero collateral ratio triggers forced liquidation"],
            "preconditions": [],
        }]
        result = classify_flow_spec_fp(
            "division-before-multiply", "Lending.sol",
            "collateral ratio precision loss triggers forced liquidation",
            [], flow_specs,
        )
        assert result is not None
        assert "edge case" in result.lower()

    def test_flow_spec_precondition_match(self):
        flow_specs = [{
            "flow": "borrow",
            "edgeCases": [],
            "preconditions": ["caller must provide sufficient collateral before borrowing"],
        }]
        result = classify_flow_spec_fp(
            "missing-check", "Lending.sol",
            "missing check on collateral before borrowing",
            [], flow_specs,
        )
        assert result is not None
        assert "precondition" in result.lower()

    def test_no_match(self):
        trace_specs = [{
            "flow": "deposit",
            "entry": "deposit()",
            "externalCalls": ["oracle.getPrice"],
            "risks": [],
        }]
        assert classify_flow_spec_fp(
            "overflow", "Math.sol", "integer overflow", trace_specs, [],
        ) is None


# ── run_fp_classification with threat_model ────────────────────────────────


class TestRunFPClassificationWithThreatModel:
    def test_flow_spec_dismisses_suspicious(self, tmp_path):
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="unchecked-call", file="src/Vault.sol",
                reason="unchecked call to oracle.getPrice",
            ),
        ])
        tm = {
            "traceSpecs": [{
                "flow": "deposit → vault",
                "entry": "deposit()",
                "externalCalls": ["oracle.getPrice"],
                "risks": [],
            }],
            "flowSpecs": [],
        }
        result = run_fp_classification(
            triage, {}, {}, threat_model=tm, output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert "oracle.getPrice" in result.dismissed[0].dismissalReason

    def test_threat_model_none_safe(self, tmp_path):
        """threat_model=None doesn't break anything."""
        triage = _triage_dict(suspicious=[
            _suspicious(detector="det", reason="r"),
        ])
        result = run_fp_classification(
            triage, {}, {}, threat_model=None, output_dir=tmp_path,
        )
        # Should just pass through
        assert len(result.suspicious) == 1

    def test_flow_spec_does_not_dismiss_non_matching(self, tmp_path):
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="overflow", file="src/Math.sol",
                reason="integer overflow",
            ),
        ])
        tm = {
            "traceSpecs": [{
                "flow": "deposit",
                "entry": "deposit()",
                "externalCalls": ["oracle.getPrice"],
                "risks": [],
            }],
            "flowSpecs": [],
        }
        result = run_fp_classification(
            triage, {}, {}, threat_model=tm, output_dir=tmp_path,
        )
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0


# ── Soroban / Rust FP classification ──────────────────────────────────────


class TestExtractContextSoroban:
    def test_is_soroban_flag(self):
        ctx = extract_context({"framework": "soroban"}, {})
        assert ctx["is_soroban"] is True

    def test_not_soroban(self):
        ctx = extract_context({"framework": "solidity"}, {})
        assert ctx["is_soroban"] is False

    def test_no_framework(self):
        ctx = extract_context({}, {})
        assert ctx["is_soroban"] is False


class TestClassifyStaticFPSoroban:
    def test_needless_pass_by_value_env(self):
        result = classify_static_fp(
            "clippy::needless_pass_by_value", "lib.rs",
            "env passed by value", is_soroban=True,
        )
        assert result is not None
        assert "Soroban convention" in result

    def test_too_many_arguments(self):
        result = classify_static_fp(
            "clippy::too_many_arguments", "lib.rs",
            "function has 8 args", is_soroban=True,
        )
        assert result is not None
        assert "entry point" in result.lower()

    def test_dead_code_underscore(self):
        result = classify_static_fp(
            "dead_code", "lib.rs", "unused fn", is_soroban=True,
        )
        assert result is not None
        assert "informational" in result.lower()

    def test_module_name_repetitions(self):
        result = classify_static_fp(
            "clippy::module_name_repetitions", "token/src/token.rs",
            "item name starts with module name", is_soroban=True,
        )
        assert result is not None
        assert "style" in result.lower()

    def test_unused_variables(self):
        result = classify_static_fp(
            "unused_variables", "lib.rs", "unused var x", is_soroban=True,
        )
        assert result is not None

    def test_soroban_rules_not_used_for_solidity(self):
        """Soroban-specific rules should NOT fire when is_soroban=False."""
        result = classify_static_fp(
            "clippy::needless_pass_by_value", "lib.rs",
            "env passed by value", is_soroban=False,
        )
        assert result is None

    def test_solidity_rules_not_used_for_soroban(self):
        """Solidity-specific rules should NOT fire when is_soroban=True."""
        result = classify_static_fp(
            "solc-version", "Vault.sol", "pragma issue", is_soroban=True,
        )
        assert result is None

    def test_no_match_soroban(self):
        result = classify_static_fp(
            "unguarded-write", "lib.rs",
            "storage write without auth", is_soroban=True,
        )
        assert result is None


class TestClassifyContextFPSoroban:
    def _ctx(self, **overrides):
        base = {
            "authModel": "soroban-auth",
            "upgradeModel": "none",
            "compositionModel": "",
            "has_access_control": True,
            "is_upgradeable": False,
            "actor_names": {"admin"},
            "uses_transient_storage": False,
            "has_loop_bounds": False,
            "is_l2": False,
            "is_soroban": True,
        }
        base.update(overrides)
        return base

    def test_require_auth_guard_dismisses(self):
        ctx = self._ctx()
        result = classify_context_fp(
            "missing-auth", "lib.rs",
            "missing access control — require_auth called", ctx,
        )
        assert result is not None
        assert "require_auth" in result

    def test_require_auth_no_match_without_keyword(self):
        ctx = self._ctx()
        result = classify_context_fp(
            "missing-auth", "lib.rs",
            "missing access control", ctx,
        )
        # Without "require_auth" in combined, the Soroban-specific rule shouldn't fire
        # (but the generic actor-based rule might fire for "admin" actor)
        # What matters is the function doesn't crash
        assert result is None or "require_auth" not in (result or "")

    def test_checked_arithmetic_dismisses(self):
        ctx = self._ctx()
        result = classify_context_fp(
            "integer-overflow", "math.rs",
            "possible overflow in checked addition", ctx,
        )
        assert result is not None
        assert "checked arithmetic" in result

    def test_panic_with_guard_dismisses(self):
        ctx = self._ctx()
        result = classify_context_fp(
            "unwrap-usage", "lib.rs",
            "unwrap on value with require guard", ctx,
        )
        assert result is not None
        assert "guard" in result.lower()

    def test_panic_without_guard_no_dismiss(self):
        ctx = self._ctx()
        result = classify_context_fp(
            "unwrap-usage", "lib.rs",
            "unwrap on optional value", ctx,
        )
        assert result is None

    def test_soroban_rules_not_for_solidity(self):
        ctx = self._ctx(is_soroban=False)
        result = classify_context_fp(
            "integer-overflow", "Math.sol",
            "possible overflow in checked addition", ctx,
        )
        # Soroban checked-arithmetic rule shouldn't fire for Solidity
        assert result is None


class TestIsTestFileSoroban:
    def test_rust_test_suffix(self):
        assert is_test_file("contracts/src/token_test.rs") is True

    def test_rust_tests_dir(self):
        assert is_test_file("tests/integration.rs") is True

    def test_rust_test_prefix(self):
        assert is_test_file("test_helpers.rs") is True

    def test_rust_source_not_test(self):
        assert is_test_file("contracts/src/lib.rs") is False


class TestRunFPClassificationSoroban:
    def test_soroban_static_fp_dismissed(self, tmp_path):
        """Soroban static FP rules dismiss Clippy style findings."""
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="clippy::needless_pass_by_value",
                file="contracts/src/lib.rs",
                reason="env passed by value",
            ),
        ])
        fp = {"framework": "soroban"}
        result = run_fp_classification(
            triage, fp, {}, output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert len(result.suspicious) == 0
        assert "Soroban" in result.dismissed[0].dismissalReason

    def test_soroban_context_fp_require_auth(self, tmp_path):
        """Soroban context rule: require_auth-guarded function is FP."""
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="missing-auth",
                file="contracts/src/lib.rs",
                reason="missing access control — require_auth present",
            ),
        ])
        fp = {"framework": "soroban"}
        actors = {"authModel": "soroban-auth", "actors": [{"name": "admin"}]}
        result = run_fp_classification(
            triage, fp, actors, output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert "require_auth" in result.dismissed[0].dismissalReason

    def test_soroban_real_finding_not_dismissed(self, tmp_path):
        """Real Soroban findings should NOT be dismissed."""
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="unguarded-write",
                file="contracts/src/lib.rs",
                reason="storage write without authorization check",
            ),
        ])
        fp = {"framework": "soroban"}
        result = run_fp_classification(
            triage, fp, {}, output_dir=tmp_path,
        )
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_soroban_test_file_dismissed(self, tmp_path):
        """Test files still get dismissed for Soroban projects."""
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="unguarded-write",
                file="tests/test_token.rs",
                reason="storage write in test",
            ),
        ])
        fp = {"framework": "soroban"}
        result = run_fp_classification(
            triage, fp, {}, output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert "test" in result.dismissed[0].dismissalReason.lower()

    def test_soroban_checked_arithmetic_dismissed(self, tmp_path):
        """Soroban context: checked arithmetic overflow is FP."""
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="integer-overflow",
                file="contracts/src/math.rs",
                reason="possible overflow in checked calculation",
            ),
        ])
        fp = {"framework": "soroban"}
        result = run_fp_classification(
            triage, fp, {}, output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert "checked" in result.dismissed[0].dismissalReason.lower()

    def test_solidity_not_affected_by_soroban_rules(self, tmp_path):
        """Solidity findings should NOT hit Soroban-specific rules."""
        triage = _triage_dict(suspicious=[
            _suspicious(
                detector="clippy::needless_pass_by_value",
                file="contracts/src/lib.rs",
                reason="env passed by value",
            ),
        ])
        fp = {"framework": "solidity"}
        result = run_fp_classification(
            triage, fp, {}, output_dir=tmp_path,
        )
        # Solidity rule set doesn't have clippy rules → not dismissed
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0


# ── #1850: flow-spec over-suppression (file path + weak overlap) ───────────


class TestFlowSpecOverSuppression:
    def test_edge_case_ignores_file_path(self):
        # #1850: a real arithmetic-overflow in SharedVault.sol must not be
        # dismissed just because the file path shares "vault"/"shared" tokens
        # with a documented edge case. Only detector+reason are matched.
        flow_specs = [{
            "flow": "deposit",
            "edgeCases": ["shared vault handles overflow near maximum supply"],
            "preconditions": [],
        }]
        r = classify_flow_spec_fp(
            "arithmetic-overflow", "contracts/SharedVault.sol",
            "unchecked overflow in deposit accounting",
            [], flow_specs,
        )
        assert r is None

    def test_edge_case_two_token_overlap_not_enough(self):
        # #1850: the old threshold of 2 overlapping tokens was too weak; a
        # 2-token coincidental overlap must no longer dismiss.
        flow_specs = [{
            "flow": "borrow",
            "edgeCases": ["collateral ratio precision loss during liquidation"],
            "preconditions": [],
        }]
        r = classify_flow_spec_fp(
            "division-before-multiply", "Lending.sol",
            "precision loss in collateral math",  # overlaps: precision, collateral
            [], flow_specs,
        )
        assert r is None

    def test_edge_case_three_token_overlap_still_dismisses(self):
        # A genuine 3+ token overlap from detector+reason still dismisses.
        flow_specs = [{
            "flow": "liquidation",
            "edgeCases": ["collateral ratio precision loss triggers liquidation"],
            "preconditions": [],
        }]
        r = classify_flow_spec_fp(
            "division-before-multiply", "Lending.sol",
            "collateral ratio precision loss triggers forced liquidation",
            [], flow_specs,
        )
        assert r is not None
        assert "edge case" in r.lower()

    def test_precondition_still_matches_from_reason(self):
        # Real precondition overlap (3 tokens from the reason) still dismisses.
        flow_specs = [{
            "flow": "borrow",
            "edgeCases": [],
            "preconditions": ["caller must provide sufficient collateral before borrowing"],
        }]
        r = classify_flow_spec_fp(
            "missing-check", "Lending.sol",
            "missing check on collateral before borrowing",
            [], flow_specs,
        )
        assert r is not None
        assert "precondition" in r.lower()


# ── #1850: access-control inversion (missing-guard detectors) ──────────────


class TestReportsMissingGuard:
    @pytest.mark.parametrize("det", [
        "unprotected-admin-function", "missing-auth", "missing-access-control",
        "unguarded-write", "no-auth-setter", "unauthenticated-call",
        "missing_auth_check",
    ])
    def test_missing_guard_detectors(self, det):
        assert _reports_missing_guard(det) is True

    @pytest.mark.parametrize("det", [
        "centralization-risk", "admin-privilege", "reentrancy-eth",
        "authorization-model",
    ])
    def test_non_missing_guard_detectors(self, det):
        assert _reports_missing_guard(det) is False


class TestGuardModifierIn:
    @pytest.mark.parametrize("text", [
        "guarded by onlyowner", "uses onlyadmin modifier", "hasrole check",
        "require_auth called", "restricted to governance",
    ])
    def test_positive_guard_evidence(self, text):
        assert _guard_modifier_in(text) is True

    @pytest.mark.parametrize("text", [
        "admin can call this", "no access control", "sends eth to owner",
    ])
    def test_no_guard_evidence(self, text):
        assert _guard_modifier_in(text) is False

    def test_unprotected_admin_not_dismissed_context(self):
        # #1850: end-to-end — unprotected-admin + actor "admin" must survive.
        ctx = extract_context(
            {}, {"authModel": "ownable", "actors": [{"name": "admin"}]},
        )
        r = classify_context_fp(
            "unprotected-admin-function", "src/V.sol",
            "admin function is unprotected", ctx,
        )
        assert r is None


# ── #1850: unused-return blanket suppression ───────────────────────────────


class TestUnusedReturnGate:
    def test_unchecked_transfer_kept(self):
        # #1850: an unchecked token.transfer() return is a real bug — not dismissed.
        r = classify_static_fp(
            "unused-return", "src/Vault.sol",
            "return value of token.transfer() is ignored",
        )
        assert r is None

    def test_unchecked_approve_kept(self):
        r = classify_static_fp(
            "unused-return", "src/Vault.sol",
            "return of approve() dropped",
        )
        assert r is None

    def test_informational_unused_return_dismissed(self):
        r = classify_static_fp(
            "unused-return", "src/Vault.sol",
            "informational: return of internal helper ignored",
        )
        assert r is not None
        assert "known-safe" in r.lower() or "unused return" in r.lower()

    def test_safe_erc20_unused_return_dismissed(self):
        r = classify_static_fp(
            "unused-return", "src/Vault.sol",
            "return of safeTransfer ignored (SafeERC20 reverts on failure)",
        )
        assert r is not None

    def test_non_value_move_unused_return_dismissed(self):
        # No value-moving call named and no dangerous callee → treated as safe.
        r = classify_static_fp(
            "unused-return", "src/Vault.sol",
            "known-safe helper return ignored",
        )
        assert r is not None

    def test_unused_return_is_safe_helper(self):
        assert _unused_return_is_safe("informational finding") is True
        assert _unused_return_is_safe("token.transfer return ignored") is False
        assert _unused_return_is_safe("safetransfer reverts on failure") is True

    def test_orchestrator_keeps_unchecked_transfer(self, tmp_path):
        triage = _triage_dict(suspicious=[_suspicious(
            detector="unused-return", file="src/Vault.sol",
            reason="return value of token.transfer() ignored",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0


# ── #1850: null-value crash guards ─────────────────────────────────────────


class TestNullContextGuards:
    def test_null_auth_model(self):
        ctx = extract_context({}, {"authModel": None})
        assert ctx["authModel"] == ""
        assert ctx["has_access_control"] is False

    def test_null_upgrade_model(self):
        ctx = extract_context({"upgradeModel": None}, {})
        assert ctx["upgradeModel"] == ""
        assert ctx["is_upgradeable"] is False

    def test_null_composition_model(self):
        ctx = extract_context({"compositionModel": None}, {})
        assert ctx["compositionModel"] == ""

    def test_all_null_together(self):
        fp = {"upgradeModel": None, "compositionModel": None, "framework": None}
        actors = {"authModel": None}
        ctx = extract_context(fp, actors)  # must not raise
        assert ctx["authModel"] == ""
        assert ctx["is_soroban"] is False

    def test_run_with_null_models(self, tmp_path):
        triage = _triage_dict(suspicious=[_suspicious(detector="reentrancy-eth")])
        fp = {"upgradeModel": None, "compositionModel": None}
        actors = {"authModel": None}
        result = run_fp_classification(triage, fp, actors, output_dir=tmp_path)
        assert isinstance(result, Triage)


# ── #1850: transient-storage description crash guard ───────────────────────


class TestTransientStorageGuard:
    def test_unusual_pattern_dict_without_description(self, tmp_path):
        # #1850: a dict entry lacking a "description" key must not crash.
        fp = {"unusualPatterns": [{"kind": "tstore-usage"}]}
        ctx = extract_context(fp, {})  # must not raise
        assert ctx["uses_transient_storage"] is False

    def test_unusual_pattern_null_description(self, tmp_path):
        fp = {"unusualPatterns": [{"description": None}]}
        ctx = extract_context(fp, {})  # must not raise
        assert ctx["uses_transient_storage"] is False

    def test_unusual_pattern_description_matches(self):
        fp = {"unusualPatterns": [{"description": "uses tstore for reentrancy guard"}]}
        ctx = extract_context(fp, {})
        assert ctx["uses_transient_storage"] is True

    def test_unusual_pattern_plain_string(self):
        fp = {"unusualPatterns": ["transient storage detected"]}
        ctx = extract_context(fp, {})
        assert ctx["uses_transient_storage"] is True


# ── #1850: _match_text folds description fields ────────────────────────────


class TestMatchText:
    def test_folds_reason_category_llmreasoning(self):
        item = SuspiciousItem(
            detector="d", reason="high/medium finding",
            category="reentrancy", llmReasoning="on a view function",
        )
        text = _match_text(item)
        assert "high/medium finding" in text
        assert "reentrancy" in text
        assert "view function" in text

    def test_handles_none_fields(self):
        item = ConfirmedLead(reason="r", category="", llmReasoning="")
        assert _match_text(item) == "r"

    def test_orchestrator_uses_folded_text(self, tmp_path):
        # A reentrancy finding whose description ("view function") survives only
        # in llmReasoning is now reachable by the ("reentrancy","view") rule.
        triage = _triage_dict(suspicious=[{
            "detector": "reentrancy", "file": "src/V.sol", "line": 1,
            "reason": "high/medium finding", "llmReasoning": "on a view function",
        }])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.dismissed) == 1
        assert "view" in result.dismissed[0].dismissalReason.lower()


# ── #2594: blanket static FP rules must not re-dismiss High/Medium ─────────


class TestBlanketRuleSeverityGate:
    def test_medium_dead_code_detector_not_redismissed(self, tmp_path):
        # 3.2.1 deliberately keeps a Medium `jumpdest-dead-code` suspicious, but
        # 3.2.3 re-applied the blanket ("dead-code", "") rule with no severity
        # gate and buried it — the rule matches a SUBSTRING of the detector
        # name, so a real Medium finding was silently dismissed. (#2594)
        triage = _triage_dict(suspicious=[
            _suspicious(detector="jumpdest-dead-code", reason="high/medium finding"),
        ])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_medium_pragma_detector_not_redismissed(self, tmp_path):
        # Same failure via the blanket ("pragma", "") rule: a Medium
        # `outdated-pragma` was dismissed as "Pragma-related — informational".
        # (#2594)
        triage = _triage_dict(suspicious=[
            _suspicious(detector="outdated-pragma", reason="high/medium finding"),
        ])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_medium_in_zero_coverage_reason_still_gated(self, tmp_path):
        # 3.2.2 appends to the reason string, so the "high/medium finding"
        # marker must still be recognised after enrichment. (#2594)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="dead-code",
            reason="high/medium finding in zero-coverage area — can't dismiss",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_low_severity_blanket_rule_still_dismisses(self, tmp_path):
        # The gate must not kill the blanket rules outright: a Low-severity
        # style finding is still legitimate noise to dismiss. (#2594)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="naming-convention", reason="low severity, no clear FP match",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1

    def test_context_gated_rule_still_fires_on_medium(self, tmp_path):
        # Only the blanket (empty-context) rows are gated — a rule that carries
        # positive context evidence stays available at any severity. (#2594)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="reentrancy-eth",
            reason="high/medium finding — protected by nonReentrant",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert "nonReentrant" in result.dismissed[0].dismissalReason

    def test_severity_band_prefers_explicit_field(self):
        # Forward-compatible with a real `severity` field on SuspiciousItem: it
        # wins over the reason-string marker. (#2594)
        class _Item:
            severity = "medium"
            reason = "low severity, no clear FP match"

        assert _severity_band(_Item()) == "highmed"

    def test_severity_band_unknown_is_not_informational(self):
        # An item with no recoverable severity is unknown, not informational —
        # the blanket rules stay available so hand-authored triage.json keeps
        # working. (#2594)
        assert _severity_band(SuspiciousItem(reason="sus")) == ""


# ── #2718: framework resolution precedence ─────────────────────────────────


class TestResolveIsSoroban:
    def test_environment_framework_resolves(self):
        # `framework` is written to environment.json by P1 detect_framework;
        # reading only fingerprint.json left is_soroban False on any run whose
        # fingerprint carries no copy, so all 15 Soroban static rules and the 4
        # Soroban context rules ran the EVM logic on a Rust repo. (#2718)
        ctx = extract_context({}, {}, environment={"framework": "soroban"})
        assert ctx["is_soroban"] is True

    def test_scope_target_framework_resolves(self):
        # scope.target.framework is the last fallback in the established
        # environment → fingerprint → scope precedence. (#2718)
        ctx = extract_context({}, {}, scope={"target": {"framework": "soroban"}})
        assert ctx["is_soroban"] is True

    def test_environment_wins_over_fingerprint(self):
        # Environment first: a stale fingerprint must not override it. (#2718)
        ctx = extract_context(
            {"framework": "foundry"}, {}, environment={"framework": "soroban"},
        )
        assert ctx["is_soroban"] is True

    def test_null_scope_target_does_not_crash(self):
        # `.get("target", {})` only defaults on an ABSENT key — an explicit null
        # must degrade, not raise. (#2718)
        ctx = extract_context({}, {}, scope={"target": None})
        assert ctx["is_soroban"] is False

    def test_soroban_rules_fire_from_environment(self, tmp_path):
        # End-to-end: a Clippy style finding is dismissed by the Soroban rule set
        # when only environment.json names the framework. (#2718)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="clippy::needless_pass_by_value",
            file="contracts/src/lib.rs", reason="env passed by value",
        )])
        result = run_fp_classification(
            triage, {}, {}, environment={"framework": "soroban"},
            output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert "Soroban" in result.dismissed[0].dismissalReason


# ── #2722: the bounded-loop dismissal was keyed on a field that never exists ─


class TestBoundedLoopRuleRemoved:
    def test_unbounded_loop_finding_never_dismissed_as_bounded(self, tmp_path):
        # `_has_loop_bounds` read `lifecycle[].bounded` off fingerprint.json, but
        # `lifecycle` is an AttackSurface field and LifecycleState has no
        # `bounded` key — no artefact can establish the signal, so a DoS finding
        # must never be dismissed as "documented loop bounds". (#2722)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="unbounded-loop-dos", file="src/V.sol",
            reason="unbounded loop over holders",
        )])
        fp = {"lifecycle": [{"state": "open", "bounded": True}]}
        result = run_fp_classification(triage, fp, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_context_carries_no_loop_bounds_key(self):
        # The dead context key is gone with the rule it fed. (#2722)
        ctx = extract_context({"lifecycle": [{"bounded": True}]}, {})
        assert "has_loop_bounds" not in ctx


# ── #2726: the initializer rationale was unreachable ───────────────────────


class TestInitializerBranchReachable:
    def test_initializer_gets_its_own_rationale(self):
        # `_is_upgrade_detector` already matches "initializ", so the generic
        # upgrade branch always returned first and the specific initializer
        # rationale was dead code an auditor never saw. (#2726)
        ctx = extract_context({"upgradeModel": "none"}, {})
        r = classify_context_fp(
            "initializer-not-disabled", "src/V.sol", "initializer left open", ctx,
        )
        assert r == (
            "Initializer finding in non-upgradeable contract — constructor suffices"
        )

    def test_non_initializer_upgrade_detector_keeps_generic_reason(self):
        # The generic branch must still own everything that is not an
        # initializer finding. (#2726)
        ctx = extract_context({"upgradeModel": "none"}, {})
        r = classify_context_fp("upgrade-issue", "src/V.sol", "upgrade path", ctx)
        assert r == "Upgrade-related finding in non-upgradeable contract"


# ── #2727 / #2731: chain signals read off the right artefact, safely ───────


class TestChainSignals:
    def test_chains_dict_entry_without_name_does_not_crash(self):
        # `.get("name", ch)` returned the dict itself, so `.lower()` raised
        # AttributeError and killed the whole classification run. (#2727)
        assert _is_l2_target({"chains": [{"chainId": 42161}]}) is False

    def test_chains_dict_entry_with_null_name_does_not_crash(self):
        # An explicit `"name": null` returned None from `.get`, which also
        # crashed `.lower()`. (#2727)
        assert _is_l2_target({"chains": [{"name": None}]}) is False

    def test_chains_dict_entry_with_name_still_detected(self):
        # The tolerant coercion must not lose the real match. (#2727)
        assert _is_l2_target({"chains": [{"name": "Arbitrum One"}]}) is True

    def test_extract_context_survives_malformed_chain_entry(self):
        # Graceful degradation: a malformed chains entry degrades, never raises.
        # (#2727)
        ctx = extract_context({"chains": [{"chainId": 10}, None]}, {})
        assert ctx["is_l2"] is False

    def test_l2_from_environment_chain_checks(self):
        # `chainChecks` is an Environment field, not a Fingerprint one — reading
        # it off fingerprint.json alone left every L2 signal dead. (#2731)
        env = {"chainChecks": {"targetChains": ["optimism"]}}
        assert _is_l2_target({}, env) is True

    def test_l2_from_sequencer_aware_flag(self):
        # The real ChainChecks flag is `sequencerAware`; the old probe read
        # "sequencerDependency", a key no model declares. (#2731)
        assert _is_l2_target({}, {"chainChecks": {"sequencerAware": True}}) is True

    def test_l2_from_push0_risk_flag(self):
        # The real flag is `push0Risk` (True = risk); the old probe tested
        # "push0Support is False", another undeclared key. (#2731)
        assert _is_l2_target({}, {"chainChecks": {"push0Risk": True}}) is True

    def test_l2_context_flows_through_extract_context(self):
        # environment.json must reach the classifier for the L2 rules to fire.
        # (#2731)
        env = {"chainChecks": {"sequencerAware": True}}
        assert extract_context({}, {}, environment=env)["is_l2"] is True

    def test_null_chain_checks_degrades(self):
        # An explicit `"chainChecks": null` must degrade to no signal, not
        # raise — `.get(k, {})` only defaults on an ABSENT key. (#2731)
        assert _is_l2_target({"chainChecks": None}, {"chainChecks": None}) is False

    def test_l2_timestamp_dismissal_reachable_from_environment(self, tmp_path):
        # The whole point of the artefact fix: the L2 timestamp rule can now
        # actually fire in a pipeline run. (#2731)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="block-timestamp", file="src/V.sol",
            reason="timestamp read; sequencer controls it on L2",
        )])
        env = {"chainChecks": {"sequencerAware": True}}
        result = run_fp_classification(
            triage, {}, {}, environment=env, output_dir=tmp_path,
        )
        assert len(result.dismissed) == 1
        assert "sequencer" in result.dismissed[0].dismissalReason.lower()


# ── #3223: the chain / framework artefacts must actually reach the classifier ─


class TestUpstreamArtefactResolution:
    def _root(self, tmp_path, phase_dir, filename, payload):
        d = tmp_path / phase_dir
        d.mkdir(parents=True, exist_ok=True)
        if isinstance(payload, str):
            (d / filename).write_text(payload)
        else:
            (d / filename).write_text(json.dumps(payload))
        p3 = tmp_path / "p3_automated_triage"
        p3.mkdir(parents=True, exist_ok=True)
        return p3

    def test_environment_json_read_from_output_tree(self, tmp_path):
        # `chainChecks` lives on environment.json, and no entrypoint passes
        # `environment=`, so the L2 probes kept returning their default and the
        # sequencer/timestamp dismissal could never fire in a real run — the
        # auditor re-reviewed an accepted L2 assumption by hand. (#3223)
        p3 = self._root(
            tmp_path, "p1_fingerprinting", "environment.json",
            {"chainChecks": {"sequencerAware": True}},
        )
        triage = _triage_dict(suspicious=[_suspicious(
            detector="block-timestamp", file="src/V.sol",
            reason="timestamp read; sequencer controls it on L2",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=p3)
        assert len(result.dismissed) == 1
        assert "sequencer" in result.dismissed[0].dismissalReason.lower()

    def test_scope_json_read_from_output_tree(self, tmp_path):
        # Same for scope.json: `framework` is not on fingerprint.json, so the 15
        # Soroban static rules ran the EVM logic on a Rust repo. (#3223)
        p3 = self._root(
            tmp_path, "p0_scoping", "scope.json",
            {"target": {"framework": "soroban"}},
        )
        triage = _triage_dict(suspicious=[_suspicious(
            detector="clippy::needless_pass_by_value",
            file="contracts/src/lib.rs", reason="env passed by value",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=p3)
        assert len(result.dismissed) == 1
        assert "Soroban" in result.dismissed[0].dismissalReason

    def test_explicit_environment_wins_over_the_output_tree(self, tmp_path):
        # The disk read is a fallback, not an override: an artefact the caller
        # passed explicitly still decides. (#3223)
        p3 = self._root(
            tmp_path, "p1_fingerprinting", "environment.json",
            {"framework": "soroban"},
        )
        triage = _triage_dict(suspicious=[_suspicious(
            detector="clippy::needless_pass_by_value",
            file="contracts/src/lib.rs", reason="env passed by value",
        )])
        result = run_fp_classification(
            triage, {}, {}, environment={"framework": "foundry"}, output_dir=p3,
        )
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 0

    def test_malformed_environment_json_degrades(self, tmp_path):
        # Graceful degradation: an unparseable artefact means "no signal", not a
        # crashed triage run. (#3223)
        p3 = self._root(
            tmp_path, "p1_fingerprinting", "environment.json", "{not json",
        )
        triage = _triage_dict(suspicious=[_suspicious(
            detector="block-timestamp", file="src/V.sol",
            reason="timestamp read; sequencer controls it on L2",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=p3)
        assert len(result.suspicious) == 1

    def test_non_dict_environment_json_degrades(self, tmp_path):
        # A JSON list where an object was expected must degrade too — it can
        # carry no chainChecks, and it must not reach `.get`. (#3223)
        p3 = self._root(
            tmp_path, "p1_fingerprinting", "environment.json", ["oops"],
        )
        triage = _triage_dict(suspicious=[_suspicious(
            detector="block-timestamp", file="src/V.sol",
            reason="timestamp read; sequencer controls it on L2",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=p3)
        assert len(result.suspicious) == 1

    def test_missing_output_tree_is_not_a_signal(self, tmp_path):
        # No artefacts on disk: the run proceeds with no chain/framework signal
        # rather than raising. (#3223)
        triage = _triage_dict(suspicious=[_suspicious(
            detector="block-timestamp", file="src/V.sol",
            reason="timestamp read; sequencer controls it on L2",
        )])
        result = run_fp_classification(triage, {}, {}, output_dir=tmp_path)
        assert len(result.suspicious) == 1
