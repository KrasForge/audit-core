"""Tests for Phase 3.2.3 — False Positive Classification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.fp_classification import (
    _is_access_control_detector,
    _is_upgrade_detector,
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
        ctx = extract_context(
            {}, {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        )
        r = classify_context_fp("missing-auth", "src/V.sol", "admin function unprotected", ctx)
        assert r is not None
        assert "admin" in r.lower()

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

    def test_initializer_not_upgradeable(self):
        ctx = extract_context({"upgradeModel": ""}, {})
        r = classify_context_fp("initializer-missing", "src/V.sol", "no initializer", ctx)
        assert r is not None
        assert "non-upgradeable" in r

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
        triage = _triage_dict(
            suspicious=[_suspicious(
                detector="missing-auth", file="src/V.sol",
                reason="admin function unprotected",
            )],
        )
        actors = {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        result = run_fp_classification(triage, {}, actors, output_dir=tmp_path)
        assert len(result.suspicious) == 0
        assert len(result.dismissed) == 1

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
                _suspicious(detector="missing-auth", reason="admin unprotected"),
                _suspicious(detector="initializer-missing", reason="no init"),
            ],
            dismissed=[_dismissed(detector="old-fp", reason="previous")],
        )
        fp = {"upgradeModel": "none"}
        actors = {"authModel": "Ownable", "actors": [{"name": "Admin"}]}
        result = run_fp_classification(triage, fp, actors, output_dir=tmp_path)

        # naming-convention → dismissed (static FP)
        # solc-version → dismissed (static FP)
        # missing-auth → dismissed (context: admin actor + auth model)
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
        assert "missing-auth" in dismissed_dets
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
