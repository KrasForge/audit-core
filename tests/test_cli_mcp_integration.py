"""Integration tests for Phase 2 CLI / MCP wrappers and common flags.

Covers all 6 features:
  - vm_semantic_diff       (Phase 2.5)
  - message_lifecycle      (Phase 2.6)
  - config_interaction     (Phase 2.7)
  - oapp_integration_misuse (Phase 2.8)
  - assumption_liveness    (Phase 2.9)
  - scenario_harness       (Phase 2.10)

Each feature is tested for:
  1. Normal execution  → produces valid report dict
  2. Bad / empty input → returns with validation errors or empty results
  3. Missing optional input → succeeds with defaults
  4. Output artifact creation → JSON + MD files written to disk
  5. Common flag helpers → --input, --format, --strict, --skip-markdown
"""

from __future__ import annotations

import argparse
import json

import pytest

# ── helpers ──────────────────────────────────────────────────────────────
from audit_core.cli import (
    _add_common_flags,
    _check_strict,
    _emit,
    _load_input_file,
    _want_markdown,
)


def _ns(**kw) -> argparse.Namespace:
    """Build a minimal argparse.Namespace with common-flag defaults."""
    defaults = {
        "input_file": None,
        "output_format": "both",
        "framework": None,
        "strict": False,
        "skip_markdown": False,
    }
    defaults.update(kw)
    return argparse.Namespace(**defaults)


# ═══════════════════════════════════════════════════════════════════════
# A. Common-flag unit tests
# ═══════════════════════════════════════════════════════════════════════


class TestCommonFlagHelpers:
    """Unit tests for _want_markdown, _check_strict, _load_input_file."""

    def test_want_markdown_default(self):
        assert _want_markdown(_ns()) is True

    def test_want_markdown_json_format(self):
        assert _want_markdown(_ns(output_format="json")) is False

    def test_want_markdown_skip(self):
        assert _want_markdown(_ns(skip_markdown=True)) is False

    def test_want_markdown_both_no_skip(self):
        assert _want_markdown(_ns(output_format="both", skip_markdown=False)) is True

    def test_check_strict_no_errors(self):
        _check_strict(_ns(strict=True), [])  # should not raise

    def test_check_strict_with_errors(self):
        with pytest.raises(SystemExit):
            _check_strict(_ns(strict=True), ["oops"])

    def test_check_strict_disabled(self):
        _check_strict(_ns(strict=False), ["oops"])  # should not raise

    def test_load_input_file_none(self):
        assert _load_input_file(_ns()) is None

    def test_load_input_file_valid(self, tmp_path):
        f = tmp_path / "in.json"
        f.write_text(json.dumps({"protocol": "test"}))
        result = _load_input_file(_ns(input_file=f))
        assert result == {"protocol": "test"}

    def test_load_input_file_missing(self, tmp_path):
        with pytest.raises(SystemExit):
            _load_input_file(_ns(input_file=tmp_path / "nope.json"))

    def test_load_input_file_bad_json(self, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text("not json")
        with pytest.raises(SystemExit):
            _load_input_file(_ns(input_file=f))

    def test_add_common_flags_registers_all(self):
        parser = argparse.ArgumentParser()
        _add_common_flags(parser)
        ns = parser.parse_args([])
        assert hasattr(ns, "input_file")
        assert hasattr(ns, "output_format")
        assert hasattr(ns, "framework")
        assert hasattr(ns, "strict")
        assert hasattr(ns, "skip_markdown")


# ═══════════════════════════════════════════════════════════════════════
# B. _emit integration
# ═══════════════════════════════════════════════════════════════════════


class TestEmitIntegration:
    def test_emit_json_only(self, tmp_path):
        path = tmp_path / "out.json"
        _emit(path, {"key": "val"}, markdown=False)
        assert path.exists()
        assert not (tmp_path / "out.md").exists()

    def test_emit_with_markdown(self, tmp_path):
        path = tmp_path / "assumption-liveness.json"
        report = {
            "ledger": [], "scenarios": [],
            "validationErrors": [], "riskSummary": "", "notes": "",
        }
        _emit(path, report, markdown=True)
        assert path.exists()
        # Markdown file may or may not be created depending on render support


# ═══════════════════════════════════════════════════════════════════════
# C. vm_semantic_diff (Phase 2.5)
# ═══════════════════════════════════════════════════════════════════════


class TestVmSemanticDiff:
    def test_normal_execution(self):
        from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
            build_vm_semantic_diff_from_names,
        )
        result = build_vm_semantic_diff_from_names("evm", "solana")
        d = result.to_dict()
        assert "mismatches" in d
        assert isinstance(d, dict)

    def test_same_chain(self):
        from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
            build_vm_semantic_diff_from_names,
        )
        result = build_vm_semantic_diff_from_names("evm", "evm")
        d = result.to_dict()
        assert isinstance(d, dict)

    def test_unknown_chain(self):
        """An unprofiled chain degrades to a skip; it used to raise. (#3855)"""
        from audit_core.phases.p2_threat_modeling.vm_semantic_diff import (
            build_vm_semantic_diff_from_names,
        )
        result = build_vm_semantic_diff_from_names("unknown1", "unknown2")
        d = result.to_dict()
        assert d["skippedReason"]
        assert d["mismatches"] == []

    def test_output_artifact_creation(self, tmp_path):
        """The CLI handler writes the JSON; test via _cmd_vm_semantic_diff."""
        from audit_core.cli import _cmd_vm_semantic_diff
        args = _ns(
            repo=tmp_path,
            source_chain="evm",
            dest_chain="solana",
            output_dir=tmp_path / "out",
        )
        _cmd_vm_semantic_diff(args)
        out_json = tmp_path / "out" / "p2_threat_modeling" / "vm-semantic-diff.json"
        assert out_json.exists()
        loaded = json.loads(out_json.read_text())
        assert isinstance(loaded, dict)
        assert "mismatches" in loaded


# ═══════════════════════════════════════════════════════════════════════
# D. message_lifecycle (Phase 2.6)
# ═══════════════════════════════════════════════════════════════════════


class TestMessageLifecycle:
    def test_normal_execution(self):
        from audit_core.models import ChannelDescriptor, MessageLifecycleInput
        from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
            analyze_message_lifecycle,
        )
        inp = MessageLifecycleInput(
            channel=ChannelDescriptor(
                protocol="layerzero", sourceChain="ethereum", destChain="avalanche",
            ),
            nonceSemantics="monotonic",
            guidSemantics="keccak256",
        )
        result = analyze_message_lifecycle(inp)
        d = result.to_dict()
        assert isinstance(d, dict)

    def test_empty_input(self):
        from audit_core.models import ChannelDescriptor, MessageLifecycleInput
        from audit_core.phases.p2_threat_modeling.message_lifecycle_analysis import (
            analyze_message_lifecycle,
        )
        inp = MessageLifecycleInput(
            channel=ChannelDescriptor(),
        )
        result = analyze_message_lifecycle(inp)
        assert isinstance(result.to_dict(), dict)

    def test_output_artifact_creation(self, tmp_path):
        """The CLI handler writes the JSON; test via _cmd_message_lifecycle."""
        from audit_core.cli import _cmd_message_lifecycle
        args = _ns(
            repo=tmp_path,
            protocol="layerzero",
            source_chain="ethereum",
            dest_chain="avalanche",
            nonce_semantics=None,
            guid_semantics=None,
            output_dir=tmp_path / "out",
        )
        _cmd_message_lifecycle(args)
        out_json = tmp_path / "out" / "p2_threat_modeling" / "message-lifecycle.json"
        assert out_json.exists()


# ═══════════════════════════════════════════════════════════════════════
# E. config_interaction (Phase 2.7)
# ═══════════════════════════════════════════════════════════════════════


class TestConfigInteraction:
    def test_normal_execution(self):
        from audit_core.models import ConfigInteractionInput
        from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
            analyze_config_interactions,
        )
        inp = ConfigInteractionInput(
            protocol="layerzero",
            sourceChain="ethereum",
            destChain="avalanche",
            eras=["v1", "v2"],
        )
        result = analyze_config_interactions(inp)
        d = result.to_dict()
        assert isinstance(d, dict)

    def test_empty_input(self):
        from audit_core.models import ConfigInteractionInput
        from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
            analyze_config_interactions,
        )
        inp = ConfigInteractionInput()
        result = analyze_config_interactions(inp)
        assert isinstance(result.to_dict(), dict)

    def test_output_artifact_creation(self, tmp_path):
        from audit_core.models import ConfigInteractionInput
        from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
            analyze_config_interactions,
        )
        inp = ConfigInteractionInput(protocol="layerzero", eras=["v1"])
        analyze_config_interactions(inp, output_dir=tmp_path)
        assert (tmp_path / "config-interactions.json").exists()


# ═══════════════════════════════════════════════════════════════════════
# F. oapp_integration_misuse (Phase 2.8)
# ═══════════════════════════════════════════════════════════════════════


class TestOappIntegrationMisuse:
    def test_normal_execution(self):
        from audit_core.models import OAppIntegrationInput
        from audit_core.phases.p2_threat_modeling.oapp_integration_misuse_analysis import (
            analyze_oapp_integration_misuse,
        )
        inp = OAppIntegrationInput(
            protocol="layerzero",
            hasComposeHook=True,
            hasMessageInspector=True,
        )
        result = analyze_oapp_integration_misuse(inp)
        d = result.to_dict()
        assert isinstance(d, dict)

    def test_empty_input(self):
        from audit_core.models import OAppIntegrationInput
        from audit_core.phases.p2_threat_modeling.oapp_integration_misuse_analysis import (
            analyze_oapp_integration_misuse,
        )
        inp = OAppIntegrationInput()
        result = analyze_oapp_integration_misuse(inp)
        assert isinstance(result.to_dict(), dict)

    def test_output_artifact_creation(self, tmp_path):
        from audit_core.models import OAppIntegrationInput
        from audit_core.phases.p2_threat_modeling.oapp_integration_misuse_analysis import (
            analyze_oapp_integration_misuse,
        )
        inp = OAppIntegrationInput(protocol="layerzero", hasComposeHook=True)
        analyze_oapp_integration_misuse(inp, output_dir=tmp_path)
        assert (tmp_path / "oapp-integration-misuse.json").exists()


# ═══════════════════════════════════════════════════════════════════════
# G. assumption_liveness (Phase 2.9)
# ═══════════════════════════════════════════════════════════════════════


class TestAssumptionLiveness:
    def test_normal_execution(self):
        from audit_core.models import AssumptionLivenessInput
        from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
            analyze_assumption_liveness,
        )
        inp = AssumptionLivenessInput(
            manualAssumptions=["Gas price stays below 100 gwei"],
            environmentAssumptions=["Chain has 12s block time"],
            protocol="layerzero",
        )
        result = analyze_assumption_liveness(inp)
        d = result.to_dict()
        assert isinstance(d, dict)
        assert len(d["ledger"]) >= 2

    def test_empty_input_validation(self):
        from audit_core.models import AssumptionLivenessInput
        from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
            analyze_assumption_liveness,
        )
        inp = AssumptionLivenessInput()
        result = analyze_assumption_liveness(inp)
        assert len(result.validationErrors) > 0

    def test_missing_optional_protocol(self):
        from audit_core.models import AssumptionLivenessInput
        from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
            analyze_assumption_liveness,
        )
        inp = AssumptionLivenessInput(
            manualAssumptions=["Oracle always responds within 1 block"],
        )
        result = analyze_assumption_liveness(inp)
        assert isinstance(result.to_dict(), dict)

    def test_output_artifact_creation(self, tmp_path):
        from audit_core.models import AssumptionLivenessInput
        from audit_core.phases.p2_threat_modeling.assumption_liveness_analysis import (
            analyze_assumption_liveness,
        )
        inp = AssumptionLivenessInput(
            feeAssumptions=["Gas fee stays under 50 gwei"],
        )
        analyze_assumption_liveness(inp, output_dir=tmp_path)
        assert (tmp_path / "assumption-liveness.json").exists()
        assert (tmp_path / "assumption-liveness.md").exists()


# ═══════════════════════════════════════════════════════════════════════
# H. scenario_harness (Phase 2.10)
# ═══════════════════════════════════════════════════════════════════════


class TestScenarioHarness:
    def test_normal_execution(self, tmp_path):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        # Create a fake prior artifact
        art = tmp_path / "assumption-liveness.json"
        art.write_text(json.dumps({
            "scenarios": [
                {
                    "id": "no-traffic-extended",
                    "title": "No traffic for extended period",
                    "severity": "medium",
                    "category": "low-traffic",
                    "triggeringAssumptions": ["A-001"],
                    "symptoms": ["Stale cached values"],
                    "recoveryPath": {
                        "id": "rp-1",
                        "description": "Send heartbeat",
                        "permissionless": True,
                        "steps": ["Send poke tx"],
                    },
                    "recommendedTests": ["Advance time by 30 days"],
                },
            ],
        }))
        inp = ScenarioHarnessInput(
            protocol="layerzero",
            framework="foundry",
            priorArtifacts=[str(art)],
        )
        result = generate_scenario_harnesses(inp)
        d = result.to_dict()
        assert isinstance(d, dict)
        # #992: a single assumption-liveness scenario yields exactly one
        # harness, not also mislabeled H-oapp-* / H-msg-* copies.
        assert len(d["scenarios"]) == 1
        assert d["scenarios"][0]["id"] == "H-no-traffic-extended"
        assert d["scenarios"][0]["sourcePhase"] == "assumption-liveness"
        assert d["scenarios"][0]["framework"] == "foundry"

    def test_focus_categories_filters_all_generators(self, tmp_path):
        # #993: focusCategories must govern every generator, not only liveness.
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        liveness = tmp_path / "assumption-liveness.json"
        liveness.write_text(json.dumps({
            "scenarios": [
                {"id": "s1", "title": "keep me", "category": "low-traffic",
                 "recommendedTests": ["t"]},
            ],
        }))
        oapp = tmp_path / "oapp-integration-misuse.json"
        oapp.write_text(json.dumps({
            "hostileScenarios": [{"id": "o1", "title": "drop me"}],
        }))
        inp = ScenarioHarnessInput(
            framework="foundry",
            priorArtifacts=[str(liveness), str(oapp)],
            focusCategories=["low-traffic"],
        )
        result = generate_scenario_harnesses(inp)
        cats = {s.category for s in result.scenarios}
        assert cats == {"low-traffic"}
        assert not any(s.category == "oapp-misuse" for s in result.scenarios)

    def test_empty_input_validation(self):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        inp = ScenarioHarnessInput()
        result = generate_scenario_harnesses(inp)
        assert len(result.validationErrors) > 0
        assert result.scenarios == []

    def test_missing_optional_framework(self, tmp_path):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        art = tmp_path / "oapp.json"
        art.write_text(json.dumps({
            "hostileScenarios": [
                {"id": "hostile-1", "title": "Hostile OApp", "severity": "high"},
            ],
        }))
        inp = ScenarioHarnessInput(
            priorArtifacts=[str(art)],
        )
        result = generate_scenario_harnesses(inp)
        assert isinstance(result.to_dict(), dict)
        # Framework should be empty string, not error
        for sc in result.scenarios:
            assert sc.framework == ""

    def test_nonexistent_artifact_path(self):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        inp = ScenarioHarnessInput(
            priorArtifacts=["/nonexistent/artifact.json"],
        )
        result = generate_scenario_harnesses(inp)
        assert result.scenarios == []

    def test_output_artifact_creation(self, tmp_path):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        art = tmp_path / "input" / "liveness.json"
        art.parent.mkdir(parents=True, exist_ok=True)
        art.write_text(json.dumps({
            "scenarios": [
                {
                    "id": "stale-price-feed",
                    "title": "Stale price feed",
                    "severity": "critical",
                    "category": "stale-data",
                    "triggeringAssumptions": ["A-001"],
                    "symptoms": ["Incorrect valuations"],
                    "recoveryPath": {"steps": ["Pause", "Switch oracle"]},
                    "recommendedTests": ["Mock stale oracle"],
                },
            ],
        }))
        out = tmp_path / "output"
        inp = ScenarioHarnessInput(
            priorArtifacts=[str(art)],
            framework="hardhat",
        )
        generate_scenario_harnesses(inp, output_dir=out)
        assert (out / "scenario-harnesses.json").exists()
        assert (out / "scenario-harnesses.md").exists()
        loaded = json.loads((out / "scenario-harnesses.json").read_text())
        assert len(loaded["scenarios"]) >= 1

    def test_focus_category_filter(self, tmp_path):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        art = tmp_path / "liveness.json"
        art.write_text(json.dumps({
            "scenarios": [
                {"id": "s1", "title": "T1", "severity": "high",
                 "category": "low-traffic", "triggeringAssumptions": ["A-1"],
                 "symptoms": ["s"], "recoveryPath": {"steps": []},
                 "recommendedTests": ["t"]},
                {"id": "s2", "title": "T2", "severity": "medium",
                 "category": "config-drift", "triggeringAssumptions": ["A-2"],
                 "symptoms": ["s"], "recoveryPath": {"steps": []},
                 "recommendedTests": ["t"]},
            ],
        }))
        inp = ScenarioHarnessInput(
            priorArtifacts=[str(art)],
            focusCategories=["low-traffic"],
        )
        result = generate_scenario_harnesses(inp)
        # The focus filter applies to the liveness generator; other generators
        # may still produce scenarios from the same data via different keys.
        liveness_scenarios = [s for s in result.scenarios
                              if s.sourcePhase == "assumption-liveness"]
        assert len(liveness_scenarios) == 1
        assert liveness_scenarios[0].category == "low-traffic"

    def test_multiple_artifact_types(self, tmp_path):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        liveness = tmp_path / "liveness.json"
        liveness.write_text(json.dumps({
            "scenarios": [
                {"id": "s1", "title": "T1", "severity": "high",
                 "category": "low-traffic", "triggeringAssumptions": ["A-1"],
                 "symptoms": ["s"], "recoveryPath": {"steps": ["step1"]},
                 "recommendedTests": ["test1"]},
            ],
        }))
        oapp = tmp_path / "oapp.json"
        oapp.write_text(json.dumps({
            "hostileScenarios": [
                {"id": "h1", "title": "Hostile", "severity": "critical"},
            ],
        }))
        config = tmp_path / "config.json"
        config.write_text(json.dumps({
            "conflicts": [
                {"description": "Rate limit conflicts", "severity": "medium"},
            ],
        }))
        inp = ScenarioHarnessInput(
            priorArtifacts=[str(liveness), str(oapp), str(config)],
            protocol="layerzero",
        )
        result = generate_scenario_harnesses(inp)
        categories = {sc.category for sc in result.scenarios}
        assert "low-traffic" in categories or "oapp-misuse" in categories
        assert len(result.scenarios) >= 2

    def test_markdown_rendering(self, tmp_path):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            generate_scenario_harnesses,
        )
        art = tmp_path / "liveness.json"
        art.write_text(json.dumps({
            "scenarios": [
                {"id": "s1", "title": "Test", "severity": "medium",
                 "category": "test", "triggeringAssumptions": ["A-1"],
                 "symptoms": ["s"], "recoveryPath": {"steps": ["step"]},
                 "recommendedTests": ["recommend"]},
            ],
        }))
        out = tmp_path / "md_out"
        inp = ScenarioHarnessInput(
            priorArtifacts=[str(art)],
            framework="foundry",
        )
        generate_scenario_harnesses(inp, output_dir=out)
        md = (out / "scenario-harnesses.md").read_text()
        assert "# Scenario Harness Generator" in md
        assert "foundry" in md.lower() or "Framework" in md


# ═══════════════════════════════════════════════════════════════════════
# I. CLI handler integration (via argparse.Namespace)
# ═══════════════════════════════════════════════════════════════════════


class TestCLIHandlerIntegration:
    """Test CLI handlers by constructing Namespace objects directly."""

    def test_vm_diff_handler(self, tmp_path, capsys):
        from audit_core.cli import _cmd_vm_semantic_diff

        args = _ns(
            repo=tmp_path,
            source_chain="evm",
            dest_chain="solana",
            output_dir=tmp_path / "out",
        )
        _cmd_vm_semantic_diff(args)
        out_json = tmp_path / "out" / "p2_threat_modeling" / "vm-semantic-diff.json"
        assert out_json.exists()
        # With format=both, markdown sibling should exist (if renderer supports)
        captured = capsys.readouterr()
        assert "evm" in captured.out.lower() or "solana" in captured.out.lower() or "{" in captured.out

    def test_vm_diff_handler_json_only(self, tmp_path, capsys):
        from audit_core.cli import _cmd_vm_semantic_diff

        args = _ns(
            repo=tmp_path,
            source_chain="evm",
            dest_chain="solana",
            output_dir=tmp_path / "out",
            output_format="json",
        )
        _cmd_vm_semantic_diff(args)
        out_json = tmp_path / "out" / "p2_threat_modeling" / "vm-semantic-diff.json"
        assert out_json.exists()

    def test_message_lifecycle_handler(self, tmp_path, capsys):
        from audit_core.cli import _cmd_message_lifecycle

        args = _ns(
            repo=tmp_path,
            protocol="layerzero",
            source_chain="ethereum",
            dest_chain="avalanche",
            nonce_semantics="monotonic",
            guid_semantics="keccak256",
            output_dir=tmp_path / "out",
        )
        _cmd_message_lifecycle(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "message-lifecycle.json").exists()

    def test_message_lifecycle_from_input_file(self, tmp_path, capsys):
        from audit_core.cli import _cmd_message_lifecycle

        input_file = tmp_path / "ml_input.json"
        input_file.write_text(json.dumps({
            "channel": {
                "protocol": "layerzero",
                "sourceChain": "ethereum",
                "destChain": "avalanche",
            },
            "nonceSemantics": "monotonic",
            "guidSemantics": "hash(nonce)",
        }))
        args = _ns(
            repo=tmp_path,
            protocol=None,
            source_chain=None,
            dest_chain=None,
            nonce_semantics=None,
            guid_semantics=None,
            output_dir=tmp_path / "out",
            input_file=input_file,
        )
        _cmd_message_lifecycle(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "message-lifecycle.json").exists()

    def test_config_interaction_handler(self, tmp_path, capsys):
        from audit_core.cli import _cmd_config_interaction

        args = _ns(
            repo=tmp_path,
            protocol="layerzero",
            source_chain="ethereum",
            dest_chain="avalanche",
            eras="v1,v2",
            output_dir=tmp_path / "out",
        )
        _cmd_config_interaction(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "config-interactions.json").exists()

    def test_oapp_handler(self, tmp_path, capsys):
        from audit_core.cli import _cmd_oapp_integration_misuse

        args = _ns(
            repo=tmp_path,
            protocol="layerzero",
            compose_hook=True,
            message_inspector=False,
            ordered_nonce=False,
            trusted_peer=True,
            delegate_config=False,
            refund_handling=False,
            decimal_conversion=False,
            retry_mechanism=False,
            output_dir=tmp_path / "out",
        )
        _cmd_oapp_integration_misuse(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "oapp-integration-misuse.json").exists()

    def test_oapp_handler_from_input_file(self, tmp_path, capsys):
        from audit_core.cli import _cmd_oapp_integration_misuse

        input_file = tmp_path / "oapp_input.json"
        input_file.write_text(json.dumps({
            "protocol": "layerzero",
            "hasComposeHook": True,
            "hasMessageInspector": True,
        }))
        args = _ns(
            repo=tmp_path,
            protocol=None,
            compose_hook=False,
            message_inspector=False,
            ordered_nonce=False,
            trusted_peer=False,
            delegate_config=False,
            refund_handling=False,
            decimal_conversion=False,
            retry_mechanism=False,
            output_dir=tmp_path / "out",
            input_file=input_file,
        )
        _cmd_oapp_integration_misuse(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "oapp-integration-misuse.json").exists()

    def test_assumption_liveness_handler(self, tmp_path, capsys):
        from audit_core.cli import _cmd_assumption_liveness

        args = _ns(
            repo=tmp_path,
            protocol="layerzero",
            manual="Gas price stays below 100 gwei",
            environment="Chain has 12s block time",
            config=None,
            external_actor=None,
            timing=None,
            fee=None,
            prior_artifacts=None,
            output_dir=tmp_path / "out",
        )
        _cmd_assumption_liveness(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "assumption-liveness.json").exists()

    def test_assumption_liveness_strict_failure(self, tmp_path):
        from audit_core.cli import _cmd_assumption_liveness

        args = _ns(
            repo=tmp_path,
            protocol=None,
            manual=None,
            environment=None,
            config=None,
            external_actor=None,
            timing=None,
            fee=None,
            prior_artifacts=None,
            output_dir=tmp_path / "out",
            strict=True,
        )
        with pytest.raises(SystemExit):
            _cmd_assumption_liveness(args)

    def test_scenario_harness_handler(self, tmp_path, capsys):
        from audit_core.cli import _cmd_scenario_harness

        art = tmp_path / "input" / "liveness.json"
        art.parent.mkdir(parents=True, exist_ok=True)
        art.write_text(json.dumps({
            "scenarios": [
                {"id": "s1", "title": "Test scenario", "severity": "medium",
                 "category": "test", "triggeringAssumptions": ["A-1"],
                 "symptoms": ["s"], "recoveryPath": {"steps": ["step"]},
                 "recommendedTests": ["t"]},
            ],
        }))
        args = _ns(
            repo=tmp_path,
            protocol="layerzero",
            prior_artifacts=str(art),
            categories=None,
            output_dir=tmp_path / "out",
            framework="foundry",
        )
        _cmd_scenario_harness(args)
        assert (tmp_path / "out" / "p2_threat_modeling" / "scenario-harnesses.json").exists()

    def test_scenario_harness_from_input_file(self, tmp_path, capsys):
        from audit_core.cli import _cmd_scenario_harness

        art = tmp_path / "input" / "liveness.json"
        art.parent.mkdir(parents=True, exist_ok=True)
        art.write_text(json.dumps({
            "scenarios": [
                {"id": "test-sc", "title": "Test", "severity": "high",
                 "category": "config-drift", "triggeringAssumptions": [],
                 "symptoms": [], "recoveryPath": {"steps": []},
                 "recommendedTests": []},
            ],
        }))
        input_file = tmp_path / "sh_input.json"
        input_file.write_text(json.dumps({
            "protocol": "layerzero",
            "framework": "hardhat",
            "priorArtifacts": [str(art)],
        }))
        args = _ns(
            repo=tmp_path,
            protocol=None,
            prior_artifacts=None,
            categories=None,
            output_dir=tmp_path / "out",
            input_file=input_file,
        )
        _cmd_scenario_harness(args)
        out_json = tmp_path / "out" / "p2_threat_modeling" / "scenario-harnesses.json"
        assert out_json.exists()
        loaded = json.loads(out_json.read_text())
        assert len(loaded["scenarios"]) >= 1

    def test_scenario_harness_strict_no_artifacts(self, tmp_path):
        from audit_core.cli import _cmd_scenario_harness

        args = _ns(
            repo=tmp_path,
            protocol=None,
            prior_artifacts=None,
            categories=None,
            output_dir=tmp_path / "out",
            strict=True,
        )
        with pytest.raises(SystemExit):
            _cmd_scenario_harness(args)

    def test_scenario_harness_skip_markdown(self, tmp_path, capsys):
        from audit_core.cli import _cmd_scenario_harness

        args = _ns(
            repo=tmp_path,
            protocol=None,
            prior_artifacts=None,
            categories=None,
            output_dir=tmp_path / "out",
            skip_markdown=True,
        )
        _cmd_scenario_harness(args)
        out_dir = tmp_path / "out" / "p2_threat_modeling"
        assert (out_dir / "scenario-harnesses.json").exists()
        # Markdown sibling should NOT exist because render sees unknown filename
        # and the _emit markdown=False prevents it


# ═══════════════════════════════════════════════════════════════════════
# J. Model dataclass checks
# ═══════════════════════════════════════════════════════════════════════


class TestScenarioHarnessModels:
    def test_harness_scenario_defaults(self):
        from audit_core.models import HarnessScenario
        sc = HarnessScenario()
        assert sc.id == ""
        assert sc.severity == "medium"
        assert sc.setupSteps == []
        assert sc.framework == ""

    def test_scenario_harness_input_defaults(self):
        from audit_core.models import ScenarioHarnessInput
        inp = ScenarioHarnessInput()
        assert inp.protocol == ""
        assert inp.priorArtifacts == []

    def test_scenario_harness_report_to_dict(self):
        from audit_core.models import HarnessScenario, ScenarioHarnessReport
        report = ScenarioHarnessReport(
            scenarios=[HarnessScenario(id="H-1", title="Test")],
            summary="1 scenario",
        )
        d = report.to_dict()
        assert isinstance(d, dict)
        assert len(d["scenarios"]) == 1
        assert d["scenarios"][0]["id"] == "H-1"
