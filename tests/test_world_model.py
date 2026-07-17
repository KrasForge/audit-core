"""Tests for the cross-chain world model: message catalog + cross-instance
invariants (#1977) and the two-instance harness scaffold."""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling.world_model import (
    run_cross_instance_invariants,
    run_message_catalog,
)
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    run_two_instance_harness,
)

_CODE_SCAN = {
    "messagePatterns": [
        {"pattern": "send", "contract": "OApp", "function": "sendBorrow",
         "file": "src/OApp.sol", "line": 10},
        {"pattern": "encode", "file": "src/OApp.sol", "line": 9,
         "snippet": "abi.encode(borrower, amount)"},
        {"pattern": "receive", "contract": "OApp", "function": "_lzReceive",
         "file": "src/OApp.sol", "line": 50},
        {"pattern": "nonce-check", "file": "src/OApp.sol", "line": 52},
        {"pattern": "verify", "file": "src/OApp.sol", "line": 51},
    ],
    "oappFeatures": [{"feature": "hasOrderedNonce"}],
    "bugCandidates": [],
}

_DSET = {
    "sameAddressMap": [{"address": "0x11", "chains": ["arbitrum", "ethereum"]}],
    "chains": [{"name": "ethereum"}, {"name": "arbitrum"}],
}


class TestMessageCatalog:
    def test_builds_typed_edges(self):
        mc = run_message_catalog("/tmp", code_scan=_CODE_SCAN)
        assert mc["sendSites"] == 1 and mc["receiveSites"] == 1
        e = mc["edges"][0]
        assert e["srcFunction"] == "sendBorrow"
        assert e["dstHandler"] == "_lzReceive"
        assert "encode" in e["payloadShape"] or e["payloadShape"] != "opaque"

    def test_delivery_semantics_from_patterns(self):
        mc = run_message_catalog("/tmp", code_scan=_CODE_SCAN)
        e = mc["edges"][0]
        assert e["ordered"] is True          # hasOrderedNonce feature
        assert e["replayProtected"] is True  # nonce-check present, no bug
        assert e["peerAuthenticated"] is True  # verify present, no missing-peer bug

    def test_missing_replay_protection_reflected(self):
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "receive", "contract": "O", "function": "r",
                 "file": "a.sol", "line": 2},
            ],
            "oappFeatures": [],
            "bugCandidates": [{"category": "no-replay-protection"}],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert mc["edges"][0]["replayProtected"] is False

    def test_send_without_handler_is_cross_instance(self):
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
            ],
            "oappFeatures": [], "bugCandidates": [],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert mc["crossInstanceSends"] == ["O.s"]
        assert mc["edges"][0]["dstContract"] == "(other instance)"

    def test_no_patterns_empty_catalog(self):
        mc = run_message_catalog(
            "/tmp", code_scan={"messagePatterns": [], "oappFeatures": [],
                               "bugCandidates": []},
        )
        assert mc["edges"] == [] and mc["sendSites"] == 0


class TestCrossInstanceInvariants:
    def test_five_families_for_multi_instance(self):
        mc = run_message_catalog("/tmp", code_scan=_CODE_SCAN)
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET, message_catalog=mc,
        )
        families = {i["family"] for i in xi["invariants"]}
        assert families == {
            "conservation", "valuation-coherence", "ordering-atomicity",
            "round-trip-mirror", "message-liveness",
        }
        assert xi["instanceCount"] == 2

    def test_conservation_covers_graded_highs(self):
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET,
            message_catalog={"edges": [{"id": "MSG-001"}]},
        )
        cons = next(i for i in xi["invariants"] if i["family"] == "conservation")
        assert "H-3" in cons["coversExamples"]
        assert cons["expression"]

    def test_single_instance_gets_none(self):
        xi = run_cross_instance_invariants(
            "/tmp",
            deployment_set={"sameAddressMap": [], "chains": [{"name": "ethereum"}]},
            message_catalog={"edges": []},
        )
        assert xi["invariants"] == []
        assert xi["instanceCount"] < 2

    def test_liveness_only_with_messages(self):
        # multi-instance by same-address map but NO message surface -> no
        # message-liveness / round-trip-mirror families.
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET, message_catalog={"edges": []},
        )
        families = {i["family"] for i in xi["invariants"]}
        assert "message-liveness" not in families
        assert "round-trip-mirror" not in families
        assert "conservation" in families


class TestTwoInstanceHarness:
    def test_scaffolds_and_writes_valid_sol(self, tmp_path):
        (tmp_path / "src").mkdir()
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET,
            message_catalog={"edges": [{"id": "MSG-001"}]},
        )
        h = run_two_instance_harness(
            tmp_path, cross_instance_invariants=xi, deployment_set=_DSET,
            fingerprint={"primaryContract": "LendVault"},
        )
        assert h["status"] == "scaffolded"
        assert h["scaffoldPath"]
        assert set(h["relayerAdversary"]) == {
            "delay", "reorder", "drop", "duplicate", "replay",
        }
        src = (tmp_path / h["scaffoldPath"]).read_text()
        assert src.count("{") == src.count("}")  # brace-balanced
        assert "MockRelayer" in src and "invariant_conservationAcrossInstances" in src
        assert h["wiringTodos"]  # scaffolded != verified

    def test_skip_tools_writes_no_sol(self, tmp_path):
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET,
            message_catalog={"edges": [{"id": "MSG-001"}]},
        )
        h = run_two_instance_harness(
            tmp_path, cross_instance_invariants=xi, skip_tools=True,
        )
        assert h["generatedFiles"] == []
        assert not (tmp_path / "test" / "audit-core").exists()

    def test_not_applicable_for_single_instance(self, tmp_path):
        h = run_two_instance_harness(
            tmp_path, cross_instance_invariants={"invariants": []},
            message_catalog={"edges": []},
        )
        assert h["generatedFiles"] == []
        assert "not applicable" in h["notes"]


def test_producers_write_artifacts(tmp_path):
    out = tmp_path / "out"
    run_message_catalog("/tmp", code_scan=_CODE_SCAN, output_dir=out)
    run_cross_instance_invariants(
        "/tmp", deployment_set=_DSET,
        message_catalog=json.loads((out / "message-catalog.json").read_text()),
        output_dir=out,
    )
    assert json.loads((out / "message-catalog.json").read_text())["edges"]
    assert json.loads(
        (out / "cross-instance-invariants.json").read_text()
    )["invariants"]
