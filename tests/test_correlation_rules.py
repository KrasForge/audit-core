"""Tests for the declarative cross-phase correlation pilot (#1987)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.correlation_rules import (
    correlate,
    threat_scope_files,
)


def _by_id(decisions) -> dict[str, str]:
    return {d.id: d.decision for d in decisions.promoted
            + decisions.needsReview + decisions.blocked}


def test_high_signal_detector_promoted_anywhere() -> None:
    # unchecked-transfer is a _HIGH_SIGNAL_DETECTORS member — promoted even with
    # no threat-model match.
    res = correlate(
        [{"id": "F1", "file": "src/Random.sol:10", "detector": "unchecked-transfer"}],
        review_lane_files=set(), risk_cluster_files=set(),
    )
    assert [d.id for d in res.promoted] == ["F1"]
    assert any("always_promote_detector" in w for w in res.promoted[0].why)


def test_never_promote_detector_is_blocked_even_in_risk_cluster() -> None:
    res = correlate(
        [{"id": "F2", "file": "src/Vault.sol", "detector": "reentrancy-benign"}],
        risk_cluster_files={"Vault.sol"},
    )
    assert [d.id for d in res.blocked] == ["F2"]
    assert not res.promoted


def test_finding_in_review_lane_is_promoted_with_provenance() -> None:
    res = correlate(
        [{"id": "F3", "file": "src/Vault.sol:42", "detector": "some-detector"}],
        review_lane_files={"src/Vault.sol"},
    )
    assert [d.id for d in res.promoted] == ["F3"]
    assert any("threat_review_lane" in w for w in res.promoted[0].why)


def test_finding_in_risk_cluster_is_promoted() -> None:
    res = correlate(
        [{"id": "F4", "file": "Pair.sol", "detector": "d"}],
        risk_cluster_files={"Pair.sol"},
    )
    assert [d.id for d in res.promoted] == ["F4"]
    assert any("risk_cluster_file" in w for w in res.promoted[0].why)


def test_out_of_scope_ordinary_finding_needs_review() -> None:
    res = correlate(
        [{"id": "F5", "file": "src/Lonely.sol", "detector": "d"}],
        review_lane_files={"Vault.sol"}, risk_cluster_files={"Pair.sol"},
    )
    assert [d.id for d in res.needsReview] == ["F5"]
    assert not res.promoted
    assert not res.blocked


def test_mixed_batch_partitions_correctly() -> None:
    findings = [
        {"id": "A", "file": "src/Vault.sol:1", "detector": "unchecked-transfer"},
        {"id": "B", "file": "src/Vault.sol:2", "detector": "reentrancy-benign"},
        {"id": "C", "file": "src/Vault.sol:3", "detector": "d"},
        {"id": "D", "file": "src/Other.sol:4", "detector": "d"},
    ]
    res = correlate(findings, review_lane_files={"Vault.sol"})
    got = _by_id(res)
    assert got["A"] == "promote"      # high-signal
    assert got["B"] == "blocked"      # never-promote
    assert got["C"] == "promote"      # in review lane
    assert got["D"] == "needs-review"  # out of scope, ordinary


def test_threat_scope_files_extraction() -> None:
    tm = {
        "reviewQueue": [{"file": "src/Vault.sol"}, {"contracts": ["A.sol", "B.sol"]}],
        "riskClusters": [{"files": ["Pair.sol"]}],
    }
    review, clusters = threat_scope_files(tm)
    assert "src/Vault.sol" in review
    assert {"A.sol", "B.sol"} <= review
    assert "Pair.sol" in clusters


def test_correlate_from_threat_model_dict() -> None:
    tm = {"reviewQueue": [{"file": "src/Vault.sol"}]}
    res = correlate(
        [{"id": "F", "file": "src/Vault.sol:9", "detector": "d"}], tm)
    assert [d.id for d in res.promoted] == ["F"]
