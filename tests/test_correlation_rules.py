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


# ── canonical threat-model.json shapes (#2606) ───────────────────────────────

def _canonical_review_entry(entry_point: str) -> dict:
    """A reviewQueue entry with the exact fields ReviewQueueEntry defines."""
    return {
        "priority": 1, "entryPoint": entry_point, "callChain": [],
        "stateVarsReadWritten": [], "externalCalls": [],
        "accessControl": "onlyOwner", "crossFunctionDeps": [],
    }


def test_review_queue_entry_point_puts_finding_in_threat_scope() -> None:
    # A canonical threat-model.json reviewQueue entry carries only ``entryPoint``
    # — never file/files/contract/contracts/location/path — so the old key tuple
    # emitted no threat_review_lane facts and the in_threat_scope half of
    # correlation.dl was dead on every real audit: a finding sitting on the p2
    # review queue's own entry point silently fell through to needs-review. (#2606)
    tm = {
        "reviewQueue": [_canonical_review_entry("Vault.withdraw")],
        "riskClusters": [{"name": "Withdrawal accounting", "description": "",
                          "risks": [], "relatedBoundaries": []}],
    }
    res = correlate([{"id": "F1", "file": "src/Vault.sol:42", "detector": "d"}], tm)
    assert [d.id for d in res.promoted] == ["F1"]
    assert any("threat_review_lane" in w for w in res.promoted[0].why)


def test_entry_point_path_form_joins_case_insensitively() -> None:
    # ``entryPoint`` is equally often a path; the old bare-basename join key kept
    # the extension and the case, so ``src/vault.sol`` never met a finding in
    # ``contracts/Vault.sol``. Stem matching mirrors the imperative
    # match_critical_function. (#2606)
    tm = {"reviewQueue": [_canonical_review_entry("src/vault.sol")]}
    res = correlate([{"id": "F2", "file": "contracts/Vault.sol:7", "detector": "d"}], tm)
    assert [d.id for d in res.promoted] == ["F2"]


def test_risk_cluster_prose_source_reference_is_harvested() -> None:
    # RiskCluster is (name, description, risks, relatedBoundaries) — no file
    # field at all, so a cluster that explicitly names a source file in its prose
    # produced no risk_cluster_file fact and the finding it points at went
    # unpromoted. (#2606)
    tm = {"riskClusters": [{
        "name": "Oracle staleness",
        "description": "TWAP read in src/Oracle.sol lacks a freshness check",
        "risks": ["stale price accepted by Oracle.sol"], "relatedBoundaries": [],
    }]}
    res = correlate([{"id": "F3", "file": "contracts/Oracle.sol:10", "detector": "d"}], tm)
    assert [d.id for d in res.promoted] == ["F3"]
    assert any("risk_cluster_file" in w for w in res.promoted[0].why)


def test_risk_cluster_name_alone_is_not_treated_as_a_file() -> None:
    # A cluster name / trust-boundary name is free text, not a file reference;
    # promoting every finding whose stem happens to equal one would be a guessed
    # signal, and a false promotion costs an auditor as much as a missed bug —
    # so it is withheld and the finding stays queued for review. (#2606)
    tm = {"riskClusters": [{"name": "Vault", "description": "reentrancy risk",
                            "risks": [], "relatedBoundaries": ["Vault"]}]}
    res = correlate([{"id": "F4", "file": "src/Vault.sol", "detector": "d"}], tm)
    assert [d.id for d in res.needsReview] == ["F4"]
    assert not res.promoted


def test_threat_scope_files_reads_entry_points_and_prose_refs() -> None:
    # threat_scope_files must surface the references a canonical threat model
    # really carries, not only the file/contract keys it never has. (#2606)
    tm = {
        "reviewQueue": [_canonical_review_entry("Vault.withdraw")],
        "riskClusters": [{"name": "Pricing", "description": "see src/Pair.sol",
                          "risks": [], "relatedBoundaries": ["User <-> Pair"]}],
    }
    review, clusters = threat_scope_files(tm)
    assert "Vault.withdraw" in review
    assert "src/Pair.sol" in clusters
    assert "User <-> Pair" not in clusters


def _blocked_triage(lead_line: int) -> tuple[dict, dict]:
    from audit_core.phases.p3_automated_triage.correlation_rules import (
        run_correlation,
    )

    sa = {"runs": [{"findings": [{
        "id": "F1", "detector": "reentrancy-events",
        "file": "src/Vault.sol", "line": 42,
    }]}]}
    corr = run_correlation(sa).to_dict()
    triage = {"confirmedLeads": [{
        "detector": "reentrancy-events", "file": "src/Vault.sol",
        "line": lead_line,
    }], "suspicious": [], "dismissed": []}
    return corr, triage


def test_correlation_entry_carries_the_finding_line() -> None:
    """`CorrelationEntry` had no `line`, so every verdict keyed at line 0 in
    `triage_output._correlation_index` and never reached its triage row. (#3900)"""
    corr, _ = _blocked_triage(42)
    assert corr["blocked"][0]["line"] == 42


def test_blocked_verdict_reaches_the_triage_row_at_its_line() -> None:
    from audit_core.phases.p3_automated_triage.triage_output import (
        apply_correlation,
    )

    corr, triage = _blocked_triage(42)
    out = apply_correlation(triage, corr)
    assert out["confirmedLeads"] == []
    assert [d["line"] for d in out["dismissed"]] == [42]
    assert out["correlationApplied"]["blockedSuppressed"] == 1
    assert out["correlationApplied"]["disagreements"] == []


def test_blocked_verdict_does_not_reach_a_row_at_another_line() -> None:
    from audit_core.phases.p3_automated_triage.triage_output import (
        apply_correlation,
    )

    corr, triage = _blocked_triage(43)
    out = apply_correlation(triage, corr)
    assert [r["line"] for r in out["confirmedLeads"]] == [43]
    assert "correlationDecision" not in out["confirmedLeads"][0]
    assert out["dismissed"] == []
    assert out["correlationApplied"]["blockedSuppressed"] == 0
