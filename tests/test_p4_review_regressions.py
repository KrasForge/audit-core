"""Regressions for four Phase-4 recording / convergence defects.

Each test is the reproduction the defect was found with: the observed value it
pins is the one the broken code produced, asserted the other way round.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phases.p4_manual_review.finding_proposals import (
    apply_finding_proposals,
)
from audit_core.phases.p4_manual_review.finding_shards import (
    merge_lane_shards,
    read_shard,
    shard_dir,
)
from audit_core.phases.p4_manual_review.lane_convergence import (
    build_convergence,
    cluster_findings,
)
from audit_core.phases.p4_manual_review.manual_findings import (
    add_finding,
    add_suspicious_site,
    add_untested_invariant,
    promote_to_exploit_candidate,
)


def _findings(out: Path) -> list[dict]:
    return json.loads((out / "findings.json").read_text())["findings"]


# ── lane convergence: same basename, different directories ───────────────


def _vault_pair(second_file: str) -> list[dict]:
    return [
        {"id": "F-001", "lane": "accounting", "severity": "high",
         "title": "rounding error in withdraw lets user drain shares",
         "file": "src/v1/Vault.sol", "line": 100,
         "description": "rounding down in share conversion"},
        {"id": "F-002", "lane": "oracle-pricing", "severity": "medium",
         "title": "rounding error in withdraw",
         "file": second_file, "line": 105,
         "description": "rounding down in share conversion"},
    ]


def test_same_basename_in_different_directories_is_not_one_locus() -> None:
    findings = _vault_pair("src/v2/Vault.sol")
    clusters = cluster_findings(findings)
    assert sorted(c["findingIds"] for c in clusters) == [["F-001"], ["F-002"]]
    queued = [e["findingId"] for e in build_convergence(findings)["refutationQueue"]]
    assert queued == ["F-001"], "a single-lane High must still be refuted"


def test_prefix_spellings_of_one_file_still_converge() -> None:
    base = {"severity": "high", "title": "rounding error in withdraw",
            "description": "rounding down in share conversion", "line": 10}
    findings = [
        {**base, "id": "F-001", "lane": "accounting", "file": "contracts/Vault.sol"},
        {**base, "id": "F-002", "lane": "oracle-pricing", "file": "./contracts/Vault.sol"},
        {**base, "id": "F-003", "lane": "business-logic", "file": "/abs/repo/contracts/Vault.sol"},
        {**base, "id": "F-004", "lane": "mev-ordering", "file": "Vault.sol"},
    ]
    clusters = cluster_findings(findings)
    assert len(clusters) == 1
    assert clusters[0]["convergence"] == 4


def test_ambiguous_bare_basename_does_not_bridge_two_files() -> None:
    findings = _vault_pair("src/v2/Vault.sol") + [
        {"id": "F-003", "lane": "business-logic", "severity": "low",
         "title": "rounding error in withdraw", "file": "Vault.sol", "line": 102,
         "description": "rounding down in share conversion"},
    ]
    for c in cluster_findings(findings):
        assert not {"F-001", "F-002"} <= set(c["findingIds"])


# ── lane shards: validate at the call, keep what failed to replay ────────


def test_shard_branch_rejects_an_off_ladder_severity_at_the_call(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not on the ladder"):
        add_finding(tmp_path, lane_shard="accounting", lane="accounting",
                    severity="severe", title="drain via rounding", file="A.sol", line=1)
    with pytest.raises(ValueError, match="not on the ladder"):
        add_suspicious_site(tmp_path, lane_shard="accounting", file="A.sol",
                            function="f", reason="r", severity="severe")
    with pytest.raises(ValueError, match="not on the ladder"):
        promote_to_exploit_candidate(tmp_path, lane_shard="accounting",
                                     findingId="L-001", severity="severe")
    assert merge_lane_shards(tmp_path).status == "no-shards"


def test_shard_branch_rejects_an_unknown_argument_at_the_call(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        add_untested_invariant(tmp_path, lane_shard="accounting",
                               description="d", bogus_field="x")


def test_shard_branch_folds_severity_like_the_direct_path(tmp_path: Path) -> None:
    add_finding(tmp_path, lane_shard="accounting", lane="accounting",
                severity="Info", title="t", file="A.sol", line=1)
    merge_lane_shards(tmp_path)
    assert [f["severity"] for f in _findings(tmp_path)] == ["informational"]


def test_merge_keeps_records_that_failed_to_replay(tmp_path: Path) -> None:
    add_finding(tmp_path, lane_shard="accounting", lane="accounting",
                severity="high", title="good", file="A.sol", line=1)
    add_finding(tmp_path, lane_shard="accounting", lane="accounting",
                severity="high", title="bad", file="A.sol", line=2)
    (path,) = shard_dir(tmp_path).glob("*.json")
    # A shard is written by another process; simulate one whose record the
    # recorder will reject at replay (an older writer, a hand edit).
    raw = json.loads(path.read_text())
    raw["records"][1]["fields"]["severity"] = "severe"
    path.write_text(json.dumps(raw))

    merged = merge_lane_shards(tmp_path)
    assert merged.findings == 1 and merged.degraded
    assert [f["title"] for f in _findings(tmp_path)] == ["good"]

    kept = read_shard(path)
    assert kept is not None, "the failed record must survive the merge"
    assert [r.fields.get("title") for r in kept.records] == ["bad"]

    # Fix it and re-merge: the failed record lands, the good one is not doubled.
    raw = json.loads(path.read_text())
    raw["records"][0]["fields"]["severity"] = "medium"
    path.write_text(json.dumps(raw))
    again = merge_lane_shards(tmp_path)
    assert again.findings == 1 and not again.degraded
    assert sorted(f["title"] for f in _findings(tmp_path)) == ["bad", "good"]
    assert not list(shard_dir(tmp_path).glob("*.json"))


def test_kept_promotion_keeps_pointing_at_its_merged_finding(tmp_path: Path) -> None:
    add_finding(tmp_path, lane_shard="accounting", lane="accounting",
                severity="high", title="good", file="A.sol", line=1)
    promote_to_exploit_candidate(tmp_path, lane_shard="accounting",
                                 findingId="L-001", severity="high")
    (path,) = shard_dir(tmp_path).glob("*.json")
    raw = json.loads(path.read_text())
    raw["records"][1]["fields"]["severity"] = "severe"
    path.write_text(json.dumps(raw))

    merge_lane_shards(tmp_path)
    kept = read_shard(path)
    assert kept is not None
    (candidate,) = kept.records
    assert candidate.fields["findingId"] == "F-001"

    # A new record in the rewritten shard must not reuse the kept local key.
    add_finding(tmp_path, lane_shard="accounting", lane="accounting",
                severity="low", title="later", file="B.sol", line=3,
                )
    kept = read_shard(path)
    assert kept is not None
    ids = [r.localId for r in kept.records]
    assert len(ids) == len(set(ids))


# ── apply_finding_proposals: id floor and severity ladder ────────────────


def test_proposals_do_not_reissue_a_retired_finding_id(tmp_path: Path) -> None:
    for i in range(1, 4):
        add_finding(tmp_path, lane="accounting", severity="high",
                    title=f"bug {i}", file="A.sol", line=i * 10)
    path = tmp_path / "findings.json"
    data = json.loads(path.read_text())
    data["findings"] = [f for f in data["findings"] if f["id"] != "F-003"]
    path.write_text(json.dumps(data))

    apply_finding_proposals(
        [{"title": "new unrelated bug", "file": "B.sol", "line": 5,
          "description": "x", "severity": "medium"}],
        output_dir=tmp_path,
    )
    data = json.loads(path.read_text())
    ids = [f["id"] for f in data["findings"]]
    assert ids == ["F-001", "F-002", "F-004"]
    assert data["nextFindingSeq"] == 5


def test_proposals_fold_severity_and_skip_an_unplaceable_one(tmp_path: Path) -> None:
    result = apply_finding_proposals(
        [
            {"title": "folded", "file": "B.sol", "line": 5,
             "description": "x", "severity": "Info"},
            {"title": "bad", "file": "C.sol", "line": 7,
             "description": "y", "severity": "severe"},
            {"kind": "suspicious-site", "file": "D.sol", "function": "f",
             "reason": "r", "severity": "severe"},
            {"title": "after", "file": "E.sol", "line": 9,
             "description": "z", "severity": "High"},
        ],
        output_dir=tmp_path,
    )
    rows = {f["title"]: f["severity"] for f in _findings(tmp_path)}
    assert rows == {"folded": "informational", "after": "high"}
    reasons = [s["reason"] for s in result["skipped"]]
    assert len(reasons) == 2 and all("not on the ladder" in r for r in reasons)
    assert not (tmp_path / "suspicious-sites.json").exists()
