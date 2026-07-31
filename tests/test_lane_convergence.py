"""Independent-lane convergence over Phase-4 findings. (#3299)

The fixture is the Connext NXTP run the issue reports: seven lanes over the same
source, five of them describing the ``cancel()`` wrong-asset drain in five
different ways, and ``fulfill()`` hosting two genuinely separate bugs that must
*not* be merged.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p4_manual_review.lane_convergence import (
    build_convergence,
    cluster_findings,
    mechanism_signature,
    resolve_functions,
    run_lane_convergence,
)

TM = "contracts/TransactionManager.sol"

# Five lanes, five wordings, one bug — the cluster that must collapse.
CANCEL_BUG = [
    {
        "id": "F-001", "lane": "accounting", "severity": "Critical", "line": 620,
        "file": TM,
        "title": "cancel() refunds using receivingAssetId on the sending chain",
        "description": "The relayer fee is paid out in receivingAssetId even on "
                       "the sending side, draining the wrong asset's balance.",
    },
    {
        "id": "F-002", "lane": "business-logic", "severity": "High", "line": 618,
        "file": TM,
        "title": "Asset-id confusion in cancel",
        "description": "cancel() picks the wrong token for the relayer payout.",
    },
    {
        "id": "F-003", "lane": "access-control", "severity": "High", "line": 624,
        "file": TM,
        "title": "Relayer fee paid from the wrong asset balance",
        "description": "Sending-chain cancel settles in the receiving asset id.",
    },
    {
        "id": "F-004", "lane": "cross-chain", "severity": "Critical", "line": 621,
        "file": TM,
        "title": "Wrong chain's asset used to settle cancel",
        "description": "The wrong asset is transferred on the sending chain.",
    },
    {
        "id": "F-005", "lane": "mev-ordering", "severity": "Medium", "line": 619,
        "file": TM,
        "title": "cancel pays relayer in mismatched asset",
        "description": "Wrong token leaves the contract on cancel.",
    },
]

# One function, two separately fixable bugs — the split that must survive.
FULFILL_BUGS = [
    {
        "id": "F-010", "lane": "reentrancy-composition", "severity": "Critical",
        "file": TM, "line": 500,
        "title": "fulfill() pays toSend two or three times",
        "description": "Along the try/catch failure path the payout runs twice; "
                       "with the fallback it can run 3x.",
    },
    {
        "id": "F-011", "lane": "accounting", "severity": "Critical",
        "file": TM, "line": 508,
        "title": "fulfill() double payout",
        "description": "toSend is transferred again after the catch block.",
    },
    {
        "id": "F-012", "lane": "upgradeability", "severity": "Medium",
        "file": TM, "line": 504,
        "title": "Dangling allowance left after fulfill()",
        "description": "The approve() granted before the external call is never "
                       "reset to zero, leaving a residual approval.",
    },
]

# One lane, Critical, nobody else — the false-positive shape.
SINGLETON = [
    {
        "id": "F-020", "lane": "oracle-pricing", "severity": "Critical",
        "file": "contracts/PriceOracle.sol", "line": 42,
        "title": "Spot price used without a TWAP",
        "description": "Price feed can be manipulated within a block.",
    },
]


class TestMechanismSignature:
    def test_recognises_shared_mechanism_across_wordings(self) -> None:
        a = mechanism_signature(CANCEL_BUG[0]["title"], CANCEL_BUG[0]["description"])
        b = mechanism_signature(CANCEL_BUG[4]["title"], CANCEL_BUG[4]["description"])
        assert "wrong-asset" in a and "wrong-asset" in b

    def test_separates_double_spend_from_allowance(self) -> None:
        double = mechanism_signature(
            FULFILL_BUGS[0]["title"], FULFILL_BUGS[0]["description"],
        )
        allowance = mechanism_signature(
            FULFILL_BUGS[2]["title"], FULFILL_BUGS[2]["description"],
        )
        assert "double-spend" in double
        assert "dangling-allowance" in allowance
        assert not (double & allowance)

    def test_unknown_wording_yields_an_empty_signature(self) -> None:
        assert mechanism_signature("something odd happens here") == frozenset()


class TestClustering:
    def test_five_wordings_of_one_bug_collapse(self) -> None:
        """The acceptance case: the five differently-worded descriptions of the
        `cancel()` bug become one cluster."""
        clusters = cluster_findings(CANCEL_BUG)
        assert len(clusters) == 1
        c = clusters[0]
        assert set(c["findingIds"]) == {f"F-00{i}" for i in range(1, 6)}
        assert c["convergence"] == 5
        assert len(c["foundByLanes"]) == 5

    def test_two_bugs_in_one_function_stay_separate(self) -> None:
        """`fulfill()` hosts the double payout and the dangling allowance —
        related, separately fixable, and correctly two findings."""
        clusters = cluster_findings(FULFILL_BUGS)
        by_mech = {frozenset(c["mechanisms"]): c for c in clusters}
        assert len(clusters) == 2
        double = next(c for c in clusters if "double-spend" in c["mechanisms"])
        allowance = next(
            c for c in clusters if "dangling-allowance" in c["mechanisms"]
        )
        assert set(double["findingIds"]) == {"F-010", "F-011"}
        assert allowance["findingIds"] == ["F-012"]
        assert by_mech  # signatures are disjoint, so the dict keys are distinct

    def test_convergence_counts_lanes_not_rows(self) -> None:
        """One lane recording the same bug three times is one perspective."""
        rows = [
            {**CANCEL_BUG[0], "id": f"F-10{i}", "lane": "accounting"}
            for i in range(3)
        ]
        clusters = cluster_findings(rows)
        assert len(clusters) == 1
        assert len(clusters[0]["findingIds"]) == 3
        assert clusters[0]["convergence"] == 1

    def test_different_files_never_merge(self) -> None:
        rows = [
            dict(CANCEL_BUG[0]),
            {**CANCEL_BUG[1], "file": "contracts/Other.sol"},
        ]
        assert len(cluster_findings(rows)) == 2

    def test_distant_lines_in_one_file_do_not_merge(self) -> None:
        rows = [
            dict(CANCEL_BUG[0]),
            {**CANCEL_BUG[1], "line": 2000},
        ]
        assert len(cluster_findings(rows)) == 2

    def test_resolved_function_merges_across_the_line_window(self) -> None:
        """When the enclosing function is known, two lanes citing statements far
        apart inside it still converge."""
        rows = [
            dict(CANCEL_BUG[0]),
            {**CANCEL_BUG[1], "line": 700},
        ]
        fn = {"F-001": "cancel", "F-002": "cancel"}
        assert len(cluster_findings(rows, function_of=fn)) == 1

    def test_clustering_is_deterministic(self) -> None:
        a = cluster_findings(list(reversed(CANCEL_BUG + FULFILL_BUGS)))
        b = cluster_findings(CANCEL_BUG + FULFILL_BUGS)
        assert [c["findingIds"] for c in a] == [c["findingIds"] for c in b]


class TestRankingAndRefutation:
    def test_queue_is_ranked_by_convergence(self) -> None:
        result = build_convergence(CANCEL_BUG + FULFILL_BUGS + SINGLETON,
                                   lanes_dispatched=7)
        convergences = [q["convergence"] for q in result["queue"]]
        assert convergences == sorted(convergences, reverse=True)
        assert result["queue"][0]["convergence"] == 5

    def test_convergence_outranks_a_lane_severity_guess(self) -> None:
        """The singleton Critical must not sit above the 5-lane cluster just
        because one lane called it Critical."""
        result = build_convergence(CANCEL_BUG + SINGLETON, lanes_dispatched=7)
        ranks = {q["clusterId"]: q["rank"] for q in result["queue"]}
        singleton = next(
            c for c in result["clusters"] if c["findingIds"] == ["F-020"]
        )
        cancel = next(c for c in result["clusters"] if len(c["findingIds"]) == 5)
        assert ranks[cancel["clusterId"]] < ranks[singleton["clusterId"]]

    def test_singleton_high_severity_routed_to_refutation(self) -> None:
        result = build_convergence(CANCEL_BUG + SINGLETON, lanes_dispatched=7)
        refuted = {c["findingIds"][0] for c in result["refutationQueue"]}
        assert refuted == {"F-020"}
        assert result["queue"][-1]["action"] == "refute"

    def test_converged_clusters_are_promoted_not_refuted(self) -> None:
        result = build_convergence(CANCEL_BUG, lanes_dispatched=7)
        assert result["clusters"][0]["refutationRecommended"] is False
        assert result["queue"][0]["action"] == "promote"

    def test_single_lane_run_says_convergence_is_not_a_signal(self) -> None:
        """One lane cannot agree with anything; reporting 'convergence 1' with no
        caveat would read as a verdict rather than an absent measurement."""
        rows = [{**f, "lane": "accounting"} for f in CANCEL_BUG]
        result = build_convergence(rows)
        assert result["summary"]["independentLanes"] is False
        assert any("not a signal" in n for n in result["summary"]["notes"])

    def test_unattributed_findings_are_called_out(self) -> None:
        rows = [dict(CANCEL_BUG[0]), {**CANCEL_BUG[1], "lane": ""}]
        result = build_convergence(rows)
        assert result["summary"]["unattributedFindings"] == 1
        assert any("no lane" in n for n in result["summary"]["notes"])


class TestFunctionResolution:
    def test_resolves_the_enclosing_function(self, tmp_path: Path) -> None:
        src = tmp_path / TM
        src.parent.mkdir(parents=True)
        src.write_text(
            "contract TM {\n"
            "  function prepare() external {\n"
            "    doThing();\n"
            "  }\n"
            "  function cancel() external {\n"
            "    payout();\n"
            "  }\n"
            "}\n"
        )
        got = resolve_functions(
            tmp_path,
            [{"id": "F-001", "file": TM, "line": 3},
             {"id": "F-002", "file": TM, "line": 6}],
        )
        assert got == {"F-001": "prepare", "F-002": "cancel"}

    def test_missing_source_degrades_silently(self, tmp_path: Path) -> None:
        assert resolve_functions(tmp_path, [{"id": "F-1", "file": TM, "line": 3}]) == {}

    def test_no_repo_degrades_silently(self) -> None:
        assert resolve_functions(None, [{"id": "F-1", "file": TM, "line": 3}]) == {}


class TestArtifactRoundTrip:
    def _write(self, out: Path, findings: list[dict]) -> None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "findings.json").write_text(
            json.dumps({"findings": findings, "notes": ""}, indent=2)
        )

    def test_writes_the_artifact_and_annotates_findings(self, tmp_path: Path) -> None:
        out = tmp_path / "p4_manual_review"
        self._write(out, CANCEL_BUG + SINGLETON)

        run_lane_convergence(out, lanes_dispatched=7)

        artifact = json.loads((out / "lane-convergence.json").read_text())
        assert artifact["summary"]["maxConvergence"] == 5

        findings = json.loads((out / "findings.json").read_text())["findings"]
        by_id = {f["id"]: f for f in findings}
        assert by_id["F-001"]["convergence"] == 5
        assert len(by_id["F-001"]["foundByLanes"]) == 5
        assert by_id["F-020"]["refutationRecommended"] is True

    def test_annotation_preserves_unknown_keys(self, tmp_path: Path) -> None:
        """A finding's #1292 lineage trail (and anything else riding along) must
        survive the back-annotation."""
        out = tmp_path / "p4_manual_review"
        rows = [{**CANCEL_BUG[0], "lineage": [{"phase": "p4", "event": "detected"}]}]
        self._write(out, rows)

        run_lane_convergence(out)

        got = json.loads((out / "findings.json").read_text())["findings"][0]
        assert got["lineage"] == [{"phase": "p4", "event": "detected"}]
        assert got["convergence"] == 1

    def test_absent_findings_file_is_not_a_crash(self, tmp_path: Path) -> None:
        out = tmp_path / "p4_manual_review"
        result = run_lane_convergence(out)
        assert result["summary"]["findings"] == 0
        assert (out / "lane-convergence.json").is_file()
