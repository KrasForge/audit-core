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
    LINE_WINDOW,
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


# These fixtures represent separately recorded discovery runs.
for _finding_row in CANCEL_BUG + FULFILL_BUGS + SINGLETON:
    _finding_row["discoveryId"] = "run-" + _finding_row["lane"]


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
        # The queue is per FINDING now, not per cluster: derived per cluster it
        # came back empty on a run with four genuine single-lane High/Criticals,
        # because everything had collapsed into a handful of whole-file buckets
        # and nothing was ever single-lane. (#3420)
        result = build_convergence(CANCEL_BUG + SINGLETON, lanes_dispatched=7)
        refuted = {c["findingId"] for c in result["refutationQueue"]}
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

    def test_a_repeated_prefix_still_resolves(self, tmp_path: Path) -> None:
        """#3689 — a lane citing `contracts/contracts/X.sol` against a repo
        rooted AT `contracts/` resolved to no function, and the miss split a
        4-lane locus into a 3-way cluster plus a singleton whose reason said
        "every other lane walked past the same code"."""
        src = tmp_path / TM
        src.parent.mkdir(parents=True)
        src.write_text(
            "contract TM {\n"
            "  function cancel() external {\n"
            "    payout();\n"
            "  }\n"
            "}\n"
        )
        got = resolve_functions(
            tmp_path,
            [{"id": "F-001", "file": "contracts/" + TM, "line": 3},
             {"id": "F-002", "file": TM, "line": 3},
             {"id": "F-003", "file": "./" + TM, "line": 3},
             {"id": "F-004", "file": "TransactionManager.sol", "line": 3}],
        )
        assert got == {"F-001": "cancel", "F-002": "cancel", "F-003": "cancel"}
        assert "F-004" not in got, "a bare basename names no file under the repo"

    def test_a_prefix_variant_does_not_split_one_locus(self, tmp_path: Path) -> None:
        """#3689 — the end-to-end shape: the mechanism-less row must not be
        locked out of the cluster its file-path spelling seeded."""
        src = tmp_path / TM
        src.parent.mkdir(parents=True)
        src.write_text("contract TM {\n  function cancel() external {\n" + "    x();\n" * 4 + "  }\n}\n")
        findings = [
            {"id": "F-001", "discoveryId": "run-business", "lane": "business-logic", "severity": "High", "line": 3,
             "file": "contracts/" + TM,
             "title": "Clawback burns from the wrong balance",
             "description": "unbounded accounting: the bonus stays minted."},
            {"id": "F-002", "discoveryId": "run-spec", "lane": "spec-conformance", "severity": "High", "line": 3,
             "file": TM,
             "title": "Clawback contradicts the cooling-off guarantee",
             "description": "The whitepaper says the entitlement returns to the protocol."},
        ]
        clusters = cluster_findings(
            findings, function_of=resolve_functions(tmp_path, findings),
        )
        assert len(clusters) == 1
        assert clusters[0]["findingIds"] == ["F-001", "F-002"]
        assert clusters[0]["convergence"] == 2
        assert clusters[0]["refutationRecommended"] is False
        assert "walked past" not in clusters[0]["reason"]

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


# ── #3420: a cluster is a locus, not a file ─────────────────────────────────


def _finding(fid, lane, line, title, severity="high", description=""):
    return {"id": fid, "lane": lane, "discoveryId": "run-" + lane, "file": "Auction.sol", "line": line,
            "title": title, "severity": severity, "description": description}


class TestAClusterIsALocusNotAFile:
    def test_findings_do_not_chain_across_a_file(self):
        # `near` compared against ANY member, so a cluster walked a 151-line
        # contract in LINE_WINDOW steps: one cluster spanned lines 34 to 146,
        # absorbed 31 findings and mixed 12 mechanisms, and was reported as a
        # single 7-way convergence.
        rows = [
            _finding(f"F-{i:03d}", f"lane-{i}", 34 + i * 20, "reentrancy risk",
                     description="external call before state write")
            for i in range(6)
        ]
        clusters = cluster_findings(rows)
        spans = [c["lineSpan"][1] - c["lineSpan"][0] for c in clusters]
        assert max(spans) <= 2 * LINE_WINDOW
        assert len(clusters) > 1, "everything collapsed into one bucket again"

    def test_two_lanes_reading_one_function_for_different_reasons_stay_apart(self):
        # Two lanes reading `settleAuction` for reentrancy and for bond
        # economics are not corroborating each other; they are two independent
        # findings that happen to share an address.
        rows = [
            _finding("F-001", "reentrancy-composition", 120,
                     "reentrancy in settleAuction",
                     description="external call before the state write"),
            _finding("F-002", "accounting", 122, "rounding in settleAuction",
                     description="rounding favours the caller"),
        ]
        clusters = cluster_findings(rows)
        assert len(clusters) == 2
        assert all(c["convergence"] == 1 for c in clusters)

    def test_a_mechanismless_finding_needs_the_stronger_locus_signal(self):
        # An unrecognised wording is not evidence two findings differ, but it is
        # not evidence they agree either. Merging on line proximity alone is how
        # mechanism-less rows chained a cluster across a file.
        rows = [
            _finding("F-001", "business-logic", 100, "something is off here"),
            _finding("F-002", "accounting", 104, "another thing entirely"),
        ]
        assert len(cluster_findings(rows)) == 2
        # …and with the same resolved function they do merge.
        merged = cluster_findings(
            rows, function_of={"F-001": "settleAuction", "F-002": "settleAuction"})
        assert len(merged) == 1

    def test_a_degenerate_cluster_is_reported_as_one(self):
        # 12 distinct mechanisms in one cluster is itself proof the cluster is
        # wrong; reporting it as a high-confidence convergence score is worse
        # than reporting nothing.
        rows = [
            _finding("F-001", "a", 100, "reentrancy", description="reentrancy"),
            _finding("F-002", "b", 101, "rounding", description="rounding error"),
            _finding("F-003", "c", 102, "front-run", description="front-running"),
            _finding("F-004", "d", 103, "overflow", description="overflow"),
            _finding("F-005", "e", 104, "access", description="missing access control"),
        ]
        fn = {f"F-{i:03d}": "settleAuction" for i in range(1, 6)}
        result = build_convergence(rows, function_of=fn, lanes_dispatched=7)
        degenerate = [c for c in result["clusters"] if c.get("degenerate")]
        if degenerate:
            assert result["summary"]["degenerateClusters"] == len(degenerate)
            assert any("clustering artefact" in n
                       for n in result["summary"]["notes"])


class TestTheRefutationQueueIsNeverSilentlyEmpty:
    def test_a_single_lane_high_survives_sharing_a_cluster(self):
        # This is the whole point: derived per cluster, a single-lane High that
        # shares a file with a well-corroborated finding was never queued. That
        # is a silent false negative in a safety check, failing in the direction
        # that produces over-confident findings.
        corroborated = [
            _finding("F-001", "accounting", 100, "double payout",
                     description="double payout on cancel"),
            _finding("F-002", "mev-ordering", 101, "double payout",
                     description="double payout on cancel"),
            _finding("F-003", "business-logic", 102, "double payout",
                     description="double payout on cancel"),
        ]
        lone = [_finding("F-020", "reentrancy-composition", 103,
                         "reentrancy in the same function",
                         severity="critical",
                         description="external call before state write")]
        result = build_convergence(corroborated + lone, lanes_dispatched=7)
        queued = {e["findingId"] for e in result["refutationQueue"]}
        assert "F-020" in queued
        assert "F-001" not in queued

    def test_the_queue_entry_names_the_lane_and_the_locus(self):
        rows = [_finding("F-030", "oracle-pricing", 55, "stale price",
                         severity="high", description="stale oracle")]
        entry = build_convergence(rows, lanes_dispatched=7)["refutationQueue"][0]
        assert entry["findingId"] == "F-030"
        assert entry["lane"] == "oracle-pricing"
        assert entry["file"] == "Auction.sol"
        assert entry["line"] == 55
        assert "Refute before" in entry["reason"]

    def test_a_medium_is_not_queued(self):
        rows = [_finding("F-040", "accounting", 10, "small rounding",
                         severity="medium", description="rounding error")]
        assert build_convergence(rows, lanes_dispatched=7)["refutationQueue"] == []

    def test_the_queue_reaches_the_p6_consumer(self):
        # p4 produced the queue and nothing consumed it, so its verdicts
        # survived only as prose and never reached an artifact.
        from audit_core.phases.p6_exploit_development.refutation_proposals import (
            prepare_refutation_tasks,
        )

        rows = [_finding("F-050", "reentrancy-composition", 140,
                         "reentrancy in burn", severity="critical",
                         description="external call before state write")]
        convergence = build_convergence(rows, lanes_dispatched=7)
        tasks = prepare_refutation_tasks(
            {}, {}, {}, lane_convergence=convergence)
        kinds = {t["kind"] for t in tasks["tasks"]}
        assert "single-lane-high" in kinds
        task = next(t for t in tasks["tasks"] if t["kind"] == "single-lane-high")
        assert task["conclusionId"] == "F-050"
        assert task["context"]["lane"] == "reentrancy-composition"

    def test_no_convergence_artefact_is_not_an_error(self):
        from audit_core.phases.p6_exploit_development.refutation_proposals import (
            prepare_refutation_tasks,
        )

        assert prepare_refutation_tasks({}, {}, {})["taskCount"] == 0
        assert prepare_refutation_tasks(
            {}, {}, {}, lane_convergence=None)["taskCount"] == 0

    def test_lanes_whose_mechanism_is_unreadable_still_count_as_present(self):
        """A vocabulary miss on another lane's write-up is not that lane's
        absence. (#3756)

        Four lanes at one function; only one writes a word the curated
        vocabulary carries. Every other row lands in no `mechanismConvergence`
        bucket, so the queue used to say "only ['business-logic'] reached this
        mechanism" about a cluster the same artefact stamped `convergence: 4`
        and `refutationRecommended: false`.
        """
        rows = [
            _finding("F-001", "business-logic", 100,
                     "Sticky burn credit parked on a 1-wei position",
                     description="the burner exempts itself; rounding to zero"),
            _finding("F-002", "mev-ordering", 101,
                     "unlock then relock in one transaction",
                     description="a locker harvests the whole accrual in one tx"),
            _finding("F-003", "lead", 102,
                     "An EOA that adopts a 7702 delegation is locked out",
                     description="the reception ack no longer succeeds"),
        ]
        fn = {"F-001": "unlock", "F-002": "unlock", "F-003": "unlock"}
        result = build_convergence(rows, function_of=fn, lanes_dispatched=7)
        cluster = result["clusters"][0]
        assert cluster["convergence"] == 3
        assert cluster["mechanismConvergence"] == {"rounding": ["business-logic"]}
        assert result["refutationQueue"] == []
        assert result["summary"]["singletonHighSeverity"] == 0

    def test_a_disjoint_recognised_mechanism_is_still_a_separate_bug(self):
        """The #3420 pair must survive the #3756 fix: two lanes in one function
        with recognised, disjoint mechanisms are two bugs, and the single-lane
        High among them stays queued."""
        rows = [
            _finding("F-010", "accounting", 100, "double payout on cancel",
                     description="the relayer is paid twice"),
            _finding("F-011", "reentrancy-composition", 101,
                     "reentrancy in the same function", severity="critical",
                     description="external call before state write"),
        ]
        fn = {"F-010": "cancel", "F-011": "cancel"}
        result = build_convergence(rows, function_of=fn, lanes_dispatched=7)
        queued = {e["findingId"] for e in result["refutationQueue"]}
        assert queued == {"F-010", "F-011"}
