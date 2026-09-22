"""p6: the phase that demonstrates findings could not use its own demonstrations.

Three issues from one engagement (Web3Bugs 039 / Swivel, Code4rena 2021-09),
all downstream of the same gap — nothing in p6 ever RAN a PoC, so `compiled` was
the only PoC signal the phase produced and it carries no information:

- **#3531** — `validated_findings` discarded three findings with green Foundry
  PoCs (one a High with a runnable cross-market insolvency proof) because a p4
  confidence heuristic scored their signals as insufficient. A passing PoC is
  the strongest confidence signal that exists and was not an input at all. The
  documented workaround did not work either: the promoter read the frozen
  `exploit-prep.json` snapshot, so `promote_to_exploit_candidate` had no effect.
- **#3532** — 142 reverting sentinel scaffolds written into the live Foundry
  test dir are 142 guaranteed failures in the target's working suite, and every
  promoted `poc.file` pointed at one, so the report would have shown 67 sentinel
  stubs presented as proofs.
- **#3533** — the economics lane models a flash-loan price manipulation against
  a configured USD sink, which fits no accounting-bug protocol; every quantified
  number on that run came from running the PoCs, not from the tools whose job
  that is.
"""

from __future__ import annotations

from audit_core.phases.p6_exploit_development.economic_paths import (
    poc_measured_sinks,
    run_economic_paths,
)
from audit_core.phases.p6_exploit_development.manual_exploit_development import (
    live_candidates,
    poc_run_status,
    promote_candidates,
)
from audit_core.phases.p6_exploit_development.semi_automated_validation import (
    measured_deltas,
)


def _prep(**over) -> dict:
    cand = {
        "id": "CAND-011",
        "title": "shared cToken balance across maturities",
        "sourceId": "F-011",
        "sourcePhase": "4",
        "pocScaffoldPath": "test/audit-core-poc/Exploit_CAND_011.t.sol",
        "suggestedClassification": "insolvency",
    }
    cand.update(over)
    return {"candidates": [cand]}


def _validation(*, verdict: str = "discard", poc_status: str = "") -> dict:
    data: dict = {
        "validatedCandidates": [
            {"candidateId": "CAND-011", "title": "shared cToken balance",
             "verdict": verdict, "confidenceSignals": 1,
             "notes": "insufficient confidence signals"},
        ],
    }
    if poc_status:
        data["pocRuns"] = [{
            "candidateId": "CAND-011",
            "path": "test/Exploit_CAND_011.t.sol",
            "command": "forge test --match-path test/Exploit_CAND_011.t.sol -vv",
            "status": poc_status,
            "testsExecuted": 1,
            "measuredDeltas": [
                {"label": "pool", "before": 4000.0, "after": 2964.0,
                 "delta": -1036.0},
            ],
        }]
    return data


# ── #3531 — a passing PoC outranks the confidence heuristic ─────────────


class TestPassingPocIsDecisive:

    def test_a_green_poc_is_promoted_over_a_discard_verdict(self):
        findings, discarded = promote_candidates(
            _prep(), _validation(verdict="discard", poc_status="passing"))
        assert [f.id for f in findings] == ["CAND-011"], (
            "confidence heuristics exist to rank UNDEMONSTRATED findings; they "
            "must not outrank a demonstration"
        )
        assert discarded == []
        assert findings[0].status == "proven"
        assert findings[0].poc.verified is True

    def test_without_the_poc_run_the_heuristic_still_discards(self):
        """The gate is not removed, it is out-ranked by evidence."""
        findings, discarded = promote_candidates(_prep(), _validation())
        assert findings == []
        assert [d.id for d in discarded] == ["CAND-011"]

    def test_a_failing_poc_does_not_promote(self):
        findings, discarded = promote_candidates(
            _prep(), _validation(poc_status="failing"))
        assert findings == []
        assert discarded

    def test_a_sentinel_scaffold_does_not_promote(self):
        """`not-implemented` is the state the whole sentinel problem is about."""
        findings, _ = promote_candidates(
            _prep(), _validation(poc_status="not-implemented"))
        assert findings == []

    def test_poc_run_status_is_keyed_by_candidate(self):
        assert poc_run_status(_validation(poc_status="passing"))["CAND-011"][
            "status"] == "passing"
        assert poc_run_status(None) == {}
        assert poc_run_status({"pocRuns": "nope"}) == {}


class TestLiveCandidateRecords:
    """#3531 point 2 — `exploit-prep.json` is a FROZEN snapshot, so
    `promote_to_exploit_candidate` had no route to the promotion gate."""

    def test_a_candidate_promoted_after_6a_is_judged(self):
        live = {"candidates": [
            {"findingId": "F-028", "title": "exit fee to maker", "lane": "accounting"},
        ]}
        merged = live_candidates(_prep(), live)
        assert len(merged) == 2, (
            "a finding promoted after 6A ran must be judged, not ignored"
        )

    def test_the_live_record_refreshes_the_frozen_one(self):
        live = {"candidates": [
            {"id": "CAND-011", "title": "corrected title", "severity": "high"},
        ]}
        merged = live_candidates(_prep(), live)
        assert len(merged) == 1
        assert merged[0]["title"] == "corrected title"
        # A field only 6A derives survives the refresh.
        assert merged[0]["pocScaffoldPath"]

    def test_a_blank_live_field_never_erases_a_prepped_one(self):
        live = {"candidates": [{"id": "CAND-011", "title": ""}]}
        merged = live_candidates(_prep(), live)
        assert merged[0]["title"] == "shared cToken balance across maturities"

    def test_no_live_file_is_a_no_op(self):
        assert live_candidates(_prep(), None) == _prep()["candidates"]
        assert live_candidates(_prep(), {}) == _prep()["candidates"]

    def test_a_candidate_promoted_after_6a_carries_a_usable_identity(self):
        """#3706 — being judged is not enough; it must be judgeABLE.

        A p4 record keys on `findingId` and carries no `id`, so appending it
        unchanged produced a candidate whose id was "" — and 6B stamps
        `pocRun.candidateId` from `id` while 6C's `poc_run_status`,
        `source_severities` and `source_preconditions` all look up by `id` /
        `sourceId`. Every one of those missed in silence.
        """
        live = {"candidates": [
            {"findingId": "F-030", "title": "meter omits the pending fee",
             "lane": "dynamic-analysis", "readyForPoc": True,
             "pocPath": "audit-tests/p6/pricing/O13_MeterVsSolvency.t.sol"},
        ]}
        added = [c for c in live_candidates(_prep(), live)
                 if c.get("title") == "meter omits the pending fee"]
        assert len(added) == 1
        assert added[0]["id"] == "F-030"
        assert added[0]["sourceId"] == "F-030"
        assert added[0]["sourcePhase"] == "4C"
        assert added[0]["pocPath"].endswith("O13_MeterVsSolvency.t.sol")

    def test_a_green_poc_on_a_post_6a_promotion_reaches_the_gate(self):
        """The end-to-end shape of #3706: executed, passing, still unverified.

        The candidate had no red-team verdict (6B ran before it existed), so
        only the passing-PoC rescue could promote it — and that rescue is keyed
        by candidate id too, which is what the blank id defeated.
        """
        live = {"candidates": [
            {"findingId": "F-030", "title": "meter omits the pending fee",
             "readyForPoc": True, "pocPath": "audit-tests/O13.t.sol"},
        ]}
        validation = _validation(verdict="discard", poc_status="passing")
        validation["pocRuns"].append({
            "candidateId": "F-030", "path": "audit-tests/O13.t.sol",
            "command": "forge test --match-path audit-tests/O13.t.sol -vv",
            "status": "passing", "testsExecuted": 10, "measuredDeltas": [],
        })
        findings, _ = promote_candidates(
            _prep(), validation, review_candidates=live)
        promoted = [f for f in findings if f.sourceId == "F-030"]
        assert len(promoted) == 1, (
            "a green, executed PoC on a post-6A promotion must reach the gate"
        )
        assert promoted[0].id == "F-030"
        assert promoted[0].poc.verified is True


def test_every_discard_is_logged_by_id_and_reason(capsys):
    """#3531 point 3 — a count ("67 of 70") reads as healthy filtering, which is
    how the loss of three proven bugs went unnoticed."""
    promote_candidates(_prep(), _validation())
    err = capsys.readouterr().err
    assert "DISCARDED CAND-011" in err
    assert "insufficient confidence signals" in err


# ── #3532 — a scaffold is an authoring aid, not a test ──────────────────


def test_the_repo_scaffold_is_not_collected_by_forge(tmp_path):
    from audit_core.models import ExploitCandidate
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        generate_poc_scaffolds,
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "foundry.toml").write_text('[profile.default]\ntest = "test"\n')
    cands = [ExploitCandidate(id=f"CAND-{i:03d}", title="x") for i in range(3)]
    generate_poc_scaffolds(cands, output_dir=tmp_path / "out", repo=repo)

    poc_dir = repo / "test" / "audit-core-poc"
    collected = sorted(p.name for p in poc_dir.glob("*.t.sol"))
    assert collected == ["PocHarness.t.sol"], (
        "an unimplemented scaffold reverts by construction; 142 of them under "
        "test/ are 142 guaranteed failures in the target's own suite"
    )
    assert len(list(poc_dir.glob("*.t.sol.scaffold"))) == 3


def test_a_sentinel_poc_renders_nothing_in_the_report():
    """#3532 point 2 — `scaffold: true` was honest in the record and the
    renderer forwarded the path anyway, so a report would have shown 67 sentinel
    stubs presented as proofs."""
    from audit_core.phases.p8_reporting.automated_report_prep import _poc_to_text
    sentinel = {"file": "test/Exploit_CAND_001.t.sol.scaffold", "command": "",
                "scaffold": True}
    assert _poc_to_text(sentinel) == ""
    real = {"file": "test/Exploit_CAND_001.t.sol",
            "command": "forge test --match-contract Exploit_CAND_001",
            "scaffold": False}
    assert "forge test" in _poc_to_text(real)


# ── #3533 — profit as a measured balance delta, not a priced swap ───────


_FORGE_LOGS = """
Ran 1 test for test/Exploit.t.sol:Exploit_N4
[PASS] test_POC_N4_cross_market_shared_pool_insolvency() (gas: 812345)
Logs:
  pool before: 4000000000000000000000
  pool after: 2964000000000000000000
  claims: 4000000000000000000000

Suite result: ok. 1 passed; 0 failed; 0 skipped
"""


class TestMeasuredDeltas:

    def test_a_before_after_pair_becomes_a_delta(self):
        rows = measured_deltas(_FORGE_LOGS)
        assert len(rows) == 1
        assert rows[0]["label"] == "pool"
        assert rows[0]["delta"] == -1036000000000000000000.0

    def test_a_lone_number_is_not_a_measurement(self):
        """Inventing a delta from one number is the fabrication this whole
        class of issue is about."""
        assert measured_deltas("  claims: 4000\n") == []

    def test_malformed_output_is_empty_not_a_crash(self):
        for junk in ("", None, "no logs here", "  label: notanumber"):
            assert measured_deltas(junk) == []

    def test_a_measured_delta_is_a_value_sink(self):
        sinks = poc_measured_sinks([{
            "id": "F-011",
            "poc": {"verified": True, "measuredDeltas": [
                {"label": "pool", "before": 4000.0, "after": 2964.0,
                 "delta": -1036.0}]},
        }])
        assert len(sinks) == 1
        assert sinks[0]["findingId"] == "F-011"
        assert "NOT USD" in sinks[0]["unit"], (
            "relabelling a native balance as dollars is how an unmeasured "
            "figure acquires the shape of a measured one"
        )

    def test_an_unverified_poc_contributes_no_sink(self):
        assert poc_measured_sinks([{
            "id": "F-011",
            "poc": {"verified": False, "measuredDeltas": [
                {"label": "pool", "delta": -1036.0}]},
        }]) == []

    def test_the_lane_sizes_from_the_measured_delta(self):
        res = run_economic_paths(
            {}, {}, {},
            [{"id": "F-011", "classification": "insolvency",
              "poc": {"verified": True, "measuredDeltas": [
                  {"label": "pool", "before": 4000.0, "after": 2964.0,
                   "delta": -1036.0}]}}],
        )
        # The sink now exists, so "no value sink detected" is gone.
        assert not any(
            "no PRICED value sink" in lim for lim in res["coverageLimitations"])

    def test_no_sink_but_a_passing_poc_names_the_fix(self):
        """A generic "no value sink" reads as a fact about the protocol. On a
        target with four quantified exploits it was a fact about the estimator's
        assumptions."""
        res = run_economic_paths(
            {}, {}, {},
            [{"id": "F-011", "poc": {"verified": True, "measuredDeltas": []}}],
        )
        lims = " ".join(res["coverageLimitations"])
        assert "1 finding(s) DO carry a passing PoC" in lims
        assert "before:" in lims and "after:" in lims


# ── #3662 / #3663 / #3664: the hand-authored PoC route ──────────────────────


def _bound_prep(poc_path: str) -> dict:
    return {"candidates": [{
        "id": "CAND-001", "sourceId": "F-001", "title": "t",
        "pocPath": poc_path,
    }]}


def test_6b_sees_a_poc_bound_after_6a_ran(tmp_path):
    """`exploit-prep.json` is a frozen copy taken when 6A ran, and 6B rebuilt
    its candidate list exclusively from it -- so a
    `promote_to_exploit_candidate --poc-path` issued afterwards could never
    reach the validator. #3531 fixed this frozen-snapshot problem for 6C and
    left 6B on the snapshot. (#3662)"""
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "Mine.t.sol").write_text("contract M {}")
    out = tmp_path / "out"
    out.mkdir()
    ev = run_semi_automated_validation(
        repo, {"candidates": []}, {}, {}, output_dir=out, skip_tools=True,
        review_candidates={"candidates": [
            {"id": "CAND-001", "findingId": "F-001", "title": "t",
             "pocPath": "test/Mine.t.sol"}]},
    )
    assert [r.candidateId for r in ev.compilationResults] == ["CAND-001"]


def test_a_relative_poc_path_resolves_against_the_repo(tmp_path):
    """6B.2b fell back to the repo root and 6B.2 did not, so the same relative
    `pocPath` resolved to different files in two consecutive checks and an
    all-passing run reported `failed: 36` beside `passing: 36`. (#3664)"""
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "Mine.t.sol").write_text("contract M {}")
    out = tmp_path / "out"
    out.mkdir()
    ev = run_semi_automated_validation(
        repo, _bound_prep("test/Mine.t.sol"), {}, {},
        output_dir=out, skip_tools=True)
    row = ev.compilationResults[0]
    assert row.errors != "scaffold file not found"
    assert row.status != "failed"


def test_an_unresolved_path_is_unknown_not_failed(tmp_path):
    """"I looked in the wrong directory" and "solc rejected this file" are
    different measurements. #3532 / #3605 kept "absent tool" and "unimplemented"
    out of `failed` for the same reason. (#3664)"""
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    ev = run_semi_automated_validation(
        repo, _bound_prep("test/Nowhere.t.sol"), {}, {},
        output_dir=out, skip_tools=True)
    assert ev.compilationResults[0].status == "unknown"


def test_no_candidate_is_both_uncompilable_and_passing(tmp_path):
    """The general invariant behind #3664's symptom."""
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "Mine.t.sol").write_text("contract M {}")
    out = tmp_path / "out"
    out.mkdir()
    ev = run_semi_automated_validation(
        repo, _bound_prep("test/Mine.t.sol"), {}, {},
        output_dir=out, skip_tools=True)
    failed = {r.candidateId for r in ev.compilationResults if r.status == "failed"}
    passing = {r.candidateId for r in ev.pocRuns if r.status == "passing"}
    assert not (failed & passing)


def test_the_recorded_run_command_wins_over_the_template(tmp_path):
    """`poc.file` was right and the command was a fixed `--match-contract
    Exploit_CAND_NNN` template built from the candidate id -- a contract name
    that exists only in a GENERATED scaffold. p8 renders it under a
    **Reproduce** heading beside `verified: true`, so a judge who pastes it sees
    `No tests match the provided pattern` and concludes the finding is
    fabricated. (#3663)"""
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        promote_candidates,
    )

    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "Mine.t.sol").write_text("contract DSExploitF007 {}")
    ep = {"candidates": [{"id": "CAND-001", "sourceId": "F-001", "title": "t",
                          "pocPath": "test/Mine.t.sol"}]}
    ev = {
        "validatedCandidates": [
            {"candidateId": "CAND-001", "verdict": "prove-worthy"}],
        "pocRuns": [{"candidateId": "CAND-001", "path": "test/Mine.t.sol",
                     "command": "forge test --match-path test/Mine.t.sol -vv",
                     "status": "passing"}],
    }
    findings, _ = promote_candidates(ep, ev, repo=repo)
    assert findings
    assert findings[0].poc.command == "forge test --match-path test/Mine.t.sol -vv"
    assert "--match-contract" not in findings[0].poc.command


def test_the_derived_command_matches_by_path_not_by_contract_name(tmp_path):
    """The fallback for a candidate 6B never ran must also be correct by
    construction: `--match-path` is derivable from the file, a contract name is
    not."""
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        _build_poc,
    )

    repo = tmp_path / "repo"
    (repo / "test").mkdir(parents=True)
    (repo / "test" / "Mine.t.sol").write_text("contract DSExploitF007 {}")
    poc = _build_poc({"id": "CAND-001", "pocPath": "test/Mine.t.sol"}, repo)
    assert "--match-path" in poc.command
    assert "--match-contract" not in poc.command
