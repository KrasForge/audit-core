"""The declarative layer, wired (#3367).

`logic/solql.py` (#2067), `logic/negative_space.py` (#2071) and
`logic/equivalence.py` (#2078) were each written, unit-tested, and then imported
by nothing. Their own unit tests (``test_solql.py``, ``test_negative_space_family.py``,
``test_rule_equivalence.py``) still cover the rule layer; these cover the three
producers that give the rule layer a reachable surface, and the two properties the
wiring has to hold on to:

* **"empty != clean".** Each producer runs a *monotone* derivation over an
  extracted fact base, so an empty corpus derives an empty model that is
  byte-identical to a clean target. Every one of the three has to distinguish
  those, and the tests below assert on the distinguishing field rather than on
  the empty result.
* **Graceful degradation.** The pure-Python engine is mandatory and always runs;
  Soufflé is the optional accelerator, so its absence is a recorded
  ``comparedBackend`` rather than a failed run.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p0_scoping import rule_equivalence as req
from audit_core.phases.p3_automated_triage import negative_space_family as nsf
from audit_core.phases.p3_automated_triage import solql_query as sq

# A contract carrying one instance of each shape the two p3 producers derive:
# `withdraw` writes after an external call with no guard (reentrancy) and has no
# pause gate; `sweep` drops a low-level `send`'s return (unchecked transfer);
# `enter` sets a lock nothing clears; `donated` is credited and never drained;
# `price` reads an oracle with no staleness check; `setOracle` is guarded.
SRC = """
pragma solidity ^0.8.0;
contract Pool {
    mapping(address => uint256) public balance;
    uint256 public fees;
    uint256 public donated;
    bool internal entered;
    address public oracle;

    function donate() external payable {
        donated += msg.value;
    }

    function withdraw(uint256 a) external {
        balance[msg.sender] -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        fees += 1;
    }
    function sweep(address payable to) external {
        fees = 0;
        to.send(1);
    }
    function enter() external {
        entered = true;
    }
    function setOracle(address o) external onlyOwner {
        oracle = o;
    }
    function price() external view returns (uint256) {
        return IOracle(oracle).latestAnswer();
    }
}
"""

SOURCES = [("contracts/Pool.sol", SRC)]

# The two write forms the fact producer used to miss (#3704): `dailyVolumes` is
# only ever written through a local `storage` pointer, and `mapCounter` only ever
# through a prefix `++`. `ceiling` is the control: read, never written anywhere.
ALIAS_SRC = """
pragma solidity ^0.8.0;
contract Limits {
    struct Tracker { uint256 volume; uint256 startedAt; }
    mapping(address => mapping(address => Tracker)) public dailyVolumes;
    uint256 public mapCounter;
    uint256 public ceiling;
    mapping(uint256 => address) public mapInfo;

    function bump(address token, address relayer, uint256 amount) external {
        Tracker storage tracker = dailyVolumes[token][relayer];
        if (block.timestamp >= tracker.startedAt + 1 days) {
            tracker.volume = 0;
            tracker.startedAt = block.timestamp;
        }
        require(tracker.volume + amount <= ceiling, "over");
        tracker.volume = tracker.volume + amount;
    }

    function register(address token) external {
        ++mapCounter;
        mapInfo[mapCounter] = token;
    }
}
"""

ALIAS_SOURCES = [("contracts/Limits.sol", ALIAS_SRC)]


def _write_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "target"
    (repo / "contracts").mkdir(parents=True)
    (repo / "contracts" / "Pool.sol").write_text(SRC)
    return repo


# ── #2067: SolQL-lite, the declarative detector layer ───────────────────────


class TestSolqlProducer:
    def test_derives_the_std_library_detectors_with_provenance(self) -> None:
        report = sq.build_report(SOURCES)
        assert report.status == "run"
        by_detector = {f.detector: f for f in report.findings}
        assert "solql.reentrancy" in by_detector
        assert by_detector["solql.reentrancy"].function == "Pool.withdraw"
        # A declarative detector's whole advantage over a regex is that it can
        # say why, so a finding with no leaf facts is a worse regex.
        assert by_detector["solql.reentrancy"].because

    def test_every_finding_is_locatable(self) -> None:
        """`logic/solql` keys facts by ``Contract.function`` because the shape IR
        is file-agnostic. A finding without a file:line is not actionable, so the
        producer recovers the location from the same parse."""
        report = sq.build_report(SOURCES)
        assert report.findings
        for finding in report.findings:
            assert finding.file == "contracts/Pool.sol"
            assert finding.line > 0
            assert finding.contract == "Pool"

    def test_ids_follow_the_reported_order(self) -> None:
        report = sq.build_report(SOURCES)
        assert [f.id for f in report.findings] == [
            f"SOLQL-{i:03d}" for i in range(1, len(report.findings) + 1)
        ]

    def test_a_detector_that_derived_nothing_still_gets_a_row(self) -> None:
        """"this query matched no function" and "this query never ran" are
        different claims, and a report listing only non-empty detectors cannot
        tell them apart."""
        report = sq.build_report(SOURCES)
        assert {d.detector for d in report.detectors} == set(sq.DETECTORS)

    def test_empty_corpus_is_skipped_not_clean(self) -> None:
        report = sq.build_report([])
        assert report.status == "skipped"
        assert "UNDECIDED" in report.skippedReason
        assert report.findingCount == 0
        # Even undecided, the surface is reported: every detector keeps its row.
        assert {d.detector for d in report.detectors} == set(sq.DETECTORS)

    def test_unchecked_transfer_needs_statement_context(self) -> None:
        """The fact was matched against ``ShapeFunction.calls``, which holds the
        matched call *fragments* rather than the surrounding text, so the
        receiver-position lookbehind could never fire and the detector reported
        zero forever. Deriving it from the body is what makes it live. (#3367)"""
        dropped = sq.build_report([("D.sol", """
            contract D {
                uint256 s;
                function drop(address payable to) external { s = 1; to.send(1); }
            }
        """)])
        kept = sq.build_report([("K.sol", """
            contract K {
                uint256 s;
                function keep(address payable to) external {
                    s = 1;
                    bool ok = to.send(1);
                    require(ok);
                }
            }
        """)])
        assert any(f.detector == "solql.unchecked-transfer" for f in dropped.findings)
        assert not any(f.detector == "solql.unchecked-transfer" for f in kept.findings)

    def test_fold_preserves_another_producers_rows(self) -> None:
        existing = {"runs": [{"tool": "slither", "findings": [], "command": ""}]}
        folded = sq.fold_into_static_analysis(existing, sq.build_report(SOURCES))
        tools = [r["tool"] for r in folded["runs"]]
        assert "slither" in tools and sq.TOOL in tools
        # The input payload is not mutated: the fold is pure.
        assert len(existing["runs"]) == 1

    def test_fold_of_an_empty_corpus_is_not_a_clean_pass(self) -> None:
        """#3341: a fold that stamped ``analysedTargets: 0`` as ``ok`` is
        byte-identical to a clean sweep over the whole target."""
        folded = sq.fold_into_static_analysis(None, sq.build_report([]))
        row = next(r for r in folded["runs"] if r["tool"] == sq.TOOL)
        assert row["analysedTargets"] == 0
        assert row["status"] == "error"

    def test_shell_writes_the_artifact(self, tmp_path: Path) -> None:
        repo = _write_repo(tmp_path)
        out = tmp_path / "out"
        result = sq.run_solql_query(repo, output_dir=out)
        written = json.loads((out / "solql.json").read_text())
        assert written["status"] == "run" == result.status
        assert written["filesAnalyzed"] == 1
        assert written["findings"]


# ── #2071: the missing-mechanism family ─────────────────────────────────────


class TestNegativeSpaceProducer:
    def test_derives_the_family_over_extracted_facts(self) -> None:
        report = nsf.build_report(SOURCES)
        assert report.status == "run"
        kinds = {d.kind for d in report.defects}
        assert {"permanent-lock", "unguarded-sink", "missing-staleness-check"} <= kinds
        for defect in report.defects:
            assert defect.because, f"{defect.kind} carries no provenance"

    def test_every_rule_keeps_a_row_even_when_it_derived_nothing(self) -> None:
        report = nsf.build_report(SOURCES)
        from audit_core.logic.negative_space import family_kinds

        assert {k.predicate for k in report.kinds} == set(family_kinds())

    def test_a_read_modify_write_is_a_read(self) -> None:
        """``balance[user] -= amt`` loads the old value. Counting it as a write
        alone made every accumulator a ``write_only_mapping``, so the dead-write
        rule fired on the busiest mappings in the contract. (#3367)"""
        facts, _where = nsf.extract_facts(SOURCES)
        assert ("Pool.withdraw", "balance") in facts["reads"]
        dead = {d.subject for d in nsf.build_report(SOURCES).defects
                if d.kind == "dead-write"}
        assert "balance" not in dead

    def test_a_write_through_a_storage_pointer_is_a_write(self) -> None:
        """``T storage t = m[k]; t.field = v;`` is the idiomatic way to update a
        struct held in a mapping, and a write vocabulary that only looks for the
        variable's own name saw no write at all -- so ``read_never_written``
        reported a mapping updated three lines below as never written. (#3704)"""
        facts, _where = nsf.extract_facts(ALIAS_SOURCES)
        assert ("Limits.bump", "dailyVolumes") in facts["writes"]
        unwritten = {d.subject for d in nsf.build_report(ALIAS_SOURCES).defects
                     if d.kind == "uninitialized-read"}
        assert "dailyVolumes" not in unwritten

    def test_a_prefix_increment_is_a_write(self) -> None:
        """``++counter;`` is often the only write to a registry counter, and the
        write vocabulary read only the postfix form. (#3704)"""
        facts, _where = nsf.extract_facts(ALIAS_SOURCES)
        assert ("Limits.register", "mapCounter") in facts["writes"]
        unwritten = {d.subject for d in nsf.build_report(ALIAS_SOURCES).defects
                     if d.kind == "uninitialized-read"}
        assert "mapCounter" not in unwritten

    def test_a_scalar_is_not_described_as_a_mapping(self) -> None:
        """The subject of the read/write rules is any state variable, so calling
        a ``uint256`` "this mapping" sends the reader looking for a key that does
        not exist. (#3704)"""
        report = nsf.build_report(SOURCES)
        for defect in report.defects:
            assert "this mapping" not in defect.message

    def test_a_genuinely_unwritten_variable_is_still_reported(self) -> None:
        """The fix widens the *write* vocabulary, so the absence rule must still
        fire where there is really no write: ``ceiling`` is read and never
        assigned anywhere in ALIAS_SOURCES. (#3704)"""
        unwritten = {d.subject for d in nsf.build_report(ALIAS_SOURCES).defects
                     if d.kind == "uninitialized-read"}
        assert "ceiling" in unwritten

    def test_a_guarded_sink_is_not_reported(self) -> None:
        report = nsf.build_report(SOURCES)
        unguarded = {d.subject for d in report.defects if d.kind == "unguarded-sink"}
        assert "Pool.setOracle" not in unguarded

    def test_policy_intent_travels_as_data(self) -> None:
        """p1 consumes ``expected-policies.json`` to rule a drainless node a
        deliberate burn (#1979). Re-deriving that here would give two producers
        two answers to one question, so the decision arrives as data."""
        plain = nsf.build_report(SOURCES)
        assert "donated" in {
            d.subject for d in plain.defects if d.kind == "stuck-value"}
        assert plain.coverageLimitation

        suppressed = nsf.build_report(SOURCES, intentional_sinks=("donated",))
        assert "donated" not in {
            d.subject for d in suppressed.defects if d.kind == "stuck-value"}
        assert not suppressed.coverageLimitation

    def test_suppressed_nodes_reads_p1s_artifact(self) -> None:
        assert nsf.suppressed_nodes(None) == ()
        assert nsf.suppressed_nodes({"suppressed": "not-a-list"}) == ()
        assert nsf.suppressed_nodes(
            {"suppressed": [{"node": "fees"}, {"node": ""}, {"node": "pool"}]}
        ) == ("fees", "pool")

    def test_empty_corpus_is_skipped_not_clean(self) -> None:
        """Negation-as-failure derives nothing from nothing, so without the
        status an unread corpus reads as a target with no missing checks."""
        report = nsf.build_report([])
        assert report.status == "skipped"
        assert "UNDECIDED" in report.skippedReason
        assert report.defectCount == 0
        assert report.kinds

    def test_fold_preserves_another_producers_rows(self) -> None:
        existing = {"runs": [{"tool": "aderyn", "findings": [], "command": ""}]}
        folded = nsf.fold_into_static_analysis(existing, nsf.build_report(SOURCES))
        tools = [r["tool"] for r in folded["runs"]]
        assert "aderyn" in tools and nsf.TOOL in tools

    def test_shell_writes_the_artifact(self, tmp_path: Path) -> None:
        repo = _write_repo(tmp_path)
        out = tmp_path / "out"
        result = nsf.run_negative_space(repo, output_dir=out)
        written = json.loads((out / "negative-space.json").read_text())
        assert written["status"] == "run" == result.status
        assert written["defects"]
        assert written["factCount"] > 0


# ── #2078: the backend-equivalence pre-flight ───────────────────────────────


class TestRuleEquivalenceProducer:
    def test_the_shipped_rulesets_still_derive_what_they_are_pinned_to(self) -> None:
        result = req.run_rule_equivalence()
        assert result.status == "run"
        assert result.packsFailing == 0, [p.mismatches for p in result.packs]
        names = {p.pack for p in result.packs}
        # Both the engine units shipped inside `logic/equivalence.py` AND the
        # packs pinning the rulesets a phase actually evaluates.
        assert {"reachability", "negation-sink"} <= names
        assert set(req.shipped_ruleset_names()) <= names

    def test_an_engine_unit_is_named_after_no_ruleset(self) -> None:
        result = req.run_rule_equivalence()
        by_name = {p.pack: p for p in result.packs}
        assert by_name["reachability"].ruleset == ""
        assert by_name["solql_stdlib"].ruleset == "solql_stdlib"

    def test_souffle_absence_degrades_the_unit_not_the_run(self) -> None:
        """Soufflé is the optional accelerator and the pure-Python arm is
        mandatory, so an absent binary leaves the goldens checked."""
        result = req.run_rule_equivalence()
        if result.souffleAvailable:
            assert all(p.comparedBackend == "souffle" for p in result.packs)
        else:
            assert all(p.comparedBackend == "python-only" for p in result.packs)
            assert all(p.skippedReason for p in result.packs)
            assert result.status == "run"
            assert "souffle" in result.notes

    def test_shipped_packs_skips_a_ruleset_with_no_golden(self) -> None:
        """An unpinned stem checked against an empty expectation would pass
        unconditionally, which is a green light for a ruleset nobody verified."""
        packs = req.shipped_packs({"solql_stdlib": "", "not_a_ruleset": ""})
        assert [p.name for p in packs] == ["solql_stdlib"]

    def test_a_broken_ruleset_reports_which_output_broke(self) -> None:
        """A bare ``matchesGolden: false`` says a rule broke without saying how,
        which leaves the reader re-deriving the model by hand."""
        from audit_core.logic.equivalence import check_equivalence, evaluate
        from audit_core.logic.rules import load as load_ruleset

        text = load_ruleset("negative_space")
        # Delete the unguarded_sink rule head, so its golden tuple goes missing
        # while every other rule keeps deriving.
        broken = "\n".join(
            ln for ln in text.splitlines() if not ln.startswith("unguarded_sink("))
        pack = req.shipped_packs({"negative_space": broken})[0]
        check = req.pack_check(
            pack, check_equivalence(pack), evaluate(pack, backend="python"))
        assert not check.matchesGolden
        assert any(m.startswith("unguarded_sink:") for m in check.mismatches)

    def test_no_pack_is_a_wiring_fault_not_a_clean_result(self) -> None:
        report = req.build_report([], souffle=False, backend="python")
        assert report.status == "skipped"
        assert "wiring fault" in report.skippedReason

    def test_shell_writes_the_artifact(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        result = req.run_rule_equivalence(output_dir=out)
        written = json.loads((out / "rule-equivalence.json").read_text())
        assert written["packsChecked"] == result.packsChecked > 0
        assert written["backend"] in ("python", "souffle")

    def test_an_unloadable_ruleset_drops_its_pack_rather_than_failing_it(self) -> None:
        """A ruleset that cannot be read is a packaging fault, not a rule
        disagreement, and reporting it as a mismatch would point the reader at
        the rules instead of the package."""
        result = req.run_rule_equivalence(rulesets=("no_such_ruleset",))
        assert result.status == "run"
        assert {p.pack for p in result.packs} == {"reachability", "negation-sink"}
