"""Regression tests for the oracle-guard-scan detector module (issue #1864).

Covers the two module-local fixes from the Phase 3 review sweep:

* comment / string stripping before matching (a guard token in a comment must
  not credit the guard, and a ``latestRoundData()`` inside a string literal must
  not mint a phantom read), and
* per-file dedup: the bound / sequencer verdicts are file-scoped, so N reads of
  the same unguarded feed collapse to a single finding per shape, anchored at the
  first read site.

The dedicated golden fixtures for the base firing matrix live in
``tests/test_oracle_guard_detectors.py``; this file focuses on the two fixes.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_guard_scan import (
    find_oracle_guard_issues,
    scan_findings,
)

# Three distinct Chainlink reads, no bound check and no sequencer feed: pre-fix
# this minted one finding per read (3 x each shape); after the dedup fix each
# shape is reported once, anchored at the first read.
MULTI_READ_UNGUARDED = """
contract C {
    AggregatorV3Interface feed;
    function price() external view returns (int256) {
        (, int256 a,,,) = feed.latestRoundData();
        (, int256 b,,,) = feed.getRoundData(1);
        int256 c = feed.latestAnswer();
        return a + b + c;
    }
}
"""

# Two reads, a sequencer feed present but no bound check: only the bounds shape
# applies, and it must still be reported exactly once.
MULTI_READ_SEQ_PRESENT = """
contract C {
    AggregatorV3Interface feed;
    AggregatorV3Interface sequencerUptimeFeed;
    function price() external view returns (int256) {
        (, int256 a,,,) = feed.latestRoundData();
        int256 b = feed.latestAnswer();
        require(_seqOk());
        return a + b;
    }
    function _seqOk() internal view returns (bool) { return true; }
}
"""

# minAnswer / maxAnswer and a sequencerUptimeFeed appear ONLY in a comment; the
# read is genuinely unguarded, so stripping must keep both shapes firing.
COMMENT_GUARD_TOKENS = """
contract C {
    // reminder: add a minAnswer / maxAnswer bound and a sequencerUptimeFeed check
    AggregatorV3Interface feed;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        return answer;
    }
}
"""

# latestRoundData() appears only inside a string literal: not a real read.
STRING_READ_ONLY = """
contract C {
    event Log(string s);
    function ping() external { emit Log("please call latestRoundData() soon"); }
}
"""


def _shapes(src: str) -> list[str]:
    return [i.shape for i in find_oracle_guard_issues([("C.sol", src)])]


# -- Nit: per-file dedup -----------------------------------------------------

def test_per_file_dedup_one_finding_per_shape():
    shapes = _shapes(MULTI_READ_UNGUARDED)
    assert shapes.count("unchecked-chainlink-bounds") == 1
    assert shapes.count("missing-sequencer-uptime") == 1
    assert len(shapes) == 2


def test_dedup_anchors_at_first_read_site():
    issues = find_oracle_guard_issues([("C.sol", MULTI_READ_UNGUARDED)])
    # Every (deduped) finding anchors at the FIRST Chainlink read, line 5.
    assert {i.line for i in issues} == {5}


def test_dedup_keeps_single_applicable_shape_once():
    # A sequencer feed is present, so only the bounds shape applies -- and across
    # two reads it must be reported exactly once, not per read.
    assert _shapes(MULTI_READ_SEQ_PRESENT) == ["unchecked-chainlink-bounds"]


def test_dedup_is_scoped_per_file():
    issues = find_oracle_guard_issues([
        ("A.sol", MULTI_READ_UNGUARDED),
        ("B.sol", MULTI_READ_UNGUARDED),
    ])
    # One bounds + one sequencer finding for each file (dedup is per-file).
    assert sorted(i.file for i in issues) == ["A.sol", "A.sol", "B.sol", "B.sol"]


# -- Medium: comment / string stripping --------------------------------------

def test_comment_guard_tokens_do_not_suppress():
    # A guard token appearing only in a comment must not credit the guard.
    assert set(_shapes(COMMENT_GUARD_TOKENS)) == {
        "unchecked-chainlink-bounds", "missing-sequencer-uptime"}


def test_string_literal_read_is_not_flagged():
    assert find_oracle_guard_issues([("C.sol", STRING_READ_ONLY)]) == []


# -- output shape / graceful degradation -------------------------------------

def test_scan_findings_severity_confidence_and_tag():
    findings = scan_findings([("C.sol", MULTI_READ_UNGUARDED)])
    by_det = {f.detector: f for f in findings}
    assert by_det["unchecked-chainlink-bounds"].severity == "medium"
    assert by_det["unchecked-chainlink-bounds"].confidence == "medium"
    assert by_det["missing-sequencer-uptime"].severity == "low"
    assert by_det["missing-sequencer-uptime"].confidence == "low"
    assert all(f.description.startswith("[oracle-validation]") for f in findings)
    # Dedup carries through to the folded static-analysis findings.
    assert len(findings) == 2


def test_no_chainlink_read_is_quiet():
    src = "contract C { function f() external pure returns (uint256) { return 1; } }"
    assert find_oracle_guard_issues([("C.sol", src)]) == []


def test_empty_and_blank_sources_do_not_crash():
    assert find_oracle_guard_issues([]) == []
    assert find_oracle_guard_issues([("C.sol", "")]) == []
    assert scan_findings([("C.sol", "")]) == []


# -- Medium: bound-token naming variants (#2634) -----------------------------

# One template, only the bound constant names varied; each declares the two
# constants and executes the circuit-breaker comparison, so none of them is
# missing the bound check. A sequencer feed is present so only the bounds shape
# is in play.
BOUND_NAMES_TPL = """
contract C {{
    AggregatorV3Interface feed;
    AggregatorV2V3Interface sequencerUptimeFeed;
    int256 public {lo};
    int256 public {hi};
    function price() external view returns (int256) {{
        (, int256 answer,,,) = feed.latestRoundData();
        require(answer > {lo} && answer < {hi}, "circuit breaker bounds");
        return answer;
    }}
}}
"""


def test_bound_guard_recognised_under_naming_variants():
    # _BOUND_TOKENS was case-sensitive and \b-anchored, so a contract that DID
    # implement the min/max circuit-breaker check with idiomatic MIN_ANSWER /
    # _minAnswer / maxAnswer_ naming was still reported as
    # unchecked-chainlink-bounds -- a false alarm on already-correct code, which
    # costs an auditor as much as a missed bug. (#2634)
    for lo, hi in [
        ("minAnswer", "maxAnswer"),
        ("MIN_ANSWER", "MAX_ANSWER"),
        ("_minAnswer", "_maxAnswer"),
        ("minAnswer_", "maxAnswer_"),
        ("min_answer", "max_answer"),
        ("MinAnswer", "MaxAnswer"),
        ("MINANSWER", "MAXANSWER"),
    ]:
        src = BOUND_NAMES_TPL.format(lo=lo, hi=hi)
        assert _shapes(src) == [], f"{lo}/{hi} misreported as unguarded"


def test_bound_guard_absence_still_fires_after_widening():
    # The widened token must not swallow the true positive: a read with no bound
    # constant anywhere in the file still reports unchecked-chainlink-bounds.
    # (#2634)
    src = BOUND_NAMES_TPL.format(lo="floorPrice", hi="ceilingPrice")
    assert _shapes(src) == ["unchecked-chainlink-bounds"]
