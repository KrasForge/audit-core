"""Golden fixtures for the oracle answer-validation detectors (sixth wave AD)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_guard_scan import (
    find_oracle_guard_issues,
)

# Sequencer feed present, no min/max bound: only the bounds shape fires.
BOUNDS_ONLY = """
contract C {
    AggregatorV3Interface feed;
    AggregatorV2V3Interface sequencerUptimeFeed;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        require(_sequencerOk(), "seq down");
        return answer;
    }
    function _sequencerOk() internal view returns (bool) { return true; }
}
"""

# min/max bound present, no sequencer feed: only the sequencer shape fires.
SEQ_ONLY = """
contract C {
    AggregatorV3Interface feed;
    int256 public minAnswer;
    int256 public maxAnswer;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        require(answer > minAnswer && answer < maxAnswer, "out of bounds");
        return answer;
    }
}
"""

# Neither guard: both shapes fire.
NEITHER = """
contract C {
    AggregatorV3Interface feed;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        return answer;
    }
}
"""

# Both guards present: quiet.
CLEAN = """
contract C {
    AggregatorV3Interface feed;
    AggregatorV2V3Interface sequencerUptimeFeed;
    int256 public minAnswer;
    int256 public maxAnswer;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        require(_sequencerOk(), "seq");
        require(answer >= minAnswer && answer <= maxAnswer, "bounds");
        return answer;
    }
    function _sequencerOk() internal view returns (bool) { return true; }
}
"""

# No Chainlink read at all: quiet.
NO_ORACLE = """
contract C {
    function f() external pure returns (uint256) {
        return 1;
    }
}
"""


# A guard token that appears only in a COMMENT must not credit the guard: the
# read is genuinely unguarded, so both shapes fire (regression: the pass used to
# scan raw text, so `minAnswer` / `sequencer` in a comment silenced it).
COMMENT_TOKENS_ONLY = """
contract C {
    // NOTE: we deliberately skip the minAnswer / maxAnswer bound check here,
    // and a sequencerUptimeFeed / gracePeriod guard is a TODO for later.
    AggregatorV3Interface feed;
    function price() external view returns (int256) {
        (, int256 answer,,,) = feed.latestRoundData();
        return answer;
    }
}
"""

# A latestRoundData() mentioned only inside a STRING literal is not a real read
# and must mint no finding (regression: raw-text scanning saw it as a read).
STRING_MENTION_ONLY = """
contract C {
    event Log(string s);
    function ping() external {
        emit Log("call latestRoundData() to refresh the feed");
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_oracle_guard_issues([("C.sol", src)])}


def test_bounds_only():
    assert _shapes(BOUNDS_ONLY) == {"unchecked-chainlink-bounds"}


def test_sequencer_only():
    assert _shapes(SEQ_ONLY) == {"missing-sequencer-uptime"}


def test_neither_guard_flags_both():
    assert _shapes(NEITHER) == {
        "unchecked-chainlink-bounds", "missing-sequencer-uptime"}


def test_both_guards_quiet():
    assert _shapes(CLEAN) == set()


def test_no_oracle_quiet():
    assert _shapes(NO_ORACLE) == set()


def test_read_site_line_reported():
    issues = find_oracle_guard_issues([("C.sol", NEITHER)])
    assert {i.line for i in issues} == {5}  # the latestRoundData line


def test_comment_tokens_do_not_credit_guard():
    # minAnswer / sequencer appearing only in comments must not suppress a real,
    # genuinely unguarded read.
    assert _shapes(COMMENT_TOKENS_ONLY) == {
        "unchecked-chainlink-bounds", "missing-sequencer-uptime"}


def test_string_literal_read_is_not_flagged():
    assert _shapes(STRING_MENTION_ONLY) == set()
