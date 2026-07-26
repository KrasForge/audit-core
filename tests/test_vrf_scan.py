"""Golden fixtures for the Chainlink VRF integration-misuse detector (vrf_scan).

Complements ``randomness_scan`` (which owns block-derived entropy): this pass
owns the VRF-specific bugs. Positives cover an unauthenticated hand-rolled
callback and a callback that drops its ``requestId``; negatives pin the correct
idioms — inheriting ``VRFConsumerBaseV2`` (the base wrapper authenticates), an
inline ``msg.sender == coordinator`` check, an ``onlyCoordinator`` modifier, and
a bodyless interface declaration.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.vrf_scan import (
    find_vrf_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ───────────────────────────────────────────────────────────────

UNAUTH_CALLBACK = """
contract Raffle {
    uint256 public result;
    uint256 public lastId;
    function fulfillRandomWords(uint256 requestId, uint256[] memory randomWords) external {
        result = randomWords[0];
        lastId = requestId;
    }
}
"""

UNBOUND_REQUEST_ID = """
contract Lottery is VRFConsumerBaseV2 {
    uint256 public result;
    function fulfillRandomWords(uint256, uint256[] memory randomWords) internal override {
        result = randomWords[0];
    }
}
"""

UNAUTH_AND_UNBOUND = """
contract Worst {
    uint256 public r;
    function rawFulfillRandomWords(uint256, uint256[] memory w) public {
        r = w[0];
    }
}
"""

# ── negatives ───────────────────────────────────────────────────────────────

BASE_INHERITED_USES_ID = """
contract Good is VRFConsumerBaseV2Plus {
    mapping(uint256 => address) public requests;
    address public winner;
    function fulfillRandomWords(uint256 requestId, uint256[] memory words) internal override {
        winner = requests[requestId];
        if (words[0] == 0) revert();
    }
}
"""

INLINE_SENDER_CHECK = """
contract Custom {
    address coordinator;
    mapping(uint256 => bool) pending;
    uint256 res;
    function rawFulfillRandomWords(uint256 requestId, uint256[] memory w) external {
        require(msg.sender == coordinator, "only coordinator");
        require(pending[requestId], "unknown request");
        res = w[0];
    }
}
"""

COORDINATOR_MODIFIER = """
contract C {
    mapping(uint256 => uint256) results;
    function fulfillRandomWords(uint256 requestId, uint256[] memory w) public onlyCoordinator {
        results[requestId] = w[0];
    }
}
"""

INTERFACE_DECL = """
interface IConsumer {
    function rawFulfillRandomWords(uint256 requestId, uint256[] memory w) external;
}
"""

# A contract with no VRF callback at all must be completely silent.
NO_VRF = """
contract Plain {
    uint256 x;
    function set(uint256 v) external { x = v; }
    function get() external view returns (uint256) { return x; }
}
"""


class TestPositives:
    def test_unauthenticated_callback(self):
        dets = {f.detector for f in scan_findings([("r.sol", UNAUTH_CALLBACK)])}
        assert "unauthenticated-vrf-callback" in dets

    def test_unbound_request_id(self):
        dets = {f.detector for f in scan_findings([("l.sol", UNBOUND_REQUEST_ID)])}
        assert dets == {"unchecked-vrf-request-id"}  # base-safe, so only the id shape

    def test_both_shapes_fire(self):
        dets = {f.detector for f in scan_findings([("w.sol", UNAUTH_AND_UNBOUND)])}
        assert dets == {"unauthenticated-vrf-callback", "unchecked-vrf-request-id"}

    def test_finding_metadata(self):
        f = next(
            f for f in scan_findings([("r.sol", UNAUTH_CALLBACK)])
            if f.detector == "unauthenticated-vrf-callback"
        )
        assert f.severity == "high"
        assert f.confidence == "high"
        assert f.description.startswith("[vrf-randomness]")
        assert f.line > 0


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("base-inherited-uses-id", BASE_INHERITED_USES_ID),
            ("inline-sender-check", INLINE_SENDER_CHECK),
            ("coordinator-modifier", COORDINATOR_MODIFIER),
            ("interface-decl", INTERFACE_DECL),
            ("no-vrf", NO_VRF),
        ]:
            assert find_vrf_issues([(f"{label}.sol", src)]) == [], label

    def test_sender_check_only_in_comment_still_flags(self):
        # strip_noncode blanks comments, so a msg.sender mention that lives only
        # in a comment does not count as a real coordinator check.
        src = """
contract Sneaky {
    uint256 r;
    // NOTE: production must check msg.sender == vrfCoordinator here
    function fulfillRandomWords(uint256 requestId, uint256[] memory w) external {
        r = w[requestId % w.length];
    }
}
"""
        dets = {f.detector for f in scan_findings([("s.sol", src)])}
        assert "unauthenticated-vrf-callback" in dets


# ── finding: msg.sender must be a real gate, not merely logged (FN) ──────────

# A hand-rolled external callback that only *logs* msg.sender (no require / if /
# comparison) is unauthenticated: anyone can call it with forged random words.
# ``requestId`` is used, so only the auth shape is at issue here.
SENDER_ONLY_LOGGED = """
contract Logger {
    uint256 public result;
    event Filled(address by, uint256 word);
    function fulfillRandomWords(uint256 requestId, uint256[] memory w) external {
        emit Filled(msg.sender, w[0]);
        result = w[requestId % w.length];
    }
}
"""

# An ``if``-style coordinator gate must still be recognised as a real check.
SENDER_IF_GATE = """
contract IfGate {
    address coordinator;
    uint256 result;
    function fulfillRandomWords(uint256 requestId, uint256[] memory w) external {
        if (msg.sender != coordinator) revert();
        result = w[requestId % w.length];
    }
}
"""

# ── finding: single-outstanding-request consumer is not unbound (FP) ─────────

# Stores the request id in a scalar and gates re-requests, so only one request is
# ever in flight; ignoring the callback's requestId is safe -> must NOT flag.
SINGLE_OUTSTANDING = """
contract Coinflip is VRFConsumerBaseV2 {
    uint256 public s_requestId;
    uint256 public result;
    function flip() external {
        require(s_requestId == 0, "pending");
        s_requestId = COORDINATOR.requestRandomWords(keyHash, subId, 3, 200000, 1);
    }
    function fulfillRandomWords(uint256 requestId, uint256[] memory rw) internal override {
        result = rw[0];
        s_requestId = 0;
    }
}
"""

# Tracks multiple requests in a request-id-keyed mapping but the callback drops
# requestId -> a stale/duplicate fulfillment is applied blindly -> must flag.
MULTI_REQUEST_UNBOUND = """
contract MultiRaffle is VRFConsumerBaseV2 {
    mapping(uint256 => address) public players;
    address public winner;
    function fulfillRandomWords(uint256 requestId, uint256[] memory rw) internal override {
        winner = address(uint160(rw[0]));
    }
}
"""


class TestSenderGate:
    def test_sender_only_logged_still_flags(self):
        # Logging msg.sender is not an auth gate; the callback stays forgeable.
        dets = {f.detector for f in scan_findings([("g.sol", SENDER_ONLY_LOGGED)])}
        assert dets == {"unauthenticated-vrf-callback"}

    def test_if_style_gate_is_silent(self):
        # An ``if (msg.sender != coordinator) revert`` gate is a real check.
        assert find_vrf_issues([("i.sol", SENDER_IF_GATE)]) == []


class TestSingleOutstanding:
    def test_single_outstanding_consumer_not_flagged(self):
        dets = {f.detector for f in scan_findings([("c.sol", SINGLE_OUTSTANDING)])}
        assert "unchecked-vrf-request-id" not in dets
        assert dets == set()

    def test_multi_request_mapping_still_flagged(self):
        # A request table means the callback MUST re-bind on requestId.
        dets = {f.detector for f in scan_findings([("m.sol", MULTI_REQUEST_UNBOUND)])}
        assert dets == {"unchecked-vrf-request-id"}


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(None, scan_findings([("r.sol", UNAUTH_CALLBACK)]))
        run = next(r for r in data["runs"] if r["tool"] == "vrf-scan")
        assert run["findings"]

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(None, scan_findings([("r.sol", UNAUTH_CALLBACK)]))
        merged = fold_into_static_analysis(base, scan_findings([("w.sol", UNAUTH_AND_UNBOUND)]))
        assert sum(1 for r in merged["runs"] if r["tool"] == "vrf-scan") == 2


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.vrf_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(UNAUTH_CALLBACK)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", UNAUTH_CALLBACK)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.vrf_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.vrf_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(UNAUTH_CALLBACK)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]
