"""Regression tests for the context-hazard detector (context_hazard_scan, #1875).

Phase-3 review sweep — Low (false-positive): the detector scanned raw source, so
an ``immutable`` or ``tx.gasprice`` token that lived only in a comment (or a
string literal) manufactured a finding:

* ``// do not gate on tx.gasprice > 100 gwei`` → ``tx-gasprice-dependence``
* ``// immutable owner`` in an upgradeable file → ``immutable-in-upgradeable``

The fix strips comments/strings via ``strip_noncode`` before matching. These
tests fail before the fix and pass after, and pin that genuine live-code
constructs are still flagged (no over-stripping).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.context_hazard_scan import (
    find_context_hazard_issues,
    fold_into_static_analysis,
    scan_findings,
)


def _shapes(src: str) -> list[str]:
    return [i.shape for i in find_context_hazard_issues([("C.sol", src)])]


# ── Low · false-positive: tx.gasprice only inside a comment / string ─────────

GASPRICE_IN_LINE_COMMENT = """
contract C {
    function refund() external pure returns (uint256) {
        // do not gate on tx.gasprice > 100 gwei
        return 21000;
    }
}
"""

GASPRICE_IN_BLOCK_COMMENT = """
contract C {
    /* legacy path once did: if (tx.gasprice <= cap) refund(); */
    uint256 x;
}
"""

GASPRICE_IN_STRING = '''
contract C {
    string note = "reverted because tx.gasprice > cap on legacy chains";
    uint256 y;
}
'''


def test_gasprice_in_line_comment_not_flagged():
    assert "tx-gasprice-dependence" not in _shapes(GASPRICE_IN_LINE_COMMENT)


def test_gasprice_in_block_comment_not_flagged():
    assert "tx-gasprice-dependence" not in _shapes(GASPRICE_IN_BLOCK_COMMENT)


def test_gasprice_in_string_not_flagged():
    assert "tx-gasprice-dependence" not in _shapes(GASPRICE_IN_STRING)


# ── Low · false-positive: immutable only inside a comment ────────────────────

IMMUTABLE_IN_COMMENT_UPGRADEABLE = """
contract C is Initializable {
    // immutable owner is intentionally avoided under a proxy
    address public owner;
    function initialize(address o) external initializer {
        owner = o;
    }
}
"""

IMMUTABLE_IN_STRING_UPGRADEABLE = '''
contract C is Initializable {
    string doc = "the immutable factory used to live here";
    address public factory;
    function initialize(address f) external initializer {
        factory = f;
    }
}
'''


def test_immutable_in_comment_not_flagged():
    # Upgradeable marker is live, but `immutable` appears only in the comment.
    assert "immutable-in-upgradeable" not in _shapes(IMMUTABLE_IN_COMMENT_UPGRADEABLE)


def test_immutable_in_string_not_flagged():
    assert "immutable-in-upgradeable" not in _shapes(IMMUTABLE_IN_STRING_UPGRADEABLE)


def test_comment_only_hazards_yield_nothing():
    # Both an immutable and a gasprice use, each confined to a comment.
    src = """
contract C is Initializable {
    // immutable owner; also once did require(tx.gasprice < cap)
    address public owner;
    function initialize(address o) external initializer { owner = o; }
}
"""
    assert _shapes(src) == []


# ── No over-stripping: genuine live-code constructs still flagged ────────────

REAL_IMMUTABLE_UPGRADEABLE = """
contract C is Initializable {
    address public immutable owner;
    function initialize(address o) external initializer {
        owner = o;
    }
}
"""

REAL_GASPRICE_BRANCH = """
contract C {
    function refund() external view returns (uint256) {
        require(tx.gasprice <= 100 gwei, "too high");
        return tx.gasprice * 21000;
    }
}
"""


def test_real_immutable_still_flagged_after_stripping():
    assert "immutable-in-upgradeable" in _shapes(REAL_IMMUTABLE_UPGRADEABLE)


def test_real_gasprice_still_flagged_after_stripping():
    gp = [
        i for i in find_context_hazard_issues([("C.sol", REAL_GASPRICE_BRANCH)])
        if i.shape == "tx-gasprice-dependence"
    ]
    # Both the comparison and the arithmetic use are reported on live lines.
    assert {i.line for i in gp} == {4, 5}


def test_live_gasprice_with_trailing_comment_still_flagged():
    # The comment must not blank the live comparison ahead of it.
    src = """
contract C {
    function ok() external view returns (bool) {
        return tx.gasprice < 50 gwei; // legacy cap
    }
}
"""
    assert "tx-gasprice-dependence" in _shapes(src)


# ── plumbing: findings shape / folding stay stable ──────────────────────────

def test_scan_findings_severity_mapping_unchanged():
    findings = scan_findings([("C.sol", REAL_IMMUTABLE_UPGRADEABLE)])
    imm = [f for f in findings if f.detector == "immutable-in-upgradeable"]
    assert imm and imm[0].severity == "medium" and imm[0].confidence == "low"
    assert imm[0].description.startswith("[deployment-context]")


def test_scan_findings_quiet_on_comment_only():
    assert scan_findings([("C.sol", GASPRICE_IN_LINE_COMMENT)]) == []


def test_fold_into_static_analysis_appends_run():
    findings = scan_findings([("C.sol", REAL_GASPRICE_BRANCH)])
    data = fold_into_static_analysis(None, findings)
    tools = [r["tool"] for r in data["runs"]]
    assert "context-hazard-scan" in tools
