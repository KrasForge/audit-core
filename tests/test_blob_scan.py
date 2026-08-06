"""Golden good/bad fixtures for the blob-scan source-level detector (#3373).

Detector discipline: every ``BAD`` fixture flags at least one issue and every
``GOOD`` fixture stays silent. The good fixtures are the same contracts with the
guard restored, so a regression that widens the pass shows up as a good fixture
that starts flagging rather than as a quiet loss of precision.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.blob_scan import (
    find_blob_issues,
    fold_into_static_analysis,
    scan_findings,
)

# --- blobhash: the return is bytes32(0) when the blob is absent --------------

BAD_FIXED_INDEX = """
pragma solidity ^0.8.24;

contract Inbox {
    mapping(uint256 => bytes32) public commitment;

    function record(uint256 batchId) external {
        bytes32 versionedHash = blobhash(0);
        commitment[batchId] = versionedHash;
    }
}
"""

BAD_CALLER_INDEX = """
pragma solidity ^0.8.24;

contract Inbox {
    mapping(uint256 => bytes32) public commitment;

    function record(uint256 batchId, uint256 index) external {
        commitment[batchId] = blobhash(index);
    }
}
"""

# The "assumed blob count" shape from #3373: a loop over a hardcoded bound that
# never stops on the zero return, so a short blob list is padded with zeroes.
BAD_ASSUMED_COUNT = """
pragma solidity ^0.8.24;

contract Inbox {
    bytes32[] public hashes;

    function recordAll() external {
        for (uint256 i = 0; i < 6; i++) {
            hashes.push(blobhash(i));
        }
    }
}
"""

BAD_ASSEMBLY = """
pragma solidity ^0.8.24;

contract Inbox {
    bytes32 public latest;

    function record() external {
        bytes32 h;
        assembly {
            h := blobhash(0)
        }
        latest = h;
    }
}
"""

GOOD_REQUIRE_NONZERO = """
pragma solidity ^0.8.24;

contract Inbox {
    mapping(uint256 => bytes32) public commitment;

    function record(uint256 batchId) external {
        bytes32 versionedHash = blobhash(0);
        require(versionedHash != bytes32(0), "no blob attached");
        commitment[batchId] = versionedHash;
    }
}
"""

GOOD_LOOP_BREAKS_ON_ZERO = """
pragma solidity ^0.8.24;

contract Inbox {
    bytes32[] public hashes;

    function recordAll() external {
        for (uint256 i = 0; i < 6; i++) {
            bytes32 h = blobhash(i);
            if (h == bytes32(0)) {
                break;
            }
            hashes.push(h);
        }
    }
}
"""

GOOD_INLINE_COMPARISON = """
pragma solidity ^0.8.24;

contract Inbox {
    function verify(bytes32 expected) external view {
        require(blobhash(0) == expected, "commitment mismatch");
    }
}
"""

# --- blobbasefee: an unbounded market price on a value path ------------------

BAD_UNBOUNDED_REIMBURSEMENT = """
pragma solidity ^0.8.24;

contract Poster {
    uint256 constant GAS_PER_BLOB = 131072;

    function reimburse(address poster, uint256 blobs) external {
        uint256 cost = block.blobbasefee * GAS_PER_BLOB * blobs;
        payable(poster).transfer(cost);
    }
}
"""

BAD_STORED_FEE = """
pragma solidity ^0.8.24;

contract Poster {
    mapping(address => uint256) public owed;

    function accrue(address poster, uint256 blobs) external {
        owed[poster] = block.blobbasefee * blobs;
    }
}
"""

GOOD_CAPPED_REIMBURSEMENT = """
pragma solidity ^0.8.24;

contract Poster {
    uint256 constant GAS_PER_BLOB = 131072;
    uint256 constant MAX_REFUND = 0.05 ether;

    function reimburse(address poster, uint256 blobs) external {
        uint256 cost = block.blobbasefee * GAS_PER_BLOB * blobs;
        if (cost > MAX_REFUND) {
            cost = MAX_REFUND;
        }
        payable(poster).transfer(cost);
    }
}
"""

GOOD_TELEMETRY_ONLY = """
pragma solidity ^0.8.24;

contract Poster {
    event BlobFee(uint256 observed);

    function report() external {
        emit BlobFee(block.blobbasefee);
    }
}
"""

# A money-named local that is only logged is telemetry, not a value path.
GOOD_LOGGED_FEE = """
pragma solidity ^0.8.24;

contract Poster {
    uint256 constant GAS_PER_BLOB = 131072;
    event BlobFee(uint256 observed);

    function report() external {
        uint256 cost = block.blobbasefee * GAS_PER_BLOB;
        emit BlobFee(cost);
    }
}
"""

# A file that never touches a blob opcode must not be parsed at all.
GOOD_UNRELATED = """
pragma solidity ^0.8.24;

contract Unrelated {
    uint256 public fee;

    function setFee(uint256 newFee) external {
        fee = newFee;
    }
}
"""

# A blob opcode named only in a comment is not live code.
GOOD_COMMENT_ONLY = """
pragma solidity ^0.8.24;

contract Documented {
    // bytes32 h = blobhash(0); was considered and rejected
    uint256 public cost;

    function setCost(uint256 v) external {
        cost = v;
    }
}
"""

_BAD_HASH = {
    "fixed-index": BAD_FIXED_INDEX,
    "caller-index": BAD_CALLER_INDEX,
    "assumed-count": BAD_ASSUMED_COUNT,
    "assembly": BAD_ASSEMBLY,
}
_BAD_FEE = {
    "unbounded-reimbursement": BAD_UNBOUNDED_REIMBURSEMENT,
    "stored-fee": BAD_STORED_FEE,
}
_GOOD = {
    "require-nonzero": GOOD_REQUIRE_NONZERO,
    "loop-breaks-on-zero": GOOD_LOOP_BREAKS_ON_ZERO,
    "inline-comparison": GOOD_INLINE_COMPARISON,
    "capped-reimbursement": GOOD_CAPPED_REIMBURSEMENT,
    "telemetry-only": GOOD_TELEMETRY_ONLY,
    "logged-fee": GOOD_LOGGED_FEE,
    "unrelated": GOOD_UNRELATED,
    "comment-only": GOOD_COMMENT_ONLY,
}


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_blob_issues([("T.sol", src)])}


def test_bad_blobhash_fixtures_flag():
    for name, src in _BAD_HASH.items():
        assert "blobhash-result-unchecked" in _shapes(src), name


def test_bad_blobbasefee_fixtures_flag():
    for name, src in _BAD_FEE.items():
        assert "blobbasefee-unbounded-value" in _shapes(src), name


def test_good_fixtures_are_quiet():
    for name, src in _GOOD.items():
        assert _shapes(src) == set(), name


def test_one_finding_per_function():
    """A loop body is one defect, not one per iteration site."""
    issues = find_blob_issues([("T.sol", BAD_ASSUMED_COUNT)])
    assert len(issues) == 1


def test_finding_line_points_at_the_call():
    issues = find_blob_issues([("T.sol", BAD_FIXED_INDEX)])
    assert len(issues) == 1
    line = BAD_FIXED_INDEX.splitlines()[issues[0].line - 1]
    assert "blobhash(0)" in line


def test_findings_fold_into_static_analysis():
    findings = scan_findings([("Inbox.sol", BAD_FIXED_INDEX)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "blob-scan"
    assert data["runs"][-1]["findings"]
    assert data["runs"][-1]["findings"][0]["description"].startswith("[eip4844-blob]")


def test_fold_preserves_existing_runs():
    existing = fold_into_static_analysis(None, [])
    merged = fold_into_static_analysis(
        existing, scan_findings([("Inbox.sol", BAD_FIXED_INDEX)]))
    assert len(merged["runs"]) == 2


def test_malformed_input_does_not_crash():
    assert find_blob_issues(None) == []
    assert find_blob_issues([]) == []
    assert find_blob_issues([None, ("only-one",), ("f.sol", 123)]) == []
    assert fold_into_static_analysis("not-a-dict", [])["runs"]
