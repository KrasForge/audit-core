"""Golden good/bad fixtures for the storage-copy pass. (#3418)

The bug this exists for is mechanically detectable and was missed by 907
findings across 10 analyzers and 72 detectors: a struct copied into ``memory``,
mutated, and never written back. The mutation reads as a state change on every
line of review, solc cannot warn because the assignment is legal, and the guard
the author wrote against that field passes forever.

Zero false positives is the bar `scan_all` sets, so every ``good`` fixture here
is a shape that looks similar and is correct.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p3_automated_triage.storage_copy_scan import (
    fold_into_static_analysis,
    scan_findings,
)

# The reported bug, verbatim in shape (Auction.sol:140-151, Kuiper C4 2021-09).
BAD_DISCARDED_WRITE = """
pragma solidity 0.8.7;

contract Auction {
    struct Bounty { address token; uint256 amount; bool active; }
    mapping(uint256 => Bounty) private _bounties;

    function settleAuction(uint256[] memory bountyIds) public {
        for (uint256 i = 0; i < bountyIds.length; i++) {
            Bounty memory bounty = _bounties[bountyIds[i]];
            require(bounty.active);
            bounty.active = false;
            IERC20(bounty.token).transfer(msg.sender, bounty.amount);
        }
    }
}
"""

BAD_ARRAY_ELEMENT = """
pragma solidity 0.8.7;

contract Vault {
    struct Position { uint256 size; bool closed; }
    Position[] public positions;

    function close(uint256 i) external {
        Position memory p = positions[i];
        p.closed = true;
        p.size = 0;
    }
}
"""

BAD_NESTED_MAPPING = """
pragma solidity 0.8.7;

contract Ledger {
    struct Entry { uint256 amount; bool settled; }
    mapping(address => mapping(uint256 => Entry)) internal book;

    function settle(address who, uint256 id) external {
        Entry memory e = book[who][id];
        require(!e.settled);
        e.settled = true;
    }
}
"""

# ── the shapes that must stay quiet ──────────────────────────────────────────

GOOD_STORAGE_REFERENCE = """
pragma solidity 0.8.7;

contract Auction {
    struct Bounty { address token; uint256 amount; bool active; }
    mapping(uint256 => Bounty) private _bounties;

    function settleAuction(uint256 id) public {
        Bounty storage bounty = _bounties[id];
        require(bounty.active);
        bounty.active = false;
    }
}
"""

GOOD_WRITTEN_BACK = """
pragma solidity 0.8.7;

contract Auction {
    struct Bounty { address token; uint256 amount; bool active; }
    mapping(uint256 => Bounty) private _bounties;

    function settleAuction(uint256 id) public {
        Bounty memory bounty = _bounties[id];
        require(bounty.active);
        bounty.active = false;
        _bounties[id] = bounty;
    }
}
"""

GOOD_RETURNED = """
pragma solidity 0.8.7;

contract View {
    struct Quote { uint256 price; bool stale; }
    mapping(uint256 => Quote) private quotes;

    function quoteWithStaleness(uint256 id) external view returns (Quote memory) {
        Quote memory q = quotes[id];
        q.stale = true;
        return q;
    }
}
"""

GOOD_EMITTED = """
pragma solidity 0.8.7;

contract Logger {
    struct Snapshot { uint256 at; bool final_; }
    mapping(uint256 => Snapshot) private snaps;
    event Took(Snapshot s);

    function take(uint256 id) external {
        Snapshot memory s = snaps[id];
        s.final_ = true;
        emit Took(s);
    }
}
"""

GOOD_PASSED_TO_A_CALL = """
pragma solidity 0.8.7;

contract Router {
    struct Order { uint256 amount; bool filled; }
    mapping(bytes32 => Order) private orders;

    function fill(bytes32 id) external {
        Order memory o = orders[id];
        o.filled = true;
        _record(o);
    }

    function _record(Order memory o) internal {}
}
"""

GOOD_NOT_FROM_STORAGE = """
pragma solidity 0.8.7;

contract Builder {
    struct Payload { uint256 n; bool ok; }

    function build(Payload memory input) external pure returns (uint256) {
        Payload memory p = input;
        p.ok = true;
        return p.n;
    }
}
"""

GOOD_NO_MUTATION = """
pragma solidity 0.8.7;

contract Reader {
    struct Bounty { address token; uint256 amount; bool active; }
    mapping(uint256 => Bounty) private _bounties;

    function isActive(uint256 id) external view returns (bool) {
        Bounty memory bounty = _bounties[id];
        return bounty.active;
    }
}
"""

GOOD_DIRECT_STORAGE_WRITE_TOO = """
pragma solidity 0.8.7;

contract Auction {
    struct Bounty { address token; uint256 amount; bool active; }
    mapping(uint256 => Bounty) private _bounties;

    function settle(uint256 id) public {
        Bounty memory bounty = _bounties[id];
        require(bounty.active);
        bounty.active = false;
        _bounties[id].active = false;
    }
}
"""


def _scan(src: str, name: str = "contracts/C.sol"):
    return scan_findings([(name, src)])


class TestTheDiscardedWriteIsFound:
    def test_the_reported_bug_flags(self):
        findings = _scan(BAD_DISCARDED_WRITE)
        assert len(findings) == 1
        f = findings[0]
        assert f.detector == "storage-copy-discarded-write"
        assert f.severity == "high"
        assert "bounty" in f.description
        assert "_bounties" in f.description
        assert "discarded" in f.description

    def test_an_array_element_copy_flags(self):
        assert _scan(BAD_ARRAY_ELEMENT)

    def test_a_nested_mapping_copy_flags(self):
        assert _scan(BAD_NESTED_MAPPING)

    def test_the_finding_points_at_the_declaration(self):
        f = _scan(BAD_ARRAY_ELEMENT)[0]
        line = BAD_ARRAY_ELEMENT.splitlines()[f.line - 1]
        assert "Position memory p" in line


class TestTheSafeShapesStayQuiet:
    def test_a_storage_reference_is_not_a_copy(self):
        assert _scan(GOOD_STORAGE_REFERENCE) == []

    def test_a_write_back_resolves_it(self):
        assert _scan(GOOD_WRITTEN_BACK) == []

    def test_a_returned_struct_needs_no_write_back(self):
        assert _scan(GOOD_RETURNED) == []

    def test_an_emitted_struct_needs_no_write_back(self):
        assert _scan(GOOD_EMITTED) == []

    def test_a_struct_passed_to_a_call_needs_no_write_back(self):
        assert _scan(GOOD_PASSED_TO_A_CALL) == []

    def test_a_copy_of_a_parameter_is_not_a_storage_copy(self):
        assert _scan(GOOD_NOT_FROM_STORAGE) == []

    def test_a_read_only_copy_is_not_a_bug(self):
        assert _scan(GOOD_NO_MUTATION) == []

    def test_a_direct_storage_write_alongside_is_not_a_discarded_write(self):
        assert _scan(GOOD_DIRECT_STORAGE_WRITE_TOO) == []

    def test_the_pattern_inside_a_comment_is_not_code(self):
        commented = GOOD_NO_MUTATION.replace(
            "return bounty.active;",
            "// bounty.active = false;\n        return bounty.active;")
        assert _scan(commented) == []


class TestItFoldsAndDegrades:
    def test_findings_reach_static_analysis_json(self):
        data = fold_into_static_analysis(None, _scan(BAD_DISCARDED_WRITE))
        run = next(r for r in data["runs"] if r["tool"] == "storage-copy-scan")
        assert run["findings"]
        assert run["command"] == "audit-core storage-copy-scan"

    def test_folding_preserves_an_existing_artefact(self):
        existing = {"runs": [{"tool": "slither", "findings": []}], "notes": "x"}
        data = fold_into_static_analysis(existing, [])
        assert [r["tool"] for r in data["runs"]] == ["slither", "storage-copy-scan"]
        assert data["notes"] == "x"

    def test_malformed_input_does_not_crash(self):
        assert scan_findings(None) == []          # type: ignore[arg-type]
        assert scan_findings([]) == []
        assert scan_findings([("a.sol", None)]) == []   # type: ignore[list-item]
        assert scan_findings([("a.sol",)]) == []        # type: ignore[list-item]
        assert scan_findings([42]) == []                # type: ignore[list-item]
        assert fold_into_static_analysis(None, [])["runs"]
