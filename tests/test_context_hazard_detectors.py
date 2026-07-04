"""Golden fixtures for the latent context-hazard detectors (seventh wave AG)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.context_hazard_scan import (
    find_context_hazard_issues,
)

IMMUTABLE_UPGRADEABLE = """
contract C is Initializable {
    address public immutable owner;
    function initialize(address o) external initializer {
        owner = o;
    }
}
"""

IMMUTABLE_NORMAL = """
contract C {
    address public immutable owner;
    constructor(address o) {
        owner = o;
    }
}
"""

GASPRICE_BRANCH = """
contract C {
    function refund() external view returns (uint256) {
        require(tx.gasprice <= 100 gwei, "too high");
        return tx.gasprice * 21000;
    }
}
"""

GASPRICE_READ = """
contract C {
    uint256 public lastGasPrice;
    function record() external {
        lastGasPrice = tx.gasprice;
    }
}
"""

CLEAN = """
contract C {
    address public owner;
    constructor(address o) {
        owner = o;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_context_hazard_issues([("C.sol", src)])}


def test_immutable_in_upgradeable_flagged():
    assert "immutable-in-upgradeable" in _shapes(IMMUTABLE_UPGRADEABLE)


def test_immutable_non_upgradeable_quiet():
    assert "immutable-in-upgradeable" not in _shapes(IMMUTABLE_NORMAL)


def test_gasprice_in_branch_flagged():
    assert "tx-gasprice-dependence" in _shapes(GASPRICE_BRANCH)


def test_gasprice_plain_read_quiet():
    assert "tx-gasprice-dependence" not in _shapes(GASPRICE_READ)


def test_clean_quiet():
    assert _shapes(CLEAN) == set()


def test_gasprice_reports_each_use():
    # A comparison and an arithmetic use are both reported.
    issues = find_context_hazard_issues([("C.sol", GASPRICE_BRANCH)])
    gp = [i for i in issues if i.shape == "tx-gasprice-dependence"]
    assert {i.line for i in gp} == {4, 5}
