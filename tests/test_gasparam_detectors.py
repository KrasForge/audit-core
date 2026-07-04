"""Golden fixtures for the gas-parameter detectors (fourth wave AB)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.gasparam_scan import (
    find_gasparam_issues,
)

BRACE_GAS = """
contract C {
    function poke(address target) external {
        (bool ok, ) = target.call{gas: 100000}("");
        require(ok);
    }
}
"""

STATICCALL_GAS = """
contract C {
    function peek(address target) external view {
        (bool ok, ) = target.staticcall{gas: 30000}("");
        require(ok);
    }
}
"""

LEGACY_GAS = """
contract C {
    function poke(address target) external {
        target.call.gas(50000)("");
    }
}
"""

VAR_GAS = """
contract C {
    uint256 minGas;
    function poke(address target) external {
        (bool ok, ) = target.call{gas: minGas}("");
        require(ok);
    }
}
"""

GASLEFT_REQUIRE = """
contract C {
    function run() external view {
        require(gasleft() > 100000, "oog");
    }
}
"""

GASLEFT_IF = """
contract C {
    uint256 minGas;
    function run() external view {
        if (gasleft() < minGas) revert();
    }
}
"""

GASLEFT_MEASURE = """
contract C {
    function meter() external view returns (uint256) {
        uint256 g = gasleft();
        return g;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_gasparam_issues([("C.sol", src)])}


def test_brace_gas_literal_flagged():
    assert "hardcoded-call-gas" in _shapes(BRACE_GAS)


def test_staticcall_gas_literal_flagged():
    assert "hardcoded-call-gas" in _shapes(STATICCALL_GAS)


def test_legacy_gas_literal_flagged():
    assert "hardcoded-call-gas" in _shapes(LEGACY_GAS)


def test_variable_gas_quiet():
    assert "hardcoded-call-gas" not in _shapes(VAR_GAS)


def test_gasleft_require_flagged():
    assert "gasleft-branch" in _shapes(GASLEFT_REQUIRE)


def test_gasleft_if_flagged():
    assert "gasleft-branch" in _shapes(GASLEFT_IF)


def test_gasleft_measurement_quiet():
    assert _shapes(GASLEFT_MEASURE) == set()
