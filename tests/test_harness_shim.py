"""Generated harnesses must compile against the target's own compiler (#3278).

The generators write into the *target's* ``test/`` tree, so a harness that
cannot compile does not merely skip its own campaign — it breaks `forge build`
for the whole repository, taking the target's existing suite and any
hand-written PoC with it.
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME,
    invariant_base_import,
    needs_shim,
    shim_source,
)
from audit_core.phases.p5_dynamic_analysis import harness_shim as _shim
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    _importable_names,
    generate_handler,
)


# -- version decision --------------------------------------------------------

def test_pre_08_targets_need_the_shim():
    for pragma in ("0.6.12", "^0.6.10", "^0.5.16", ">=0.6.0 <0.7.0", "0.7.6"):
        assert needs_shim(pragma) is True, pragma


def test_08_capable_targets_keep_forge_std():
    for pragma in ("^0.8.13", "0.8.20", ">=0.6.0 <0.9.0", ">=0.8.0"):
        assert needs_shim(pragma) is False, pragma


def test_unparseable_pragma_keeps_forge_std():
    """Fail toward today's behaviour, not toward a shim that drops cheatcodes."""
    assert needs_shim("") is False
    assert needs_shim("not a version") is False


# -- emitted imports ---------------------------------------------------------

def test_imports_point_at_the_shim_only_when_needed():
    assert SHIM_FILENAME in _shim.test_import("0.6.12")
    assert "forge-std" not in _shim.test_import("0.6.12")
    assert "forge-std" in _shim.test_import("^0.8.13")

    assert SHIM_FILENAME in invariant_base_import("0.6.12")
    assert "forge-std" in invariant_base_import("^0.8.13")


def test_shim_declares_what_the_generators_emit():
    src = shim_source("0.6.12")
    for symbol in ("contract Test", "interface Vm", "function bound(",
                   "function assertTrue(", "function targetContract(",
                   "function targetSelector(", "function targetContracts()"):
        assert symbol in src, symbol
    assert "pragma solidity 0.6.12;" in src
    # Returning a nested dynamic struct array is unencodable before 0.8, so the
    # public selector getter must NOT be declared — it does not compile.
    assert "function targetSelectors()" not in src
    assert "pragma experimental ABIEncoderV2;" in src


# -- generated handler -------------------------------------------------------

_SRC_06 = """
pragma solidity 0.6.12;
import "./CToken.sol";
contract Comptroller {
    function enterMarkets(address[] memory cTokens) public returns (uint[] memory) {}
}
"""


def _entry() -> list[EntryPoint]:
    return [EntryPoint(name="enterMarkets", param_types=("address[]",),
                       mutability="nonpayable")]


def test_pre_07_handler_declares_constructor_visibility():
    """Omitting it is a hard SyntaxError before 0.7, not a warning."""
    out = generate_handler("Comptroller", "contracts/Comptroller.sol",
                           _entry(), source_text=_SRC_06)
    assert "constructor(Comptroller _target) public {" in out
    assert "forge-std" not in out
    assert SHIM_FILENAME in out


def test_modern_handler_is_unchanged():
    src = _SRC_06.replace("pragma solidity 0.6.12;", "pragma solidity ^0.8.13;")
    out = generate_handler("Comptroller", "contracts/Comptroller.sol",
                           _entry(), source_text=src)
    assert "constructor(Comptroller _target) {" in out
    assert 'import {Test} from "forge-std/Test.sol";' in out


# -- global imports ----------------------------------------------------------

def test_global_import_makes_a_symbol_referenceable_bare():
    """`import "./CToken.sol";` re-exports that file's scope.

    Only the named form was parsed, so a globally-imported top-level contract
    looked un-importable and was qualified `Comptroller.CToken` — which does not
    resolve, and the generated handler failed to compile with "Identifier not
    found or not unique".
    """
    names = _importable_names(_SRC_06)
    assert "CToken" in names


def test_named_imports_still_parse():
    names = _importable_names('import {Foo, Bar as Baz} from "./X.sol";')
    assert {"Foo", "Baz"} <= names


def test_lowercase_paths_are_not_treated_as_symbols():
    """`import "./utils/math.sol";` declares no contract named `math`."""
    assert "math" not in _importable_names('import "./utils/math.sol";')
