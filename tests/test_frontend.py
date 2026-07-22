"""The Solidity structural frontend → typed AST + normalized IR (#2054)."""

from __future__ import annotations

import json

from audit_core.frontend import (
    ContractNode,
    FunctionNode,
    SourceUnit,
    parse,
    parse_sources,
)

SRC = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Ownable} from "./Ownable.sol";

interface IVault {
    function deposit(uint256 amount) external returns (uint256 shares);
}

abstract contract Base is Ownable, IVault {
    uint256 internal _total;
}

contract Vault is Base {
    address public owner;
    uint256 private _reserve;
    uint256 public constant CAP = 100;

    function deposit(uint256 amount) external payable onlyOwner returns (uint256 shares) {
        _reserve += amount;
        return amount;
    }

    function _peek() internal view returns (uint256) {
        return _reserve;
    }

    function raw() public {
        assembly { let x := 1 }
    }
}
"""


class TestParseTopLevel:
    def test_pragmas_and_imports(self):
        unit = parse(SRC, "Vault.sol")
        assert unit.path == "Vault.sol"
        assert any("solidity" in p for p in unit.pragmas)
        assert "@openzeppelin/contracts/token/ERC20/IERC20.sol" in unit.imports
        assert "./Ownable.sol" in unit.imports

    def test_contracts_and_kinds(self):
        unit = parse(SRC)
        by_name = {c.name: c for c in unit.contracts}
        assert by_name["IVault"].kind == "interface"
        assert by_name["Base"].kind == "abstract"
        assert by_name["Vault"].kind == "contract"

    def test_inheritance_bases(self):
        unit = parse(SRC)
        base = next(c for c in unit.contracts if c.name == "Base")
        assert set(base.bases) == {"Ownable", "IVault"}


class TestFunctions:
    def test_function_metadata(self):
        unit = parse(SRC)
        vault = next(c for c in unit.contracts if c.name == "Vault")
        deposit = next(f for f in vault.functions if f.name == "deposit")
        assert deposit.visibility == "external"
        assert deposit.mutability == "payable"
        assert "onlyOwner" in deposit.modifiers
        assert [p.name for p in deposit.params] == ["amount"]
        assert deposit.params[0].type == "uint256"
        assert [p.name for p in deposit.returns] == ["shares"]

    def test_internal_view(self):
        unit = parse(SRC)
        vault = next(c for c in unit.contracts if c.name == "Vault")
        peek = next(f for f in vault.functions if f.name == "_peek")
        assert peek.visibility == "internal"
        assert peek.mutability == "view"

    def test_assembly_detected(self):
        unit = parse(SRC)
        vault = next(c for c in unit.contracts if c.name == "Vault")
        raw = next(f for f in vault.functions if f.name == "raw")
        assert raw.has_assembly is True


class TestStateVars:
    def test_state_vars(self):
        unit = parse(SRC)
        vault = next(c for c in unit.contracts if c.name == "Vault")
        by_name = {v.name: v for v in vault.state_vars}
        assert by_name["owner"].visibility == "public"
        assert by_name["owner"].type == "address"
        assert by_name["CAP"].constant is True


class TestNormalizedIR:
    def test_to_dict_is_json_serialisable(self):
        unit = parse(SRC, "Vault.sol")
        blob = json.dumps(unit.to_dict())
        reloaded = json.loads(blob)
        assert reloaded["path"] == "Vault.sol"
        assert {c["name"] for c in reloaded["contracts"]} == {"IVault", "Base", "Vault"}

    def test_value_objects_are_frozen(self):
        import dataclasses

        import pytest

        unit = parse(SRC)
        with pytest.raises(dataclasses.FrozenInstanceError):
            unit.path = "x"  # type: ignore[misc]


class TestRobustness:
    def test_empty_and_garbage(self):
        assert parse("").contracts == ()
        assert parse("not solidity at all").contracts == ()

    def test_comment_with_brace_does_not_break_parse(self):
        src = 'contract C { /* } */ function f() public {} }'
        unit = parse(src)
        assert unit.contracts[0].name == "C"
        assert any(f.name == "f" for f in unit.contracts[0].functions)

    def test_parse_sources_batch(self):
        units = parse_sources([("A.sol", "contract A {}"), ("B.sol", "contract B {}")])
        assert [u.contracts[0].name for u in units] == ["A", "B"]
        assert all(isinstance(u, SourceUnit) for u in units)


def test_node_types_exported():
    assert issubclass(ContractNode, object) and issubclass(FunctionNode, object)
