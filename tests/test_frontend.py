"""The Solidity structural frontend → typed AST + normalized IR (#2054)."""

from __future__ import annotations

import json

from audit_core.frontend import (
    ContractNode,
    FunctionNode,
    SourceUnit,
    _is_state_var_type,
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


MAPPING_SRC = """
contract Ledger {
    uint256 public total;
    mapping(address => uint256) public balances;
    mapping (address => uint256) internal spaced;
    mapping(address => mapping(address => uint256)) private allowances;
    address owner;
}
"""


class TestMappingStateVars:
    def test_mapping_state_vars_are_parsed(self):
        # `_parse_state_vars` skipped every line starting with `mapping(`, so no
        # mapping state variable ever reached `ContractNode.state_vars` — the
        # accounting storage of most protocols was invisible to the detectors
        # built on the frontend (conservation/effect). (#2578)
        c = parse(MAPPING_SRC).contracts[0]
        by_name = {v.name: v for v in c.state_vars}
        assert set(by_name) == {"total", "balances", "spaced", "allowances", "owner"}
        assert by_name["balances"].type == "mapping(address => uint256)"
        assert by_name["balances"].visibility == "public"
        assert by_name["balances"].line == 4

    def test_nested_and_spaced_mapping_types_survive(self):
        # The `mapping\\s*\\(.*?\\)` alternative of `_STATEVAR_RE` was dead code: the
        # paren guard rejected every type it matched, including `mapping (` with a
        # space and nested value mappings. (#2578)
        c = parse(MAPPING_SRC).contracts[0]
        by_name = {v.name: v for v in c.state_vars}
        assert by_name["spaced"].type == "mapping (address => uint256)"
        assert by_name["spaced"].visibility == "internal"
        nested = by_name["allowances"].type
        assert nested == "mapping(address => mapping(address => uint256))"
        assert nested.count("(") == nested.count(")")

    def test_mapping_state_vars_reach_the_normalized_ir(self):
        # Downstream passes read the IR, not the AST, so a dropped mapping stayed
        # dropped in `to_dict()` too. (#2578)
        blob = json.loads(json.dumps(parse(MAPPING_SRC, "L.sol").to_dict()))
        names = {v["name"] for v in blob["contracts"][0]["stateVars"]}
        assert "balances" in names and "allowances" in names

    def test_paren_shaped_non_declaration_is_still_withheld(self):
        # Relaxing the mapping guard must not turn call-shaped lines into state
        # vars — an unbalanced or non-mapping paren type is not a declaration. (#2578)
        assert _is_state_var_type("mapping(address => uint256)") is True
        assert _is_state_var_type("uint256") is True
        assert _is_state_var_type("mapping(address => uint256") is False
        assert _is_state_var_type("doSomething(x)") is False


MULTILINE_IMPORT_SRC = """
pragma solidity ^0.8.20;

import {Initializable} from "@oz-up/proxy/utils/Initializable.sol";
import {
    ERC4626Upgradeable,
    IERC20
} from "@oz-up/token/ERC20/extensions/ERC4626Upgradeable.sol";
import "./GaugeVotes.sol";

contract X {}
"""


class TestMultiLineImports:

    def test_a_brace_list_broken_over_lines_is_still_an_import(self):
        """`_IMPORT_RE` excluded newlines, so it could only see an import
        written on ONE line -- and the multi-line brace list is the house style
        of OpenZeppelin v5. The IR's `imports` tuple silently dropped them, and
        the byte-identical copy in the p5 scribble workspace staged an import
        closure with holes that failed `scribble --arm` outright. (#3800)"""
        unit = parse(MULTILINE_IMPORT_SRC, "X.sol")
        assert unit.imports == (
            "@oz-up/proxy/utils/Initializable.sol",
            "@oz-up/token/ERC20/extensions/ERC4626Upgradeable.sol",
            "./GaugeVotes.sol",
        )

    def test_the_match_stays_inside_one_statement(self):
        """Widening past the newline must not let one `import` swallow the
        text up to some later string literal."""
        unit = parse(
            'pragma solidity ^0.8.20;\n'
            'import {A} from "a.sol";\n'
            'contract C { string public s = "not-an-import"; }\n',
            "C.sol")
        assert unit.imports == ("a.sol",)
