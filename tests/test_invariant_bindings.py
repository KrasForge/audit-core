"""Tests for typing an invariant's free names from the callee's signature.

The first cut guessed every type from the *name* (`fee` looks numeric,
`notOwner` looks like an address). The expression already says which contract
and which function each value is passed to, so the callee's own signature
answers the question and the name heuristic is only the last resort. (#3312)
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.invariant_bindings import (
    call_sites,
    ghost_types,
    resolve_binder_types,
    resolve_return_types,
    return_index,
    signature_index,
)

SOURCE = """
pragma solidity ^0.8.0;

contract MasterDeployer {
    uint256 public barFee;
    address public barFeeTo;
    mapping(address => bool) public pools;
    mapping(bytes32 => address) public configAddress;
    mapping(address => mapping(address => uint256)) public poolsCount;

    function setBarFee(uint256 _barFee) external {}
    function transferOwner(address newOwner, bool direct) external {}
    function deployPool(address _factory, bytes calldata _deployData)
        external
        returns (address pool)
    {}
    function getReserves() public view returns (uint112 r0, uint112 r1) {}
}
"""


def _write(tmp_path: Path) -> Path:
    src = tmp_path / "contracts"
    src.mkdir(parents=True, exist_ok=True)
    (src / "MasterDeployer.sol").write_text(SOURCE)
    return tmp_path


class TestSignatureIndex:
    def test_function_parameter_types(self):
        sigs = signature_index(SOURCE, "MasterDeployer")
        assert sigs["setBarFee"] == ("uint256",)
        assert sigs["transferOwner"] == ("address", "bool")

    def test_a_reference_parameter_keeps_its_type(self):
        sigs = signature_index(SOURCE, "MasterDeployer")
        assert sigs["deployPool"] == ("address", "bytes")

    def test_a_public_mapping_getter_takes_its_key(self):
        sigs = signature_index(SOURCE, "MasterDeployer")
        assert sigs["pools"] == ("address",)
        assert sigs["configAddress"] == ("bytes32",)

    def test_a_nested_mapping_getter_takes_every_key(self):
        sigs = signature_index(SOURCE, "MasterDeployer")
        assert sigs["poolsCount"] == ("address", "address")

    def test_a_plain_public_var_getter_takes_nothing(self):
        assert signature_index(SOURCE, "MasterDeployer")["barFee"] == ()

    def test_a_view_getter_is_indexed_too(self):
        """Restricting to state-changing entry points would miss what an
        invariant actually reads."""
        assert "getReserves" in signature_index(SOURCE, "MasterDeployer")


class TestReturnIndex:
    def test_a_declared_return_type(self):
        assert return_index(SOURCE, "MasterDeployer")["deployPool"] == "address"

    def test_the_first_of_several(self):
        assert return_index(SOURCE, "MasterDeployer")["getReserves"] == "uint112"

    def test_a_public_var_getter_returns_the_var_type(self):
        rets = return_index(SOURCE, "MasterDeployer")
        assert rets["barFee"] == "uint256"
        assert rets["barFeeTo"] == "address"

    def test_a_mapping_getter_returns_the_value_at_the_bottom(self):
        rets = return_index(SOURCE, "MasterDeployer")
        assert rets["configAddress"] == "address"
        assert rets["poolsCount"] == "uint256"


class TestCallSites:
    def test_a_cast_receiver_is_named(self):
        sites = call_sites("MasterDeployer(md).setBarFee(fee)")
        assert sites == [("MasterDeployer", "setBarFee", ["fee"])]

    def test_target_calls_carry_no_receiver_type(self):
        assert call_sites("target.mint(a, b)") == [("", "mint", ["a", "b"])]

    def test_nested_parens_do_not_truncate_the_args(self):
        sites = call_sites("IPool(pool).mint(abi.encode(recipient), amount)")
        assert sites[0][2] == ["abi.encode(recipient)", "amount"]


class TestResolveBinderTypes:
    def test_a_parameter_type_beats_the_name(self, tmp_path):
        """`x` looks like nothing; `setBarFee(uint256)` says it is a uint256."""
        repo = _write(tmp_path)
        out = resolve_binder_types(repo, ["MasterDeployer(md).setBarFee(x)"])
        assert out["x"] == "uint256"

    def test_single_letters_are_typed_by_the_signature_not_by_shape(self, tmp_path):
        """`transferOwner(a, false)` fixes `a` as an address, no guessing."""
        repo = _write(tmp_path)
        out = resolve_binder_types(
            repo, ["MasterDeployer(md).transferOwner(a, false)"])
        assert out["a"] == "address"

    def test_a_mapping_key_is_typed_from_the_getter(self, tmp_path):
        repo = _write(tmp_path)
        out = resolve_binder_types(repo, ["MasterDeployer(md).configAddress(salt)"])
        assert out["salt"] == "bytes32"

    def test_solidity_literals_are_not_free_names(self, tmp_path):
        """`true`/`false` can never need a declaration."""
        repo = _write(tmp_path)
        out = resolve_binder_types(
            repo, ["MasterDeployer(md).transferOwner(a, false)"])
        assert "false" not in out

    def test_a_compound_argument_is_not_a_binder(self, tmp_path):
        """`address(0)` is an expression, not something to declare."""
        repo = _write(tmp_path)
        out = resolve_binder_types(repo, ["MasterDeployer(md).pools(address(0))"])
        assert out == {}

    def test_an_unresolvable_callee_yields_nothing(self, tmp_path):
        """Silence, so the caller's name heuristic still gets its turn."""
        repo = _write(tmp_path)
        assert resolve_binder_types(repo, ["Unknown(u).mystery(z)"]) == {}

    def test_the_target_type_supplies_bare_target_calls(self, tmp_path):
        repo = _write(tmp_path)
        out = resolve_binder_types(
            repo, ["target.setBarFee(v)"], target_type="MasterDeployer")
        assert out["v"] == "uint256"


class TestGhostTypes:
    """An indexed ghost is a mapping, not the uint256 every ghost used to get.

    Declaring one as uint256 produced "Indexed expression has to be a type,
    mapping or array (is uint256)" — three of the drops on the target.
    """

    def test_an_unindexed_ghost_is_not_a_mapping(self):
        assert ghost_types(["target.fee() == ghost_feeBefore"]) == {}

    def test_an_indexed_ghost_becomes_a_mapping(self):
        out = ghost_types(["assert(!ghost_wasRegistered[p]);"], {"p": "address"})
        assert out["ghost_wasRegistered"] == "mapping(address => bool)"

    def test_the_key_type_comes_from_the_resolved_index(self):
        out = ghost_types(["assert(ghost_x[salt] > 0);"], {"salt": "bytes32"})
        assert out["ghost_x"].startswith("mapping(bytes32 =>")

    def test_the_value_type_comes_from_the_comparison_partner(self):
        """`configAddress(salt) == ghost_x[salt]` makes the ghost an address.

        Neither the ghost's name nor its bracket carries that; only what it is
        compared against does.
        """
        out = ghost_types(
            ["assert(PoolDeployer(f).configAddress(salt) == ghost_x[salt]);"],
            {"salt": "bytes32"},
            {"configAddress": "address"},
        )
        assert out["ghost_x"] == "mapping(bytes32 => address)"

    def test_a_negated_lookup_is_a_flag(self):
        out = ghost_types(["assert(!ghost_seen[a] || target.ok());"], {"a": "address"})
        assert out["ghost_seen"] == "mapping(address => bool)"

    def test_an_arithmetic_lookup_is_counted(self):
        out = ghost_types(["assert(ghost_owed[a] + 1 > 0);"], {"a": "address"})
        assert out["ghost_owed"] == "mapping(address => uint256)"


class TestAgainstTheRealTarget:
    """A guard on the end-to-end claim: signatures, not spelling."""

    def test_return_types_are_found_across_several_contracts(self, tmp_path):
        repo = _write(tmp_path)
        rets = resolve_return_types(
            repo, ["MasterDeployer(md).configAddress(salt)"])
        assert rets["configAddress"] == "address"
