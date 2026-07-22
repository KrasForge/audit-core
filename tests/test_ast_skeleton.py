"""Skeleton generation over the real AST (#2058)."""

from __future__ import annotations

from audit_core.frontend import parse, render_skeleton, skeleton_from_source

SRC = """
pragma solidity ^0.8.20;

interface IVault {
    function deposit(uint256 amount) external returns (uint256 shares);
}

contract Vault is IVault {
    address public owner;
    uint256 private _reserve;

    function deposit(uint256 amount) external payable onlyOwner returns (uint256 shares) {
        _reserve += amount;
        return amount;
    }

    function _peek() internal view returns (uint256) {
        return _reserve;
    }
}
"""


class TestRenderSkeleton:
    def test_contains_contract_headers_with_bases(self):
        skel = skeleton_from_source(SRC, "Vault.sol")
        assert "interface IVault {" in skel
        assert "contract Vault is IVault {" in skel

    def test_state_vars_rendered(self):
        skel = skeleton_from_source(SRC)
        assert "address public owner;" in skel
        assert "uint256 private _reserve;" in skel

    def test_function_signatures_preserved(self):
        skel = skeleton_from_source(SRC)
        assert "function deposit(uint256 amount) external payable onlyOwner returns (uint256 shares)" in skel
        assert "function _peek() internal view returns (uint256)" in skel

    def test_bodies_are_elided(self):
        skel = skeleton_from_source(SRC)
        # A real body is elided to a line-count marker, not reproduced verbatim.
        assert "/* " in skel and " lines */" in skel
        assert "_reserve += amount" not in skel

    def test_interface_declaration_ends_with_semicolon(self):
        skel = skeleton_from_source(SRC)
        # The interface's function has no body → a declaration, not a block.
        iface_line = next(
            ln for ln in skel.splitlines() if "function deposit" in ln and "external returns" in ln
        )
        assert iface_line.rstrip().split("//")[0].rstrip().endswith(";")

    def test_line_annotations_present(self):
        skel = skeleton_from_source(SRC)
        assert "// L" in skel

    def test_is_compact(self):
        skel = skeleton_from_source(SRC)
        assert len(skel) < len(SRC)  # skeleton is smaller than source


class TestRoundTrip:
    def test_render_from_parsed_unit(self):
        unit = parse(SRC, "Vault.sol")
        assert render_skeleton(unit) == skeleton_from_source(SRC, "Vault.sol")

    def test_empty_source(self):
        assert render_skeleton(parse("")) == ""
