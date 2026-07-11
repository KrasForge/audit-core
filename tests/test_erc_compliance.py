"""Lock-in tests for the ERC-20 / ERC-721 conformance checkers (#916).

Before #916 ``_CHECK_DISPATCHERS`` only held ERC-4626/2612/4337/1155, so the
two most common token standards were detected but never checked: a USDT-style
no-return-bool ``transfer`` slipped through, and no ``ercConformance[]`` was
emitted. These tests pin the new behaviour.
"""

from __future__ import annotations

# ── fixtures ─────────────────────────────────────────────────────────────

# USDT-style: transfer/transferFrom/approve declared WITHOUT a bool return.
_USDT_STYLE_ERC20 = """
pragma solidity ^0.4.17;
contract TetherToken {
    mapping(address => uint) public balances;
    mapping(address => mapping(address => uint)) public allowed;
    uint public totalSupply;

    function balanceOf(address who) public view returns (uint) {
        return balances[who];
    }
    function transfer(address _to, uint _value) public {
        balances[msg.sender] -= _value;
        balances[_to] += _value;
        emit Transfer(msg.sender, _to, _value);
    }
    function transferFrom(address _from, address _to, uint _value) public {
        emit Transfer(_from, _to, _value);
    }
    function approve(address _spender, uint _value) public {
        allowed[msg.sender][_spender] = _value;
        emit Approval(msg.sender, _spender, _value);
    }
    function allowance(address o, address s) public view returns (uint) {
        return allowed[o][s];
    }
    event Transfer(address indexed from, address indexed to, uint value);
    event Approval(address indexed owner, address indexed spender, uint value);
}
"""

# Spec-compliant ERC-20: every mutator returns bool.
_COMPLIANT_ERC20 = """
pragma solidity ^0.8.0;
contract Token {
    mapping(address => uint256) public balances;
    mapping(address => mapping(address => uint256)) public allowed;
    uint256 public totalSupply;

    function balanceOf(address who) public view returns (uint256) {
        return balances[who];
    }
    function transfer(address to, uint256 value) public returns (bool) {
        balances[msg.sender] -= value;
        balances[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
    function transferFrom(address from, address to, uint256 value) public returns (bool) {
        emit Transfer(from, to, value);
        return true;
    }
    function approve(address spender, uint256 value) public returns (bool) {
        allowed[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }
    function allowance(address o, address s) public view returns (uint256) {
        return allowed[o][s];
    }
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
}
"""

# ERC-721 with safeTransferFrom that never calls the receiver hook and no
# ERC-165 supportsInterface.
_ERC721_NO_HOOK_NO_165 = """
pragma solidity ^0.8.0;
contract MyNFT {
    mapping(uint256 => address) internal owners;

    function ownerOf(uint256 id) public view returns (address) {
        return owners[id];
    }
    function balanceOf(address o) public view returns (uint256) {
        return 0;
    }
    function safeTransferFrom(address from, address to, uint256 id) public {
        owners[id] = to;
        emit Transfer(from, to, id);
    }
    function transferFrom(address from, address to, uint256 id) public {
        require(owners[id] == from);
        owners[id] = to;
        emit Transfer(from, to, id);
    }
    event Transfer(address indexed from, address indexed to, uint256 indexed id);
}
"""


# ── dispatcher wiring ────────────────────────────────────────────────────

def test_dispatchers_include_erc20_and_erc721():
    from audit_core.phases.p1_fingerprinting.erc_compliance import _CHECK_DISPATCHERS

    assert "ERC-20" in _CHECK_DISPATCHERS
    assert "ERC-721" in _CHECK_DISPATCHERS


# ── ERC-20 no-return-bool (USDT-style) ───────────────────────────────────

def test_erc20_no_return_bool_transfer_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc20_conformance,
    )

    checks = _check_erc20_conformance(_USDT_STYLE_ERC20, "TetherToken")
    transfer = next(c for c in checks if c.function == "transfer")
    assert transfer.status == "fail"
    assert "bool" in transfer.detail
    # transferFrom and approve are likewise non-conformant.
    assert all(
        c.status == "fail" for c in checks if c.function in ("transferFrom", "approve")
    )


def test_erc20_compliant_not_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc20_conformance,
    )

    checks = _check_erc20_conformance(_COMPLIANT_ERC20, "Token")
    assert checks  # checks were produced
    assert all(c.status == "pass" for c in checks)


# ── ERC-721 receiver-hook / ERC-165 ──────────────────────────────────────

def test_erc721_missing_erc165_and_receiver_hook_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc721_conformance,
    )

    checks = _check_erc721_conformance(_ERC721_NO_HOOK_NO_165, "MyNFT")

    erc165 = next(c for c in checks if c.checkId == "ERC721-ERC165-01")
    assert erc165.status == "fail"

    receiver = next(c for c in checks if c.checkId == "ERC721-RECEIVER-01")
    assert receiver.status != "pass"


# ── ercConformance[] emission end-to-end ─────────────────────────────────

def test_run_emits_erc_conformance_for_erc20(tmp_path):
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "TetherToken.sol").write_text(_USDT_STYLE_ERC20)

    result = run_erc_compliance(tmp_path, {}, {}, output_dir=tmp_path)

    assert "ERC-20" in result.detectedStandards
    assert result.ercConformance  # ercConformance[] is now emitted
    erc20 = next(c for c in result.ercConformance if c.ercStandard == "ERC-20")
    assert erc20.conformant is False
    assert any("bool" in d for d in erc20.deviations)
    # serialisable for erc-compliance.json
    assert "ercConformance" in result.to_dict()
