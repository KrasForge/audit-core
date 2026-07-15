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


# ── #1814: brace-balanced body scoping (ERC-4626 / ERC-4337) ─────────────

# convertToShares rounds UP (the exact ERC-4626 deposit bug) but hides the
# Rounding.Ceil behind the standard zero-supply guard's nested block.
_VAULT_CEIL_BEHIND_GUARD = """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    function convertToShares(uint256 a) public view returns (uint256) {
        if (totalSupply == 0) { return a; }
        return a.mulDiv(totalSupply, totalAssets, Math.Rounding.Ceil);
    }
}
"""

# convertToShares rounds DOWN (compliant); a nested guard, but no ceil idiom.
_VAULT_ROUND_DOWN = """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    function convertToShares(uint256 a) public view returns (uint256) {
        if (totalSupply == 0) { return a; }
        return a.mulDiv(totalSupply, totalAssets);
    }
}
"""


def test_erc4626_roundup_behind_nested_guard_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )

    checks = _check_erc4626_rounding(_VAULT_CEIL_BEHIND_GUARD, "Vault")
    round01 = next(c for c in checks if c.checkId == "ERC4626-ROUND-01")
    # Pre-#1814 the `[^}]*` scope stopped at the guard's `}` → false "pass".
    assert round01.status == "fail"
    assert round01.severity == "high"


def test_erc4626_round_down_not_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )

    checks = _check_erc4626_rounding(_VAULT_ROUND_DOWN, "Vault")
    round01 = next(c for c in checks if c.checkId == "ERC4626-ROUND-01")
    assert round01.status == "pass"


_ACCOUNT_FORBIDDEN_OPCODE_BEHIND_BLOCK = """
pragma solidity ^0.8.0;
contract Account {
    uint256 public deadline;
    function validateUserOp(bytes calldata op, bytes32 h, uint256 f)
        external
        returns (uint256 validationData)
    {
        if (f > 0) { payable(msg.sender).transfer(f); }
        require(block.timestamp < deadline);
        return 0;
    }
}
"""


def test_erc4337_forbidden_opcode_behind_nested_block_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4337_validation,
    )

    checks = _check_erc4337_validation(
        _ACCOUNT_FORBIDDEN_OPCODE_BEHIND_BLOCK, "Account"
    )
    validate01 = next(c for c in checks if c.checkId == "ERC4337-VALIDATE-01")
    # Pre-#1814 the `[^}]*` scope stopped at the `if (f > 0) { … }` block's `}`.
    assert validate01.status == "fail"


def test_fn_bodies_balances_nested_braces():
    from audit_core.phases.p1_fingerprinting.erc_compliance import _fn_bodies

    bodies = _fn_bodies(_VAULT_CEIL_BEHIND_GUARD, "convertToShares")
    assert len(bodies) == 1
    # the full body, past the nested guard, includes the ceil idiom
    assert "Rounding.Ceil" in bodies[0]
    # an interface-only (`;`-terminated) declaration yields no body
    assert _fn_bodies("function convertToShares(uint256 a) external view returns (uint256);", "convertToShares") == []


# ── #1814: inheritance false-positives (build_erc_conformance) ───────────

_ERC721_INHERITED = """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
contract Foo is ERC721 {
    function tokenURI(uint256 id) public view override returns (string memory) {
        return "ipfs://x";
    }
}
"""

_ERC721_STANDALONE_INCOMPLETE = """
pragma solidity ^0.8.0;
contract Bar {
    function foo() public {}
}
"""


def test_conformance_inherited_base_not_false_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
    )

    conf = build_erc_conformance("ERC-721", _ERC721_INHERITED, "Foo")
    assert conf is not None
    # Pre-#1814: all 9 selectors + 3 events reported missing, conformant=False.
    assert conf.conformant is True
    assert conf.missingSelectors == []
    assert conf.missingEvents == []
    assert "inherit" in conf.detail.lower()


def test_conformance_standalone_incomplete_still_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
    )

    conf = build_erc_conformance("ERC-721", _ERC721_STANDALONE_INCOMPLETE, "Bar")
    assert conf is not None
    # No inheritance clause → absence is real, still non-conformant.
    assert conf.conformant is False
    assert conf.missingSelectors  # populated


# ── #1814: over-broad idiom regexes (ERC-4626 ceil / ERC-2612 nonce) ─────

_VAULT_INDEX_MATH_NOT_CEIL = """
pragma solidity ^0.8.0;
contract Vault {
    uint256[] public items;
    uint256 public total;
    function convertToShares(uint256 a) public view returns (uint256) {
        return items[a + total - 1];
    }
}
"""

_VAULT_MANUAL_CEIL = """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    function convertToShares(uint256 a) public view returns (uint256) {
        return (a * totalSupply + totalAssets - 1) / totalAssets;
    }
}
"""


def test_erc4626_index_math_not_mistaken_for_ceil():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )

    checks = _check_erc4626_rounding(_VAULT_INDEX_MATH_NOT_CEIL, "Vault")
    round01 = next(c for c in checks if c.checkId == "ERC4626-ROUND-01")
    # `a + total - 1` array index has no division context → not a ceil idiom.
    assert round01.status == "pass"


def test_erc4626_manual_ceil_with_division_flagged():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )

    checks = _check_erc4626_rounding(_VAULT_MANUAL_CEIL, "Vault")
    round01 = next(c for c in checks if c.checkId == "ERC4626-ROUND-01")
    assert round01.status == "fail"


_PERMIT_NONCE_PLUS_EQ = """
pragma solidity ^0.8.0;
contract Perm {
    mapping(address => uint256) public nonces;
    bytes32 public DOMAIN_SEPARATOR;
    function permit(address o, uint256 value, uint256 deadline) external {
        require(block.timestamp <= deadline, "expired");
        nonces[o] += 1;
    }
}
"""


def test_erc2612_nonce_plus_equals_one_accepted():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc2612_replay,
    )

    checks = _check_erc2612_replay(_PERMIT_NONCE_PLUS_EQ, "Perm")
    nonce01 = next(c for c in checks if c.checkId == "ERC2612-NONCE-01")
    # `nonces[o] += 1` is a valid increment → no false replay finding.
    assert nonce01.status == "pass"


# ── #1814: ERC-1155 batch-length invariant ───────────────────────────────

_ERC1155_LENGTH_GT_ZERO = """
pragma solidity ^0.8.0;
contract M {
    function safeBatchTransferFrom(
        address f, address t,
        uint256[] calldata ids, uint256[] calldata amounts,
        bytes calldata d
    ) external {
        require(ids.length > 0);
    }
}
"""

_ERC1155_LENGTH_EQ = """
pragma solidity ^0.8.0;
contract M {
    function safeBatchTransferFrom(
        address f, address t,
        uint256[] calldata ids, uint256[] calldata amounts,
        bytes calldata d
    ) external {
        require(ids.length == amounts.length, "LEN");
    }
}
"""


def test_erc1155_length_gt_zero_not_accepted_as_invariant():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc1155_batch,
    )

    checks = _check_erc1155_batch(_ERC1155_LENGTH_GT_ZERO, "M")
    batch01 = next(c for c in checks if c.checkId == "ERC1155-BATCH-01")
    # `require(ids.length > 0)` is NOT the length-equality invariant.
    assert batch01.status == "fail"


def test_erc1155_length_equality_accepted():
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc1155_batch,
    )

    checks = _check_erc1155_batch(_ERC1155_LENGTH_EQ, "M")
    batch01 = next(c for c in checks if c.checkId == "ERC1155-BATCH-01")
    assert batch01.status == "pass"


def test_inheriting_only_a_mixin_does_not_excuse_missing_interface():
    """Regression (#1814 re-review): `contract T is Ownable` (a non-interface
    mixin) must NOT suppress missing-selector signal, while a real interface base
    still does."""
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
    )
    mixin_only = ("contract MyToken is Ownable { function totalSupply() "
                  "external view returns (uint256) {} }")
    c = build_erc_conformance("ERC-20", mixin_only, "MyToken")
    assert c is not None and not c.conformant and c.missingSelectors
    real_base = "contract MyToken is ERC20 { }"
    c2 = build_erc_conformance("ERC-20", real_base, "MyToken")
    assert c2 is not None and c2.conformant and not c2.missingSelectors


# ── regression (phase-1 review): ERC-4626 round-up idiom coverage ────────────

def test_erc4626_mulwadup_in_convert_to_shares_flagged() -> None:
    # solmate/solady mulWadUp/divWadUp/fullMulDivUp round UP (favor depositor) —
    # the round-up detector missed them, reporting the vault compliant. (#915)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )
    for helper in ("mulWadUp", "divWadUp", "fullMulDivUp"):
        src = (
            "contract V {\n"
            "  function convertToShares(uint256 a) public view returns (uint256){\n"
            f"    return a.{helper}(totalSupply, totalAssets);\n"
            "  }\n"
            "}\n"
        )
        checks = _check_erc4626_rounding(src, "V")
        rnd = [c for c in checks if c.checkId == "ERC4626-ROUND-01"]
        assert rnd and rnd[0].status == "fail", f"{helper} not flagged"


def test_erc4626_rounding_down_still_passes() -> None:
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )
    src = (
        "contract V {\n"
        "  function convertToShares(uint256 a) public view returns (uint256){\n"
        "    return a * totalSupply / totalAssets;\n"
        "  }\n"
        "}\n"
    )
    checks = _check_erc4626_rounding(src, "V")
    rnd = [c for c in checks if c.checkId == "ERC4626-ROUND-01"]
    assert rnd and rnd[0].status == "pass"
