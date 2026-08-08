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


def test_conformance_standalone_incomplete_is_withheld_not_guessed():
    """A contract declaring NO ERC-721 selector and inheriting nothing is a
    consumer, so the diff is withheld rather than guessed.

    This test used to assert the opposite — that "no inheritance clause →
    absence is real, still non-conformant" — which is #3233's rule inverted.
    #3233 had been implemented for ERC-4626/1155/2612 only, so ERC-20 and
    ERC-721 kept the old guess-from-absence behaviour, and an `IERC20*.sol`
    import alone graded a staking contract as a broken ERC-20 with eight
    fabricated missing items. The withhold is recorded, not silent:
    `unchecked_conformance` emits a `not-applicable` check naming the standard
    and the reason, so it still cannot read as clean. (#3628)
    """
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
        unchecked_conformance,
    )

    assert build_erc_conformance(
        "ERC-721", _ERC721_STANDALONE_INCOMPLETE, "Bar") is None
    withheld = unchecked_conformance(
        "ERC-721", _ERC721_STANDALONE_INCOMPLETE, "Bar")
    assert withheld.ercStandard == "ERC-721"
    assert "consumer, not an implementation" in withheld.detail


def test_an_erc20_consumer_is_not_graded_as_a_broken_token():
    """An `IERC20*.sol` import is a consumer signal, not a claim to be one.

    A staking contract that only *uses* an ERC-20 collected eight fabricated
    non-conformance items, which then routed the p4 spec-conformance lane at
    "this ERC-20 is missing `transfer`". (#3628)
    """
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
    )

    consumer = (
        'import "@openzeppelin/contracts-upgradeable/token/ERC20/'
        'IERC20Upgradeable.sol";\n'
        "contract S is OwnableUpgradeable { function stake(uint256 a) external {} }"
    )
    assert build_erc_conformance("ERC-20", consumer, "S") is None
    # ...and a contract that actually declares the interface still IS graded.
    token = ("contract T is ERC20 { function transfer(address to, uint256 a) "
             "public returns (bool) {} }")
    assert build_erc_conformance("ERC-20", token, "T") is not None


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


# ── Phase 1 review: erc-compliance regressions ─────────────────────────────

_EC = "audit_core.phases.p1_fingerprinting.erc_compliance"


def test_erc721_is_not_misdetected_as_erc20():
    # `balanceOf` + `approve` alone fires for every ERC-721, so NFTs were
    # classified ERC-20 and their (correctly) void-returning
    # transferFrom/approve reported as USDT-style deviations — two bogus
    # failures plus a bogus non-conformance record per NFT. (#2656)
    from audit_core.phases.p1_fingerprinting.erc_compliance import detect_standards

    nft = """
    contract MyNFT {
        mapping(address => uint256) public balanceOf;
        function ownerOf(uint256 id) external view returns (address) {}
        function approve(address to, uint256 id) external {}
        function transferFrom(address f, address t, uint256 id) external {}
        function safeTransferFrom(address f, address t, uint256 id) external {}
        function supportsInterface(bytes4 i) external view returns (bool) {}
        event Transfer(address indexed a, address indexed b, uint256 indexed c);
    }
    """
    assert detect_standards(nft) == ["ERC-721"]
    # a non-token contract that merely exposes totalSupply/balanceOf either
    assert detect_standards(
        "contract StakingRewards { uint256 public totalSupply;"
        " function balanceOf(address a) external view returns (uint256) {} }"
    ) == []


def test_real_erc20_still_detected():
    # The discriminator must not cost us the true positives. (#2656)
    from audit_core.phases.p1_fingerprinting.erc_compliance import detect_standards

    assert "ERC-20" in detect_standards(
        "contract T { uint256 public totalSupply;"
        " mapping(address => uint256) public balanceOf;"
        " mapping(address => mapping(address => uint256)) public allowance;"
        " function transfer(address t, uint256 a) public returns (bool) {} }"
    )


def test_inheritance_only_tokens_are_detected():
    # `hits` counted distinct patterns, so the canonical OZ token — which never
    # writes ownerOf / convertToShares in its own file — scored 1 and the whole
    # ERC lane was skipped for the most common shape there is. (#2661)
    from audit_core.phases.p1_fingerprinting.erc_compliance import detect_standards

    assert "ERC-721" in detect_standards(
        'import "@openzeppelin/contracts/token/ERC721/ERC721.sol";\n'
        'contract MyNFT is ERC721, Ownable { constructor() ERC721("N","N") {} }'
    )
    assert "ERC-1155" in detect_standards("contract G is ERC1155 { }")
    assert "ERC-4626" in detect_standards(
        "contract V is ERC4626 { constructor(IERC20 a) ERC4626(a) {} }")


def test_prefix_and_assignment_nonce_bumps_accepted():
    # `unchecked { ++nonces[owner]; }` and `nonces[o] = nonces[o] + 1;` are
    # entirely correct and were reported as a fabricated **critical** replay
    # finding that later phases consume. (#2664)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc2612_replay,
    )

    for bump in ("unchecked { ++nonces[owner]; }",
                 "nonces[owner] = nonces[owner] + 1;",
                 "nonces[owner]++;",
                 "nonces[owner] += 1;"):
        src = ("contract T { mapping(address=>uint256) public nonces;"
               " function permit(address owner, uint256 deadline) external {"
               f" require(block.timestamp <= deadline); {bump} }} }}")
        nonce = [c for c in _check_erc2612_replay(src, "T")
                 if c.checkId == "ERC2612-NONCE-01"]
        assert nonce and nonce[0].status == "pass", bump


def test_nonce_evidence_must_come_from_the_permit_body():
    # An unrelated `cancelAll() { nonces[msg.sender]++; }` satisfied the
    # requirement, so a genuinely replayable permit passed. (#2778)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc2612_replay,
    )

    src = """
    contract T {
      mapping(address=>uint256) public nonces;
      bytes32 public DOMAIN_SEPARATOR;
      function permit(address o, uint256 deadline) external {
          require(block.timestamp <= deadline);
          _approve(o);
      }
      function cancelAll() external { nonces[msg.sender]++; }
    }
    """
    nonce = [c for c in _check_erc2612_replay(src, "T")
             if c.checkId == "ERC2612-NONCE-01"]
    assert nonce and nonce[0].status == "fail"


def test_chainid_check_can_actually_fail():
    # `block.chainid OR DOMAIN_SEPARATOR` passed unconditionally for exactly the
    # population it polices — every EIP-2612 token defines DOMAIN_SEPARATOR — so
    # a cached, chain-ID-less separator reported "Chain ID binding found". (#2782)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc2612_replay,
    )

    chainless = (
        'contract T { mapping(address=>uint256) public nonces;'
        ' bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(TYPEHASH,'
        ' keccak256("T"), address(this)));'
        ' function permit(address o, uint256 deadline) external {'
        ' require(block.timestamp<=deadline); nonces[o]++; } }'
    )
    cid = [c for c in _check_erc2612_replay(chainless, "T")
           if c.checkId == "ERC2612-CHAINID-01"]
    assert cid and cid[0].status == "warning"

    bound = (
        'contract T { mapping(address=>uint256) public nonces;'
        ' function DOMAIN_SEPARATOR() public view returns (bytes32) {'
        ' return keccak256(abi.encode(TYPEHASH, block.chainid, address(this))); }'
        ' function permit(address o, uint256 deadline) external {'
        ' require(block.timestamp<=deadline); nonces[o]++; } }'
    )
    cid = [c for c in _check_erc2612_replay(bound, "T")
           if c.checkId == "ERC2612-CHAINID-01"]
    assert cid and cid[0].status == "pass"


def test_no_permit_function_no_permit_findings():
    # An EIP-712 signature helper holding only `nonces` + `DOMAIN_SEPARATOR`
    # scored 2/3 on the loose pattern set and produced a fail/critical plus a
    # fail/high against a function that does not exist. (#2787)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc2612_replay,
    )

    helper = ("contract H { mapping(address=>uint256) public nonces;"
              " bytes32 public DOMAIN_SEPARATOR; }")
    ids = {c.checkId for c in _check_erc2612_replay(helper, "H")}
    assert "ERC2612-NONCE-01" not in ids
    assert "ERC2612-DEADLINE-01" not in ids


def test_erc4626_rounding_sees_the_oz_internal_helper():
    # In the OpenZeppelin layout the public wrapper just delegates, so the
    # rounding — including a hard-coded Ceil that ignores the caller's direction
    # — lives entirely in `_convertToShares`, which the check never read. (#2772)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )

    src = """
    contract V {
      function convertToShares(uint256 assets) public view returns (uint256) {
          return _convertToShares(assets, Math.Rounding.Floor);
      }
      function _convertToShares(uint256 assets, Math.Rounding r) internal view returns (uint256) {
          return assets.mulDiv(totalSupply() + 1, totalAssets() + 1, Math.Rounding.Ceil);
      }
    }
    """
    rnd = [c for c in _check_erc4626_rounding(src, "V")
           if c.checkId == "ERC4626-ROUND-01"]
    assert rnd and rnd[0].status == "fail"


def test_erc4337_banned_opcodes_beyond_timestamp():
    # ERC-4337 / ERC-7562 also ban PREVRANDAO, BASEFEE, GASLIMIT, GASPRICE,
    # BALANCE, SELFDESTRUCT and CREATE in the validation phase; each gets the
    # account throttled or banned, and each reported "No forbidden opcodes". (#2791)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4337_validation,
    )

    for op in ("block.prevrandao", "block.basefee", "block.gaslimit",
               "tx.gasprice", "address(this).balance", "selfdestruct(payable(x))"):
        src = ("contract A { function validateUserOp(UserOperation calldata op,"
               " bytes32 h, uint256 f) external returns (uint256 validationData) {"
               f" uint256 x = uint256(uint160(bytes20(abi.encode({op})))); return 0; }} }}")
        v = [c for c in _check_erc4337_validation(src, "A")
             if c.checkId == "ERC4337-VALIDATE-01"]
        assert v and v[0].status == "fail", op


def test_erc1155_length_check_must_be_in_the_batch_body():
    # Computed over the whole file, an airdrop helper's
    # `require(to.length == v.length)` satisfied the batch invariant, so a
    # genuinely unguarded batch transfer passed. (#2795)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc1155_batch,
    )

    src = """
    contract M {
      function safeBatchTransferFrom(address f,address t,uint256[] calldata ids,uint256[] calldata amounts,bytes calldata d) external {
          for (uint i; i < ids.length; i++) { _move(f,t,ids[i],amounts[i]); }
      }
      function airdrop(address[] calldata to, uint256[] calldata v) external { require(to.length == v.length, "LEN"); }
    }
    """
    b = [c for c in _check_erc1155_batch(src, "M") if c.checkId == "ERC1155-BATCH-01"]
    assert b and b[0].status == "fail"


def test_public_state_variable_getters_count_as_selectors():
    # Solidity auto-generates the exact required selector for a public state
    # variable — the dominant solmate/solady idiom — and deciding presence on
    # `function (` alone reported three fabricated missing selectors on a fully
    # conformant ERC-20. (#2798)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
    )

    solmate = """
    contract ERC20 {
      uint256 public totalSupply;
      mapping(address => uint256) public balanceOf;
      mapping(address => mapping(address => uint256)) public allowance;
      function approve(address s, uint256 a) public virtual returns (bool) {}
      function transfer(address t, uint256 a) public virtual returns (bool) {}
      function transferFrom(address f, address t, uint256 a) public virtual returns (bool) {}
      event Transfer(address indexed from, address indexed to, uint256 amount);
      event Approval(address indexed owner, address indexed spender, uint256 amount);
    }
    """
    conf = build_erc_conformance("ERC-20", solmate, "ERC20")
    assert conf is not None
    assert conf.missingSelectors == []
    assert conf.conformant is True


def test_uups_only_contract_does_not_excuse_missing_selectors():
    # `removesuffix("upgradeable")` turned "UUPSUpgradeable" into "uups", which
    # is not in the set (it holds the un-stripped spelling), so that entry was
    # dead and a UUPS-only contract was treated as inheriting a real interface
    # base — reported fully conformant with no transfer/approve/Transfer. (#2667)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _inherits_base,
        _is_mixin_base,
        build_erc_conformance,
    )

    assert _is_mixin_base("UUPSUpgradeable")
    assert _is_mixin_base("Ownable")
    assert _is_mixin_base("OwnableUpgradeable")
    assert not _is_mixin_base("ERC721")

    src = ("contract MyToken is Initializable, UUPSUpgradeable {"
           " uint256 public totalSupply;"
           " function allowance(address a, address b) external view returns (uint256) {}"
           " function balanceOf(address a) external view returns (uint256) {} }")
    assert _inherits_base(src) is False
    conf = build_erc_conformance("ERC-20", src, "MyToken")
    assert conf is not None and conf.conformant is False
    assert "transfer" in conf.missingSelectors


def test_erc721_checks_respect_inheritance():
    # The #1814 inheritance-suppression fix was applied only to
    # `build_erc_conformance`; a stock `contract MyNFT is ERC721Enumerable` —
    # whose supportsInterface and receiver hook provably live in the OZ base —
    # got a fail/medium and a warning/medium. (#2802)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc721_conformance,
    )

    src = ("contract MyNFT is ERC721Enumerable {"
           " function safeTransferFrom(address f, address t, uint256 id, bytes memory d)"
           " public override { super.safeTransferFrom(f,t,id,d); } }")
    by_id = {c.checkId: c for c in _check_erc721_conformance(src, "MyNFT")}
    assert by_id["ERC721-ERC165-01"].status == "warning"
    assert by_id["ERC721-RECEIVER-01"].severity == ""

    # …a standalone contract with no base still fails.
    standalone = ("contract Raw { function safeTransferFrom(address f,address t,"
                  "uint256 id) public {} }")
    by_id = {c.checkId: c for c in _check_erc721_conformance(standalone, "Raw")}
    assert by_id["ERC721-ERC165-01"].status == "fail"


def test_interface_inheritance_is_recognised():
    # `_base_names` keyed on the `contract` keyword only, so OpenZeppelin's own
    # `interface IERC721 is IERC165` registered no base and the canonical
    # reference interface for the standard was reported non-conformant. (#2805)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _base_names,
        build_erc_conformance,
    )

    ierc721 = (
        "interface IERC721 is IERC165 {"
        " function balanceOf(address o) external view returns (uint256);"
        " function ownerOf(uint256 id) external view returns (address);"
        " function safeTransferFrom(address f,address t,uint256 id) external;"
        " function transferFrom(address f,address t,uint256 id) external;"
        " function approve(address to,uint256 id) external;"
        " function setApprovalForAll(address o,bool a) external;"
        " function getApproved(uint256 id) external view returns (address);"
        " function isApprovedForAll(address o,address op) external view returns (bool);"
        " event Transfer(address indexed a,address indexed b,uint256 indexed c);"
        " event Approval(address indexed a,address indexed b,uint256 indexed c);"
        " event ApprovalForAll(address indexed a,address indexed b,bool c); }"
    )
    assert _base_names(ierc721) == ["IERC165"]
    conf = build_erc_conformance("ERC-721", ierc721, "IERC721")
    assert conf is not None and conf.conformant is True


def test_inflation_mitigation_recognises_screaming_case_and_dead_shares():
    # `has_virtual_shares` matched only `_decimalsOffset`/`virtualAssets`/
    # `_initialConvertToShares`, case-sensitively, so a Morpho-style vault
    # declaring `VIRTUAL_SHARES`/`VIRTUAL_ASSETS` — or one mitigating with dead
    # shares or a minimum deposit — was told "No inflation attack mitigation
    # found" at warning/medium despite being mitigated. (#3114)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc4626_rounding,
    )

    def inflate(src):
        return [c for c in _check_erc4626_rounding(src, "V")
                if c.checkId == "ERC4626-INFLATE-01"][0]

    convert = " function convertToShares(uint256 a) public view returns (uint256) {} "
    mitigated = (
        "contract Vault is ERC4626 { uint256 internal constant VIRTUAL_SHARES = 1e6;"
        " uint256 internal constant VIRTUAL_ASSETS = 1;" + convert + "}",
        "contract Vault { uint8 constant DECIMALS_OFFSET = 6;" + convert + "}",
        "contract Vault { constructor() { _mint(address(0), 1000); }" + convert + "}",
        "contract Vault { uint256 constant MIN_INITIAL_DEPOSIT = 1e6;" + convert + "}",
        # the original OpenZeppelin spelling must keep working
        "contract Vault { function _decimalsOffset() internal returns (uint8) {}"
        + convert + "}",
    )
    for src in mitigated:
        check = inflate(src)
        assert check.status == "pass", src
        assert check.severity == ""

    # …and a vault with no mitigation at all still warns — widening the
    # recogniser must not silence the finding it exists to raise.
    bare = ("contract Vault { function convertToShares(uint256 a) public view"
            " returns (uint256) { return a * totalSupply / totalAssets; } }")
    assert inflate(bare).status == "warning"
    assert inflate(bare).severity == "medium"


def test_bundled_interface_does_not_mask_usdt_style_implementation():
    # `_fn_returns_bool` accepted *any* declaration in the file, so a single-file
    # source that inlines `interface IERC20 { … returns (bool); }` above a
    # contract whose `transfer` returns nothing reported all three
    # ERC20-RETBOOL-* checks as pass and recorded no deviation — suppressing the
    # exact USDT-style bug the checker exists for, in the flattened layout where
    # it is most common. (#3119)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc20_conformance,
        build_erc_conformance,
    )

    flattened = """
    interface IERC20 {
        function transfer(address, uint256) external returns (bool);
        function approve(address, uint256) external returns (bool);
        function transferFrom(address, address, uint256) external returns (bool);
    }
    contract Tether is IERC20 {
        function transfer(address to, uint256 v) public { }
        function approve(address s, uint256 v) public { }
        function transferFrom(address f, address t, uint256 v) public { }
    }
    """
    by_id = {c.checkId: c for c in _check_erc20_conformance(flattened, "Tether")}
    for fn in ("TRANSFER", "TRANSFERFROM", "APPROVE"):
        assert by_id[f"ERC20-RETBOOL-{fn}"].status == "fail"
    conf = build_erc_conformance("ERC-20", flattened, "Tether")
    assert conf is not None
    assert "transfer does not return bool (USDT-style)" in conf.deviations


def test_returns_bool_ignores_internal_helpers_and_pure_interfaces():
    # The per-implementation rule must not invent deviations: an `internal`
    # same-name helper is not the ERC-20 selector, and a file that only
    # *declares* the function (the canonical interface, #2805) is still judged
    # on its declarations. (#3119)
    from audit_core.phases.p1_fingerprinting.erc_compliance import _fn_returns_bool

    oz = ("contract ERC20 is IERC20 {"
          " function transfer(address to, uint256 v) public virtual returns (bool)"
          " { _transfer(msg.sender, to, v); return true; }"
          " function transfer(address f, address t, uint256 v) internal { } }")
    assert _fn_returns_bool(oz, "transfer") is True

    iface = "interface IERC20 { function transfer(address, uint256) external returns (bool); }"
    assert _fn_returns_bool(iface, "transfer") is True


def test_test_prefix_does_not_drop_production_contracts(tmp_path):
    # The filter was `sol.name.startswith("Test")`, a bare name prefix rather
    # than a test-file convention, so an in-scope `TestnetUSDC.sol` was excluded
    # from ERC analysis entirely — and silently, since a dropped file never
    # reached the `scanned N files` count either. (#3121)
    from audit_core.phases.p1_fingerprinting.erc_compliance import run_erc_compliance

    src = tmp_path / "src"
    src.mkdir()
    (src / "TestnetUSDC.sol").write_text(
        "contract TestnetUSDC is IERC20 {"
        " mapping(address => uint256) public balanceOf;"
        " uint256 public totalSupply;"
        " function allowance(address a, address b) public view returns (uint256) {}"
        " function transfer(address to, uint256 v) public { } }"
    )
    # real test conventions are still excluded…
    (src / "Vault.t.sol").write_text("contract VaultT { }")
    (src / "VaultTest.sol").write_text("contract VaultTest { }")

    result = run_erc_compliance(tmp_path, {}, {})
    assert "scanned 1 files" in result.notes
    # the USDT-style deviation in the production file is now reported…
    assert any(c.checkId == "ERC20-RETBOOL-TRANSFER" and c.status == "fail"
               for c in result.checks)
    # …and the files that *were* dropped are a recorded decision, not silence.
    assert "2 test/mock/script file(s) excluded" in result.notes


def test_all_files_excluded_is_not_reported_as_no_sources(tmp_path):
    # "no Solidity source files found" read as a clean, empty target even when
    # every file was excluded by the test filter — empty must never read as
    # clean. (#3121)
    from audit_core.phases.p1_fingerprinting.erc_compliance import run_erc_compliance

    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.t.sol").write_text("contract VaultT { }")

    result = run_erc_compliance(tmp_path, {}, {})
    assert "1 test/mock/script file(s) excluded" in result.notes


# ── Phase 1 review: conformance coverage, scope wiring, artefact write ─────

_STANDALONE_VAULT = """
pragma solidity ^0.8.20;
contract Vault {
    address public asset;
    function totalAssets() public view returns (uint256) {}
    function convertToShares(uint256 a) public view returns (uint256) {}
    function convertToAssets(uint256 s) public view returns (uint256) {}
    function deposit(uint256 a, address r) public returns (uint256) {}
    function withdraw(uint256 a, address r, address o) public returns (uint256) {}
    event Deposit(address indexed s, address indexed o, uint256 a, uint256 sh);
}
"""


def test_erc4626_vault_gets_a_conformance_record(tmp_path):
    # `_INTERFACE_SPEC` held only ERC-20/ERC-721, so a repo whose only standard
    # is ERC-4626 emitted `detectedStandards: ["ERC-4626"]` with an empty
    # `ercConformance` — an auditor could not tell "the vault conforms" from
    # "the vault was never checked", and a vault missing
    # maxDeposit/previewMint/redeem was never reported. (#3233)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
        run_erc_compliance,
    )

    conf = build_erc_conformance("ERC-4626", _STANDALONE_VAULT, "Vault")
    assert conf is not None
    assert conf.conformant is False
    assert "maxDeposit" in conf.missingSelectors
    assert "previewMint" in conf.missingSelectors
    assert "redeem" in conf.missingSelectors
    assert "Withdraw" in conf.missingEvents

    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(_STANDALONE_VAULT)
    result = run_erc_compliance(tmp_path, {}, {})
    assert result.detectedStandards == ["ERC-4626"]
    assert [c.ercStandard for c in result.ercConformance] == ["ERC-4626"]


def test_erc1155_and_erc2612_get_conformance_records():
    # Same gap for the other two standards with a canonical interface: an
    # ERC-1155 missing balanceOfBatch/URI and an EIP-2612 token missing
    # DOMAIN_SEPARATOR produced no conformance record at all. (#3233)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
    )

    game = """
    contract Game {
        mapping(uint256 => mapping(address => uint256)) public balanceOf;
        function safeTransferFrom(address f, address t, uint256 i, uint256 v,
                                  bytes memory d) public {}
        function safeBatchTransferFrom(address f, address t, uint256[] memory i,
                                       uint256[] memory v, bytes memory d) public {}
        function setApprovalForAll(address o, bool a) public {}
        function isApprovedForAll(address a, address b) public view returns (bool) {}
        event TransferSingle(address indexed o, address indexed f,
                             address indexed t, uint256 i, uint256 v);
    }
    """
    conf = build_erc_conformance("ERC-1155", game, "Game")
    assert conf is not None
    assert conf.conformant is False
    assert "balanceOfBatch" in conf.missingSelectors
    assert "supportsInterface" in conf.missingSelectors
    assert "URI" in conf.missingEvents

    token = """
    contract Tok {
        mapping(address => uint256) public nonces;
        function permit(address o, address s, uint256 v, uint256 deadline,
                        uint8 vv, bytes32 r, bytes32 ss) external {}
    }
    """
    conf2 = build_erc_conformance("ERC-2612", token, "Tok")
    assert conf2 is not None
    assert conf2.missingSelectors == ["DOMAIN_SEPARATOR"]


def test_conformance_is_withheld_from_consumers_not_guessed():
    # Detection is loose: a zapper calling `vault.convertToShares()`/
    # `convertToAssets()` scores two ERC-4626 hits, and an EIP-712 helper
    # holding only nonces + DOMAIN_SEPARATOR scores two ERC-2612 hits. Diffing
    # those against the full interface reports every selector "missing" against
    # a contract that never claimed to implement the standard. (#3233)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        build_erc_conformance,
        detect_standards,
    )

    zapper = """
    contract Zapper {
        function zap(address v, uint256 a) external {
            uint256 s = IERC4626(v).convertToShares(a);
            uint256 b = IERC4626(v).convertToAssets(s);
        }
    }
    """
    assert "ERC-4626" in detect_standards(zapper)
    assert build_erc_conformance("ERC-4626", zapper, "Zapper") is None

    helper = """
    contract Sigs {
        mapping(address => uint256) public nonces;
        bytes32 public DOMAIN_SEPARATOR;
        function _hash(bytes32 x) internal view returns (bytes32) {}
    }
    """
    assert "ERC-2612" in detect_standards(helper)
    assert build_erc_conformance("ERC-2612", helper, "Sigs") is None


def test_unchecked_conformance_is_recorded_not_silent(tmp_path):
    # A standard with no conformance diff left *nothing* behind, and
    # `ercConformance[]` carries no status field — so "not checked" read
    # exactly like "checked and clean". ERC-4337 has no single canonical
    # interface (account/paymaster/factory differ), so it must say so. (#3233)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "Account.sol").write_text("""
    contract Account is IAccount {
        address public entryPoint;
        function validateUserOp(UserOperation calldata op, bytes32 h, uint256 f)
            external returns (uint256 validationData) {}
    }
    """)

    result = run_erc_compliance(tmp_path, {}, {})
    assert "ERC-4337" in result.detectedStandards
    na = [c for c in result.checks if c.checkId == "ERC-CONFORMANCE-UNCHECKED"]
    assert [c.ercStandard for c in na] == ["ERC-4337"]
    assert na[0].status == "not-applicable"
    assert "no single canonical interface" in na[0].detail
    # not-applicable must not inflate any of the three verdict counters.
    assert na[0].status not in ("pass", "fail", "warning")


def test_scope_out_of_scope_files_are_not_erc_checked(tmp_path):
    # `scope` was accepted and never read — the MCP/CLI wrappers loaded
    # scope.json on every call only to discard it — so this was the one p1
    # module that reported ERC deviations against contracts the engagement had
    # explicitly declared out of scope. (#3235)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "InScope.sol").write_text(_COMPLIANT_ERC20)
    (src / "Legacy.sol").write_text(_USDT_STYLE_ERC20)

    result = run_erc_compliance(tmp_path, {"outOfScope": ["Legacy.sol"]}, {})
    assert not any(c.contract == "Legacy" for c in result.checks)
    # …and the drop is a recorded decision, not silence.
    assert "1 file(s) excluded by scope.json" in result.notes

    # an explicit null is not covered by get()'s default
    both = run_erc_compliance(tmp_path, {"outOfScope": None, "inScope": None}, {})
    assert {c.contract for c in both.checks} == {"InScope", "Legacy"}


def test_fingerprint_standards_not_localised_are_reported(tmp_path):
    # `fingerprint` was accepted and never read. A standard p1 fingerprinting
    # found but this scan never localised to a scanned file is a coverage gap —
    # an empty result for it must not read as a clean one. (#3235)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "Token.sol").write_text(_COMPLIANT_ERC20)

    result = run_erc_compliance(
        tmp_path, {}, {"ercsDetected": ["ERC-20", "ERC4626"]},
    )
    assert "ERC-4626" not in result.detectedStandards
    assert "fingerprint reports ERC-4626" in result.notes
    # #3308: the disagreement is a first-class verdict, not a footnote that
    # declines to resolve it ("not checked here"). Two producers disagreeing is
    # a signal, and `detectedStandards: 0` must not serialise the same way as a
    # genuine "implements no standards".
    assert result.coverage == "disagreement"
    assert result.fingerprintDisagreement == ["ERC-4626"]
    assert "not checked here" not in result.notes
    assert "neither has been believed" in result.notes
    # a standard this scan *did* localise is not reported as a gap
    assert "fingerprint reports ERC-20" not in result.notes


def test_file_order_is_stable_regardless_of_directory_order(tmp_path, monkeypatch):
    # `rglob` yields directory-entry order, which is not stable across
    # filesystems or re-clones, so two runs over identical sources emitted
    # `checks`/`ercConformance` in different orders — a spurious diff in the
    # compared artefact and in any downstream reaudit-delta/report diff. (#3237)
    import pathlib

    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    src = tmp_path / "src"
    src.mkdir()
    for name in ("Alpha", "Bravo", "Charlie"):
        (src / f"{name}.sol").write_text(_COMPLIANT_ERC20)

    real_rglob = pathlib.Path.rglob

    def descending_rglob(self, pattern, *a, **kw):
        return iter(sorted(real_rglob(self, pattern, *a, **kw), reverse=True))

    monkeypatch.setattr(pathlib.Path, "rglob", descending_rglob)

    result = run_erc_compliance(tmp_path, {}, {})
    contracts = [c.contract for c in result.checks]
    assert contracts == sorted(contracts)
    assert [c.contract for c in result.ercConformance] == ["Alpha", "Bravo", "Charlie"]


def test_output_dir_writes_the_json_artifact_not_a_raw_txt(tmp_path):
    # The full artefact JSON went through `save_raw`, the helper for raw
    # *external-tool* output, so `output_dir` produced only
    # `raw/erc-compliance.txt`: every caller other than the MCP wrapper got no
    # `erc-compliance.json` at all, and each MCP run duplicated the payload on
    # disk under two names. (#3239)
    import json

    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "TetherToken.sol").write_text(_USDT_STYLE_ERC20)
    out = tmp_path / "out"

    result = run_erc_compliance(tmp_path, {}, {}, output_dir=out)

    assert (out / "erc-compliance.json").is_file()
    assert not (out / "raw" / "erc-compliance.txt").exists()
    assert json.loads((out / "erc-compliance.json").read_text()) == result.to_dict()


def test_empty_run_still_writes_the_artifact(tmp_path):
    # The early "no Solidity source files" return skipped the write entirely,
    # so a run that established "nothing to check" left no artefact — a missing
    # file and a clean file are not the same answer. (#3239)
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        run_erc_compliance,
    )

    out = tmp_path / "out"
    result = run_erc_compliance(tmp_path, {}, {}, output_dir=out)

    assert (out / "erc-compliance.json").is_file()
    assert "no Solidity" in result.notes


# ── the deadline check, and the typehash behind it (#3502) ─────────────────

_REVERSED_DEADLINE = """\
pragma solidity ^0.8.0;

contract Erc2612 {
    mapping(address => uint256) public nonces;
    bytes32 constant internal PERMIT_TYPEHASH = 0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9;

    function permit(address o, address s, uint256 a, uint256 d, uint8 v,
                    bytes32 r, bytes32 sg) external {
        require(d >= block.timestamp, 'erc2612 expired deadline');
        nonces[o]++;
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this)));
    }
}
"""

#: The reported defect: keccak of a preimage with a trailing comma. `permit`
#: rejects every signature a conformant EIP-2612 wallet produces.
_MALFORMED_TYPEHASH = (
    "0x80772249b4aef1688b30651778f4249b05cb73b517d98482439b9d8999b30602"
)


def _check(source: str, check_id: str):
    from audit_core.phases.p1_fingerprinting.erc_compliance import (
        _check_erc2612_replay,
    )
    for c in _check_erc2612_replay(source, "Erc2612"):
        if c.checkId == check_id:
            return c
    return None


class TestTheDeadlineCheckIsMatchedOnShape:
    """A HIGH on the right function for the wrong reason. Disproving it takes
    one line of reading, and the natural next move is to discount that function
    as detector noise -- which is where the real bug was. (#3502)"""

    def test_a_reversed_comparison_on_a_one_letter_param_passes(self):
        c = _check(_REVERSED_DEADLINE, "ERC2612-DEADLINE-01")
        assert c is not None and c.status == "pass", c

    def test_the_canonical_spelling_still_passes(self):
        src = _REVERSED_DEADLINE.replace(
            "require(d >= block.timestamp, 'erc2612 expired deadline');",
            "require(block.timestamp <= deadline, 'expired');")
        src = src.replace("uint256 d,", "uint256 deadline,")
        assert _check(src, "ERC2612-DEADLINE-01").status == "pass"

    def test_deleting_the_check_still_fails_high(self):
        src = _REVERSED_DEADLINE.replace(
            "        require(d >= block.timestamp, 'erc2612 expired deadline');\n", "")
        c = _check(src, "ERC2612-DEADLINE-01")
        assert c.status == "fail"
        assert c.severity == "high"

    def test_a_timestamp_comparison_against_something_else_is_not_a_deadline(self):
        # The operand has to be one of the function's own parameters (the value
        # that flows into the signed digest) or be named for expiry.
        src = _REVERSED_DEADLINE.replace(
            "require(d >= block.timestamp, 'erc2612 expired deadline');",
            "require(block.timestamp > lastPoke, 'too soon');")
        assert _check(src, "ERC2612-DEADLINE-01").status == "fail"


class TestATypehashIsRecomputedFromItsTypeString:
    """Mechanical, and it is the check that catches the bug the deadline
    false-positive was standing in front of. (#3502)"""

    def test_the_canonical_constant_passes(self):
        c = _check(_REVERSED_DEADLINE, "ERC2612-TYPEHASH-PERMIT_TYPEHASH")
        assert c is not None and c.status == "pass", c

    def test_the_trailing_comma_preimage_fails_high(self):
        src = _REVERSED_DEADLINE.replace(
            "0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9",
            _MALFORMED_TYPEHASH)
        c = _check(src, "ERC2612-TYPEHASH-PERMIT_TYPEHASH")
        assert c.status == "fail"
        assert c.severity == "high"
        assert "6e71edae" in c.detail, "the canonical value must be shown"

    def test_a_computed_typehash_yields_no_check(self):
        # `keccak256("…")` in the source is already self-describing, and one
        # built from a runtime string is not decidable here. Neither is guessed.
        src = _REVERSED_DEADLINE.replace(
            "0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9",
            'keccak256("Permit(address owner,address spender,uint256 value,'
            'uint256 nonce,uint256 deadline)")')
        assert _check(src, "ERC2612-TYPEHASH-PERMIT_TYPEHASH") is None

    def test_an_unknown_constant_name_yields_no_check(self):
        src = _REVERSED_DEADLINE.replace("PERMIT_TYPEHASH", "ORDER_TYPEHASH")
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc2612_replay,
        )
        ids = {c.checkId for c in _check_erc2612_replay(src, "Erc2612")}
        assert not any(i.startswith("ERC2612-TYPEHASH-") for i in ids)
