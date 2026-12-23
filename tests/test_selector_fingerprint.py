"""Tests for Phase 1.3.2 — Interface & Selector Fingerprinting."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    ErcComplianceDiff,
)
from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
    _ERC20_SELECTORS,
    _ERC721_SELECTORS,
    _ERC1155_SELECTORS,
    _ERC4626_SELECTORS,
    _KNOWN_INTERFACES,
    _PROXY_SELECTORS,
    _all_overload_bodies,
    _check_erc20,
    _check_erc165,
    _check_erc721,
    _check_erc1155,
    _check_erc2612,
    _check_erc2771,
    _check_erc4626,
    _check_erc6909,
    _check_erc7540,
    _check_erc7683,
    _collect_sol_files,
    _detect_ercs_in_source,
    _extract_addresses,
    _extract_function_bodies,
    _extract_function_body,
    _has_return_bool,
    _strip_comments,
    extract_selectors_from_bytecode,
    extract_selectors_from_foundry_artifact,
    match_candidate_interfaces,
    resolve_selectors_offline,
    run_selector_fingerprint,
    scan_erc_compliance_diff,
)

# ── EVM bytecode test vectors ──────────────────────────────────────────────
# Minimal dispatch tables with PUSH4 <selector> patterns.

# ERC-20 token dispatch table (9 selectors)
ERC20_BYTECODE = (
    "608060405263a9059cbb14610100576323b872dd1461012057"
    "63095ea7b3146101405763dd62ed3e14610160576370a08231"
    "14610180576318160ddd146101a0576306fdde03146101c057"
    "6395d89b41146101e05763313ce567146102005700"
)

# Contract with only 2 ERC-20 selectors (low match)
PARTIAL_BYTECODE = (
    "608060405263a9059cbb14610100576370a08231146101205700"
)

# Contract with proxy selectors
PROXY_BYTECODE = (
    "6080604052635c60da1b1461010057633659cfe614610120"
    "57634f1ef2861461014057"
)

# Empty / minimal bytecode
EMPTY_BYTECODE = "6080604052"


# ── selector extraction tests ──────────────────────────────────────────────


class TestSelectorExtraction:
    def test_extract_erc20_selectors(self):
        sels = extract_selectors_from_bytecode(ERC20_BYTECODE)
        assert "a9059cbb" in sels  # transfer
        assert "70a08231" in sels  # balanceOf
        assert "18160ddd" in sels  # totalSupply
        assert "095ea7b3" in sels  # approve
        assert len(sels) == 9

    def test_extract_with_0x_prefix(self):
        sels = extract_selectors_from_bytecode("0x" + ERC20_BYTECODE)
        assert "a9059cbb" in sels

    def test_extract_partial(self):
        sels = extract_selectors_from_bytecode(PARTIAL_BYTECODE)
        assert "a9059cbb" in sels
        assert "70a08231" in sels
        assert len(sels) == 2

    def test_extract_proxy(self):
        sels = extract_selectors_from_bytecode(PROXY_BYTECODE)
        assert "5c60da1b" in sels  # implementation()
        assert "3659cfe6" in sels  # upgradeTo

    def test_extract_skips_push_constant_bytes(self):
        # #909: a 0x63 byte inside a PUSH32 constant must NOT yield a spurious
        # selector (byte-aligned disassembly skips PUSH operands); a real
        # byte-aligned PUSH4 selector must still be emitted.
        code = "63a9059cbb" + "7f" + "00" * 27 + "63deadbeef"
        sels = extract_selectors_from_bytecode(code)
        assert "a9059cbb" in sels          # real PUSH4
        assert "deadbeef" not in sels      # inside the PUSH32 immediate

    def test_extract_empty(self):
        sels = extract_selectors_from_bytecode(EMPTY_BYTECODE)
        # 60806040 may partially match but 52 breaks it
        # depends on exact bytecode — just check it doesn't crash
        assert isinstance(sels, list)

    def test_extract_filters_zeros(self):
        # PUSH4 0x00000000 should be filtered out
        bytecode = "63000000001461010057"
        sels = extract_selectors_from_bytecode(bytecode)
        assert "00000000" not in sels

    def test_extract_filters_ffffffff(self):
        bytecode = "63ffffffff1461010057"
        sels = extract_selectors_from_bytecode(bytecode)
        assert "ffffffff" not in sels

    def test_extract_deduplicates(self):
        # Same selector twice
        bytecode = "63a9059cbb1461010057" + "63a9059cbb1461012057"
        sels = extract_selectors_from_bytecode(bytecode)
        assert sels.count("a9059cbb") == 1

    def test_extract_returns_sorted(self):
        sels = extract_selectors_from_bytecode(ERC20_BYTECODE)
        assert sels == sorted(sels)


# ── offline resolution tests ──────────────────────────────────────────────


class TestOfflineResolution:
    def test_resolve_known_selectors(self):
        resolved = resolve_selectors_offline(["a9059cbb", "70a08231"])
        assert "a9059cbb" in resolved
        assert "transfer(address,uint256)" in resolved["a9059cbb"]
        assert "70a08231" in resolved
        assert "balanceOf(address)" in resolved["70a08231"]

    def test_resolve_unknown_selector(self):
        resolved = resolve_selectors_offline(["deadbeef"])
        assert "deadbeef" not in resolved

    def test_resolve_mixed(self):
        resolved = resolve_selectors_offline(
            ["a9059cbb", "deadbeef", "5c60da1b"]
        )
        assert "a9059cbb" in resolved
        assert "deadbeef" not in resolved
        assert "5c60da1b" in resolved
        assert "implementation()" in resolved["5c60da1b"]

    def test_resolve_empty(self):
        resolved = resolve_selectors_offline([])
        assert resolved == {}

    def test_shared_selectors(self):
        # approve() is shared between ERC-20 and ERC-721
        resolved = resolve_selectors_offline(["095ea7b3"])
        assert "095ea7b3" in resolved
        sigs = resolved["095ea7b3"]
        assert "approve(address,uint256)" in sigs


# ── interface matching tests ──────────────────────────────────────────────


class TestInterfaceMatching:
    def test_full_erc20(self):
        sels = list(_ERC20_SELECTORS.keys())
        candidates = match_candidate_interfaces(sels)
        erc20 = next(
            (c for c in candidates if c.name == "ERC-20"), None
        )
        assert erc20 is not None
        assert erc20.confidence == "high"

    def test_partial_erc20(self):
        # Only 2 of 9 selectors → low
        sels = ["a9059cbb", "70a08231"]
        candidates = match_candidate_interfaces(sels)
        erc20 = next(
            (c for c in candidates if c.name == "ERC-20"), None
        )
        assert erc20 is not None
        assert erc20.confidence == "low"

    def test_no_match(self):
        candidates = match_candidate_interfaces(["deadbeef", "cafebabe"])
        assert candidates == []

    def test_proxy_interface(self):
        sels = list(_PROXY_SELECTORS.keys())
        candidates = match_candidate_interfaces(sels)
        proxy = next(
            (c for c in candidates if c.name == "Proxy"), None
        )
        assert proxy is not None
        assert proxy.confidence == "high"

    def test_erc4626_interface(self):
        sels = list(_ERC4626_SELECTORS.keys())
        candidates = match_candidate_interfaces(sels)
        v = next((c for c in candidates if c.name == "ERC-4626"), None)
        assert v is not None
        assert v.confidence == "high"

    def test_multiple_interfaces(self):
        # ERC-20 + Ownable selectors
        sels = list(_ERC20_SELECTORS.keys()) + ["8da5cb5b", "f2fde38b", "715018a6"]
        candidates = match_candidate_interfaces(sels)
        names = [c.name for c in candidates]
        assert "ERC-20" in names
        assert "Ownable" in names

    def test_sorted_by_confidence(self):
        sels = list(_ERC20_SELECTORS.keys()) + ["5c60da1b"]  # 1 proxy selector
        candidates = match_candidate_interfaces(sels)
        if len(candidates) >= 2:
            confs = [c.confidence for c in candidates]
            order = {"high": 0, "medium": 1, "low": 2}
            assert all(
                order[confs[i]] <= order[confs[i + 1]]
                for i in range(len(confs) - 1)
            )

    def test_empty_selectors(self):
        candidates = match_candidate_interfaces([])
        assert candidates == []


# ── Foundry artifact selector extraction ──────────────────────────────────


def _make_foundry_artifact_with_selectors(
    tmp_path: Path, name: str, method_ids: dict
) -> Path:
    out_dir = tmp_path / "out" / f"{name}.sol"
    out_dir.mkdir(parents=True)
    artifact = out_dir / f"{name}.json"
    artifact.write_text(json.dumps({"methodIdentifiers": method_ids}))
    return artifact


class TestFoundryArtifactSelectors:
    def test_extract_basic(self, tmp_path):
        method_ids = {
            "transfer(address,uint256)": "a9059cbb",
            "balanceOf(address)": "70a08231",
        }
        art = _make_foundry_artifact_with_selectors(tmp_path, "Token", method_ids)
        result = extract_selectors_from_foundry_artifact(art)
        assert "a9059cbb" in result
        assert result["a9059cbb"] == "transfer(address,uint256)"
        assert "70a08231" in result

    def test_extract_empty(self, tmp_path):
        art = _make_foundry_artifact_with_selectors(tmp_path, "Empty", {})
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {}

    def test_extract_invalid_json(self, tmp_path):
        art = tmp_path / "bad.json"
        art.write_text("nope")
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {}

    def test_extract_missing_file(self, tmp_path):
        result = extract_selectors_from_foundry_artifact(
            tmp_path / "nonexistent.json"
        )
        assert result == {}

    def test_extract_no_method_identifiers(self, tmp_path):
        art = tmp_path / "nomethods.json"
        art.write_text(json.dumps({"abi": []}))
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {}

    def test_extract_non_string_selector_value(self, tmp_path):
        # #1789: a non-string methodIdentifiers value (malformed artifact) must
        # not crash `.lower()` — the bad entry is skipped, good ones kept.
        art = tmp_path / "weird.json"
        art.write_text(
            json.dumps(
                {
                    "methodIdentifiers": {
                        "transfer(address,uint256)": 12345,
                        "balanceOf(address)": "70a08231",
                    }
                }
            )
        )
        result = extract_selectors_from_foundry_artifact(art)
        assert result == {"70a08231": "balanceOf(address)"}


# ── known interface integrity ─────────────────────────────────────────────


class TestKnownInterfaces:
    def test_erc20_has_core_selectors(self):
        assert "a9059cbb" in _ERC20_SELECTORS  # transfer
        assert "23b872dd" in _ERC20_SELECTORS  # transferFrom
        assert "095ea7b3" in _ERC20_SELECTORS  # approve
        assert "70a08231" in _ERC20_SELECTORS  # balanceOf
        assert "18160ddd" in _ERC20_SELECTORS  # totalSupply

    def test_erc721_has_core_selectors(self):
        assert "6352211e" in _ERC721_SELECTORS  # ownerOf
        assert "42842e0e" in _ERC721_SELECTORS  # safeTransferFrom

    def test_erc1155_has_core_selectors(self):
        assert "00fdd58e" in _ERC1155_SELECTORS  # balanceOf
        assert "2eb2c2d6" in _ERC1155_SELECTORS  # safeBatchTransferFrom

    def test_all_selectors_are_8_hex_chars(self):
        import re

        for iface_name, sels in _KNOWN_INTERFACES.items():
            for sel in sels:
                assert re.fullmatch(
                    r"[0-9a-f]{8}", sel
                ), f"{iface_name}.{sel} is not valid"

    def test_all_signatures_are_nonempty(self):
        for iface_name, sels in _KNOWN_INTERFACES.items():
            for sel, sig in sels.items():
                assert sig, f"{iface_name} selector {sel} has empty signature"


# ── address extraction ────────────────────────────────────────────────────


class TestAddressExtraction:
    def test_dict_addresses(self):
        scope = {
            "chains": [
                {"chainId": 1, "addresses": {"vault": "0xABC"}}
            ]
        }
        entries = _extract_addresses(scope)
        assert len(entries) == 1
        assert entries[0]["address"] == "0xABC"

    def test_empty_scope(self):
        assert _extract_addresses({}) == []


# ── full orchestration tests ──────────────────────────────────────────────


def test_run_with_foundry_artifacts(tmp_path):
    """Foundry artifacts get parsed for selectors and matched to interfaces."""
    method_ids = {
        "transfer(address,uint256)": "a9059cbb",
        "transferFrom(address,address,uint256)": "23b872dd",
        "approve(address,uint256)": "095ea7b3",
        "allowance(address,address)": "dd62ed3e",
        "balanceOf(address)": "70a08231",
        "totalSupply()": "18160ddd",
        "name()": "06fdde03",
        "symbol()": "95d89b41",
        "decimals()": "313ce567",
    }
    _make_foundry_artifact_with_selectors(tmp_path, "Token", method_ids)

    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    token_sf = sfs[0]
    sel_hexes = [ds.selector for ds in token_sf.detectedSelectors]
    assert "a9059cbb" in sel_hexes

    # Should match ERC-20 with high confidence
    erc20 = next(
        (c for c in token_sf.candidateInterfaces if c.name == "ERC-20"), None
    )
    assert erc20 is not None
    assert erc20.confidence == "high"


def test_run_with_addresses_skip_tools(tmp_path):
    """Addresses in scope but skip_tools=True → entries with no selectors."""
    scope = {
        "chains": [
            {"chainId": 1, "addresses": {"vault": "0xABCDEF"}}
        ]
    }
    sfs = run_selector_fingerprint(
        tmp_path, scope=scope, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 1
    assert sfs[0].address == "0xABCDEF"
    assert sfs[0].detectedSelectors == []


def test_run_empty(tmp_path):
    """Empty repo → empty list."""
    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert sfs == []


def test_run_raw_output(tmp_path):
    """Raw output saved for Foundry artifacts."""
    method_ids = {
        "transfer(address,uint256)": "a9059cbb",
        "balanceOf(address)": "70a08231",
    }
    _make_foundry_artifact_with_selectors(tmp_path, "Token", method_ids)

    out = tmp_path / "output"
    run_selector_fingerprint(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        output_dir=out,
        skip_tools=True,
    )
    raw = out / "raw"
    assert (raw / "foundry-selectors.txt").exists()
    content = (raw / "foundry-selectors.txt").read_text()
    assert "selectors" in content


def test_run_proxy_artifact(tmp_path):
    """Proxy selectors get identified."""
    method_ids = {
        "implementation()": "5c60da1b",
        "upgradeTo(address)": "3659cfe6",
        "upgradeToAndCall(address,bytes)": "4f1ef286",
        "admin()": "f851a440",
        "changeAdmin(address)": "8f283970",
    }
    _make_foundry_artifact_with_selectors(tmp_path, "Proxy", method_ids)

    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) >= 1
    proxy = next(
        (c for c in sfs[0].candidateInterfaces if c.name == "Proxy"), None
    )
    assert proxy is not None
    assert proxy.confidence == "high"


def test_run_multiple_artifacts(tmp_path):
    """Multiple Foundry artifacts each get their own SelectorFingerprint."""
    _make_foundry_artifact_with_selectors(
        tmp_path, "Token", {"transfer(address,uint256)": "a9059cbb"}
    )
    # Need a different subdir for second artifact
    out2 = tmp_path / "out" / "Vault.sol"
    out2.mkdir(parents=True, exist_ok=True)
    (out2 / "Vault.json").write_text(
        json.dumps(
            {"methodIdentifiers": {"deposit(uint256,address)": "6e553f65"}}
        )
    )

    sfs = run_selector_fingerprint(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True
    )
    assert len(sfs) == 2


# ── ERC Compliance Diff test fixtures ──────────────────────────────────────

ERC20_TOKEN_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract MyToken is ERC20 {
    constructor() ERC20("MyToken", "MTK") {}

    function transfer(address to, uint256 amount) public override returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        _spendAllowance(from, msg.sender, amount);
        _transfer(from, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        _approve(msg.sender, spender, amount);
        return true;
    }
}
"""

ERC20_NO_RETURN_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract BadToken {
    mapping(address => uint256) balances;

    function totalSupply() external view returns (uint256) {
        return 1000;
    }

    function balanceOf(address a) external view returns (uint256) {
        return balances[a];
    }

    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        balances[from] -= amount;
        balances[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        // does not return bool
    }
}
"""

ERC20_APPROVE_ZERO_FIRST_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract USDTLike is ERC20 {
    mapping(address => mapping(address => uint256)) _allowances;

    constructor() ERC20("USDTLike", "USDTL") {}

    function approve(address spender, uint256 amount) public override returns (bool) {
        require(_allowances[msg.sender][spender] == 0, "reset first");
        _allowances[msg.sender][spender] = amount;
        return true;
    }
}
"""

ERC20_FEE_ON_TRANSFER_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract FeeToken {
    mapping(address => uint256) balances;
    uint256 public fee = 100; // 1%

    function totalSupply() external view returns (uint256) { return 1000; }
    function balanceOf(address a) external view returns (uint256) { return balances[a]; }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 tax = amount * fee / 10000;
        balances[msg.sender] -= amount;
        balances[to] += amount - tax;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        return true;
    }
}
"""

ERC4626_VAULT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract MyVault is ERC4626 {
    uint256 public depositLimit;

    function convertToAssets(uint256 shares) public view override returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }

    function deposit(uint256 assets, address receiver) public override returns (uint256) {
        require(assets > 0, "zero deposit");
        uint256 shares = convertToShares(assets);
        _deposit(msg.sender, receiver, assets, shares);
        return shares;
    }

    function withdraw(uint256 assets, address receiver, address owner) public override returns (uint256) {
        require(assets > 0, "zero withdraw");
        uint256 shares = convertToAssets(assets);
        _withdraw(msg.sender, receiver, owner, assets, shares);
        return shares;
    }

    function mint(uint256 shares, address receiver) public override returns (uint256) {
        require(shares > 0, "zero mint");
        return super.mint(shares, receiver);
    }

    function redeem(uint256 shares, address receiver, address owner) public override returns (uint256) {
        require(shares > 0, "zero redeem");
        return super.redeem(shares, receiver, owner);
    }

    function maxDeposit(address) public view override returns (uint256) {
        return type(uint256).max;
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }

    function previewMint(uint256 shares) public view override returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }
}
"""

ERC4626_ROUNDING_BAD_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract BadVault is ERC4626 {
    function convertToAssets(uint256 shares) public view override returns (uint256) {
        return mulDivUp(shares, totalAssets(), totalSupply());
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        return roundUp(assets * totalSupply(), totalAssets());
    }

    function previewMint(uint256 shares) public view override returns (uint256) {
        return mulDivDown(shares, totalAssets(), totalSupply());
    }

    function previewWithdraw(uint256 assets) public view override returns (uint256) {
        return mulDiv(assets, totalSupply(), totalAssets());
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }
}
"""

ERC4626_REVERTING_CONVERT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract RevertVault is ERC4626 {
    function convertToAssets(uint256 shares) public view override returns (uint256) {
        require(totalSupply() > 0, "no supply");
        return shares * totalAssets() / totalSupply();
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }
}
"""

ERC2612_PERMIT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract PermitToken {
    bytes32 public DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    function permit(
        address owner, address spender, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        nonces[owner]++;
        // ecrecover etc.
    }
}
"""

ERC2612_NO_DEADLINE_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract BadPermit {
    bytes32 public DOMAIN_SEPARATOR;

    function permit(
        address owner, address spender, uint256 value,
        uint256 expiry, uint8 v, bytes32 r, bytes32 s
    ) external {
        _approve(owner, spender, value);
    }
}
"""

ERC165_GOOD_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/utils/introspection/ERC165.sol";

contract MyContract is ERC165 {
    function supportsInterface(bytes4 interfaceId) public view override returns (bool) {
        return interfaceId == 0x01ffc9a7 || super.supportsInterface(interfaceId);
    }
}
"""

ERC165_NO_IMPL_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// Claims ERC-165 via import but no supportsInterface
import "@openzeppelin/contracts/utils/introspection/IERC165.sol";

contract BadContract is IERC165 {
    // missing supportsInterface
}
"""

ERC721_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC721/ERC721.sol";

contract MyNFT is ERC721 {
    function safeTransferFrom(address from, address to, uint256 tokenId) public override {
        require(_isApprovedOrOwner(msg.sender, tokenId), "not approved");
        _safeTransfer(from, to, tokenId, "");
        _checkOnERC721Received(from, to, tokenId, "");
    }

    function transferFrom(address from, address to, uint256 tokenId) public override {
        require(_isApprovedOrOwner(msg.sender, tokenId), "not approved");
        _transfer(from, to, tokenId);
    }
}
"""

ERC721_BAD_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC721/IERC721.sol";

contract BadNFT is IERC721 {
    function safeTransferFrom(address from, address to, uint256 tokenId) public override {
        _transfer(from, to, tokenId);
    }

    function transferFrom(address from, address to, uint256 tokenId) public override {
        _transfer(from, to, tokenId);
    }
}
"""

ERC1155_BAD_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC1155/IERC1155.sol";

contract BadMulti is IERC1155 {
    function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) public override {
        _transfer(from, to, id, amount);
    }

    function safeBatchTransferFrom(address from, address to, uint256[] calldata ids, uint256[] calldata amounts, bytes calldata data) public override {
        _batchTransfer(from, to, ids, amounts);
    }
}
"""


# ── Helper tests ───────────────────────────────────────────────────────────

class TestStripComments:
    def test_single_line(self):
        # Comments are now blanked to spaces (length + newlines preserved) so
        # downstream offsets stay valid; the comment content is gone, the code
        # before it survives.
        src = "uint x = 1; // comment\nuint y = 2;"
        out = _strip_comments(src)
        assert len(out) == len(src)
        assert out.startswith("uint x = 1; ")
        assert "comment" not in out
        assert out.endswith("\nuint y = 2;")

    def test_multi_line(self):
        src = "uint x = 1; /* multi\nline */ uint y = 2;"
        out = _strip_comments(src)
        assert len(out) == len(src)
        assert "multi" not in out
        assert out.startswith("uint x = 1;")
        assert out.rstrip().endswith("uint y = 2;")
        assert out.count("\n") == src.count("\n")  # newline preserved

    def test_double_slash_inside_string_not_a_comment(self):
        # #1789: `//` inside a string literal must NOT be treated as a comment.
        # The old `//[^\n]*` regex truncated from the URL's `//` to end of line,
        # deleting the following function and unbalancing braces.
        src = (
            'string constant U = "https://x.io/a"; '
            "function transfer() public returns (bool) { return true; }"
        )
        out = _strip_comments(src)
        assert len(out) == len(src)
        # the function after the string survives (only string content is blanked)
        assert "function transfer() public returns (bool)" in out
        assert _has_return_bool(src, "transfer") is True
        body = _extract_function_body(src, "transfer")
        assert body is not None
        assert "return true" in body


class TestDetectErcsInSource:
    def test_erc20(self):
        assert "ERC-20" in _detect_ercs_in_source(ERC20_TOKEN_SOL)

    def test_erc4626(self):
        assert "ERC-4626" in _detect_ercs_in_source(ERC4626_VAULT_SOL)

    def test_erc2612(self):
        assert "ERC-2612" in _detect_ercs_in_source(ERC2612_PERMIT_SOL)

    def test_erc165(self):
        assert "ERC-165" in _detect_ercs_in_source(ERC165_GOOD_SOL)

    def test_erc20_by_signatures(self):
        """Detect ERC-20 via function signatures even without ERC20 keyword."""
        assert "ERC-20" in _detect_ercs_in_source(ERC20_NO_RETURN_SOL)


class TestExtractFunctionBody:
    def test_simple(self):
        body = _extract_function_body(ERC20_TOKEN_SOL, "transfer")
        assert body is not None
        assert "return true" in body

    def test_missing(self):
        assert _extract_function_body(ERC20_TOKEN_SOL, "nonexistent") is None


class TestHasReturnBool:
    def test_returns_bool(self):
        assert _has_return_bool(ERC20_TOKEN_SOL, "transfer") is True

    def test_no_returns(self):
        assert _has_return_bool(ERC20_NO_RETURN_SOL, "transfer") is False


# ── ERC-20 compliance tests ───────────────────────────────────────────────

class TestCheckErc20:
    def test_compliant(self):
        diffs = _check_erc20("Token.sol", ERC20_TOKEN_SOL)
        assert len(diffs) == 0

    def test_no_return_bool(self):
        diffs = _check_erc20("BadToken.sol", ERC20_NO_RETURN_SOL)
        fns = {d.function for d in diffs}
        assert "transfer(address,uint256)" in fns
        assert "transferFrom(address,address,uint256)" in fns
        assert "approve(address,uint256)" in fns
        assert all(d.risk == "high" for d in diffs if "return" in d.issue)

    def test_approve_zero_first(self):
        diffs = _check_erc20("USDT.sol", ERC20_APPROVE_ZERO_FIRST_SOL)
        zero_diffs = [d for d in diffs if "zero" in d.issue]
        assert len(zero_diffs) == 1
        assert zero_diffs[0].risk == "medium"

    def test_fee_on_transfer(self):
        diffs = _check_erc20("FeeToken.sol", ERC20_FEE_ON_TRANSFER_SOL)
        fee_diffs = [d for d in diffs if "fee" in d.issue]
        assert len(fee_diffs) == 1
        assert fee_diffs[0].risk == "medium"


# ── ERC-4626 compliance tests ─────────────────────────────────────────────

class TestCheckErc4626:
    def test_compliant_vault(self):
        diffs = _check_erc4626("Vault.sol", ERC4626_VAULT_SOL)
        # maxDeposit returns max despite depositLimit → flagged
        max_diffs = [d for d in diffs if "maxDeposit" in d.function]
        assert len(max_diffs) == 1

    def test_rounding_bad(self):
        diffs = _check_erc4626("BadVault.sol", ERC4626_ROUNDING_BAD_SOL)
        fns = {d.function for d in diffs}
        assert "convertToAssets(uint256)" in fns
        assert "convertToShares(uint256)" in fns
        assert "previewMint(uint256)" in fns
        assert "previewWithdraw(uint256)" in fns

    def test_reverting_convert(self):
        diffs = _check_erc4626("RevertVault.sol", ERC4626_REVERTING_CONVERT_SOL)
        revert_diffs = [d for d in diffs if "revert" in d.issue]
        assert len(revert_diffs) >= 1
        assert revert_diffs[0].function == "convertToAssets(uint256)"


# ── ERC-2612 compliance tests ─────────────────────────────────────────────

class TestCheckErc2612:
    def test_compliant_permit(self):
        diffs = _check_erc2612("Permit.sol", ERC2612_PERMIT_SOL)
        assert len(diffs) == 0

    def test_no_deadline(self):
        diffs = _check_erc2612("BadPermit.sol", ERC2612_NO_DEADLINE_SOL)
        issues = {d.issue for d in diffs}
        assert "does not check deadline" in issues
        assert "does not check nonce" in issues
        assert all(d.risk in ("high", "critical") for d in diffs)


# ── ERC-165 compliance tests ──────────────────────────────────────────────

class TestCheckErc165:
    def test_compliant(self):
        diffs = _check_erc165("Good.sol", ERC165_GOOD_SOL)
        assert len(diffs) == 0

    def test_missing_impl(self):
        diffs = _check_erc165("Bad.sol", ERC165_NO_IMPL_SOL)
        assert len(diffs) == 1
        assert "missing" in diffs[0].issue


# ── ERC-721 compliance tests ──────────────────────────────────────────────

class TestCheckErc721:
    def test_compliant(self):
        diffs = _check_erc721("NFT.sol", ERC721_SOL)
        assert len(diffs) == 0

    def test_missing_receiver_check(self):
        diffs = _check_erc721("BadNFT.sol", ERC721_BAD_SOL)
        fns = {d.function for d in diffs}
        assert "safeTransferFrom(address,address,uint256)" in fns
        assert "transferFrom(address,address,uint256)" in fns


# ── ERC-1155 compliance tests ─────────────────────────────────────────────

class TestCheckErc1155:
    def test_missing_callbacks(self):
        diffs = _check_erc1155("BadMulti.sol", ERC1155_BAD_SOL)
        assert len(diffs) >= 2
        fns = {d.function for d in diffs}
        assert any("safeTransferFrom" in f for f in fns)
        assert any("safeBatchTransferFrom" in f for f in fns)
        # new checks also detect missing events
        issues = {d.issue for d in diffs}
        assert any("onERC1155Received" in i for i in issues)
        assert any("onERC1155BatchReceived" in i for i in issues)


# ── Integration: scan_erc_compliance_diff ──────────────────────────────────

class TestScanErcComplianceDiff:
    def test_erc20_no_return(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        assert len(diffs) >= 3  # transfer, transferFrom, approve
        assert all(isinstance(d, ErcComplianceDiff) for d in diffs)

    def test_erc4626_rounding(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadVault.sol").write_text(ERC4626_ROUNDING_BAD_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        standards = {d.standard for d in diffs}
        assert "ERC-4626" in standards

    def test_upstream_ercs_used(self, tmp_path):
        """Upstream ercsDetected feeds into compliance scan."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "Token.sol").write_text(ERC20_NO_RETURN_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {"ercsDetected": ["ERC-20"]})
        assert len(diffs) >= 3

    def test_no_sol_files(self, tmp_path):
        diffs = scan_erc_compliance_diff(tmp_path, {})
        assert diffs == []

    def test_dedup(self, tmp_path):
        """Same issue in same file is not duplicated."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {"ercsDetected": ["ERC-20"]})
        keys = [(d.contract, d.function, d.issue) for d in diffs]
        assert len(keys) == len(set(keys))

    def test_multi_file(self, tmp_path):
        """Multiple files each get their own compliance entries."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        (src_dir / "BadVault.sol").write_text(ERC4626_ROUNDING_BAD_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        contracts = {d.contract for d in diffs}
        assert len(contracts) >= 2

    def test_to_dict_roundtrip(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        from dataclasses import asdict
        for d in diffs:
            data = asdict(d)
            assert data["contract"]
            assert data["standard"]
            assert data["risk"] in ("high", "medium", "low")

    def test_comments_stripped(self, tmp_path):
        """Comments don't trigger false positives."""
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        src = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract OkToken is ERC20 {
    // function transfer does not return bool -- this is a comment only
    function transfer(address to, uint256 amount) public override returns (bool) {
        return super.transfer(to, amount);
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        return super.approve(spender, amount);
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        return super.transferFrom(from, to, amount);
    }
}
"""
        (src_dir / "OkToken.sol").write_text(src)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        assert len(diffs) == 0

    def test_test_files_excluded(self, tmp_path):
        """Test files should be excluded from scanning."""
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "BadToken.t.sol").write_text(ERC20_NO_RETURN_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        assert diffs == []


# ── MCP integration test ──────────────────────────────────────────────────

class TestErcComplianceDiffMcp:
    def test_mcp_selector_fingerprint_includes_diff(self, tmp_path):
        """MCP tool wiring populates ercComplianceDiff in fingerprint.json."""
        from unittest.mock import patch

        from audit_core.mcp_server import selector_fingerprint as mcp_fn

        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)

        out = tmp_path / "audit_output"
        out.mkdir()
        p0 = out / "p0_scoping"
        p0.mkdir()
        import json as _json
        (p0 / "scope.json").write_text(_json.dumps({}))
        p1 = out / "p1_fingerprinting"
        p1.mkdir()
        (p1 / "fingerprint.json").write_text(_json.dumps({"ercsDetected": []}))
        (p1 / "environment.json").write_text(_json.dumps({}))

        with patch("audit_core.mcp_server._resolve", return_value=(tmp_path, out)):
            import asyncio
            result = asyncio.run(mcp_fn(str(tmp_path), str(out), skip_tools=True))

        assert "ercComplianceDiff" in result
        assert len(result["ercComplianceDiff"]) >= 3


# ── Deep behavioral validation tests ──────────────────────────────────────
# Tests for the new checks: event emission, converter purity, ecrecover,
# hook return verification, decimals hardcoding, first-depositor protection.


# ── ERC-20 event emission & decimals ──────────────────────────────────────

ERC20_NO_EVENTS_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract NoEventToken {
    mapping(address => uint256) balances;
    mapping(address => mapping(address => uint256)) allowed;

    function totalSupply() external view returns (uint256) { return 1000; }
    function balanceOf(address a) external view returns (uint256) { return balances[a]; }

    function transfer(address to, uint256 amount) external returns (bool) {
        balances[msg.sender] -= amount;
        balances[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowed[from][msg.sender] -= amount;
        balances[from] -= amount;
        balances[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowed[msg.sender][spender] = amount;
        return true;
    }
}
"""

ERC20_HARDCODED_DECIMALS_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract ScaledToken is ERC20 {
    function totalSupply() external view returns (uint256) { return 1000; }
    function balanceOf(address a) external view returns (uint256) { return 0; }

    function convertAmount(uint256 raw) external pure returns (uint256) {
        return raw * 1e18;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        _approve(msg.sender, spender, amount);
        return true;
    }
}
"""

ERC20_SAFE_DECIMALS_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract SafeToken is ERC20 {
    function totalSupply() external view returns (uint256) { return 1000; }
    function balanceOf(address a) external view returns (uint256) { return 0; }

    function convertAmount(uint256 raw) external view returns (uint256) {
        return raw * 10 ** decimals();
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        _approve(msg.sender, spender, amount);
        return true;
    }
}
"""


class TestCheckErc20EventEmission:
    def test_missing_transfer_event(self):
        diffs = _check_erc20("NoEvent.sol", ERC20_NO_EVENTS_SOL)
        event_diffs = [d for d in diffs if "Transfer event" in d.issue]
        assert len(event_diffs) == 2  # transfer + transferFrom

    def test_missing_approval_event(self):
        diffs = _check_erc20("NoEvent.sol", ERC20_NO_EVENTS_SOL)
        approval_diffs = [d for d in diffs if "Approval event" in d.issue]
        assert len(approval_diffs) == 1

    def test_delegating_to_helper_no_false_positive(self):
        """Functions that delegate to _transfer / _approve skip event check."""
        diffs = _check_erc20("MyToken.sol", ERC20_TOKEN_SOL)
        event_diffs = [d for d in diffs if "event" in d.issue]
        assert len(event_diffs) == 0

    def test_hardcoded_1e18_detected(self):
        diffs = _check_erc20("Scaled.sol", ERC20_HARDCODED_DECIMALS_SOL)
        decimal_diffs = [d for d in diffs if "1e18" in d.issue]
        assert len(decimal_diffs) == 1
        assert decimal_diffs[0].risk == "medium"

    def test_decimals_call_no_false_positive(self):
        diffs = _check_erc20("Safe.sol", ERC20_SAFE_DECIMALS_SOL)
        decimal_diffs = [d for d in diffs if "1e18" in d.issue]
        assert len(decimal_diffs) == 0


# ── ERC-4626 new checks ──────────────────────────────────────────────────

ERC4626_IMPURE_CONVERTER_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

interface IOracle {
    function latestAnswer() external view returns (int256);
}

contract OracleVault is ERC4626 {
    IOracle public oracle;

    function convertToAssets(uint256 shares) public view override returns (uint256) {
        int256 price = oracle.latestAnswer();
        return shares * uint256(price) / totalSupply();
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        int256 price = oracle.latestAnswer();
        return assets * totalSupply() / uint256(price);
    }

    function deposit(uint256 assets, address receiver) public override returns (uint256) {
        require(assets > 0, "zero");
        return super.deposit(assets, receiver);
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }
}
"""

ERC4626_NO_INFLATION_PROTECTION_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract NaiveVault is ERC4626 {
    function convertToAssets(uint256 shares) public view override returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }

    function deposit(uint256 assets, address receiver) public override returns (uint256) {
        require(assets > 0, "zero");
        uint256 shares = convertToShares(assets);
        _deposit(msg.sender, receiver, assets, shares);
        return shares;
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }
}
"""

ERC4626_VIRTUAL_SHARES_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract SafeVault is ERC4626 {
    uint256 private constant _DECIMALS_OFFSET = 3;

    function convertToAssets(uint256 shares) public view override returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }

    function deposit(uint256 assets, address receiver) public override returns (uint256) {
        require(assets > 0, "zero");
        return super.deposit(assets, receiver);
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }
}
"""

ERC4626_NO_EVENTS_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";

contract BadEventVault is ERC4626 {
    function convertToAssets(uint256 shares) public view override returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }

    function convertToShares(uint256 assets) public view override returns (uint256) {
        return assets * totalSupply() / totalAssets();
    }

    function deposit(uint256 assets, address receiver) public override returns (uint256) {
        require(assets > 0, "zero");
        uint256 shares = convertToShares(assets);
        asset.transferFrom(msg.sender, address(this), assets);
        _mint(receiver, shares);
        return shares;
    }

    function withdraw(uint256 assets, address receiver, address owner) public override returns (uint256) {
        require(assets > 0, "zero");
        uint256 shares = convertToAssets(assets);
        _burn(owner, shares);
        asset.transfer(receiver, assets);
        return shares;
    }

    function totalAssets() public view override returns (uint256) {
        return 1000;
    }
}
"""


class TestCheckErc4626Behavioral:
    def test_impure_converter_detected(self):
        diffs = _check_erc4626("OracleVault.sol", ERC4626_IMPURE_CONVERTER_SOL)
        impure = [d for d in diffs if "external state" in d.issue]
        assert len(impure) >= 1
        assert any(d.risk == "high" for d in impure)

    def test_pure_converter_no_false_positive(self):
        diffs = _check_erc4626("Vault.sol", ERC4626_VAULT_SOL)
        impure = [d for d in diffs if "external state" in d.issue]
        assert len(impure) == 0

    def test_no_inflation_protection(self):
        diffs = _check_erc4626("Naive.sol", ERC4626_NO_INFLATION_PROTECTION_SOL)
        inflation = [d for d in diffs if "inflation" in d.issue]
        assert len(inflation) == 1
        assert inflation[0].risk == "high"

    def test_virtual_shares_no_false_positive(self):
        diffs = _check_erc4626("Safe.sol", ERC4626_VIRTUAL_SHARES_SOL)
        inflation = [d for d in diffs if "inflation" in d.issue]
        assert len(inflation) == 0

    def test_missing_deposit_event(self):
        diffs = _check_erc4626("BadEvent.sol", ERC4626_NO_EVENTS_SOL)
        event_diffs = [d for d in diffs if "Deposit event" in d.issue]
        assert len(event_diffs) >= 1

    def test_missing_withdraw_event(self):
        diffs = _check_erc4626("BadEvent.sol", ERC4626_NO_EVENTS_SOL)
        event_diffs = [d for d in diffs if "Withdraw event" in d.issue]
        assert len(event_diffs) >= 1


# ── ERC-2612 deep checks ─────────────────────────────────────────────────

ERC2612_NO_ECRECOVER_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract BadPermitNoRecover {
    bytes32 public DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    function permit(
        address owner, address spender, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        nonces[owner]++;
        _approve(owner, spender, value);
    }
}
"""

# The compliant counterpart to ERC2612_NO_ECRECOVER_SOL: a real `ecrecover(...)`
# call in the permit body, not merely the word in a comment, so the false-positive
# side of the ecrecover check is exercised against genuine code. (#3261)
ERC2612_ECRECOVER_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract GoodPermit {
    bytes32 public DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    function permit(
        address owner, address spender, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = keccak256(
            abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR,
                keccak256(abi.encode(owner, spender, value, nonces[owner]++, deadline)))
        );
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad sig");
        _approve(owner, spender, value);
    }
}
"""

ERC2612_IMMUTABLE_DOMAIN_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract ImmutableDomainPermit {
    bytes32 public immutable DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;

    constructor() {
        DOMAIN_SEPARATOR = keccak256(abi.encode("test", block.chainid));
    }

    function permit(
        address owner, address spender, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        nonces[owner]++;
        address signer = ecrecover(keccak256(abi.encodePacked(owner, spender, value)), v, r, s);
        require(signer == owner, "bad sig");
        _approve(owner, spender, value);
    }
}
"""

ERC2612_NO_CHAINID_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract NoChainIdPermit {
    bytes32 public noDomain;

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode("test", address(this)));
    }

    function permit(
        address owner, address spender, uint256 value,
        uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        address signer = ecrecover(keccak256(abi.encodePacked(owner, spender, value)), v, r, s);
        require(signer == owner, "bad sig");
    }
}
"""


class TestCheckErc2612Deep:
    def test_missing_ecrecover(self):
        diffs = _check_erc2612("Bad.sol", ERC2612_NO_ECRECOVER_SOL)
        ecr_diffs = [d for d in diffs if "ecrecover" in d.issue]
        assert len(ecr_diffs) == 1
        assert ecr_diffs[0].risk == "critical"

    def test_ecrecover_present_ok(self):
        # The body used to discard the result and end in `pass`, so the
        # false-positive side of the ecrecover check was unasserted: inverting
        # the condition would emit a critical "missing ecrecover" diff on every
        # compliant permit and this test would still pass. (#3261)
        diffs = _check_erc2612("Good.sol", ERC2612_ECRECOVER_SOL)
        assert [d for d in diffs if "ecrecover" in d.issue] == []

    def test_immutable_domain_separator(self):
        diffs = _check_erc2612("Immutable.sol", ERC2612_IMMUTABLE_DOMAIN_SOL)
        immutable_diffs = [d for d in diffs if "immutable" in d.issue]
        assert len(immutable_diffs) == 1
        assert immutable_diffs[0].risk == "medium"

    def test_domain_separator_no_chainid(self):
        diffs = _check_erc2612("NoChain.sol", ERC2612_NO_CHAINID_SOL)
        chain_diffs = [d for d in diffs if "chainId" in d.issue]
        assert len(chain_diffs) == 1
        assert chain_diffs[0].risk == "high"


# ── ERC-721 deep checks ──────────────────────────────────────────────────

ERC721_NO_SELECTOR_CHECK_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC721/IERC721.sol";

contract WeakNFT is IERC721 {
    function safeTransferFrom(address from, address to, uint256 tokenId) public override {
        require(ownerOf(tokenId) == msg.sender, "not owner");
        _owners[tokenId] = to;
        IERC721Receiver(to).onERC721Received(msg.sender, from, tokenId, "");
    }

    function transferFrom(address from, address to, uint256 tokenId) public override {
        require(ownerOf(tokenId) == msg.sender, "not owner");
        _owners[tokenId] = to;
    }
}
"""

ERC721_NO_EVENTS_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC721/IERC721.sol";

contract NoEventNFT is IERC721 {
    function safeTransferFrom(address from, address to, uint256 tokenId) public override {
        _owners[tokenId] = to;
        _checkOnERC721Received(from, to, tokenId, "");
    }

    function transferFrom(address from, address to, uint256 tokenId) public override {
        require(ownerOf(tokenId) == msg.sender, "not owner");
        _owners[tokenId] = to;
    }

    function approve(address to, uint256 tokenId) public override {
        _approvals[tokenId] = to;
    }
}
"""


class TestCheckErc721Deep:
    def test_no_selector_verification(self):
        """Calls onERC721Received but doesn't check return value."""
        diffs = _check_erc721("Weak.sol", ERC721_NO_SELECTOR_CHECK_SOL)
        selector_diffs = [d for d in diffs if "verify return selector" in d.issue]
        assert len(selector_diffs) == 1
        assert selector_diffs[0].risk == "medium"

    def test_missing_transfer_event(self):
        diffs = _check_erc721("NoEvent.sol", ERC721_NO_EVENTS_SOL)
        event_diffs = [d for d in diffs if "Transfer event" in d.issue]
        assert len(event_diffs) >= 1

    def test_missing_approval_event(self):
        diffs = _check_erc721("NoEvent.sol", ERC721_NO_EVENTS_SOL)
        approval_diffs = [d for d in diffs if "Approval event" in d.issue]
        assert len(approval_diffs) == 1

    def test_compliant_no_event_false_positive(self):
        """Compliant NFT uses _safeTransfer helper → no false positive."""
        diffs = _check_erc721("NFT.sol", ERC721_SOL)
        event_diffs = [d for d in diffs if "event" in d.issue]
        assert len(event_diffs) == 0


# ── ERC-1155 deep checks ─────────────────────────────────────────────────

ERC1155_NO_SELECTOR_CHECK_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC1155/IERC1155.sol";

contract WeakMulti is IERC1155 {
    function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes calldata data) public override {
        _balances[id][to] += amount;
        _balances[id][from] -= amount;
        IERC1155Receiver(to).onERC1155Received(msg.sender, from, id, amount, data);
    }

    function safeBatchTransferFrom(address from, address to, uint256[] calldata ids, uint256[] calldata amounts, bytes calldata data) public override {
        for (uint i = 0; i < ids.length; i++) {
            _balances[ids[i]][to] += amounts[i];
            _balances[ids[i]][from] -= amounts[i];
        }
        IERC1155Receiver(to).onERC1155BatchReceived(msg.sender, from, ids, amounts, data);
    }
}
"""


class TestCheckErc1155Deep:
    def test_no_selector_verification(self):
        diffs = _check_erc1155("Weak.sol", ERC1155_NO_SELECTOR_CHECK_SOL)
        selector_diffs = [d for d in diffs if "verify return selector" in d.issue]
        assert len(selector_diffs) == 2  # both single and batch

    def test_missing_events(self):
        diffs = _check_erc1155("Weak.sol", ERC1155_NO_SELECTOR_CHECK_SOL)
        event_diffs = [d for d in diffs if "event" in d.issue]
        assert len(event_diffs) == 2  # TransferSingle + TransferBatch


# ── ERC-165 deep checks ──────────────────────────────────────────────────

ERC165_NO_FALSE_RETURN_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract PartialERC165 {
    function supportsInterface(bytes4 interfaceId) public pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x80ac58cd;
    }
}
"""


class TestCheckErc165Deep:
    def test_missing_0xffffffff_check(self):
        diffs = _check_erc165("Partial.sol", ERC165_NO_FALSE_RETURN_SOL)
        fff_diffs = [d for d in diffs if "0xffffffff" in d.issue]
        assert len(fff_diffs) == 1
        assert fff_diffs[0].risk == "low"

    def test_delegating_to_super_no_false_positive(self):
        diffs = _check_erc165("Good.sol", ERC165_GOOD_SOL)
        fff_diffs = [d for d in diffs if "0xffffffff" in d.issue]
        assert len(fff_diffs) == 0


# ── Integration: new checks in scan_erc_compliance_diff ───────────────────

class TestScanErcComplianceDiffBehavioral:
    def test_erc4626_inflation_flagged(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "NaiveVault.sol").write_text(ERC4626_NO_INFLATION_PROTECTION_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        inflation = [d for d in diffs if "inflation" in d.issue]
        assert len(inflation) >= 1

    def test_erc20_events_flagged(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "NoEvent.sol").write_text(ERC20_NO_EVENTS_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        event_diffs = [d for d in diffs if "event" in d.issue]
        assert len(event_diffs) >= 2

    def test_erc2612_ecrecover_flagged(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadPermit.sol").write_text(ERC2612_NO_ECRECOVER_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        ecr_diffs = [d for d in diffs if "ecrecover" in d.issue]
        assert len(ecr_diffs) >= 1


# ── Emerging-standard fixtures (ERC-7540 / 6909 / 7683 / 2771) ─────────────

ERC7540_GOOD_SOL = """
pragma solidity ^0.8.0;
// ERC-7540 async vault
contract AsyncVault {
    mapping(address => bool) public isOperator;
    function setOperator(address op, bool ok) external { isOperator[msg.sender] = ok; }
    function requestDeposit(uint256 assets, address controller, address owner) external {
        require(msg.sender == owner || isOperator[owner], "not authorized");
    }
    function pendingDepositRequest(uint256 id, address c) external view returns (uint256) {}
    function claimableDepositRequest(uint256 id, address c) external view returns (uint256) {}
}
"""

ERC7540_BAD_SOL = """
pragma solidity ^0.8.0;
contract BadAsyncVault {
    function requestDeposit(uint256 assets, address controller, address owner) external {
        // no authorization, no operator model
        _pending[controller] += assets;
    }
    mapping(address => uint256) _pending;
}
"""

ERC6909_GOOD_SOL = """
pragma solidity ^0.8.0;
contract MultiToken {
    mapping(address => mapping(address => bool)) public isOperator;
    mapping(address => mapping(address => mapping(uint256 => uint256))) public allowance;
    function setOperator(address op, bool ok) external {}
    function transferFrom(address from, address to, uint256 id, uint256 amount) external {
        if (!isOperator[from][msg.sender]) {
            allowance[from][msg.sender][id] -= amount;
        }
    }
}
"""

ERC6909_BAD_SOL = """
pragma solidity ^0.8.0;
contract BadMultiToken {
    function setOperator(address op, bool ok) external {}
    function transferFrom(address from, address to, uint256 id, uint256 amount) external {
        _balances[from][id] -= amount;
        _balances[to][id] += amount;
    }
    mapping(address => mapping(uint256 => uint256)) _balances;
}
"""

ERC7683_GOOD_SOL = """
pragma solidity ^0.8.0;
struct OnchainCrossChainOrder { uint32 fillDeadline; bytes32 orderDataType; }
contract Settler {
    function open(OnchainCrossChainOrder calldata order) external {
        require(block.timestamp <= order.fillDeadline, "expired");
    }
    function openFor(bytes calldata order, bytes calldata sig, bytes calldata o) external {
        uint256 nonce = _nonce++;
    }
    uint256 _nonce;
}
"""

ERC7683_BAD_SOL = """
pragma solidity ^0.8.0;
contract BadSettler {
    function open(bytes calldata order) external {}
    function openFor(bytes calldata order, bytes calldata sig, bytes calldata o) external {}
    // no fillDeadline, no nonce
    struct CrossChainOrder { uint256 x; }
}
"""

ERC2771_GOOD_SOL = """
pragma solidity ^0.8.0;
contract Forwarded {
    address public immutable trustedForwarder;
    constructor(address f) { trustedForwarder = f; }
    function isTrustedForwarder(address f) public view returns (bool) { return f == trustedForwarder; }
    function _msgSender() internal view returns (address) {
        if (isTrustedForwarder(msg.sender)) { return address(0); }
        return msg.sender;
    }
}
"""

ERC2771_BAD_SOL = """
pragma solidity ^0.8.0;
contract BadForwarded {
    function _msgSender() internal view returns (address) {
        return address(0); // trusts appended sender with no forwarder check
    }
    function admin() external {
        require(msg.sender == owner, "not owner");
    }
    address owner;
}
"""


class TestDetectEmergingErcs:
    def test_erc7540(self):
        assert "ERC-7540" in _detect_ercs_in_source(ERC7540_GOOD_SOL)

    def test_erc6909(self):
        assert "ERC-6909" in _detect_ercs_in_source(ERC6909_GOOD_SOL)

    def test_erc7683(self):
        assert "ERC-7683" in _detect_ercs_in_source(ERC7683_GOOD_SOL)

    def test_erc2771(self):
        assert "ERC-2771" in _detect_ercs_in_source(ERC2771_GOOD_SOL)


class TestCheckErc7540:
    def test_compliant(self):
        assert _check_erc7540("AsyncVault.sol", ERC7540_GOOD_SOL) == []

    def test_missing_auth_and_pending(self):
        diffs = _check_erc7540("BadAsyncVault.sol", ERC7540_BAD_SOL)
        issues = {d.issue for d in diffs}
        assert any("no operator/controller authorization" in i for i in issues)
        assert any("no pendingDepositRequest" in i for i in issues)
        assert any(d.risk == "high" for d in diffs)


class TestCheckErc6909:
    def test_compliant(self):
        assert _check_erc6909("MultiToken.sol", ERC6909_GOOD_SOL) == []

    def test_no_authorization(self):
        diffs = _check_erc6909("BadMultiToken.sol", ERC6909_BAD_SOL)
        assert len(diffs) == 1
        assert diffs[0].risk == "high"
        assert "neither" in diffs[0].issue


class TestCheckErc7683:
    def test_compliant(self):
        assert _check_erc7683("Settler.sol", ERC7683_GOOD_SOL) == []

    def test_missing_deadline_and_nonce(self):
        diffs = _check_erc7683("BadSettler.sol", ERC7683_BAD_SOL)
        issues = {d.issue for d in diffs}
        assert any("deadline" in i for i in issues)
        assert any("nonce" in i for i in issues)
        assert all(d.risk == "high" for d in diffs)


class TestCheckErc2771:
    def test_compliant(self):
        assert _check_erc2771("Forwarded.sol", ERC2771_GOOD_SOL) == []

    def test_missing_forwarder_validation(self):
        diffs = _check_erc2771("BadForwarded.sol", ERC2771_BAD_SOL)
        issues = {d.issue for d in diffs}
        assert any("without trusted-forwarder validation" in i for i in issues)
        assert any("raw msg.sender used for authorization" in i for i in issues)


class TestScanEmergingComplianceIntegration:
    def test_scan_picks_up_async_vault(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadAsyncVault.sol").write_text(ERC7540_BAD_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        assert any(d.standard == "ERC-7540" for d in diffs)


# ── Issue #1789 regressions ────────────────────────────────────────────────
# Wrong ERC-4626 selector labels, string-unaware comment/body parsing, the
# no-whitespace decl match, the non-string methodIdentifiers crash, the 4byte
# JSON-array crash, and the mislabeled online `source` provenance.

ERC20_BRACE_IN_STRING_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract BraceString {
    mapping(address => mapping(address => uint256)) allowed;

    function approve(address spender, uint256 amount) external returns (bool) {
        require(amount > 0, "bad }");
        allowed[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    event Approval(address indexed o, address indexed s, uint256 v);
}
"""


class TestErc4626SelectorLabels:
    def test_convert_selectors_corrected(self):
        # 07a2d13a is convertToAssets (not convertToShares); c6e6f592 is the
        # real convertToShares — the two whose rounding direction matters.
        assert _ERC4626_SELECTORS["07a2d13a"] == "convertToAssets(uint256)"
        assert _ERC4626_SELECTORS["c6e6f592"] == "convertToShares(uint256)"

    def test_preview_and_max_selectors_corrected(self):
        assert _ERC4626_SELECTORS["b3d7f6b9"] == "previewMint(uint256)"
        assert _ERC4626_SELECTORS["402d267d"] == "maxDeposit(address)"
        assert _ERC4626_SELECTORS["c63d75b6"] == "maxMint(address)"

    def test_offline_resolution_reports_correct_signature(self):
        # A vault's 07a2d13a must resolve to convertToAssets (authoritative),
        # not the inverted convertToShares.
        resolved = resolve_selectors_offline(["07a2d13a", "c6e6f592"])
        assert resolved["07a2d13a"] == ["convertToAssets(uint256)"]
        assert resolved["c6e6f592"] == ["convertToShares(uint256)"]


class TestFunctionBodyStringAwareness:
    def test_brace_inside_string_not_early_close(self):
        # A `}` inside a string literal must not prematurely close the body.
        src = (
            "function approve(address s, uint256 a) public returns (bool) {\n"
            '    require(a > 0, "bad }");\n'
            "    emit Approval(msg.sender, s, a);\n"
            "    return true;\n"
            "}"
        )
        body = _extract_function_body(src, "approve")
        assert body is not None
        assert "emit Approval" in body  # not truncated at the `}` in "bad }"
        assert "return true" in body

    def test_no_qualifier_no_space_function_matches(self):
        # `function _bar(){...}` (no whitespace between `)` and `{`) must match.
        src = "function _bar(){ return 1; }"
        body = _extract_function_body(src, "_bar")
        assert body is not None
        assert "return 1" in body

    def test_check_erc20_sees_emit_past_brace_in_string(self):
        # `_check_erc20` must see `emit Approval` even though a `}` appears in a
        # require string earlier in the body — no false "does not emit Approval".
        diffs = _check_erc20("BraceString.sol", ERC20_BRACE_IN_STRING_SOL)
        approval_event_diffs = [d for d in diffs if "Approval event" in d.issue]
        assert approval_event_diffs == []


class TestResolve4byteDirectoryRobustness:
    def test_json_array_response_no_crash(self, monkeypatch):
        # A JSON *array* response must be caught (AttributeError on `.get`), not
        # crash the phase.
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        class _R:
            returncode = 0
            stdout = "[1, 2, 3]"

        monkeypatch.setattr(sfmod, "run", lambda *a, **k: _R())
        out = sfmod._resolve_selector_4byte_directory("a9059cbb", Path("."))
        assert out == []


class TestOnlineSourceProvenance:
    def test_source_reflects_actual_resolver(self, tmp_path, monkeypatch):
        # `source` must name whichever resolver returned the signatures, not
        # "cast" just because cast happens to be installed.
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        monkeypatch.setattr(sfmod, "which", lambda tool: True)
        monkeypatch.setattr(
            sfmod, "_fetch_bytecode_cast",
            lambda addr, rpc, repo: "63deadbeef1461010057",
        )
        monkeypatch.setattr(sfmod, "_resolve_selector_cast", lambda sel, repo: [])
        monkeypatch.setattr(
            sfmod, "_resolve_selector_4byte_directory",
            lambda sel, repo: ["foo()"],
        )
        monkeypatch.setattr(
            sfmod, "_resolve_selector_openchain", lambda sel, repo: [],
        )
        monkeypatch.setattr(
            sfmod, "_resolve_selector_etherface", lambda sel, repo: [],
        )

        scope = {"chains": [{"chainId": 1, "addresses": {"c": "0xABC"}}]}
        env = {"rpcEndpoints": ["http://localhost:8545"]}
        sfs = sfmod.run_selector_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment=env,
            skip_tools=False,
        )
        ds = [
            d for d in sfs[0].detectedSelectors if d.selector == "deadbeef"
        ][0]
        assert ds.signatures == ["foo()"]
        assert ds.source == "4byte-api"  # not "cast"


# ── P1 review regressions (#2639 #2644 #2650 #2737 #2858 #2861 #2864 #2867 #2871)

ERC721_DELEGATING_OVERLOAD_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract MyNFT {
    mapping(uint256 => address) _owners;
    event Transfer(address indexed from, address indexed to, uint256 indexed id);

    function safeTransferFrom(address from, address to, uint256 id) public {
        safeTransferFrom(from, to, id, "");
    }

    function safeTransferFrom(
        address from, address to, uint256 id, bytes memory data
    ) public {
        require(_isApprovedOrOwner(msg.sender, id), "not approved");
        _owners[id] = to;
        require(_checkOnERC721Received(from, to, id, data), "bad receiver");
        emit Transfer(from, to, id);
    }
}
"""

IERC20_INTERFACE_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IERC20 {
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function allowance(address o, address s) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
    function transferFrom(
        address from, address to, uint256 amount
    ) external returns (bool);
}
"""

SAFE_TRANSFER_LIB_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

library SafeTransferLib {
    function transfer(address token, address to, uint256 amount) internal {
        (bool ok, ) = token.call(
            abi.encodeWithSelector(0xa9059cbb, to, amount)
        );
        require(ok, "transfer failed");
    }
}
"""

STAKING_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Staking {
    mapping(address => uint256) staked;
    event Staked(address indexed user, uint256 amount);

    function deposit(uint256 amount) external {
        staked[msg.sender] += amount;
        emit Staked(msg.sender, amount);
    }
}
"""

ERC7540_SPEC_SHAPED_BAD_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SpecShapedAsyncVault {
    mapping(address => mapping(address => bool)) public isOperator;
    mapping(address => uint256) _pending;

    function setOperator(address op, bool ok) external {
        isOperator[msg.sender][op] = ok;
    }

    function pendingDepositRequest(uint256 id, address c)
        external view returns (uint256) { return _pending[c]; }

    function requestDeposit(uint256 assets, address controller, address owner)
        external
    {
        _pending[controller] += assets;
    }
}
"""

ERC4626_SPACED_ROUNDUP_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract UpVault is ERC4626 {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return (assets * totalSupply() + 1) / totalAssets();
    }

    function totalAssets() public view returns (uint256) { return 1000; }
}
"""

ERC4626_DONATION_CONVERTER_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract DonationVault is ERC4626 {
    IERC20 public asset;
    uint256 _supply;

    function convertToAssets(uint256 shares) public view returns (uint256) {
        return shares * asset.balanceOf(address(this)) / _supply;
    }
}
"""

ERC4626_PLUS_ONE_OFFSET_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract OffsetVault is ERC4626 {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * (totalSupply() + 1) / (totalAssets() + 1);
    }

    function deposit(uint256 assets, address receiver) public returns (uint256) {
        require(assets > 0, "zero");
        uint256 shares = convertToShares(assets);
        _deposit(msg.sender, receiver, assets, shares);
        return shares;
    }

    function totalAssets() public view returns (uint256) { return 1000; }
}
"""


class TestOverloadAwareBodies:
    def test_all_overloads_extracted(self):
        # `_extract_function_body` returned only the first declaration, so for
        # Solidity's ubiquitous overloads the body carrying the logic was never
        # inspected. (#2639)
        bodies = _extract_function_bodies(
            ERC721_DELEGATING_OVERLOAD_SOL, "safeTransferFrom"
        )
        assert len(bodies) == 2
        joined = _all_overload_bodies(
            ERC721_DELEGATING_OVERLOAD_SOL, "safeTransferFrom"
        )
        assert "_checkOnERC721Received" in joined
        assert "emit Transfer" in joined

    def test_delegating_overload_no_false_positive(self):
        # The canonical NFT shape — a 3-arg `safeTransferFrom` forwarding to the
        # 4-arg overload that holds the receiver check and the Transfer event —
        # was reported HIGH "does not call onERC721Received" plus MEDIUM "does
        # not emit Transfer event" on a correct contract. (#2639)
        diffs = _check_erc721("MyNFT.sol", ERC721_DELEGATING_OVERLOAD_SOL)
        assert [d.issue for d in diffs if "onERC721Received" in d.issue] == []
        assert [d.issue for d in diffs if "Transfer event" in d.issue] == []

    def test_super_delegation_receiver_escape(self):
        # A `safeTransferFrom` that forwards to the inherited implementation has
        # no receiver check of its own; the event checks already had this
        # delegation escape, the HIGH receiver check did not. (#2639)
        src = (
            "contract N is ERC721 {\n"
            "    function safeTransferFrom(address f, address t, uint256 i)"
            " public override {\n"
            "        super.safeTransferFrom(f, t, i);\n"
            "    }\n"
            "}\n"
        )
        diffs = _check_erc721("N.sol", src)
        assert [d.issue for d in diffs if "onERC721Received" in d.issue] == []


class TestErc7540OperatorGate:
    def test_spec_shaped_vault_still_flagged(self):
        # EIP-7540 *mandates* setOperator/isOperator, and their mere presence
        # anywhere in the file suppressed the per-function check — so on every
        # real async vault the "anyone can open or front-run another
        # controller's request" detector could never fire. (#2644)
        diffs = _check_erc7540("SpecShaped.sol", ERC7540_SPEC_SHAPED_BAD_SOL)
        auth = [d for d in diffs if "authorization" in d.issue]
        assert len(auth) == 1
        assert auth[0].risk == "high"

    def test_body_level_operator_check_still_clean(self):
        # A request that authorizes in its own body stays clean — the gate is
        # the in-body check, not the file-wide operator model. (#2644)
        assert _check_erc7540("AsyncVault.sol", ERC7540_GOOD_SOL) == []


class TestInterfaceReturnBool:
    def test_bodiless_declaration_returns_bool(self):
        # `_RE_FUNC_DECL` required a `{` body, so `_has_return_bool` was
        # structurally unable to see an interface's `returns (bool)`. (#2737)
        assert _has_return_bool(IERC20_INTERFACE_SOL, "transfer") is True
        assert _has_return_bool(IERC20_INTERFACE_SOL, "approve") is True
        assert _has_return_bool(IERC20_INTERFACE_SOL, "transferFrom") is True

    def test_canonical_interface_file_is_clean(self, tmp_path):
        # A perfectly compliant IERC20.sol produced three HIGH "does not return
        # bool" diffs; on a real engagement every interface directory
        # manufactured high-severity noise. (#2737)
        src_dir = tmp_path / "src" / "interfaces"
        src_dir.mkdir(parents=True)
        (src_dir / "IERC20.sol").write_text(IERC20_INTERFACE_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {})
        assert [d.issue for d in diffs if "return bool" in d.issue] == []

    def test_missing_return_bool_still_flagged(self):
        # The true positive survives: a bodiless declaration with no
        # `returns (bool)` is still non-compliant. (#2737)
        src = (
            "interface IBad {\n"
            "    function transfer(address to, uint256 amount) external;\n"
            "}\n"
        )
        diffs = _check_erc20("IBad.sol", src)
        assert any("does not return bool" in d.issue for d in diffs)


class TestUpstreamErcsNotCrossContaminating:
    def test_staking_contract_not_judged_as_vault(self, tmp_path):
        # surface_scan's repo-wide ERC-4626 hit was unioned into every file, so
        # a plain staking contract was reported HIGH "no first-depositor /
        # inflation attack protection" plus two more. (#2650)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "Staking.sol").write_text(STAKING_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {"ercsDetected": ["ERC-4626"]})
        assert diffs == []

    def test_transfer_helper_library_not_judged_as_token(self, tmp_path):
        # The near-universal upstream ERC-20 hit turned an internal
        # SafeTransferLib into HIGH "transfer(address,uint256) does not return
        # bool". (#2650)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "SafeTransferLib.sol").write_text(SAFE_TRANSFER_LIB_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {"ercsDetected": ["ERC-20"]})
        assert diffs == []

    def test_self_evidenced_file_still_scanned(self, tmp_path):
        # Dropping the union must not disarm the scanner: a file that names or
        # implements the standard itself is still checked. (#2650)
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        diffs = scan_erc_compliance_diff(tmp_path, {"ercsDetected": ["ERC-4626"]})
        assert len([d for d in diffs if "does not return bool" in d.issue]) == 3


class TestNestedDependencyExclusion:
    def test_workspace_node_modules_excluded(self, tmp_path):
        # `dep_dirs` was root-anchored, so a pnpm/yarn-workspace repo's
        # `packages/*/node_modules` vendored OpenZeppelin tree was treated as
        # in-scope target source. (#2858)
        dep = tmp_path / "packages" / "core" / "node_modules" / "@openzeppelin"
        dep.mkdir(parents=True)
        (dep / "IERC20.sol").write_text(IERC20_INTERFACE_SOL)
        assert _collect_sol_files(tmp_path) == []

    def test_nested_lib_excluded_from_scan(self, tmp_path):
        # Same for a nested `contracts/lib` forge dependency tree — a diff
        # against a dependency the auditor cannot change is pure noise. (#2858)
        dep = tmp_path / "contracts" / "lib" / "solmate" / "src"
        dep.mkdir(parents=True)
        (dep / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        assert scan_erc_compliance_diff(tmp_path, {}) == []

    def test_real_source_still_collected(self, tmp_path):
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / "BadToken.sol").write_text(ERC20_NO_RETURN_SOL)
        assert [p.name for p in _collect_sol_files(tmp_path)] == ["BadToken.sol"]


class TestRoundingWhitespaceIndependence:
    def test_spaced_plus_one_detected(self):
        # The group-leading `\b` sat immediately before `+`, so the round-up-by-
        # one idiom only matched when a word char directly preceded the
        # operator: `(a*b+1)/c` fired, the identical `(a * b + 1) / c` did not.
        # (#2861)
        diffs = _check_erc4626("UpVault.sol", ERC4626_SPACED_ROUNDUP_SOL)
        rounding = [d for d in diffs if "rounds up" in d.issue]
        assert len(rounding) == 1
        assert rounding[0].function == "convertToShares(uint256)"

    def test_verdict_independent_of_spacing(self):
        # `return x + 1;` and `return x+1;` used to disagree — the same code
        # reformatted must produce the same verdict, output must not depend on
        # the project's spacing style. (#2861)
        spaced = (
            "contract V is ERC4626 {\n"
            "    function convertToShares(uint256 assets)"
            " public view returns (uint256) {\n"
            "        uint256 t = _supply;\n"
            "        return (assets * t + 1) / _assets;\n"
            "    }\n"
            "}\n"
        )
        tight = spaced.replace("(assets * t + 1) / _assets", "(assets*t+1)/_assets")
        spaced_issues = {d.issue for d in _check_erc4626("V.sol", spaced)}
        tight_issues = {d.issue for d in _check_erc4626("V.sol", tight)}
        assert spaced_issues == tight_issues
        assert "rounds up instead of down" in spaced_issues


class TestConverterPurityQualifiedCalls:
    def test_external_balance_read_detected(self):
        # The strip pass removed `balanceOf(` / `totalAssets(` call heads before
        # the search ran, so those alternatives were dead code and the textbook
        # donation-attackable converter was never flagged. (#2864)
        diffs = _check_erc4626("Donation.sol", ERC4626_DONATION_CONVERTER_SOL)
        impure = [d for d in diffs if "external state" in d.issue]
        assert len(impure) == 1
        assert impure[0].risk == "high"

    def test_self_calls_still_excluded(self):
        # Bare `totalAssets()` / `totalSupply()` are expected self-calls and
        # must not read as external state. (#2864)
        diffs = _check_erc4626("Vault.sol", ERC4626_VAULT_SOL)
        assert [d for d in diffs if "external state" in d.issue] == []


class TestInflationOffsetDirection:
    def test_plus_one_offset_not_flagged(self):
        # `has_virtual` spelled the offset digit-then-operator (`1\s*[+*]`), so
        # the canonical `totalAssets() + 1` never matched and a vault with
        # correct first-depositor protection was reported HIGH. (#2867)
        diffs = _check_erc4626("Offset.sol", ERC4626_PLUS_ONE_OFFSET_SOL)
        assert [d for d in diffs if "inflation" in d.issue] == []

    def test_unrelated_one_times_x_no_longer_suppresses(self):
        # Conversely `1*x` used to satisfy `has_virtual` and silently suppress
        # the check on a vault with no protection at all. (#2867)
        src = ERC4626_NO_INFLATION_PROTECTION_SOL.replace(
            "return shares * totalAssets() / totalSupply();",
            "uint256 y = 1*shares;\n        return y * totalAssets() / totalSupply();",
        )
        diffs = _check_erc4626("Naive.sol", src)
        inflation = [d for d in diffs if "inflation" in d.issue]
        assert len(inflation) == 1
        assert inflation[0].risk == "high"


class TestOnChainRpcFromScope:
    def test_extract_addresses_carries_rpc_url(self):
        # The RPC was read only from `environment["rpcEndpoints"]`, a key the
        # Environment model and environment.json never define, so the bytecode
        # path was dead. scope.chains[].rpcUrl is the field that is actually
        # populated. (#2871)
        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.llamarpc.com",
                    "addresses": {"vault": "0xABC"},
                }
            ]
        }
        entries = _extract_addresses(scope)
        assert entries[0]["rpcUrl"] == "https://eth.llamarpc.com"

    def test_bytecode_fetched_with_scope_rpc(self, tmp_path, monkeypatch):
        # With the standard p1 environment.json the whole `if bytecode:` block
        # was skipped and the auditor saw "no selectors" for a live, verified
        # contract. (#2871)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        seen: list[str] = []

        def _fake_fetch(addr, rpc, repo):
            seen.append(rpc)
            return "63a9059cbb1461010057"

        monkeypatch.setattr(sfmod, "which", lambda tool: True)
        monkeypatch.setattr(sfmod, "_fetch_bytecode_cast", _fake_fetch)
        monkeypatch.setattr(sfmod, "_resolve_selector_cast", lambda sel, repo: [])
        monkeypatch.setattr(
            sfmod, "_resolve_selector_4byte_directory", lambda sel, repo: [],
        )
        monkeypatch.setattr(
            sfmod, "_resolve_selector_openchain", lambda sel, repo: [],
        )
        monkeypatch.setattr(
            sfmod, "_resolve_selector_etherface", lambda sel, repo: [],
        )

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.llamarpc.com",
                    "addresses": {"vault": "0xABC"},
                }
            ]
        }
        sfs = sfmod.run_selector_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            skip_tools=False,
        )
        assert seen == ["https://eth.llamarpc.com"]
        assert [d.selector for d in sfs[0].detectedSelectors] == ["a9059cbb"]


# ── resolver robustness against malformed API payloads ────────────────────

class TestOnlineResolverMalformedPayloads:
    def test_openchain_null_result_no_crash(self, monkeypatch):
        # openchain serves `{"ok":false,"result":null}` when rate-limited.
        # `.get("result", {})` only covers an *absent* key, so the explicit null
        # made `.get("function", {})` raise AttributeError, which escaped the
        # un-guarded per-selector loop and aborted Phase 1.3.2 before
        # fingerprint.json was written. (#3073)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        class _R:
            returncode = 0
            stdout = '{"ok":false,"result":null}'

        monkeypatch.setattr(sfmod, "run", lambda *a, **k: _R())
        assert sfmod._resolve_selector_openchain("a9059cbb", Path(".")) == []

    def test_openchain_json_array_no_crash(self, monkeypatch):
        # A bare JSON array body made `data.get` raise AttributeError and kill
        # the phase instead of degrading this one lookup to "unresolved". (#3073)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        class _R:
            returncode = 0
            stdout = "[1, 2, 3]"

        monkeypatch.setattr(sfmod, "run", lambda *a, **k: _R())
        assert sfmod._resolve_selector_openchain("a9059cbb", Path(".")) == []

    def test_etherface_scalar_list_no_crash(self, monkeypatch):
        # etherface returning a list of scalars made `r.get("text")` raise
        # AttributeError on an int, aborting the whole run. (#3073)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        class _R:
            returncode = 0
            stdout = "[1, 2, 3]"

        monkeypatch.setattr(sfmod, "run", lambda *a, **k: _R())
        assert sfmod._resolve_selector_etherface("a9059cbb", Path(".")) == []

    def test_well_formed_payloads_still_resolve(self, monkeypatch):
        # The hardening must not cost real resolutions. (#3073)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        class _ROpen:
            returncode = 0
            stdout = json.dumps(
                {
                    "ok": True,
                    "result": {
                        "function": {
                            "0xa9059cbb": [{"name": "transfer(address,uint256)"}]
                        }
                    },
                }
            )

        monkeypatch.setattr(sfmod, "run", lambda *a, **k: _ROpen())
        assert sfmod._resolve_selector_openchain("a9059cbb", Path(".")) == [
            "transfer(address,uint256)"
        ]

        class _REth:
            returncode = 0
            stdout = json.dumps([{"text": "transfer(address,uint256)"}])

        monkeypatch.setattr(sfmod, "run", lambda *a, **k: _REth())
        assert sfmod._resolve_selector_etherface("a9059cbb", Path(".")) == [
            "transfer(address,uint256)"
        ]


# ── offline resolution de-duplication ─────────────────────────────────────

class TestOfflineResolutionDeduplication:
    def test_shared_selector_signature_not_duplicated(self):
        # approve/balanceOf/setApprovalForAll/isApprovedForAll appear in two
        # interface tables under the *same* signature, and each table appended
        # it again — so fingerprint.json and the raw dump read
        # `0x095ea7b3: approve(address,uint256), approve(address,uint256)`. (#3074)
        resolved = resolve_selectors_offline(
            ["095ea7b3", "a22cb465", "e985e9c5", "70a08231"]
        )
        for sel, sigs in resolved.items():
            assert len(sigs) == len(set(sigs)), f"{sel} has duplicate signatures"
        assert resolved["095ea7b3"] == ["approve(address,uint256)"]
        assert resolved["70a08231"] == ["balanceOf(address)"]


# ── malformed / oversized Foundry artifacts ───────────────────────────────

class TestFoundryArtifactRobustness:
    def test_non_utf8_artifact_no_crash(self, tmp_path):
        # `out/**/*.json` is globbed indiscriminately, so a latin-1 or truncated
        # .json lands here. UnicodeDecodeError is a ValueError, not an OSError,
        # so it escaped the handler and aborted the phase rather than degrading
        # to "no selectors from this file". (#3075)
        art = tmp_path / "Weird.json"
        art.write_bytes(b'{"methodIdentifiers": {"tr\xe9(address)": "a9059cbb"}}')
        result = extract_selectors_from_foundry_artifact(art)
        assert "a9059cbb" in result

    def test_non_dict_artifact_json(self, tmp_path):
        # A JSON array artifact must degrade, not raise. (#3075)
        art = tmp_path / "Arr.json"
        art.write_text("[1, 2, 3]")
        assert extract_selectors_from_foundry_artifact(art) == {}

    def test_build_info_blobs_are_not_read(self, tmp_path):
        # Foundry's out/build-info/*.json is the whole-project standard-JSON
        # input+output (routinely 100s of MB) and carries no methodIdentifiers,
        # but matched none of the .dbg./debug/cache filters — so the phase
        # json-parsed it in full and could be OOM-killed for a dict it discards.
        # (#3082)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        out = tmp_path / "out"
        (out / "build-info").mkdir(parents=True)
        (out / "Token.sol").mkdir(parents=True)
        (out / "build-info" / "a1b2.json").write_text('{"solcVersion": "0.8.20"}')
        (out / "Token.sol" / "Token.json").write_text(
            json.dumps({"methodIdentifiers": {"transfer(address,uint256)": "a9059cbb"}})
        )

        found = sfmod._find_foundry_artifacts(tmp_path)
        names = [str(p.relative_to(tmp_path)) for p in found]
        assert names == ["out/Token.sol/Token.json"]

    def test_oversized_artifact_skipped(self, tmp_path, monkeypatch):
        # A whole-project blob outside build-info is still never parsed. (#3082)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        out = tmp_path / "out" / "Huge.sol"
        out.mkdir(parents=True)
        (out / "Huge.json").write_text('{"methodIdentifiers": {}}')
        monkeypatch.setattr(sfmod, "_MAX_ARTIFACT_BYTES", 4)
        assert sfmod._find_foundry_artifacts(tmp_path) == []


# ── ERC-165 inherited implementation ──────────────────────────────────────

class TestErc165InheritedImplementation:
    def test_inheriting_concrete_erc165_base_not_flagged(self):
        # `contract Vault is ERC165 {}` inherits OpenZeppelin's supportsInterface
        # and is a correct ERC-165 consumer, but _detect_ercs_in_source flagged
        # ERC-165 off the import/inheritance mention and this check then demanded
        # the declaration in the *same* file — reporting medium-risk "missing
        # supportsInterface" on compliant code. (#3094)
        src = _strip_comments(
            'import "@openzeppelin/contracts/utils/introspection/ERC165.sol";\n'
            "contract Vault is ERC165 {\n"
            "    function foo() external {}\n"
            "}\n"
        )
        assert "ERC-165" in _detect_ercs_in_source(src)
        missing = [d for d in _check_erc165("Vault.sol", src) if "missing" in d.issue]
        assert missing == []

    def test_inheriting_upgradeable_erc165_base_not_flagged(self):
        # Same for the Upgradeable variant of the base. (#3094)
        src = _strip_comments(
            "contract Vault is Ownable, ERC165Upgradeable {\n"
            "    function foo() external {}\n"
            "}\n"
        )
        assert [d for d in _check_erc165("Vault.sol", src) if "missing" in d.issue] == []

    def test_inheriting_bare_interface_still_flagged(self):
        # Inheriting only IERC165 leaves supportsInterface abstract — that
        # contract really must implement it, so the diff must survive. (#3094)
        src = _strip_comments(
            'import "@openzeppelin/contracts/utils/introspection/IERC165.sol";\n'
            "contract BadContract is IERC165 {\n}\n"
        )
        missing = [d for d in _check_erc165("Bad.sol", src) if "missing" in d.issue]
        assert len(missing) == 1

    def test_body_checks_still_run_for_inheriting_contract(self):
        # Only the "missing implementation" diff is withheld; a file that does
        # declare supportsInterface is still checked for 0x01ffc9a7. (#3094)
        src = _strip_comments(
            "contract Vault is ERC165 {\n"
            "    function supportsInterface(bytes4 id) public view returns (bool) {\n"
            "        return id == 0xdeadbeef;\n"
            "    }\n"
            "}\n"
        )
        issues = [d.issue for d in _check_erc165("Vault.sol", src)]
        assert any("0x01ffc9a7" in i for i in issues)


# ── ERC-165 answered by the base, not by this file ────────────────────────

class TestErc165DelegatedInterfaceId:
    """The 0x01ffc9a7 check had no delegation escape. (#3697)

    The canonical compliant override answers its own ids and hands the rest to
    ``super.supportsInterface``; the base names 0x01ffc9a7 and the overriding
    file never does. Matching only the literal reported five correct
    delegating overrides on one target as non-compliant. The sibling
    0xffffffff check had carried the same escape all along.
    """

    def test_pure_delegation_not_flagged(self):
        src = _strip_comments(
            "contract ProxyFactory is AccessControlUpgradeable,"
            " ImplementationInitSelector {\n"
            "    function supportsInterface(bytes4 interfaceId)\n"
            "        public view override(AccessControlUpgradeable,"
            " ImplementationInitSelector) returns (bool)\n"
            "    {\n"
            "        return super.supportsInterface(interfaceId);\n"
            "    }\n"
            "}\n"
        )
        assert _check_erc165("ProxyFactory.sol", src) == []

    def test_own_id_plus_delegation_not_flagged(self):
        src = _strip_comments(
            "contract Sel is ERC165 {\n"
            "    function supportsInterface(bytes4 interfaceId)\n"
            "        public view override returns (bool)\n"
            "    {\n"
            "        return interfaceId == MY_ID ||"
            " super.supportsInterface(interfaceId);\n"
            "    }\n"
            "}\n"
        )
        assert _check_erc165("Sel.sol", src) == []

    def test_type_ierc165_interface_id_not_flagged(self):
        # The other spelling of the constant satisfies the requirement too.
        src = _strip_comments(
            "contract Own is IERC165 {\n"
            "    function supportsInterface(bytes4 interfaceId)"
            " external pure returns (bool) {\n"
            "        return interfaceId == type(IERC165).interfaceId;\n"
            "    }\n"
            "}\n"
        )
        issues = [d.issue for d in _check_erc165("Own.sol", src)]
        assert not any("0x01ffc9a7" in i for i in issues)

    def test_shadowing_base_without_calling_it_still_flagged(self):
        # An override that replaces the base answer instead of extending it
        # really does break detection. The escape is pinned to the *call*, not
        # to the word `super`, so this must survive.
        src = _strip_comments(
            "contract Shadow is ERC165 {\n"
            "    function supportsInterface(bytes4 interfaceId)"
            " public view override returns (bool) {\n"
            "        return interfaceId == 0xdeadbeef;\n"
            "    }\n"
            "}\n"
        )
        issues = [d.issue for d in _check_erc165("Shadow.sol", src)]
        assert any("0x01ffc9a7" in i for i in issues)

    def test_hardcoded_false_still_flagged(self):
        src = _strip_comments(
            "contract Deny is ERC165 {\n"
            "    function supportsInterface(bytes4)"
            " public pure override returns (bool) {\n"
            "        return false;\n"
            "    }\n"
            "}\n"
        )
        issues = [d.issue for d in _check_erc165("Deny.sol", src)]
        assert any("0x01ffc9a7" in i for i in issues)


# ── source blanking is not repeated per checker ───────────────────────────

class TestBlankingNotRepeatedPerFile:
    def test_blanking_passes_bounded_per_file(self, tmp_path, monkeypatch):
        # _extract_function_bodies and _has_return_bool each re-blanked the
        # already-blanked source, so a single file cost ~20-50 full list(src)
        # rebuilds (3.4 s for one 300 KB flattened contract, minutes on a real
        # multi-MB target). Blanking is now memoized on the string itself. (#3088)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod
        import audit_core.phases.p1_fingerprinting.skeleton as skmod

        src = (
            "pragma solidity ^0.8.0;\n"
            "// ERC20 ERC165 ERC4626\n"
            "contract Big {\n"
            "    function transfer(address a, uint256 b) external returns (bool)"
            " { return true; }\n"
            "    function transferFrom(address a, address c, uint256 b) external"
            " returns (bool) { return true; }\n"
            "    function approve(address a, uint256 b) external returns (bool)"
            " { return true; }\n"
            "    function supportsInterface(bytes4 i) public view returns (bool)"
            " { return i == 0x01ffc9a7; }\n"
            "}\n"
        )
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Big.sol").write_text(src)

        calls = []
        real = skmod._blank_noncode
        monkeypatch.setattr(
            skmod, "_blank_noncode", lambda s: (calls.append(1), real(s))[1]
        )
        sfmod._blank_cached.cache_clear()
        scan_erc_compliance_diff(tmp_path, {})

        # One pass for the raw file, one for the blanked text handed to the
        # checkers — everything after that is a cache hit.
        assert len(calls) <= 2, f"{len(calls)} blanking passes for one file"

    def test_memoized_blanking_matches_uncached(self):
        # The cache must be behaviour-preserving: same text, same length. (#3088)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod
        from audit_core.phases.p1_fingerprinting.skeleton import _blank_noncode

        src = 'contract C { string s = "// not a comment"; /* real */ uint x; }'
        sfmod._blank_cached.cache_clear()
        first = _strip_comments(src)
        second = _strip_comments(src)
        assert first == second == _blank_noncode(src)
        assert len(first) == len(src)


# ── selector collision & shadow detection ─────────────────────────────────

class TestSelectorCollisionDetection:
    def test_proxy_implementation_selector_clash_reported(self):
        # The tool is advertised as "function-selector collision & shadow
        # detection" but nothing ever compared selectors across contracts, so
        # the classic transparent-proxy clash (an implementation function whose
        # selector equals the proxy's admin()) produced no finding while the
        # phase checklist recorded the bug class as covered. (#3160)
        from audit_core.models import (
            CandidateInterface,
            DetectedSelector,
            SelectorFingerprint,
        )
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            detect_selector_collisions,
        )

        results = [
            SelectorFingerprint(
                notes="Proxy.sol",
                detectedSelectors=[
                    DetectedSelector("f851a440", ["admin()"], "foundry-artifact")
                ],
                candidateInterfaces=[
                    CandidateInterface(
                        name="Proxy", selectors=["f851a440"], confidence="low"
                    )
                ],
            ),
            SelectorFingerprint(
                notes="Impl.sol",
                detectedSelectors=[
                    DetectedSelector(
                        "f851a440", ["collide_7912()"], "foundry-artifact"
                    )
                ],
            ),
        ]
        kinds = {c["kind"] for c in detect_selector_collisions(results)}
        assert kinds == {"signature-collision", "proxy-shadow"}

    def test_uupsstyle_genuine_implementation_not_flagged(self):
        # A contract that really implements upgradeTo(address) exposes the
        # *canonical* signature — that is the same function, not a clash, and
        # must not be reported as shadowed. (#3160)
        from audit_core.models import DetectedSelector, SelectorFingerprint
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            detect_selector_collisions,
        )

        results = [
            SelectorFingerprint(
                notes="UUPS.sol",
                detectedSelectors=[
                    DetectedSelector(
                        "3659cfe6", ["upgradeTo(address)"], "foundry-artifact"
                    )
                ],
            )
        ]
        assert detect_selector_collisions(results) == []

    def test_directory_guessed_signatures_withheld(self):
        # 4byte/openchain/etherface return every published preimage of a
        # selector; two of those mean the directory knows two candidates, not
        # that this deployment dispatches two functions. Claiming a collision
        # from a directory guess would fire on every selector with a public
        # preimage collision, so it is withheld. (#3160)
        from audit_core.models import DetectedSelector, SelectorFingerprint
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            detect_selector_collisions,
        )

        results = [
            SelectorFingerprint(
                notes="A.sol",
                detectedSelectors=[
                    DetectedSelector("aabbccdd", ["x()", "y()"], "4byte-api")
                ],
            )
        ]
        assert detect_selector_collisions(results) == []

    def test_run_emits_collision_raw_artifact(self, tmp_path):
        # The pass has to actually run inside run_selector_fingerprint, not just
        # exist as a helper. (#3160)
        out = tmp_path / "out"
        for name, ids in (
            ("Proxy", {"admin()": "f851a440", "implementation()": "5c60da1b",
                       "upgradeTo(address)": "3659cfe6",
                       "upgradeToAndCall(address,bytes)": "4f1ef286",
                       "changeAdmin(address)": "8f283970"}),
            ("Impl", {"collide_7912()": "f851a440"}),
        ):
            d = out / f"{name}.sol"
            d.mkdir(parents=True)
            (d / f"{name}.json").write_text(json.dumps({"methodIdentifiers": ids}))

        outdir = tmp_path / "audit-output"
        run_selector_fingerprint(
            tmp_path, scope={}, fingerprint={}, environment={},
            output_dir=outdir, skip_tools=True,
        )
        raw = list(outdir.rglob("*selector-collisions*"))
        assert raw, "no selector-collisions raw artifact written"
        assert "f851a440" in raw[0].read_text()


# ── raw-dump filename safety (#3162) ──────────────────────────────────────

class TestRawDumpFilenames:
    @staticmethod
    def _patch_resolvers(monkeypatch, sfmod, fetch):
        monkeypatch.setattr(sfmod, "which", lambda tool: True)
        monkeypatch.setattr(sfmod, "_fetch_bytecode_cast", fetch)
        monkeypatch.setattr(sfmod, "_resolve_selector_cast", lambda sel, repo: [])
        monkeypatch.setattr(
            sfmod, "_resolve_selector_4byte_directory", lambda sel, repo: [],
        )
        monkeypatch.setattr(
            sfmod, "_resolve_selector_openchain", lambda sel, repo: [],
        )
        monkeypatch.setattr(
            sfmod, "_resolve_selector_etherface", lambda sel, repo: [],
        )

    def test_slash_in_scope_label_does_not_abort_phase(self, tmp_path, monkeypatch):
        # A scope.json address label carrying a "/" ("vault/v2", or a forge
        # fully-qualified name) was interpolated straight into the save_raw
        # filename; save_raw only creates raw/, so the write raised an uncaught
        # FileNotFoundError that killed Phase 1.3.2 *after* every selector had
        # been resolved — the auditor lost the whole phase to a label. (#3162)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        self._patch_resolvers(
            monkeypatch, sfmod, lambda addr, rpc, repo: "63a9059cbb1461010057"
        )

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.llamarpc.com",
                    "addresses": {"vault/v2": "0xABC"},
                }
            ]
        }
        outdir = tmp_path / "audit-output"
        sfs = sfmod.run_selector_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            output_dir=outdir, skip_tools=False,
        )

        assert [d.selector for d in sfs[0].detectedSelectors] == ["a9059cbb"]
        names = {p.name for p in (outdir / "raw").iterdir()}
        assert "selectors-1-vault-v2.txt" in names

    def test_traversal_label_stays_inside_raw_dir(self, tmp_path, monkeypatch):
        # The same interpolation let a hostile label ("../../pwned") steer the
        # dump outside output_dir entirely. (#3162)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        self._patch_resolvers(
            monkeypatch, sfmod, lambda addr, rpc, repo: "63a9059cbb1461010057"
        )

        scope = {
            "chains": [
                {
                    "chainId": 1,
                    "rpcUrl": "https://eth.llamarpc.com",
                    "addresses": {"../../pwned": "0xABC"},
                }
            ]
        }
        outdir = tmp_path / "audit-output"
        sfmod.run_selector_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            output_dir=outdir, skip_tools=False,
        )

        written = list(outdir.rglob("*.txt"))
        assert written
        for p in written:
            assert p.parent == outdir / "raw"
        assert not (tmp_path / "pwned.txt").exists()

    def test_same_label_on_two_chains_keeps_both_dumps(self, tmp_path, monkeypatch):
        # One deployment label reused across chains ("vault" on mainnet and on
        # Optimism) produced one filename, so the second chain's dump silently
        # overwrote the first and the auditor reviewed one chain's selectors
        # believing they had both. The chain id now disambiguates. (#3162)
        import audit_core.phases.p1_fingerprinting.selector_fingerprint as sfmod

        def _fake_fetch(addr, rpc, repo):
            # transfer(address,uint256) on chain 1, approve(...) on chain 10
            return {
                "0xA": "63a9059cbb1461010057",
                "0xB": "63095ea7b31461010057",
            }[addr]

        self._patch_resolvers(monkeypatch, sfmod, _fake_fetch)

        scope = {
            "chains": [
                {"chainId": 1, "rpcUrl": "u", "addresses": {"vault": "0xA"}},
                {"chainId": 10, "rpcUrl": "u", "addresses": {"vault": "0xB"}},
            ]
        }
        outdir = tmp_path / "audit-output"
        sfmod.run_selector_fingerprint(
            tmp_path, scope=scope, fingerprint={}, environment={},
            output_dir=outdir, skip_tools=False,
        )

        raw = outdir / "raw"
        assert "a9059cbb" in (raw / "selectors-1-vault.txt").read_text()
        assert "095ea7b3" in (raw / "selectors-10-vault.txt").read_text()
