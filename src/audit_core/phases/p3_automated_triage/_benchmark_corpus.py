"""Labeled seed corpus for the detector benchmark.

Kept separate from the harness so the case list can grow without touching the
scoring code. Unicode cases build their dangerous characters with ``chr()`` so
this module stays ASCII.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.detector_benchmark import BenchmarkCase


def _c(name: str, source: str, *expected: str) -> BenchmarkCase:
    return BenchmarkCase(name, source, frozenset(expected))


_RLO = chr(0x202E)
_ZWSP = chr(0x200B)

CORPUS: list[BenchmarkCase] = [
    # -- positives: minimal contracts that carry one real issue ----------
    _c("erc20_unchecked_transfer", """
contract C {
    IERC20 token;
    function pay(address to, uint256 amt) external { token.transfer(to, amt); }
}
""", "unchecked-erc20-transfer", "unchecked-transfer"),

    _c("erc20_unchecked_approve", """
contract C {
    IERC20 token;
    function allow(address s, uint256 a) external { token.approve(s, a); }
}
""", "unchecked-erc20-approve", "unsafe-approve"),

    _c("balance_accounting", """
contract C {
    uint256 total;
    function ok() external view { require(address(this).balance >= total); }
}
""", "self-balance-accounting"),

    _c("balance_equality", """
contract C {
    function ok(uint256 x) external view { require(address(this).balance == x); }
}
""", "strict-balance-equality"),

    _c("gasparam_hardcoded", """
contract C {
    function poke(address t) external {
        (bool ok, ) = t.call{gas: 100000}("");
        require(ok);
    }
}
""", "hardcoded-call-gas", "arbitrary-call"),

    _c("gasparam_gasleft", """
contract C {
    function run() external view { require(gasleft() > 100000, "oog"); }
}
""", "gasleft-branch"),

    _c("selfdestruct_killswitch", """
contract C {
    address owner;
    function kill() external { require(msg.sender == owner); selfdestruct(payable(owner)); }
}
""", "selfdestruct-removal-reliance"),

    _c("l2_alias_missing", """
contract C {
    address l1Owner;
    function f() external view { require(msg.sender == l1Owner); }
}
""", "l2-alias-check-missing"),

    _c("unicode_bidi", "contract C {\n    // " + _RLO + "yleno nimda\n"
        "    function admin() external {}\n}\n", "bidi-control-character"),

    _c("unicode_invisible", "contract C {\n    uint256 admin" + _ZWSP
        + "ister = 1;\n}\n", "invisible-character"),

    _c("oracle_bounds", """
contract C {
    AggregatorV3Interface feed;
    function p() external view returns (int256) {
        (, int256 a,, uint256 u,) = feed.latestRoundData();
        require(u > 0 && _seq());
        return a;
    }
    function _seq() internal view returns (bool) { return true; }
}
""", "unchecked-chainlink-bounds", "missing-sequencer-uptime", "stale-oracle"),

    _c("account_erc721", """
contract C {
    function move(address nft, address to, uint256 tokenId) external {
        IERC721(nft).approve(to, tokenId);
        IERC721(nft).transferFrom(msg.sender, to, tokenId);
    }
}
""", "unsafe-erc721-transfer"),

    _c("account_ecrecover", """
contract C {
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address o) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == o, "bad");
    }
}
""", "missing-erc1271-support", "missing-chainid", "missing-deadline",
    "missing-nonce"),

    _c("identifier_shadow", """
contract C {
    address public owner;
    function setOwner(address owner) external { owner = owner; }
}
""", "state-variable-shadowing", "missing-zero-address-check",
    "unprotected-setter"),

    _c("context_immutable_upgradeable", """
contract C is Initializable {
    address public immutable owner;
    uint256 public balance;
    function initialize(address o) external initializer { owner = o; }
}
""", "immutable-in-upgradeable", "missing-disable-initializers",
    "missing-storage-gap", "missing-zero-address-check"),

    _c("context_gasprice", """
contract C {
    function r() external view returns (uint256) { return tx.gasprice * 21000; }
}
""", "tx-gasprice-dependence"),

    _c("proxy_unprotected_upgrade", """
contract C is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal override {}
}
""", "unprotected-upgrade-authorization"),

    _c("mev_deadline", """
contract C {
    function swap(uint256 amountOutMin) external {
        router.swapExactTokensForTokens(1, amountOutMin, path, msg.sender, block.timestamp);
    }
}
""", "unprotected-deadline"),

    _c("randomness_weak", """
contract C {
    function draw() external view returns (uint256) {
        return uint256(block.prevrandao) % 10;
    }
}
""", "weak-randomness"),

    _c("pragma_floating", """
pragma solidity ^0.8.0;
contract C {}
""", "floating-pragma"),

    _c("storage_delete_mapping", """
contract C {
    mapping(address => uint256) public bal;
    function wipe() external { delete bal; }
}
""", "delete-mapping-noop"),

    _c("gas_fixed_stipend", """
contract C {
    function pay(address payable to) external { to.transfer(1 ether); }
}
""", "fixed-gas-stipend"),

    _c("intent_fill_unvalidated", """
struct OrderData { address token; uint256 amount; uint32 fillDeadline; }
contract S is IDestinationSettler {
    mapping(bytes32 => bytes) public stored;
    function fill(bytes32 orderId, bytes calldata originData, bytes calldata fillerData) external {
        stored[orderId] = originData;
    }
}
""", "unvalidated-filler-data", "missing-deadline-enforcement"),

    _c("intent_settle_oracle", """
contract OS is IOriginSettler {
    mapping(bytes32 => bytes) public orderData;
    function settle(bytes32 orderId, bytes calldata attestation) external {
        settlementOracle.verify(attestation);
        orderData[orderId] = attestation;
    }
}
""", "unbound-settlement-oracle"),

    _c("intent_filler_repayment", """
contract RS is IDestinationSettler {
    function fillOrder(bytes32 orderId, bytes calldata originData, bytes calldata fillerData) external {
        address repayment = abi.decode(fillerData, (address));
        IERC20(settlementToken).safeTransfer(repayment, amount);
    }
}
""", "filler-controlled-repayment", "unvalidated-filler-data"),

    _c("modular_install_unguarded", """
contract A {
    mapping(bytes4 => address) public modules;
    function installModule(uint256 moduleTypeId, address module, bytes calldata initData) external {
        IModule(module).onInstall(initData);
    }
}
""", "unguarded-module-install", "missing-module-type-check"),

    _c("modular_selector_bypass", """
contract R is IERC7579Account {
    mapping(bytes4 => address) internal validators;
    function validate(bytes32 h, bytes calldata sig) external returns (uint256) {
        address v = validators[msg.sig];
        return IValidator(v).validate(h, sig);
    }
}
""", "validator-selector-bypass"),

    _c("modular_module_storage", """
contract HookModule is IHook {
    uint256 internal totalCalls;
    mapping(address => uint256) internal counts;
    function onInstall(bytes calldata data) external { totalCalls = 0; }
    function onUninstall(bytes calldata data) external {}
    function preCheck(address sender, uint256 value, bytes calldata d) external returns (bytes memory) { counts[sender]++; }
}
""", "unnamespaced-module-storage"),

    _c("lowlevel_tx_origin", """
contract C {
    address owner;
    bool locked;
    function unlock() external { require(tx.origin == owner); locked = false; }
}
""", "tx-origin-auth"),

    _c("lowlevel_unchecked_call", """
contract C {
    function poke(address target) external { target.call(""); }
}
""", "unchecked-call", "arbitrary-call"),

    _c("lowlevel_arbitrary_delegatecall", """
contract C {
    function exec(address target, bytes calldata data) external { target.delegatecall(data); }
}
""", "arbitrary-delegatecall", "unchecked-call"),

    _c("dos_unbounded_loop", """
contract C {
    address[] users;
    function payAll() external {
        for (uint256 i = 0; i < users.length; i++) { payable(users[i]).transfer(1); }
    }
}
""", "unbounded-loop", "call-in-loop", "fixed-gas-stipend"),

    _c("rounding_first_depositor", """
contract V {
    uint256 totalSupply;
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
        _mint(msg.sender, shares);
    }
    function totalAssets() public view returns (uint256) {}
    function _mint(address a, uint256 s) internal {}
}
""", "first-depositor-inflation"),

    _c("nft_safemint_reentrancy", """
contract N {
    mapping(uint256 => address) owners;
    mapping(address => uint256) totalMinted;
    uint256 next;
    function mint() external {
        _safeMint(msg.sender, next);
        next += 1;
    }
    function _safeMint(address to, uint256 id) internal {
        owners[id] = to;
        IERC721Receiver(to).onERC721Received(msg.sender, address(0), id, "");
        totalMinted[to] += 1;
    }
}
""", "erc721-safemint-reentrancy"),

    _c("nft_batch_length_mismatch", """
contract M {
    function batchTransfer(address to, uint256[] calldata ids, uint256[] calldata amounts) external {
        for (uint256 i = 0; i < ids.length; i++) { _move(to, ids[i], amounts[i]); }
    }
    function _move(address to, uint256 id, uint256 amt) internal {}
}
""", "erc1155-length-mismatch"),

    _c("ethvalue_locked_ether", """
contract C {
    function fund() external payable {}
}
""", "locked-ether"),

    _c("oracle_spot_price", """
contract C {
    function price(address pair) external view returns (uint256 p) {
        (uint112 r0, uint112 r1,) = IPair(pair).getReserves();
        p = uint256(r1) * 1e18 / uint256(r0);
    }
}
""", "spot-price"),

    _c("mev_missing_slippage", """
contract C {
    function swap(address router) external {
        ISwapRouter(router).exactInput(ExactInputParams({
            path: p, recipient: msg.sender, deadline: block.timestamp,
            amountIn: 100, amountOutMinimum: 0
        }));
    }
}
""", "missing-slippage", "unprotected-deadline"),

    _c("rounding_preview_direction", """
contract V {
    uint256 totalAssets; uint256 totalSupply;
    function previewMint(uint256 shares) public view returns (uint256) {
        return shares * totalAssets / totalSupply;
    }
}
""", "rounding-direction"),

    # The transferFrom below discards its bool, so erc20_scan is labeled here next
    # to token_assumptions' unchecked-transfer. That label was missing because
    # erc20_scan could not match a cast receiver and so never fired on this case --
    # the seed corpus was carrying a live example of that false negative all along,
    # and the absent label read as "correctly silent". (#3702)
    _c("permit_frontrun_dos", """
contract C {
    function deposit(uint256 amount, uint8 v, bytes32 r, bytes32 s, uint256 deadline) external {
        IERC20Permit(token).permit(msg.sender, address(this), amount, deadline, v, r, s);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
""", "permit-frontrun-dos", "unchecked-transfer", "unchecked-erc20-transfer"),

    _c("array_length_mismatch", """
contract C {
    mapping(address => uint256) bal;
    function airdrop(address[] calldata to, uint256[] calldata amt) external {
        for (uint256 i; i < to.length; ++i) { bal[to[i]] = amt[i]; }
    }
}
""", "mismatched-array-length"),

    _c("codeless_call_target", """
contract C {
    address settler;
    function settle(bytes calldata data) external {
        (bool ok, ) = settler.call(data);
        require(ok, "call failed");
    }
}
""", "unchecked-call-target-existence"),

    _c("blob_hash_unchecked", """
contract C {
    mapping(uint256 => bytes32) commitment;
    function record(uint256 id) external { commitment[id] = blobhash(0); }
}
""", "blobhash-result-unchecked"),

    # Also carries gas_scan's fixed-stipend `.transfer`, which is a real second
    # issue in this shape, so it is labeled rather than treated as noise.
    _c("blob_basefee_unbounded", """
contract C {
    function reimburse(address poster, uint256 blobs) external {
        uint256 cost = block.blobbasefee * 131072 * blobs;
        payable(poster).transfer(cost);
    }
}
""", "blobbasefee-unbounded-value", "fixed-gas-stipend"),

    # token_assumptions raises its file-level `erc777-reentrancy` awareness note
    # on any ERC-777 mention, so both this positive and its guarded negative
    # below carry that label; the shape under test is the unauthenticated hook.
    _c("erc777_hook_unauthenticated", """
contract C is IERC777Recipient {
    mapping(address => uint256) credit;
    function tokensReceived(address, address from, address, uint256 amount, bytes calldata, bytes calldata)
        external { credit[from] += amount; }
}
""", "erc777-hook-unauthenticated", "erc777-reentrancy"),

    # -- negatives: cases labeled so a detector must NOT over-fire on the
    #    shape they target (some carry unrelated real issues, labeled too) ---
    _c("clean_checked_transfer", """
contract C {
    IERC20 token;
    function pay(address to, uint256 amt) external {
        require(token.transfer(to, amt), "fail");
    }
}
"""),

    _c("clean_safe_erc721", """
contract C {
    function move(address nft, address to, uint256 id) external {
        IERC721(nft).safeTransferFrom(msg.sender, to, id);
    }
}
"""),

    _c("clean_guarded_upgrade", """
contract C is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal override onlyOwner {}
}
"""),

    _c("clean_balance_sweep", """
contract C {
    function sweep(address payable to) external onlyOwner { to.transfer(address(this).balance); }
}
""", "fixed-gas-stipend"),

    _c("clean_distinct_param", """
contract C {
    address public owner;
    function setOwner(address newOwner) external { owner = newOwner; }
}
""", "missing-zero-address-check", "unprotected-setter"),

    _c("clean_pinned_pragma", """
pragma solidity 0.8.20;
contract C {}
"""),

    _c("clean_intent_settler", """
contract SafeSettler is IDestinationSettler {
    mapping(bytes32 => bool) public filled;
    uint32 public fillDeadline;
    function fill(bytes32 orderId, bytes calldata originData) external {
        require(keccak256(originData) == orderId, "bad order");
        require(block.timestamp <= fillDeadline, "expired");
        require(!filled[orderId], "filled");
        filled[orderId] = true;
    }
}
"""),

    _c("clean_modular_account", """
contract SafeAccount {
    mapping(bytes4 => address) private _validators;
    address public owner;
    modifier onlyEntryPointOrSelf() { require(msg.sender == owner, "no"); _; }
    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external onlyEntryPointOrSelf
    {
        require(moduleTypeId == 1, "type");
        require(IERC165(module).supportsInterface(0x01ffc9a7), "iface");
        _validators[bytes4(initData)] = module;
    }
}
"""),

    _c("clean_checked_array_length", """
contract C {
    mapping(address => uint256) bal;
    function airdrop(address[] calldata to, uint256[] calldata amt) external {
        require(to.length == amt.length, "length");
        for (uint256 i; i < to.length; ++i) { bal[to[i]] = amt[i]; }
    }
}
"""),

    _c("clean_guarded_blobhash", """
contract C {
    mapping(uint256 => bytes32) commitment;
    function record(uint256 id) external {
        bytes32 h = blobhash(0);
        require(h != bytes32(0), "no blob");
        commitment[id] = h;
    }
}
"""),

    _c("clean_authenticated_erc777_hook", """
contract C is IERC777Recipient {
    address immutable token;
    mapping(address => uint256) credit;
    function tokensReceived(address, address from, address, uint256 amount, bytes calldata, bytes calldata)
        external {
        require(msg.sender == token, "not token");
        credit[from] += amount;
    }
}
""", "erc777-reentrancy"),
]
