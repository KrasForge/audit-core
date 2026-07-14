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
]
