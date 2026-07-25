"""Canonical, clean, idiomatic Solidity. None of these contains a vulnerability."""
CLEAN = {}

CLEAN["AccessControl.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
abstract contract AccessControl {
    struct RoleData { mapping(address => bool) hasRole; bytes32 adminRole; }
    mapping(bytes32 => RoleData) private _roles;
    bytes32 public constant DEFAULT_ADMIN_ROLE = 0x00;
    error AccessControlUnauthorizedAccount(address account, bytes32 neededRole);
    modifier onlyRole(bytes32 role) { _checkRole(role); _; }
    function hasRole(bytes32 role, address account) public view virtual returns (bool) { return _roles[role].hasRole[account]; }
    function _checkRole(bytes32 role) internal view virtual { _checkRole(role, msg.sender); }
    function _checkRole(bytes32 role, address account) internal view virtual {
        if (!hasRole(role, account)) revert AccessControlUnauthorizedAccount(account, role);
    }
    function grantRole(bytes32 role, address account) public virtual onlyRole(getRoleAdmin(role)) { _grantRole(role, account); }
    function getRoleAdmin(bytes32 role) public view virtual returns (bytes32) { return _roles[role].adminRole; }
    function _grantRole(bytes32 role, address account) internal virtual returns (bool) {
        if (hasRole(role, account)) return false;
        _roles[role].hasRole[account] = true;
        return true;
    }
}'''

CLEAN["UUPSImpl.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
abstract contract Initializable {
    bool private _initialized;
    modifier initializer() { require(!_initialized, "init"); _initialized = true; _; }
    function _disableInitializers() internal virtual { _initialized = true; }
}
contract MyUUPS is Initializable {
    address public owner;
    uint256[50] private __gap;
    constructor() { _disableInitializers(); }
    function initialize(address owner_) external initializer { owner = owner_; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    function _authorizeUpgrade(address newImplementation) internal onlyOwner {}
}'''

CLEAN["Pausable.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
abstract contract Pausable {
    bool private _paused;
    event Paused(address account);
    event Unpaused(address account);
    modifier whenNotPaused() { require(!_paused, "paused"); _; }
    modifier whenPaused() { require(_paused, "not paused"); _; }
    function paused() public view virtual returns (bool) { return _paused; }
    function _pause() internal virtual whenNotPaused { _paused = true; emit Paused(msg.sender); }
    function _unpause() internal virtual whenPaused { _paused = false; emit Unpaused(msg.sender); }
}'''

CLEAN["ChainlinkConsumer.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
interface AggregatorV3Interface {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}
contract PriceReader {
    AggregatorV3Interface public immutable feed;
    uint256 public constant MAX_AGE = 3600;
    constructor(AggregatorV3Interface f) { feed = f; }
    function price() external view returns (uint256) {
        (uint80 roundId, int256 answer, , uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();
        require(answer > 0, "bad answer");
        require(updatedAt != 0 && block.timestamp - updatedAt <= MAX_AGE, "stale");
        require(answeredInRound >= roundId, "incomplete round");
        return uint256(answer);
    }
}'''

CLEAN["MerkleDistributor.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
interface IERC20 { function transfer(address to, uint256 v) external returns (bool); }
contract MerkleDistributor {
    bytes32 public immutable merkleRoot;
    IERC20 public immutable token;
    mapping(uint256 => uint256) private claimedBitMap;
    constructor(IERC20 t, bytes32 r) { token = t; merkleRoot = r; }
    function isClaimed(uint256 index) public view returns (bool) {
        uint256 w = index / 256; uint256 b = index % 256;
        return (claimedBitMap[w] >> b) & 1 == 1;
    }
    function _setClaimed(uint256 index) private {
        uint256 w = index / 256; uint256 b = index % 256;
        claimedBitMap[w] = claimedBitMap[w] | (1 << b);
    }
    function claim(uint256 index, address account, uint256 amount, bytes32[] calldata proof) external {
        require(!isClaimed(index), "already claimed");
        bytes32 node = keccak256(abi.encodePacked(index, account, amount));
        require(_verify(proof, merkleRoot, node), "invalid proof");
        _setClaimed(index);
        require(token.transfer(account, amount), "transfer failed");
    }
    function _verify(bytes32[] calldata proof, bytes32 root, bytes32 leaf) private pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 p = proof[i];
            computed = computed <= p ? keccak256(abi.encodePacked(computed, p)) : keccak256(abi.encodePacked(p, computed));
        }
        return computed == root;
    }
}'''

CLEAN["ERC1155Batch.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
contract ERC1155 {
    mapping(uint256 => mapping(address => uint256)) private _balances;
    error ERC1155InvalidArrayLength(uint256 idsLength, uint256 valuesLength);
    function safeBatchTransferFrom(address from, address to, uint256[] memory ids, uint256[] memory values, bytes memory) public virtual {
        if (ids.length != values.length) revert ERC1155InvalidArrayLength(ids.length, values.length);
        for (uint256 i = 0; i < ids.length; ++i) {
            _balances[ids[i]][from] -= values[i];
            _balances[ids[i]][to] += values[i];
        }
    }
}'''

CLEAN["ReentrancyGuardUser.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
abstract contract ReentrancyGuard {
    uint256 private _status = 1;
    modifier nonReentrant() { require(_status == 1, "reentrant"); _status = 2; _; _status = 1; }
}
contract Bank is ReentrancyGuard {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}'''

CLEAN["Governor.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
interface IVotes { function getPastVotes(address account, uint256 timepoint) external view returns (uint256); }
contract MyGovernor {
    IVotes public immutable token;
    mapping(uint256 => mapping(address => bool)) public hasVoted;
    mapping(uint256 => uint256) public forVotes;
    mapping(uint256 => uint256) public snapshotOf;
    constructor(IVotes t) { token = t; }
    function castVote(uint256 proposalId) external {
        require(!hasVoted[proposalId][msg.sender], "already voted");
        hasVoted[proposalId][msg.sender] = true;
        uint256 weight = token.getPastVotes(msg.sender, snapshotOf[proposalId]);
        forVotes[proposalId] += weight;
    }
}'''

CLEAN["FlashBorrower.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
interface IERC3156FlashLender { function flashLoan(address r, address t, uint256 a, bytes calldata d) external returns (bool); }
contract Borrower {
    address public immutable lender;
    bytes32 private constant CALLBACK_SUCCESS = keccak256("ERC3156FlashBorrower.onFlashLoan");
    constructor(address l) { lender = l; }
    function onFlashLoan(address initiator, address, uint256, uint256, bytes calldata) external returns (bytes32) {
        require(msg.sender == lender, "untrusted lender");
        require(initiator == address(this), "untrusted initiator");
        return CALLBACK_SUCCESS;
    }
}'''

CLEAN["ERC2612Permit.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
contract ERC20Permit {
    mapping(address => uint256) private _nonces;
    bytes32 private constant PERMIT_TYPEHASH = keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    mapping(address => mapping(address => uint256)) private _allowances;
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) public virtual {
        require(block.timestamp <= deadline, "expired deadline");
        bytes32 structHash = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, _useNonce(owner), deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == owner, "invalid signer");
        _allowances[owner][spender] = value;
    }
    function _useNonce(address owner) internal returns (uint256 current) { current = _nonces[owner]; _nonces[owner] = current + 1; }
    function _hashTypedDataV4(bytes32 structHash) internal view virtual returns (bytes32) {
        return keccak256(abi.encodePacked("\\x19\\x01", _domainSeparatorV4(), structHash));
    }
    function _domainSeparatorV4() internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), block.chainid, address(this)));
    }
}'''

CLEAN["Ownable.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
abstract contract Context { function _msgSender() internal view virtual returns (address) { return msg.sender; } }
abstract contract Ownable is Context {
    address private _owner;
    error OwnableUnauthorizedAccount(address account);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    constructor(address initialOwner) { _transferOwnership(initialOwner); }
    modifier onlyOwner() { _checkOwner(); _; }
    function owner() public view virtual returns (address) { return _owner; }
    function _checkOwner() internal view virtual { if (owner() != _msgSender()) revert OwnableUnauthorizedAccount(_msgSender()); }
    function transferOwnership(address newOwner) public virtual onlyOwner { _transferOwnership(newOwner); }
    function _transferOwnership(address newOwner) internal virtual { address old = _owner; _owner = newOwner; emit OwnershipTransferred(old, newOwner); }
}'''

CLEAN["ERC4626Convert.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
contract ERC4626Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    function convertToShares(uint256 assets) public view returns (uint256) { return assets * totalSupply / totalAssets; }
    function convertToAssets(uint256 shares) public view returns (uint256) { return shares * totalAssets / totalSupply; }
}'''

CLEAN["EIP712Domain.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
contract EIP712 {
    bytes32 private constant TYPE_HASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private immutable _hashedName;
    bytes32 private immutable _hashedVersion;
    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(abi.encode(TYPE_HASH, _hashedName, _hashedVersion, block.chainid, address(this)));
    }
}'''

CLEAN["V4Lock.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
library Lock {
    bytes32 constant IS_UNLOCKED_SLOT = 0xc090fc4683624cfc3884e9d8de5eca132f2d0ec062aff75d43c0465d5ceeab23;
    function unlock() internal { assembly { tstore(IS_UNLOCKED_SLOT, true) } }
    function lock() internal { assembly { tstore(IS_UNLOCKED_SLOT, false) } }
    function isUnlocked() internal view returns (bool unlocked) { assembly { unlocked := tload(IS_UNLOCKED_SLOT) } }
}'''

CLEAN["ERC7540Vault.sol"] = '''// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
interface IERC20 { function transfer(address to, uint256 v) external returns (bool); }
contract AsyncVault {
    IERC20 public immutable asset;
    mapping(uint256 => mapping(address => uint256)) public claimableRedeemRequest;
    mapping(uint256 => mapping(address => uint256)) public pendingRedeemRequest;
    mapping(address => mapping(address => bool)) public isOperator;
    constructor(IERC20 a) { asset = a; }
    function claim(uint256 requestId, address controller) external {
        require(msg.sender == controller || isOperator[controller][msg.sender], "not authorized");
        uint256 amt = claimableRedeemRequest[requestId][controller];
        claimableRedeemRequest[requestId][controller] = 0;
        pendingRedeemRequest[requestId][controller] = 0;
        require(asset.transfer(controller, amt), "transfer failed");
    }
}'''
