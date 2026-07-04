"""Golden good/bad fixtures for the token and signature passes.

Each bad contract must flag and each good contract must stay quiet across both
passes. The corpus behind ``test_token_signature_fixtures.py``.
"""

from __future__ import annotations

_COMPLETE_PERMIT = """
contract Token {
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid, address(this)));
    mapping(address => uint256) public nonces;
    function permit(address owner, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 d = keccak256(abi.encode(TYPEHASH, owner, nonces[owner]++, deadline));
        require(ecrecover(d, v, r, s) == owner);
    }
}
"""

GOLDEN: dict[str, dict[str, str]] = {
    "unchecked-transfer": {
        "bad": "function f() external { IERC20(t).transfer(to, amount); }",
        "good": 'function f() external { require(IERC20(t).transfer(to, amount), "x"); }',
    },
    "missing-return-safe-erc20": {
        "bad": "function f() external { IERC20(t).transferFrom(a, b, amount); }",
        "good": "function f() external { IERC20(t).safeTransferFrom(a, b, amount); }",
    },
    "fee-on-transfer": {
        "bad": """
contract V {
    function deposit(uint256 amount) external {
        require(IERC20(t).transferFrom(msg.sender, address(this), amount), "f");
        balances[msg.sender] += amount;
    }
}
""",
        "good": """
contract V {
    function deposit(uint256 amount) external {
        uint256 pre = IERC20(t).balanceOf(address(this));
        require(IERC20(t).transferFrom(msg.sender, address(this), amount), "f");
        uint256 got = IERC20(t).balanceOf(address(this)) - pre;
        balances[msg.sender] += got;
    }
}
""",
    },
    "sig-missing-chainid": {
        "bad": """
contract Token {
    bytes32 public DOMAIN_SEPARATOR;
    mapping(address => uint256) public nonces;
    function permit(address owner, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 d = keccak256(abi.encode(TYPEHASH, owner, nonces[owner]++, deadline));
        require(ecrecover(d, v, r, s) == owner);
    }
}
""",
        "good": _COMPLETE_PERMIT,
    },
    "sig-missing-nonce": {
        "bad": """
contract Token {
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
    function permit(address owner, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 d = keccak256(abi.encode(TYPEHASH, owner, deadline));
        require(ecrecover(d, v, r, s) == owner);
    }
}
""",
        "good": _COMPLETE_PERMIT,
    },
    "sig-missing-deadline": {
        "bad": """
contract Token {
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
    mapping(address => uint256) public nonces;
    function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(TYPEHASH, owner, nonces[owner]++));
        require(ecrecover(d, v, r, s) == owner);
    }
}
""",
        "good": _COMPLETE_PERMIT,
    },
}
