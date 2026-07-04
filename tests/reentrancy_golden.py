"""Golden good/bad reentrancy fixtures, one pair per scenario.

Each bad contract must flag and each good contract must stay quiet. The corpus
behind ``test_reentrancy_fixtures.py``.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "read-only": {
        "bad": """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) { return _reserve; }
    function remove_liquidity(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;
    }
}
""",
        "good": """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) { return _reserve; }
    function remove_liquidity(uint256 amount) external {
        _reserve -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
""",
    },
    "cross-function": {
        "bad": """
contract Bank {
    mapping(address => uint256) public balance;
    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
""",
        "good": """
contract Bank {
    mapping(address => uint256) public balance;
    modifier nonReentrant() { _; }
    function withdraw(uint256 amount) external nonReentrant {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external nonReentrant {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
""",
    },
    "cross-function-partial-lock": {
        "bad": """
contract Bank {
    mapping(address => uint256) public balance;
    modifier nonReentrant() { _; }
    function withdraw(uint256 amount) external nonReentrant {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
""",
        "good": """
contract Bank {
    mapping(address => uint256) public balance;
    modifier nonReentrant() { _; }
    function withdraw(uint256 amount) external nonReentrant {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external nonReentrant {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
""",
    },
}
