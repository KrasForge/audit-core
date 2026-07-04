"""Golden good/bad rounding fixtures, one pair per scenario.

Each entry has a ``bad`` contract the rounding analyzer must flag and a ``good``
contract it must leave quiet. The corpus behind ``test_rounding_fixtures.py``,
which asserts precision across the whole set (only the bad ones flag).
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "erc4626-redeem": {
        "bad": """
contract V {
    function redeem(uint shares) public returns (uint assets) {
        assets = shares.mulDivUp(totalAssets(), totalSupply());
    }
}
""",
        "good": """
contract V {
    function redeem(uint shares) public returns (uint assets) {
        assets = shares.mulDivDown(totalAssets(), totalSupply());
    }
}
""",
    },
    "withdraw-payout": {
        "bad": """
contract V {
    function withdraw(uint a, uint x, uint y) public returns (uint) {
        return a.mulDivUp(x, y);
    }
}
""",
        "good": """
contract V {
    function withdraw(uint a, uint x, uint y) public returns (uint) {
        return a.mulDivDown(x, y);
    }
}
""",
    },
    "fee-math": {
        "bad": """
contract V {
    function fee(uint amount, uint rate) public returns (uint) {
        return amount * rate / 10000;
    }
}
""",
        "good": """
contract V {
    function fee(uint amount, uint rate) public returns (uint) {
        return amount.mulDivUp(rate, 10000);
    }
}
""",
    },
    "first-depositor-inflation": {
        "bad": """
contract V {
    function deposit(uint assets) public returns (uint shares) {
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets;
    }
}
""",
        "good": """
contract V {
    uint constant MINIMUM_LIQUIDITY = 1000;
    function deposit(uint assets) public returns (uint shares) {
        if (totalSupply == 0) { shares = assets - MINIMUM_LIQUIDITY; }
        else { shares = assets * totalSupply / totalAssets; }
    }
}
""",
    },
    "div-before-mul": {
        "bad": """
contract V {
    function compute(uint a, uint b, uint c) public returns (uint) {
        return a / b * c;
    }
}
""",
        "good": """
contract V {
    function compute(uint a, uint b, uint c) public returns (uint) {
        return a * c / b;
    }
}
""",
    },
    "round-trip-conversion": {
        "bad": """
contract V {
    function loop(uint assets) public returns (uint) {
        uint s = convertToShares(assets);
        return convertToAssets(s);
    }
}
""",
        "good": """
contract V {
    function toShares(uint assets) public returns (uint) {
        return convertToShares(assets);
    }
}
""",
    },
}
