"""Golden fork fixture: an injected modification must lead the review queue (#233).

A known base (UniswapV2ERC20) is copied and a deliberate backdoor is injected.
The fork-delta pipeline must identify the base, extract the injected change, and
float it to the top of the review order, since that is exactly the hunk an
auditor should read first.
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import base_source, run_fork_delta

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")

# Injected backdoor: a permissionless sweep of the contract's balance.
INJECTED = BASE.replace(
    "    function _mint(address to, uint value) internal {",
    "    function sweep(address to) external {\n"
    "        payable(to).transfer(address(this).balance);\n"
    "    }\n\n"
    "    function _mint(address to, uint value) internal {",
)


def test_base_is_identified():
    art = run_fork_delta([("src/Token.sol", INJECTED)])
    assert art["forks"][0]["forkBase"] == "uniswap-v2-core"
    assert art["forks"][0]["baseContract"] == "UniswapV2ERC20"


def test_injected_hunk_leads_review_order():
    art = run_fork_delta([("src/Token.sol", INJECTED)])
    hunks = art["forks"][0]["changedHunks"]
    assert hunks, "the injected change produced no hunk"

    top = max(hunks, key=lambda h: h["score"])
    # The top-ranked hunk is the injected sweep and it moves value.
    assert "transfer" in top["snippet"]
    assert "value" in top["riskTags"]

    locator = f"src/Token.sol:{top['startLine']}-{top['endLine']}"
    assert art["reviewOrder"][0] == locator


def test_unmodified_copy_has_empty_review_order():
    art = run_fork_delta([("src/Token.sol", BASE)])
    assert art["forks"][0]["forkBase"] == "uniswap-v2-core"
    assert art["reviewOrder"] == []
