"""Compile and seeded-violation fixture for the invariant harness (#254).

The structural test always runs; the forge build/run test is guarded on Foundry
being installed (and skips if a forge-std setup is unavailable).
"""

from __future__ import annotations

import pytest

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    Invariant,
    extract_entry_points,
    generate_handler,
    generate_invariants,
    parse_invariant_failures,
    run_invariants,
    write_harness,
)
from audit_core.runner import which

# A self-contained vault with a deliberately seeded accounting bug: ghostSum
# grows one faster than totalSupply on every deposit, so the conservation
# invariant is violated after the first fuzz call.
MINI_VAULT = """// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.13;

contract MiniVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    uint256 public ghostSum;

    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        shares = assets;
        balanceOf[receiver] += shares;
        totalSupply += shares;
        ghostSum += shares + 1; // BUG: breaks totalSupply == ghostSum
    }

    function withdraw(uint256 assets) external {
        balanceOf[msg.sender] -= assets;
        totalSupply -= assets;
        ghostSum -= assets;
    }

    function totalAssets() public view returns (uint256) {
        return totalSupply;
    }

    function sumTracked() public view returns (uint256) {
        return ghostSum;
    }
}
"""

CONSERVATION = Invariant(
    "supply_conservation",
    "target.totalSupply() == target.sumTracked()",
    "shares minted equal tracked sum",
)


def test_generated_suite_is_structurally_compile_ready():
    eps = extract_entry_points(MINI_VAULT)
    handler = generate_handler("MiniVault", "src/MiniVault.sol", eps)
    suite = generate_invariants("MiniVault", "src/MiniVault.sol", [CONSERVATION], eps)

    # target and handler wired
    assert "contract Invariants is Test {" in suite
    assert "targetContract(address(handler));" in suite
    assert "invariant_supply_conservation" in suite
    assert "function h_deposit(" in handler
    assert "function h_withdraw(" in handler
    assert "h_totalAssets" not in handler  # view excluded

    # balanced braces and parentheses (no obvious syntax breakage)
    for src in (handler, suite):
        assert src.count("{") == src.count("}")
        assert src.count("(") == src.count(")")


def test_seeded_violation_is_ingested_without_forge(tmp_path, monkeypatch):
    # Prove the ingestion path catches the seeded invariant using captured forge
    # output, so the fixture demonstrates violation detection even here.
    import audit_core.phases.p5_dynamic_analysis.invariant_harness as ih

    class _Proc:
        returncode = 1
        stdout = "[FAIL. Reason: supply_conservation] invariant_supply_conservation() (runs: 1)"
        stderr = ""

    monkeypatch.setattr(ih, "which", lambda name: True)
    monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
    res = run_invariants(tmp_path)
    assert res["ok"] is False
    assert res["violations"][0]["property"] == "invariant_supply_conservation"


@pytest.mark.skipif(not which("forge"), reason="Foundry not installed")
def test_forge_build_and_run(tmp_path):
    import shutil

    from audit_core.runner import run

    repo = tmp_path / "proj"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "MiniVault.sol").write_text(MINI_VAULT)
    (repo / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\ntest = 'test'\n")

    # forge-std is required; skip if it cannot be provisioned offline.
    if run(["forge", "install", "foundry-rs/forge-std", "--no-commit"],
           cwd=repo, timeout=120).returncode != 0:
        pytest.skip("forge-std could not be installed")

    write_harness(repo, "MiniVault", "src/MiniVault.sol",
                  extract_entry_points(MINI_VAULT), [CONSERVATION])

    build = run(["forge", "build"], cwd=repo, timeout=300)
    assert build.returncode == 0, build.stdout + build.stderr

    test = run(["forge", "test", "--match-path", "test/audit-core/*"],
               cwd=repo, timeout=600)
    failures = parse_invariant_failures((test.stdout or "") + (test.stderr or ""))
    assert any("supply_conservation" in f["name"] for f in failures)
    shutil.rmtree(repo, ignore_errors=True)
