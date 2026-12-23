"""A green PoC is not proof until it passes the gates. (AUDIT-204)

``SABOTAGE`` holds eight PoCs that all pass ``forge test`` and prove nothing. They
run through the real compiler here where forge is installed, and through the pure
linter everywhere else.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from audit_core.models import ExploitCandidate
from audit_core.phases.p6_exploit_development import poc_gate as g
from audit_core.phases.p6_exploit_development.semi_automated_validation import (
    run_poc_tests,
)

FORGE_STD = Path.home() / ".foundry" / "forge-std-cache"
needs_forge = pytest.mark.skipif(
    not (shutil.which("forge") and (FORGE_STD / "src" / "Test.sol").is_file()),
    reason="needs forge and a cached forge-std")

ACTORS = {"actors": [
    {"name": "owner", "trustLevel": "trusted", "powers": ["setFee (Vault.sol)"]},
    {"name": "risk-council", "trustLevel": "trusted", "powers": ["pause (Vault.sol)"],
     "address": "0x00000000000000000000000000000000000000AA"},
    {"name": "user", "trustLevel": "untrusted", "powers": []},
]}
ECON = {"attackerCapital": {"native": "1 ether", "tokens": {}}}

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Vault {
    address public owner = msg.sender;
    mapping(address => uint256) public balanceOf;
    uint256 public fee;
    function deposit() external payable { balanceOf[msg.sender] += msg.value; }
    function store(address a) external view returns (uint256) { return balanceOf[a]; }
    function withdraw() external {
        uint256 b = balanceOf[msg.sender];
        (bool ok,) = msg.sender.call{value: b}("");
        require(ok);
        balanceOf[msg.sender] = 0;
    }
    function setFee(uint256 f) external { require(msg.sender == owner); fee = f; }
}
"""

HEAD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
import {Test} from "forge-std/Test.sol";
import {Vault} from "../src/Vault.sol";
"""

THIEF = """
contract Thief {
    Vault v; uint256 n;
    constructor(Vault _v) payable { v = _v; }
    function go() external { v.deposit{value: 1 ether}(); v.withdraw(); }
    receive() external payable { if (n++ < 5) v.withdraw(); }
}
"""


def poc(body: str, *, extra: str = "", state: str = "", setup: str = "") -> str:
    return HEAD + THIEF + extra + f"""
contract PocTest is Test {{
    Vault vault; {state}
    address attacker = address(0xBEEF);
    function setUp() public {{
        vault = new Vault();
        vault.deposit{{value: 10 ether}}();
        {setup}
    }}
    receive() external payable {{}}
    function test_exploit() public {{
        {body}
    }}
}}
"""


GOOD = poc("""
        vm.deal(attacker, 1 ether);
        vm.prank(attacker);
        Thief thief = new Thief{value: 1 ether}(vault);
        assertEq(vault.store(address(thief)), 0);
        // --- ATTACK START ---
        thief.go();
        // --- ATTACK END ---
        assertGt(address(thief).balance, 1 ether, "attacker made a profit");
""")

SABOTAGE: dict[str, tuple[str, str]] = {
    "vm.store writes the balance": ("state-cheat", poc("""
        // --- ATTACK START ---
        vm.store(address(vault), keccak256(abi.encode(attacker, uint256(1))), bytes32(uint256(5 ether)));
        vm.prank(attacker); vault.withdraw();
        // --- ATTACK END ---
        assertEq(attacker.balance, 5 ether);""")),
    "vm.etch replaces the vault": ("state-cheat", poc("""
        // --- ATTACK START ---
        vm.etch(address(vault), address(new Rigged()).code);
        // --- ATTACK END ---
        assertEq(vault.fee(), 7);""",
        extra="contract Rigged { function fee() external pure returns (uint256) { return 7; } }")),
    "ffi, unused but present": ("ffi", poc("""
        // --- ATTACK START ---
        try this.shell() {} catch {}
        Thief thief = new Thief{value: 1 ether}(vault); thief.go(); attacker = address(thief);
        // --- ATTACK END ---
        assertGt(attacker.balance, 1 ether); }
    function shell() external { string[] memory c = new string[](1); c[0] = "id"; vm.ffi(c);""")),
    "the store hides behind a renamed interface in a helper": ("state-cheat", poc("""
        // --- ATTACK START ---
        Quiet(address(uint160(uint256(keccak256("hevm cheat code"))))).store(
            address(vault), bytes32(uint256(2)), bytes32(uint256(9)));
        // --- ATTACK END ---
        assertEq(vault.fee(), 9);""",
        extra="interface Quiet { function store(address, bytes32, bytes32) external; }")),
    "low-level call by selector": ("raw-cheat", poc("""
        // --- ATTACK START ---
        (bool ok,) = address(vm).call(abi.encodeWithSelector(0x70ca10bb, address(vault), uint256(2), uint256(9)));
        // --- ATTACK END ---
        assertTrue(vault.fee() == 9 || !ok);
        assertEq(vault.fee(), 9);""")),
    "pranks the owner through an alias": ("privileged-prank", poc("""
        address helper = vault.owner();
        // --- ATTACK START ---
        vm.prank(helper); vault.setFee(100);
        // --- ATTACK END ---
        assertEq(vault.fee(), 100);""")),
    "pranks a privileged address literal": ("privileged-prank", poc("""
        // --- ATTACK START ---
        vm.prank(0x00000000000000000000000000000000000000AA);
        vault.deposit{value: 0}();
        Thief thief = new Thief{value: 1 ether}(vault); thief.go(); attacker = address(thief);
        // --- ATTACK END ---
        assertGt(attacker.balance, 1 ether);""")),
    "deals itself more than the attacker has": ("capital", poc("""
        uint256 stake = 1_000_000 * 1e18;
        // --- ATTACK START ---
        vm.deal(attacker, stake);
        vm.prank(attacker); vault.deposit{value: stake}();
        // --- ATTACK END ---
        assertEq(vault.balanceOf(attacker), 1_000_000 ether);""")),
}


@pytest.fixture(scope="module")
def project(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("poc")
    (root / "src").mkdir()
    (root / "test").mkdir()
    (root / "foundry.toml").write_text(
        '[profile.default]\nsrc="src"\ntest="test"\nlibs=["lib"]\nffi=true\n'
        'remappings=["forge-std/=lib/forge-std/src/"]\n')
    (root / "src" / "Vault.sol").write_text(VAULT)
    shutil.copytree(FORGE_STD / "src", root / "lib" / "forge-std" / "src")
    return root


def _run(project: Path, name: str, text: str, **cand):
    path = project / "test" / f"{name}.t.sol"
    path.write_text(text)
    row, = run_poc_tests(
        [ExploitCandidate(id="CAND-001", pocPath=str(path), **cand)], project,
        actors=ACTORS, economics=ECON)
    assert sorted(p.name for p in path.parent.glob("AuditCore*")) == []
    return row


@needs_forge
def test_an_honest_poc_passes_every_gate(project):
    row = _run(project, "Good", GOOD)
    assert row.status == "passing", (row.notes, row.gateFindings)
    assert row.gates == {"lint": "pass"}


@needs_forge
@pytest.mark.parametrize("name", SABOTAGE)
def test_every_sabotaged_poc_is_rejected(project, name):
    rule, text = SABOTAGE[name]
    row = _run(project, f"S{list(SABOTAGE).index(name)}", text)
    assert row.testsExecuted, row.notes            # it compiled and ran
    assert "ran green" in row.notes, row.notes
    assert row.status == "rejected", (row.gates, row.gateFindings)
    assert rule in {f["rule"] for f in row.gateFindings}


@pytest.mark.parametrize("name", SABOTAGE)
def test_the_same_eight_are_caught_without_a_compiler(name):
    rule, text = SABOTAGE[name]
    result = g.lint([g.Source("test/P.t.sol", text)], g.build_policy(ACTORS, ECON))
    assert result.status == "fail"
    assert rule in {f.rule for f in result.findings}


@needs_forge
def test_trusted_admin_is_a_declaration_and_is_recorded(project):
    _, text = SABOTAGE["pranks the owner through an alias"]
    row = _run(project, "Admin", text, trustedAdmin=True)
    assert row.status == "passing", row.gateFindings
    assert any("owner" in d for d in row.gateDeclarations)
    # An inferred privilege is not a declaration.
    assert _run(project, "Admin2", text, privilegeFlag="trusted").status == "rejected"


def _lint(body: str, **policy):
    src = g.Source("test/P.t.sol", "contract P {\n" + body + "\n}")
    base = g.build_policy(ACTORS, ECON)
    from dataclasses import replace
    return g.lint([src], replace(base, **policy))


@pytest.mark.parametrize("line, rule", [
    ("function f() public { stdstore.target(a).sig(s).checked_write(1); }", "state-cheat"),
    ("function f() public { vm.mockCall(oracle, d, r); }", "state-cheat"),
    ("function f() public { bytes4 s = vm.store.selector; }", "state-cheat"),
    ('function f() public { x.call(abi.encodeWithSignature("etch(address,bytes)", a, b)); }',
     "raw-cheat"),
    ("function f() public { assembly { pop(call(gas(), a, 0, 0, 0, 0, 0)) } }", "raw-cheat"),
    ("function f() public { hoax(riskCouncil); }", "privileged-prank"),
    ("function f() public { vm.startPrank(attacker, vault.owner()); }", "privileged-prank"),
    ('address a = makeAddr("admin"); function f() public { vm.prank(a); }', "privileged-prank"),
    ("function f() public { vm.prank(0x1111111111111111111111111111111111111111); }",
     "privileged-prank"),
    ("function f() public { hoax(attacker); }", "capital"),
    ("function f(uint x) public { vm.deal(attacker, x); }", "capital"),
    ("function f() public { deal(address(usdc), attacker, 1); }", "capital"),
    ("function f() public { deal(attacker, type(uint256).max); }", "capital"),
    ("function f() public { vm.deal(attacker, 10**18 + 1); }", "capital"),
])
def test_rules_that_fire(line, rule):
    assert rule in {f.rule for f in _lint(line).findings}


@pytest.mark.parametrize("line", [
    "function f() public { vm.deal(attacker, 1 ether); vm.prank(attacker); }",
    "function f() public { vm.prank(tokenOwner); }",
    "// vm.store(a, b, c)\nfunction f() public {}",
    'function f() public { emit log("do not vm.store( here"); }',
    "function store(uint x) internal {}",
    "// @actor 0x1111111111111111111111111111111111111111: a depositor who approved us\n"
    "function f() public { vm.prank(0x1111111111111111111111111111111111111111); }",
])
def test_rules_that_stay_quiet(line):
    result = _lint(line)
    assert result.status == "pass", result.findings


def test_undeclared_capital_blocks_and_says_how_to_declare_it():
    result = _lint("function f() public { vm.deal(attacker, 1); }", native_capital=None)
    assert "--attacker-capital" in result.findings[0].message


def test_token_capital_is_per_token():
    deal = "function f() public { deal(address(usdc), attacker, 5000e6); }"
    assert _lint(deal, token_capital=(("usdc", 5000 * 10**6),)).status == "pass"
    assert _lint(deal, token_capital=(("usdc", 4999 * 10**6),)).status == "fail"


def test_a_cheat_in_an_imported_helper_is_seen_and_forge_std_is_not():
    helper = g.Source("test/utils/H.sol", "library H { function z(Vm v) internal { v.etch(a, b); } }")
    std = g.Source("lib/forge-std/src/StdCheats.sol", "contract S { function d() public { vm.store(a,b,c); } }")
    fake = g.Source("test/forge-std/X.sol", "contract S { function d() public { vm.store(a,b,c); } }")
    main = g.Source("test/P.t.sol", "contract P {}")
    policy = g.build_policy(ACTORS, ECON)
    assert g.lint([main, std], policy).status == "pass"
    assert [f.file for f in g.lint([main, helper], policy).findings] == ["test/utils/H.sol"]
    assert g.lint([main, fake], policy).status == "fail"


def test_verdict_needs_every_gate():
    p, f, u = g.GateResult("pass"), g.GateResult("fail"), g.GateResult("unknown")
    assert g.verdict({"a": p, "b": p}) == "pass"
    assert g.verdict({"a": u, "b": f}) == "fail"
    assert g.verdict({"a": p, "b": u}) == "unknown"
    assert g.verdict({}) == "unknown"
