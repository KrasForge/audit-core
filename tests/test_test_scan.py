"""Tests for Phase 1.2.5 — Test Scan."""

from __future__ import annotations

import subprocess
from pathlib import Path

from audit_core.phases.p1_fingerprinting import test_scan as _ts_mod
from audit_core.phases.p1_fingerprinting.test_scan import (
    _CATEGORY_PATTERNS,
    _FORK_USAGE,
    _INVARIANT_TEST,
    _MAKE_ADDR,
    _REVERT_TEST,
    _RS_CATEGORY_PATTERNS,
    _RS_TEST_FUNC,
    _RS_TOKIO_TEST,
    _TEST_FUNC,
    _detect_formal_specs,
    _determine_untested,
    _find_js_test_files,
    _find_rs_test_files,
    _find_test_files,
    _match_categories,
    _match_rs_categories,
    _parse_forge_coverage,
    _run_bulloak_check,
    _scan_js_test_file,
    _scan_rs_test_file,
    _scan_test_file,
    _scope_contracts,
    _TestFileScan,
    run_test_scan,
)

# ── pattern matching tests ──────────────────────────────────────────────────


class TestPatternMatching:
    def test_test_func_basic(self):
        assert _TEST_FUNC.findall("function testDeposit() public {") == [
            "testDeposit"
        ]

    def test_test_func_multiple(self):
        text = """
        function testDeposit() public {}
        function testWithdraw() public {}
        function setUp() public {}
        """
        names = _TEST_FUNC.findall(text)
        assert names == ["testDeposit", "testWithdraw"]

    def test_test_func_no_match(self):
        assert _TEST_FUNC.findall("function setUp() public {}") == []
        assert _TEST_FUNC.findall("function deposit() external {}") == []

    def test_revert_test_name(self):
        assert _REVERT_TEST.search("function testWithdrawRevert()")
        assert _REVERT_TEST.search("function testDepositFails()")

    def test_revert_expect_revert(self):
        assert _REVERT_TEST.search("vm.expectRevert();")
        assert _REVERT_TEST.search("expectRevert(abi.encodeWithSignature(")

    def test_revert_no_match(self):
        assert not _REVERT_TEST.search("function testDeposit()")
        assert not _REVERT_TEST.search("revert InsufficientBalance();")

    def test_invariant_underscore(self):
        assert _INVARIANT_TEST.search("invariant_totalSupply()")

    def test_invariant_function(self):
        assert _INVARIANT_TEST.search("function invariantBalance()")

    def test_invariant_no_match(self):
        assert not _INVARIANT_TEST.search("function testInvariant()")

    def test_fork_create(self):
        assert _FORK_USAGE.search("vm.createFork(rpcUrl)")
        assert _FORK_USAGE.search("createFork(rpc)")

    def test_fork_select(self):
        assert _FORK_USAGE.search("vm.selectFork(forkId)")
        assert _FORK_USAGE.search("createSelectFork(rpc)")

    def test_fork_no_match(self):
        assert not _FORK_USAGE.search("// fork the chain")

    def test_make_addr(self):
        assert _MAKE_ADDR.findall('makeAddr("alice")') == ["alice"]
        assert _MAKE_ADDR.findall('makeAddr( "bob" )') == ["bob"]

    def test_make_addr_multiple(self):
        text = 'address a = makeAddr("alice"); address b = makeAddr("bob");'
        assert _MAKE_ADDR.findall(text) == ["alice", "bob"]

    # The category patterns are now `\b`-anchored and are applied to a test
    # name's *word tokens* (see `_match_categories`), not to raw camelCase
    # file text — so these assert against the tokenized form. (#3169)
    def test_category_reentrancy(self):
        assert _CATEGORY_PATTERNS["reentrancy"].search("test reentrancy")
        assert _CATEGORY_PATTERNS["reentrancy"].search("reentrant call")

    def test_category_rounding(self):
        assert _CATEGORY_PATTERNS["rounding"].search("test rounding error")
        assert _CATEGORY_PATTERNS["rounding"].search("precision loss")

    def test_category_upgrade(self):
        assert _CATEGORY_PATTERNS["upgrade"].search("test upgrade")
        assert _CATEGORY_PATTERNS["upgrade"].search("upgradeable proxy")

    def test_category_access_control(self):
        assert _CATEGORY_PATTERNS["access-control"].search("onlyOwner")
        assert _CATEGORY_PATTERNS["access-control"].search("unauthorized")

    def test_category_overflow(self):
        assert _CATEGORY_PATTERNS["overflow"].search("overflow check")
        assert _CATEGORY_PATTERNS["overflow"].search("underflow")

    def test_category_flash_loan(self):
        assert _CATEGORY_PATTERNS["flash-loan"].search("flashLoan attack")

    def test_category_frontrun(self):
        assert _CATEGORY_PATTERNS["frontrun"].search("sandwich attack")
        assert _CATEGORY_PATTERNS["frontrun"].search("mev extraction")


# ── per-file scan tests ────────────────────────────────────────────────────


def test_scan_test_file_basic(tmp_path):
    sol = tmp_path / "Test.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract VaultTest {
    function testDeposit() public {
        vault.deposit(100);
    }
    function testWithdrawRevert() public {
        vm.expectRevert();
        vault.withdraw(1000);
    }
    function setUp() public {}
}
"""
    )
    result = _scan_test_file(sol, "Test.sol")
    assert len(result.test_names) == 2
    assert "testDeposit" in result.test_names
    assert "testWithdrawRevert" in result.test_names
    assert result.revert_count == 2  # testWithdrawRevert + vm.expectRevert
    assert result.invariant_count == 0


def test_scan_test_file_invariant(tmp_path):
    sol = tmp_path / "Invariant.sol"
    sol.write_text(
        """
contract InvariantTest {
    function invariant_totalSupply() public {
        assert(token.totalSupply() <= MAX);
    }
    function invariant_balance() public {
        assert(vault.balance() >= 0);
    }
}
"""
    )
    result = _scan_test_file(sol, "Invariant.sol")
    assert result.invariant_count == 2


def test_scan_test_file_fork(tmp_path):
    sol = tmp_path / "Fork.sol"
    sol.write_text(
        """
contract ForkTest {
    function setUp() public {
        vm.createFork("mainnet");
        vm.selectFork(forkId);
    }
    function testForkSwap() public {}
}
"""
    )
    result = _scan_test_file(sol, "Fork.sol")
    assert result.fork_refs == 2


def test_scan_test_file_actors(tmp_path):
    sol = tmp_path / "ActorTest.sol"
    sol.write_text(
        """
contract ActorTest {
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    function testPrank() public {
        vm.startPrank(alice);
        vault.deposit(100);
    }
}
"""
    )
    result = _scan_test_file(sol, "ActorTest.sol")
    assert "alice" in result.actor_labels
    assert "bob" in result.actor_labels


def test_scan_test_file_categories(tmp_path):
    sol = tmp_path / "CategoryTest.sol"
    sol.write_text(
        """
contract CategoryTest {
    function testReentrancy() public {
        // reentrancy attack
    }
    function testOverflow() public {
        // overflow check
    }
}
"""
    )
    result = _scan_test_file(sol, "CategoryTest.sol")
    assert "reentrancy" in result.categories
    assert "overflow" in result.categories


def test_scan_test_file_empty(tmp_path):
    sol = tmp_path / "Empty.sol"
    sol.write_text("pragma solidity ^0.8.0;\ncontract Empty {}\n")
    result = _scan_test_file(sol, "Empty.sol")
    assert result.test_names == []
    assert result.revert_count == 0


def test_scan_test_file_dedup_actors(tmp_path):
    sol = tmp_path / "Dedup.sol"
    sol.write_text(
        """
    address a = makeAddr("alice");
    address b = makeAddr("alice");
    """
    )
    result = _scan_test_file(sol, "Dedup.sol")
    assert result.actor_labels == ["alice"]


# ── test file discovery ────────────────────────────────────────────────────


def test_find_test_files_test_dir(tmp_path):
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "A.sol").touch()
    (tmp_path / "test" / "B.sol").touch()
    files = _find_test_files(tmp_path)
    names = [f.name for f in files]
    assert "A.sol" in names
    assert "B.sol" in names


def test_find_test_files_tests_dir(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "X.sol").touch()
    files = _find_test_files(tmp_path)
    assert any(f.name == "X.sol" for f in files)


def test_find_test_files_t_sol_in_src(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.t.sol").touch()
    (tmp_path / "src" / "Vault.sol").touch()
    files = _find_test_files(tmp_path)
    names = [f.name for f in files]
    assert "Vault.t.sol" in names
    assert "Vault.sol" not in names


def test_find_test_files_no_dirs(tmp_path):
    files = _find_test_files(tmp_path)
    assert files == []


def test_find_test_files_nested(tmp_path):
    (tmp_path / "test" / "unit").mkdir(parents=True)
    (tmp_path / "test" / "unit" / "Deep.sol").touch()
    files = _find_test_files(tmp_path)
    assert any(f.name == "Deep.sol" for f in files)


# ── coverage parsing tests ─────────────────────────────────────────────────


def test_parse_forge_coverage_basic():
    output = (
        "| File                      | % Lines         | % Statements    "
        "| % Branches    | % Funcs        |\n"
        "|---------------------------|-----------------|------------------"
        "|---------------|----------------|\n"
        "| src/Vault.sol             | 80.00% (4/5)    | 75.00% (3/4)    "
        "| 40.00% (2/5)  | 100.00% (2/2) |\n"
    )
    cov, zero_cov, low_branch = _parse_forge_coverage(output)
    assert cov.linePercent == 80.0
    assert cov.statementPercent == 75.0
    assert cov.branchPercent == 40.0
    assert cov.functionPercent == 100.0
    assert zero_cov == []
    assert "src/Vault.sol" in low_branch


def test_parse_forge_coverage_zero():
    output = (
        "| src/Dead.sol              | 0.00% (0/5)     | 0.00% (0/4)     "
        "| 0.00% (0/2)   | 0.00% (0/2)   |\n"
    )
    cov, zero_cov, low_branch = _parse_forge_coverage(output)
    assert "src/Dead.sol" in zero_cov
    assert "src/Dead.sol" in low_branch


def test_parse_forge_coverage_multiple():
    output = (
        "| src/Vault.sol             | 80.00% (4/5)    | 80.00% (4/5)    "
        "| 60.00% (3/5)  | 100.00% (2/2) |\n"
        "| src/Strategy.sol          | 0.00% (0/3)     | 0.00% (0/3)     "
        "| 0.00% (0/1)   | 0.00% (0/2)   |\n"
    )
    cov, zero_cov, low_branch = _parse_forge_coverage(output)
    # Count-weighted: lines = (4+0)/(5+3) = 50%, not the 40% unweighted mean.
    assert cov.linePercent == 50.0
    assert "src/Strategy.sol" in zero_cov


def test_parse_forge_coverage_empty():
    cov, zero_cov, low_branch = _parse_forge_coverage("")
    assert cov.linePercent == 0.0
    assert cov.branchPercent == 0.0
    assert zero_cov == []
    assert low_branch == []


def test_parse_forge_coverage_weighted_by_counts():
    """A tiny 0%-covered file must not drag a large well-covered file to the
    unweighted mean — aggregation is count-weighted, matching forge's Total."""
    output = (
        # 1000 lines at 90% covered
        "| src/Big.sol   | 90.00% (900/1000) | 90.00% (900/1000) "
        "| 90.00% (900/1000) | 90.00% (9/10) |\n"
        # 2 lines at 0%
        "| src/Tiny.sol  | 0.00% (0/2)       | 0.00% (0/2)       "
        "| 0.00% (0/2)       | 0.00% (0/1)   |\n"
    )
    cov, zero_cov, _ = _parse_forge_coverage(output)
    # Weighted: (900+0)/(1000+2) ≈ 89.82%, NOT the 45% unweighted mean.
    assert cov.linePercent == round(900 / 1002 * 100, 2)
    assert cov.linePercent > 89.0
    assert "src/Tiny.sol" in zero_cov


def test_parse_forge_coverage_no_counts_falls_back_to_mean():
    """Rows without parseable ``hit/total`` counts fall back to the per-file
    unweighted mean."""
    output = (
        "| src/A.sol | 90.00% (n/a) | 90.00% (n/a) | 90.00% (n/a) | 90.00% (n/a) |\n"
        "| src/B.sol | 10.00% (n/a) | 10.00% (n/a) | 10.00% (n/a) | 10.00% (n/a) |\n"
    )
    cov, _, _ = _parse_forge_coverage(output)
    assert cov.linePercent == 50.0  # unweighted mean of 90 and 10


# ── untested path detection ───────────────────────────────────────────────


def test_determine_untested_from_coverage():
    untested = _determine_untested(
        ["src/Vault.sol", "src/Strategy.sol"],
        ["src/Strategy.sol"],
        [],
    )
    assert "src/Strategy.sol" in untested
    assert len(untested) == 1


def test_determine_untested_heuristic():
    scans = [
        _TestFileScan(
            path="test/VaultTest.sol", test_names=["testDeposit", "testWithdraw"]
        ),
    ]
    untested = _determine_untested(
        ["src/Vault.sol", "src/Bridge.sol"],
        [],
        scans,
    )
    assert "src/Bridge.sol" in untested
    assert "src/Vault.sol" not in untested


def test_determine_untested_heuristic_by_test_name():
    scans = [
        _TestFileScan(path="test/Misc.sol", test_names=["testBridgeDeposit"]),
    ]
    untested = _determine_untested(
        ["src/Bridge.sol", "src/Oracle.sol"],
        [],
        scans,
    )
    assert "src/Bridge.sol" not in untested  # matched via test name
    assert "src/Oracle.sol" in untested


def test_determine_untested_empty_scope():
    untested = _determine_untested([], [], [])
    assert untested == []


def test_determine_untested_no_coverage_no_scope():
    scans = [
        _TestFileScan(path="test/A.sol", test_names=["testSomething"]),
    ]
    untested = _determine_untested([], [], scans)
    assert untested == []


def test_determine_untested_no_substring_false_positive():
    """A contract whose stem is only a *substring* of another test file's name
    must still be reported untested (word-token match, not substring)."""
    scans = [
        _TestFileScan(
            path="test/OtherVaultThing.t.sol", test_names=["testOther"]
        ),
    ]
    untested = _determine_untested(["src/Vault.sol"], [], scans)
    assert "src/Vault.sol" in untested


def test_determine_untested_multiword_contract_matches_file():
    """A multi-token contract name is still matched by its test file
    (``ERC4626VaultTest`` names ``ERC4626Vault``)."""
    scans = [
        _TestFileScan(
            path="test/ERC4626VaultTest.sol", test_names=["testDeposit"]
        ),
    ]
    untested = _determine_untested(
        ["src/ERC4626Vault.sol", "src/Oracle.sol"], [], scans
    )
    assert "src/ERC4626Vault.sol" not in untested
    assert "src/Oracle.sol" in untested


def test_determine_untested_normalizes_zero_coverage_to_scope():
    """Zero-coverage identifiers are mapped onto scope-contract paths by
    basename so the result lines up with ``scope.contracts``."""
    untested = _determine_untested(
        ["src/Vault.sol"], ["out/Vault.sol"], []
    )
    assert untested == ["src/Vault.sol"]


# ── full orchestration tests ────────────────────────────────────────────────


def test_run_test_scan_basic(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "VaultTest.sol").write_text(
        """
pragma solidity ^0.8.0;

contract VaultTest {
    function testDeposit() public {
        vault.deposit(100);
    }
    function testWithdrawRevert() public {
        vm.expectRevert();
        vault.withdraw(1000);
    }
}
"""
    )

    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert ts.testCount == 2
    assert ts.revertTestCount >= 1
    assert ts.adversarialTestsExist is True
    assert ts.invariantTestCount == 0
    assert ts.forkTestCount == 0


def test_run_test_scan_invariant(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "Invariant.sol").write_text(
        """
contract InvariantTest {
    function invariant_totalSupply() public {
        assert(token.totalSupply() <= MAX);
    }
}
"""
    )

    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert ts.invariantTestCount >= 1
    assert ts.adversarialTestsExist is True


def test_run_test_scan_fork(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "ForkTest.sol").write_text(
        """
contract ForkTest {
    function setUp() public {
        vm.createFork("mainnet");
    }
    function testSwap() public {}
}
"""
    )

    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert ts.forkTestCount >= 1


def test_run_test_scan_actors(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "ActorTest.sol").write_text(
        """
contract ActorTest {
    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    function testTransfer() public {
        vm.startPrank(alice);
    }
}
"""
    )

    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert "alice" in ts.testActors
    assert "bob" in ts.testActors


def test_run_test_scan_categories(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "Security.sol").write_text(
        """
contract SecurityTest {
    function testReentrancy() public {}
    function testOverflow() public {}
    function testSandwich() public {}
}
"""
    )

    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert "reentrancy" in ts.categoriesTested
    assert "overflow" in ts.categoriesTested
    assert "frontrun" in ts.categoriesTested


def test_run_test_scan_untested_heuristic(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "VaultTest.sol").write_text(
        """
contract VaultTest {
    function testDeposit() public {}
}
"""
    )

    fingerprint = {"scope": {"contracts": ["src/Vault.sol", "src/Bridge.sol"]}}
    ts = run_test_scan(tmp_path, {}, fingerprint, {}, skip_tools=True)
    assert "src/Bridge.sol" in ts.untestedPaths
    assert "src/Vault.sol" not in ts.untestedPaths


def test_run_test_scan_empty(tmp_path):
    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert ts.testCount == 0
    assert ts.adversarialTestsExist is False
    assert ts.revertTestCount == 0
    assert ts.invariantTestCount == 0
    assert ts.forkTestCount == 0
    assert ts.testActors == []
    assert ts.categoriesTested == []


def test_run_test_scan_raw_output(tmp_path):
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "Test.sol").write_text(
        """
contract Test {
    function testDeposit() public {}
    function testWithdrawRevert() public {
        vm.expectRevert();
    }
}
"""
    )
    out = tmp_path / "output"
    run_test_scan(tmp_path, {}, {}, {}, output_dir=out, skip_tools=True)

    raw_dir = out / "raw"
    assert (raw_dir / "test-functions.txt").exists()
    assert "testDeposit" in (raw_dir / "test-functions.txt").read_text()
    assert (raw_dir / "revert-tests.txt").exists()


def test_run_test_scan_multiple_dirs(tmp_path):
    """Tests in both test/ and src/*.t.sol are discovered."""
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "A.sol").write_text(
        "contract A { function testA() public {} }"
    )
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "B.t.sol").write_text(
        "contract B { function testB() public {} }"
    )

    ts = run_test_scan(tmp_path, {}, {}, {}, skip_tools=True)
    assert ts.testCount == 2


def test_run_test_scan_scope_null(tmp_path):
    """An explicit ``"scope": null`` in fingerprint.json must not crash."""
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "VaultTest.sol").write_text(
        "contract VaultTest { function testDeposit() public {} }"
    )

    ts = run_test_scan(tmp_path, {}, {"scope": None}, {}, skip_tools=True)
    assert ts.testCount == 1
    assert ts.untestedPaths == []


# ── Rust / Soroban test discovery ──────────────────────────────────────────


def test_find_rs_test_files_prunes_vendored(tmp_path):
    """Vendored / build directories are pruned; a real inline-test source is
    still found."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "#[cfg(test)]\nmod tests { #[test] fn t() { assert!(true); } }\n"
    )
    for d in ("target", "node_modules", ".cargo", "vendor"):
        vd = tmp_path / d
        vd.mkdir()
        (vd / "dep.rs").write_text(
            "#[cfg(test)]\nmod tests { #[test] fn t() {} }\n"
        )

    files = _find_rs_test_files(tmp_path)
    rels = {f.relative_to(tmp_path).as_posix() for f in files}
    assert "src/lib.rs" in rels
    assert not any(
        r.startswith(("target/", "node_modules/", ".cargo/", "vendor/"))
        for r in rels
    )


def test_find_rs_test_files_dedup(tmp_path):
    """A test-dir file matched again by the source scan is not duplicated."""
    tdir = tmp_path / "tests"
    tdir.mkdir()
    (tdir / "it.rs").write_text("#[test]\nfn it() {}\n")

    files = _find_rs_test_files(tmp_path)
    assert len(files) == len(set(files))
    assert any(f.name == "it.rs" for f in files)


def test_normalize_zero_coverage_no_basename_misattribution():
    """Regression (#1808 re-review): two scope contracts sharing a basename in
    different dirs must not be conflated by basename mapping."""
    from audit_core.phases.p1_fingerprinting.test_scan import (
        _normalize_zero_coverage,
    )
    scope = ["src/v1/Vault.sol", "src/v2/Vault.sol"]
    assert _normalize_zero_coverage(["src/v2/Vault.sol"], scope) == ["src/v2/Vault.sol"]


# ── JS/TS (Hardhat / Truffle) test discovery ───────────────────────────────


def test_find_js_test_files_prunes_vendored_and_type_stubs(tmp_path):
    # Test discovery globbed only *.sol, so a Hardhat suite was invisible; the
    # JS/TS walk that fixes it must not sweep in a vendored node_modules
    # fixture or a `.d.ts` type stub as if they were the target's tests.
    # (#2948)
    (tmp_path / "test" / "unit").mkdir(parents=True)
    (tmp_path / "test" / "unit" / "Vault.test.ts").write_text(
        'it("deposits", async () => {});\n'
    )
    (tmp_path / "test" / "helpers.js").write_text("module.exports = {};\n")
    (tmp_path / "test" / "types.d.ts").write_text("declare const x: number;\n")
    (tmp_path / "test" / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "test" / "node_modules" / "dep" / "vendor.test.js").write_text(
        'it("vendored", () => {});\n'
    )

    rels = {
        f.relative_to(tmp_path).as_posix() for f in _find_js_test_files(tmp_path)
    }
    assert "test/unit/Vault.test.ts" in rels
    assert "test/helpers.js" in rels
    assert "test/types.d.ts" not in rels
    assert not any(r.startswith("test/node_modules/") for r in rels)


def test_scan_js_test_file_ignores_regex_and_method_test_calls(tmp_path):
    # `it(`/`test(` counting must not count `rx.test(name)` or `helper.it(...)`
    # as test cases — an inflated testCount reads as coverage the suite does
    # not have. (#2948)
    js = tmp_path / "Vault.test.js"
    js.write_text(
        """
const rx = /vault/;
describe("Vault", function () {
  it("a real case", async function () {
    if (rx.test(name)) { helper.it("not a case"); }
  });
});
"""
    )
    result = _scan_js_test_file(js, "Vault.test.js")
    assert result.test_names == ["a real case"]


def test_scan_js_test_file_reverts_actors_and_categories(tmp_path):
    # A mocha suite's negative-path assertions and signer actors were never
    # extracted at all, so `adversarialTestsExist` was False for a suite that
    # asserts reverts. (#2948)
    # The category now comes from the `it(...)` *title* rather than from a
    # `revertedWith("onlyOwner")` string in the body: a body idiom cannot
    # distinguish a test *of* access control from an incidental mention, and
    # claiming a category is tested suppresses a review lane. (#3169)
    js = tmp_path / "Vault.test.ts"
    js.write_text(
        """
describe("Vault", function () {
  it("reverts for an unauthorized caller", async function () {
    const [owner, alice] = await ethers.getSigners();
    await expect(vault.connect(alice).sweep()).to.be.revertedWith("onlyOwner");
  });
});
"""
    )
    result = _scan_js_test_file(js, "Vault.test.ts")
    assert result.revert_count == 1
    assert result.actor_labels == ["owner", "alice"]
    assert "access-control" in result.categories
    assert result.invariant_count == 0


def test_run_test_scan_counts_hardhat_js_suite(tmp_path):
    # A Hardhat target's whole mocha/chai suite was invisible: discovery
    # globbed only *.sol, so a fully tested protocol reported testCount=0,
    # adversarialTestsExist=False and `contracts/Vault.sol` untested — which
    # p1 then publishes as a "zero test coverage" attack-surface entry for a
    # contract the JS suite covers. (#2948)
    (tmp_path / "hardhat.config.ts").write_text("export default {};\n")
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "Vault.sol").write_text(
        "contract Vault { function deposit() external {} }"
    )
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "Vault.test.ts").write_text(
        """
import { expect } from "chai";

describe("Vault", function () {
  it("lets a depositor deposit", async function () {
    const [owner, alice] = await ethers.getSigners();
    await vault.connect(alice).deposit(100);
  });

  it("reverts when the caller is not the owner", async function () {
    await expect(vault.sweep()).to.be.revertedWith("onlyOwner");
  });
});
"""
    )

    fingerprint = {"scope": {"contracts": ["contracts/Vault.sol"]}}
    ts = run_test_scan(
        tmp_path, {}, fingerprint, {"framework": "hardhat"}, skip_tools=True,
    )
    assert ts.testCount == 2
    assert ts.revertTestCount == 1
    assert ts.adversarialTestsExist is True
    assert "alice" in ts.testActors
    assert ts.untestedPaths == []


def test_run_test_scan_counts_both_solidity_and_js_suites(tmp_path):
    # A mixed target (foundry + hardhat) must have both suites counted; the
    # JS walk is additive, not a replacement for the Solidity one. (#2948)
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "Vault.t.sol").write_text(
        "contract VaultTest { function testDeposit() public {} }"
    )
    (test_dir / "Vault.test.js").write_text(
        'it("deposits", async function () {});\n'
    )

    ts = run_test_scan(tmp_path, {}, {}, {"framework": "mixed"}, skip_tools=True)
    assert ts.testCount == 2


# ── untestedPaths stays scope-only ─────────────────────────────────────────


def test_determine_untested_drops_out_of_scope_coverage_paths():
    # forge reports 0% for deploy scripts and test mocks — never exercised by
    # design. They were returned as `untestedPaths`, so p1 emitted attack
    # surface entries with rationale "zero test coverage" for a deploy script
    # and a mock, crowding real targets out of a list capped at 15. (#2950)
    untested = _determine_untested(
        ["src/Vault.sol"],
        ["script/Deploy.s.sol", "test/mocks/MockToken.sol"],
        [],
    )
    assert untested == []


def test_determine_untested_keeps_in_scope_zero_coverage():
    # Filtering out-of-scope coverage paths must not swallow the signal it
    # exists for: an in-scope contract at 0% is still untested. (#2950)
    untested = _determine_untested(
        ["src/Vault.sol", "src/Strategy.sol"],
        ["src/Strategy.sol", "script/Deploy.s.sol"],
        [],
    )
    assert untested == ["src/Strategy.sol"]


def test_determine_untested_keeps_coverage_paths_when_scope_unknown():
    # With no scope there is nothing to intersect against, so the zero-coverage
    # list is kept rather than filtered to nothing — an empty `untestedPaths`
    # would read as "everything is tested". (#2950)
    untested = _determine_untested([], ["script/Deploy.s.sol"], [])
    assert untested == ["script/Deploy.s.sol"]


# ── Soroban / Rust end-to-end lane ─────────────────────────────────────────


def _write_soroban_crate(root: Path) -> None:
    """Minimal Soroban crate: a `#[contractimpl]` lib with an inline
    `#[cfg(test)] mod tests` carrying a `#[test]` and a `#[should_panic]`."""
    (root / "Cargo.toml").write_text(
        '[package]\nname = "vault"\n\n[dependencies]\nsoroban-sdk = "21"\n'
    )
    src = root / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        """
#![no_std]
use soroban_sdk::{contract, contractimpl, Env};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, amount: i128) -> i128 { amount }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deposit_credits_balance() {
        assert_eq!(Vault::deposit(env, 1), 1);
    }

    #[test]
    #[should_panic(expected = "unauthorized")]
    fn test_deposit_requires_auth() {
        panic!("unauthorized");
    }
}
"""
    )


def test_run_test_scan_soroban_counts_should_panic_as_revert_tests(tmp_path):
    # The Soroban lane computed the `#[should_panic]` tally and then dropped
    # it: only `unwrap_err`-style checks reached `revertTestCount`, so a suite
    # whose failure tests are all `#[should_panic]` reported zero revert tests
    # and p5/p7/p8 under-reported the adversarial surface. (#2953)
    _write_soroban_crate(tmp_path)

    ts = run_test_scan(
        tmp_path, {}, {}, {"framework": "soroban"}, skip_tools=True,
    )
    assert ts.testCount == 2
    assert ts.revertTestCount == 1
    assert ts.adversarialTestsExist is True


def test_run_test_scan_soroban_dispatch_end_to_end(tmp_path):
    # The `framework == "soroban"` branch was dispatched at runtime but never
    # executed by a test, so nothing pinned its artifact: it must scan the Rust
    # suite (not the Solidity one), surface proptest as a formal spec, and
    # write its raw output. (#2953)
    _write_soroban_crate(tmp_path)
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "prop.rs").write_text(
        """
proptest! {
    #[test]
    fn prop_deposit_never_overflows(amount in 0i128..1000) {
        assert!(Vault::deposit(env, amount).is_err() == false);
    }
}
"""
    )
    # A Solidity test alongside it must NOT be counted — proves the dispatch.
    sol_dir = tmp_path / "test"
    sol_dir.mkdir()
    (sol_dir / "Vault.t.sol").write_text(
        "contract VaultTest { function testDeposit() public {} }"
    )

    out = tmp_path / "output"
    ts = run_test_scan(
        tmp_path, {}, {}, {"framework": "soroban"},
        output_dir=out, skip_tools=True,
    )
    assert ts.testCount == 3            # 2 inline + 1 proptest, no Solidity
    assert ts.revertTestCount == 2      # should_panic + is_err
    assert ts.formalSpecs == ["proptest property-based tests"]
    assert "auth" in ts.categoriesTested
    raw = (out / "raw" / "rust-test-functions.txt").read_text()
    assert "test_deposit_requires_auth" in raw
    assert "testDeposit" not in raw


# ── category attribution (#3169) ───────────────────────────────────────────


def test_categories_ignore_oz_import_and_identifier_substrings(tmp_path):
    # The category regexes searched whole-file text with boundary-free
    # alternations, so a plain deposit test claimed MEV/front-running and
    # reentrancy coverage: `mev` matched the substring "meV" in `someVault` and
    # `reentr` matched the `ReentrancyGuard` import that any file using OZ's
    # guard carries. An auditor reading `categoriesTested` would skip both
    # review lanes for a suite that tests neither. (#3169)
    sol = tmp_path / "DepositTest.sol"
    sol.write_text(
        """
import {ReentrancyGuard} from "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract VaultTest is Test {
    Vault someVault;
    function testDeposit() public {
        someVault.deposit(1);
    }
}
"""
    )
    result = _scan_test_file(sol, "DepositTest.sol")
    assert result.test_names == ["testDeposit"]
    assert result.categories == []


def test_categories_still_detect_camelcase_test_names():
    # Anchoring must not cost the real signal: a camelCase Foundry name is
    # tokenized before matching, so `testFlashLoanSandwich` still reports both
    # of its categories. (#3169)
    cats = _match_categories(
        ["testFlashLoanSandwich", "test_RevertWhen_OnlyOwner", "testReentrancy"]
    )
    assert set(cats) == {"flash-loan", "frontrun", "access-control", "reentrancy"}


def test_categories_from_body_idiom_are_withheld(tmp_path):
    # A category named only by a body identifier (here a `nonReentrant`
    # modifier and an `IFlashLoanReceiver` type) is not evidence that the suite
    # *tests* that category — claiming it suppresses a review lane, so it is
    # withheld. (#3169)
    sol = tmp_path / "BodyTest.sol"
    sol.write_text(
        """
contract BodyTest {
    IFlashLoanReceiver receiver;
    function testWithdraw() public nonReentrant {
        receiver.execute();
    }
}
"""
    )
    result = _scan_test_file(sol, "BodyTest.sol")
    assert result.categories == []


# ── formal spec detection (#3171, #3178) ───────────────────────────────────


def test_detect_formal_specs_finds_certora_annotations_and_nested_specs(tmp_path):
    # `_CERTORA_PATTERN` was compiled and never applied, and CVL discovery only
    # looked in a top-level `spec/`/`certora/`. A repo keeping its specs under
    # `certora-specs/` and annotating sources with `@custom:certora` reported
    # `formalSpecs=[]`, so the audit concluded no formal verification exists and
    # skipped the p5 formal lane. (#3171)
    specs_dir = tmp_path / "certora-specs"
    specs_dir.mkdir()
    (specs_dir / "Vault.spec").write_text("rule noDoubleSpend() { }\n")
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "/// @custom:certora rule noDoubleSpend()\ncontract Vault {}\n"
    )

    specs = _detect_formal_specs(tmp_path)
    assert "certora (1 spec files)" in specs
    assert "certora annotations (1 files)" in specs


def test_detect_formal_specs_ignores_plain_invariant_comment(tmp_path):
    # The old `_CERTORA_PATTERN` also matched `rule \w+` / `invariant \w+`,
    # which fire on ordinary Solidity prose — a `// invariant: ...` comment is
    # not a Certora artifact, and reporting one is a false formal-coverage
    # claim. (#3171)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "// invariant: totalSupply == sum(balances)\n"
        "// rule of thumb: keep deposits small\n"
        "contract Vault {}\n"
    )

    assert _detect_formal_specs(tmp_path) == []


def test_detect_formal_specs_prunes_nested_vendored_dependencies(tmp_path):
    # Pruning compared against exactly two *top-level* dirs, so a monorepo whose
    # dependencies sit under `packages/*/node_modules` had every vendored
    # contract read and its annotations attributed to the audited code: a clean
    # target reported "scribble annotations (3 files)" it does not ship. (#3178)
    dep = tmp_path / "packages" / "core" / "node_modules" / "@openzeppelin"
    dep.mkdir(parents=True)
    for i in range(3):
        (dep / f"Dep{i}.sol").write_text(
            "/// #if_succeeds {:msg \"ok\"} true;\ncontract Dep {}\n"
        )
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault {}\n")

    assert _detect_formal_specs(tmp_path) == []


def test_detect_formal_specs_keeps_source_file_named_like_a_build_dir(tmp_path):
    # Only *directory* segments are pruned — a real source file named `out.sol`
    # must still be scanned. (#3178)
    src = tmp_path / "src"
    src.mkdir()
    (src / "out.sol").write_text(
        "pragma experimental SMTChecker;\ncontract Out {}\n"
    )

    assert _detect_formal_specs(tmp_path) == ["SMTChecker pragmas (1 files)"]


# ── bulloak output parsing (#3173) ─────────────────────────────────────────


def _fake_bulloak(monkeypatch, stdout: str, returncode: int = 1):
    """Pin `bulloak` as installed and return a fixed `bulloak check` output."""
    monkeypatch.setattr(_ts_mod, "which", lambda name: "/usr/bin/bulloak")

    def _fake_run(cmd, cwd=None, timeout=None, **kwargs):
        return subprocess.CompletedProcess(cmd, returncode, stdout, "")

    monkeypatch.setattr(_ts_mod, "run", _fake_run)


def test_bulloak_keeps_only_missing_branch_lines(tmp_path, monkeypatch):
    # Every non-empty output line was appended as a missing branch, so one real
    # gap became three entries — the `warn:` line, its `-->` location line and
    # the `1 check failed` summary — inflating `bulloakMissingBranches` several
    # fold and misrepresenting how much BTT coverage is absent. (#3173)
    tree = tmp_path / "test"
    tree.mkdir()
    tf = tree / "Vault.tree"
    tf.write_text("VaultTest\n")
    _fake_bulloak(
        monkeypatch,
        'warn: function "test_RevertWhen_Zero" is missing in .sol\n'
        "   --> /repo/test/Vault.tree:5\n"
        "warn: 1 check failed (run `bulloak check --fix <.tree files>` "
        "to apply 1 fix)\n",
    )

    missing = _run_bulloak_check(tmp_path, [tf], None)
    assert missing == [
        'warn: function "test_RevertWhen_Zero" is missing in .sol'
    ]


def test_bulloak_parse_error_yields_no_fabricated_branches(tmp_path, monkeypatch):
    # When the .tree itself fails to parse, bulloak exits non-zero with zero
    # missing branches; the old parser turned the two diagnostic lines into two
    # fabricated "missing branches" — a pure false alarm costing an auditor a
    # chase. (#3173)
    tree = tmp_path / "test"
    tree.mkdir()
    tf = tree / "Broken.tree"
    tf.write_text("!!!\n")
    _fake_bulloak(
        monkeypatch,
        "error: unexpected token '!'\n   --> /repo/test/Broken.tree:1\n",
    )

    assert _run_bulloak_check(tmp_path, [tf], None) == []


# ── nested test layouts (#3176) ────────────────────────────────────────────


def test_determine_untested_matches_nested_per_function_layout():
    # Only the file *stem* was fed to the matcher, so the common
    # `test/unit/<contract>/<fn>/<fn>.t.sol` layout (Sablier/PRB style) — where
    # the contract is named by a directory and never by the filename — matched
    # nothing, and p1 published a fully tested Vault as an attack-surface item
    # with rationale "zero test coverage". (#3176)
    scans = [
        _TestFileScan(
            path="test/unit/vault/deposit/deposit.t.sol",
            test_names=["test_Deposit", "test_RevertWhen_ZeroAmount"],
        ),
    ]
    untested = _determine_untested(["src/Vault.sol"], [], scans)
    assert untested == []


def test_determine_untested_directory_match_is_not_a_substring_match():
    # Directory tokens are matched as whole tokens, so a test file that merely
    # *contains* the contract name in its stem still reports the contract
    # untested — the #1808 guarantee must survive the directory widening.
    # (#3176)
    scans = [
        _TestFileScan(path="test/OtherVaultThing.t.sol", test_names=["testOther"]),
    ]
    untested = _determine_untested(["src/Vault.sol"], [], scans)
    assert untested == ["src/Vault.sol"]


def test_determine_untested_generic_suite_dirs_do_not_match_every_contract():
    # Generic suite-dir tokens are dropped before matching, so a scope contract
    # literally named `Test.sol` is not claimed tested by every file that lives
    # under `test/`. Test names are left empty to isolate the path matching.
    # (#3176)
    scans = [
        _TestFileScan(path="test/unit/vault/deposit.t.sol", test_names=[]),
    ]
    untested = _determine_untested(["src/Test.sol"], [], scans)
    assert untested == ["src/Test.sol"]


# ── scope fallback (#3180) ─────────────────────────────────────────────────


def test_scope_contracts_falls_back_to_scope_artifact(tmp_path):
    # `run_test_scan` was handed scope.json by the CLI and never read it: with
    # no `fingerprint.scope.contracts` the contract list was empty, so
    # `untestedPaths` came back `[]` — indistinguishable from "every contract is
    # tested" — for a target whose scope was fully declared. (#3180)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault {}\n")

    contracts = _scope_contracts(tmp_path, {"inScope": ["src/Vault.sol"]}, {})
    assert contracts == ["src/Vault.sol"]


def test_run_test_scan_reports_untested_from_scope_json(tmp_path):
    # End-to-end shape of the same defect: with only scope.json populated, an
    # untested contract must still reach `untestedPaths`. (#3180)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault {}\n")
    (src / "Bridge.sol").write_text("contract Bridge {}\n")
    tdir = tmp_path / "test"
    tdir.mkdir()
    (tdir / "VaultTest.sol").write_text(
        "contract VaultTest { function testDeposit() public {} }"
    )

    scope = {"inScope": ["src/Vault.sol", "src/Bridge.sol"]}
    ts = run_test_scan(tmp_path, scope, {}, {}, skip_tools=True)
    assert ts.untestedPaths == ["src/Bridge.sol"]


def test_scope_contracts_prefers_fingerprint_and_tolerates_nulls(tmp_path):
    # The fingerprint block still wins when present, and an explicit
    # `"contracts": null` degrades to the scope fallback rather than raising —
    # `.get(k, default)` covers only an *absent* key. (#3180)
    assert _scope_contracts(
        tmp_path, {}, {"scope": {"contracts": ["src/A.sol"]}}
    ) == ["src/A.sol"]
    assert _scope_contracts(tmp_path, {}, {"scope": {"contracts": None}}) == []
    assert _scope_contracts(tmp_path, {"inScope": None}, {"scope": None}) == []


def test_scope_contracts_ignores_empty_inscope(tmp_path):
    # An empty `inScope` means "the whole repo"; resolving it here would put the
    # test contracts themselves on `untestedPaths`. (#3180)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text("contract Vault {}\n")

    assert _scope_contracts(tmp_path, {"inScope": []}, {}) == []


# ── Rust / tokio test counting (#3182, #3184) ──────────────────────────────


def test_rs_tokio_regex_matches_async_fn():
    # `#[tokio::test]` only compiles on an `async fn`, but the regex required
    # `fn` immediately after the attribute list, so the tokio alternative was
    # dead and matched nothing. (#3182, #3184)
    src = (
        '#[tokio::test]\nasync fn test_async_deposit() {}\n'
        '#[test]\nfn test_sync() {}\n'
        '#[tokio::test(flavor = "multi_thread")]\nasync fn test_two() {}\n'
    )
    assert _RS_TOKIO_TEST.findall(src) == ["test_async_deposit", "test_two"]
    assert _RS_TEST_FUNC.findall(src) == ["test_sync"]


def test_scan_rs_test_file_counts_async_tests(tmp_path):
    # Every async integration test was invisible to `_scan_rs_test_file`, so a
    # Soroban/Rust suite was systematically under-counted and a crate whose only
    # tests are tokio tests reported `testCount=0`. (#3182, #3184)
    rs = tmp_path / "lib.rs"
    rs.write_text(
        """
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn test_deposit_async() { }
    #[test]
    fn test_sync() { }
    #[test]
    #[should_panic(expected = "unauthorized")]
    pub async fn test_panics() { }
}
"""
    )
    result = _scan_rs_test_file(rs, "lib.rs")
    assert sorted(result.test_names) == [
        "test_deposit_async", "test_panics", "test_sync",
    ]
    assert result.should_panic_count == 1


def test_run_test_scan_soroban_counts_tokio_tests(tmp_path):
    # End-to-end: a Soroban target's async tests must reach `testCount`,
    # otherwise `untestedPaths`/`adversarialTestsExist` skew toward
    # "untested". (#3182, #3184)
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        """
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn test_deposit_async() { }
    #[test]
    fn test_sync() { }
}
"""
    )

    ts = run_test_scan(tmp_path, {}, {}, {"framework": "soroban"}, skip_tools=True)
    assert ts.testCount == 2


# ── Rust category attribution (#3186) ──────────────────────────────────────


def test_rs_categories_ignore_body_unwrap_and_the_word_author(tmp_path):
    # The Rust category regexes searched whole-file text with boundary-free
    # alternations, so bare `unwrap` made "panic" fire on essentially every Rust
    # file (one `.unwrap()` anywhere) and bare `auth` fired on the word "author"
    # in a header comment. An auditor reading `categoriesTested` would skip the
    # panic and authorization lanes for a suite that tests neither. (#3186)
    rs = tmp_path / "lib.rs"
    rs.write_text(
        """
// author: alice
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        let x = env.storage().get(&k).unwrap();
    }
}
"""
    )
    result = _scan_rs_test_file(rs, "lib.rs")
    assert result.test_names == ["t"]
    assert result.categories == []


def test_rs_category_patterns_are_word_bounded():
    # `_RS_CATEGORY_PATTERNS["auth"]` matched the substring "auth" inside
    # "author" and `["panic"]` matched any `.unwrap()`; both now need a whole
    # word, so a header byline and a body unwrap claim nothing. (#3186)
    assert not _RS_CATEGORY_PATTERNS["auth"].search("author bob")
    assert not _RS_CATEGORY_PATTERNS["panic"].search("let x = foo unwrap")
    assert _RS_CATEGORY_PATTERNS["auth"].search("test deposit requires auth")
    assert _RS_CATEGORY_PATTERNS["auth"].search("test unauthorized caller")
    assert _RS_CATEGORY_PATTERNS["panic"].search("test transfer panics")


def test_rs_categories_come_from_test_names_not_the_contract_body(tmp_path):
    # The Rust lane reads source files that merely *contain* a `#[cfg(test)]`
    # module, so the contract body used to decide the categories: a
    # `require_auth()` call and an `invoke_contract` helper in the implementation
    # claimed that authorization and cross-contract calls are tested when the
    # only test is a deposit happy path. (#3186)
    rs = tmp_path / "lib.rs"
    rs.write_text(
        """
#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, from: Address) {
        from.require_auth();
        env.invoke_contract(&token, &symbol_short!("burn"), args);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_deposit_credits_balance() { }
}
"""
    )
    result = _scan_rs_test_file(rs, "lib.rs")
    assert result.categories == []


def test_rs_should_panic_still_reports_the_panic_category(tmp_path):
    # Withholding must not cost the real signal: `#[should_panic]` is a
    # structural test attribute asserting panic behaviour, so it reports "panic"
    # even when no test name says so. (#3186)
    rs = tmp_path / "lib.rs"
    rs.write_text(
        """
#[cfg(test)]
mod tests {
    #[test]
    #[should_panic(expected = "insufficient balance")]
    fn test_withdraw_too_much() { }
}
"""
    )
    result = _scan_rs_test_file(rs, "lib.rs")
    assert result.categories == ["panic"]


def test_match_rs_categories_still_detects_snake_case_test_names():
    # Anchoring must not cost the real signal: a snake_case Rust name is
    # tokenized before matching, so the genuine categories still surface. (#3186)
    cats = _match_rs_categories([
        "test_transfer_reverts_on_overflow",
        "test_admin_upgrade_wasm_update",
        "test_unauthorized_withdraw_fails",
        "test_reentrant_call_is_rejected",
    ])
    assert set(cats) == {"overflow", "upgrade", "auth", "reentrancy"}
