"""Golden fixtures for the spoofable-slippage detector (slippage_scan).

``mev_scan`` owns the literal-``0`` minimum-out; this pass owns the *non-zero*
bound that is computed in-tx from a manipulable spot/preview read. The positives
below traverse each way a spot bound reaches a swap sink (inline, resolved local
variable, V3 struct field); the negatives pin the idioms that must stay quiet
(caller parameter, oracle/TWAP-anchored bound, literal 0, a vault that merely
*defines* the preview functions).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.slippage_scan import (
    _field_value,
    find_slippage_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives: a spot-derived bound reaching a swap sink ────────────────────

INLINE_GETAMOUNTSOUT = """
contract Trader {
    IRouter router;
    function go(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(
            amountIn, router.getAmountsOut(amountIn, path)[1], path, msg.sender, deadline
        );
    }
}
"""

RESOLVED_PREVIEW_REDEEM = """
contract Trader {
    IRouter router;
    IVault vault;
    function go(uint256 shares) external {
        uint256 minOut = vault.previewRedeem(shares);
        router.swapExactTokensForTokens(shares, minOut, path, msg.sender, deadline);
    }
}
"""

INLINE_HAIRCUT_ON_SPOT = """
contract Trader {
    function go(uint256 amountIn) external {
        router.swapExactTokensForTokens(
            amountIn, router.getAmountsOut(amountIn, path)[1] * 99 / 100, path, to, dl
        );
    }
}
"""

V3_STRUCT_CONVERT_TO_ASSETS = """
contract Trader3 {
    IVault vault;
    function go(uint256 shares) external {
        ISwapRouter.ExactInputSingleParams memory p = ISwapRouter.ExactInputSingleParams({
            tokenIn: a, tokenOut: b, fee: 3000, recipient: msg.sender, deadline: block.timestamp,
            amountIn: shares, amountOutMinimum: vault.convertToAssets(shares), sqrtPriceLimitX96: 0
        });
        swapRouter.exactInputSingle(p);
    }
}
"""

RESOLVED_SLOT0 = """
contract Trader {
    function go(uint256 amountIn) external {
        uint256 quoteOut = pool.slot0();
        router.swapExactTokensForTokens(amountIn, quoteOut, path, to, dl);
    }
}
"""

# Tuple-destructured spot reads — the idiomatic V3/V2 shape. Uniswap V3
# QuoterV2.quoteExactInputSingle returns (amountOut, sqrtPriceX96After, ticks,
# gas); the destructured amountOut used as the bound is spoofable.
TUPLE_QUOTER = """
contract Trader {
    function go(uint256 amountIn) external {
        (uint256 amountOut,,,) = quoter.quoteExactInputSingle(qp);
        router.swapExactTokensForTokens(amountIn, amountOut, path, to, dl);
    }
}
"""

# slot0() returns a 7-tuple; the canonical price read destructures it.
TUPLE_SLOT0 = """
contract Trader {
    function go(uint256 amountIn) external {
        (uint160 sqrtPriceX96,,,,,,) = pool.slot0();
        router.swapExactTokensForTokens(amountIn, sqrtPriceX96, path, to, dl);
    }
}
"""

# getReserves() returns (reserve0, reserve1, blockTimestampLast); a reserve used
# directly as the bound tracks the manipulated pool.
TUPLE_RESERVES = """
contract Trader {
    function go(uint256 amountIn) external {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        router.swapExactTokensForTokens(amountIn, r1, path, to, dl);
    }
}
"""

# A tuple-destructured spot read reaching a V3-style named struct field.
TUPLE_FIELD = """
contract Trader3 {
    function go(uint256 amtIn) external {
        (uint256 amountOut,,,) = quoter.quoteExactInputSingle(qp);
        swapRouter.exactInputSingle(ISwapRouter.ExactInputSingleParams({
            tokenIn: a, tokenOut: b, fee: 3000, recipient: msg.sender, deadline: block.timestamp,
            amountIn: amtIn, amountOutMinimum: amountOut, sqrtPriceLimitX96: 0
        }));
    }
}
"""

# Second hop: the bound is arithmetic over a destructured spot local rather than
# the spot read itself. minOut = amountIn * r1 / r0 with (r0, r1) from
# getReserves() still tracks the manipulated pool.
TUPLE_RESERVES_ARITH = """
contract Trader {
    function go(uint256 amountIn) external {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        uint256 minOut = amountIn * r1 / r0;
        router.swapExactTokensForTokens(amountIn, minOut, path, to, dl);
    }
}
"""

# Second hop off a QuoterV2 destructuring with a haircut applied.
TUPLE_QUOTER_ARITH = """
contract Trader {
    function go(uint256 amountIn) external {
        (uint256 amountOut,,,) = quoter.quoteExactInputSingle(qp);
        uint256 minOut = amountOut * 99 / 100;
        router.swapExactTokensForTokens(amountIn, minOut, path, to, dl);
    }
}
"""

# A bound produced by a LOCAL helper whose body reads a spot source — the call
# site names neither a spot function nor a spot local, so the helper body must be
# classified. Resolved via a variable, and used inline at the sink.
LOCAL_HELPER_SLOT0 = """
contract Trader {
    function _quote(uint256 a) internal view returns (uint256) {
        (uint160 sqrtPriceX96,,,,,,) = pool.slot0();
        return uint256(sqrtPriceX96);
    }
    function go(uint256 amtIn) external {
        uint256 minOut = _quote(amtIn);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

LOCAL_HELPER_INLINE = """
contract Trader {
    function _quote(uint256 a) internal view returns (uint256) {
        return router.getAmountsOut(a, path)[1];
    }
    function go(uint256 amtIn) external {
        router.swapExactTokensForTokens(amtIn, _quote(amtIn), path, to, dl);
    }
}
"""

# Transitive resolution: a helper that only forwards to another helper which
# reads the spot, and a spot local carried through a chain of assignments.
FORWARDING_HELPER = """
contract Trader {
    function _inner(uint256 a) internal view returns (uint256) {
        (uint160 sqrtPriceX96,,,,,,) = pool.slot0();
        return uint256(sqrtPriceX96);
    }
    function _quote(uint256 a) internal view returns (uint256) { return _inner(a); }
    function go(uint256 amtIn) external {
        uint256 minOut = _quote(amtIn);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

DEEP_LOCAL_CHAIN = """
contract Trader {
    function go(uint256 amtIn) external {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        uint256 a = r1;
        uint256 b = a;
        uint256 minOut = b;
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

# Inline arithmetic bound used DIRECTLY at the sink (no named local): the
# ``minOut = amtIn * r1 / r0`` case is already covered via a local, but the
# equivalent ``swapExactTokensForTokens(amtIn, amtIn * r1 / r0, ...)`` inline
# form was dropped by the ident-gate — an arithmetic expression is not a plain
# handle. Each identifier it reads must be resolved just like the named form.
INLINE_RESERVES_ARITH = """
contract Trader {
    function go(uint256 amountIn) external {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        router.swapExactTokensForTokens(amountIn, amountIn * r1 / r0, path, to, dl);
    }
}
"""

# Inline arithmetic bound that reads a chained spot local — the second hop must
# still resolve when the arithmetic sits inline at the sink.
INLINE_ARITH_CHAINED = """
contract Trader {
    function go(uint256 amtIn) external {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        uint256 a = r1;
        router.swapExactTokensForTokens(amtIn, amtIn * a / r0, path, to, dl);
    }
}
"""

# V3 named struct field whose value nests a top-level comma
# (``max(1, quoter.quoteExactInputSingle(qp))``). The value-group regex used to
# truncate at the inner comma to ``max(1``, losing the spot read; the
# paren-aware value extractor now captures the whole field value.
FIELD_SPOT_AFTER_COMMA = """
contract Trader3 {
    function go(uint256 amtIn) external {
        swapRouter.exactInputSingle(ISwapRouter.ExactInputSingleParams({
            tokenIn: a, tokenOut: b, fee: 3000, recipient: msg.sender, deadline: block.timestamp,
            amountIn: amtIn, amountOutMinimum: max(1, quoter.quoteExactInputSingle(qp)), sqrtPriceLimitX96: 0
        }));
    }
}
"""

POSITIVES = {
    "inline-getAmountsOut": INLINE_GETAMOUNTSOUT,
    "inline-reserves-arith": INLINE_RESERVES_ARITH,
    "inline-arith-chained": INLINE_ARITH_CHAINED,
    "field-spot-after-comma": FIELD_SPOT_AFTER_COMMA,
    "resolved-previewRedeem": RESOLVED_PREVIEW_REDEEM,
    "inline-haircut-on-spot": INLINE_HAIRCUT_ON_SPOT,
    "v3-struct-convertToAssets": V3_STRUCT_CONVERT_TO_ASSETS,
    "resolved-slot0": RESOLVED_SLOT0,
    "tuple-quoter-amountOut": TUPLE_QUOTER,
    "tuple-slot0-sqrtPrice": TUPLE_SLOT0,
    "tuple-reserves-direct": TUPLE_RESERVES,
    "tuple-field-quoter": TUPLE_FIELD,
    "tuple-reserves-arith": TUPLE_RESERVES_ARITH,
    "tuple-quoter-arith": TUPLE_QUOTER_ARITH,
    "local-helper-slot0": LOCAL_HELPER_SLOT0,
    "local-helper-inline": LOCAL_HELPER_INLINE,
    "forwarding-helper": FORWARDING_HELPER,
    "deep-local-chain": DEEP_LOCAL_CHAIN,
}

# ── negatives: idioms that must NOT fire ────────────────────────────────────

PARAM_MINOUT = """
contract SafeTrader {
    IRouter router;
    function go(uint256 amountIn, uint256 minAmountOut_, address[] calldata path_, uint256 dl)
        external
    {
        require(minAmountOut_ > 0, "no slippage bound");
        router.swapExactTokensForTokens(amountIn, minAmountOut_, path_, address(this), dl);
    }
}
"""

ORACLE_ANCHORED = """
contract SafeTrader {
    AggregatorV3Interface feed;
    function go(uint256 amountIn) external {
        (, int256 px,,,) = feed.latestRoundData();
        uint256 minOut = amountIn * uint256(px) / 1e8;
        router.swapExactTokensForTokens(amountIn, minOut, path, to, dl);
    }
}
"""

LITERAL_ZERO = """
contract Trader {
    function go(uint256 amountIn) external {
        router.swapExactTokensForTokens(amountIn, 0, path, to, dl);
    }
}
"""

VAULT_DEFINES_PREVIEW_ONLY = """
contract Vault {
    function previewRedeem(uint256 s) external view returns (uint256) { return s * rate; }
    function convertToAssets(uint256 s) external view returns (uint256) { return s * rate; }
    function convertToShares(uint256 a) external view returns (uint256) { return a / rate; }
}
"""

CONSTANT_MINOUT = """
contract Trader {
    function go(uint256 amountIn) external {
        uint256 minOut = 1000;
        router.swapExactTokensForTokens(amountIn, minOut, path, to, dl);
    }
}
"""

# A bound destructured from an ORACLE tuple (Chainlink latestRoundData returns
# (roundId, answer, startedAt, updatedAt, answeredInRound)) is the *correct*
# off-pool reference and must stay quiet even though it is tuple-destructured.
TUPLE_ORACLE_ANCHORED = """
contract SafeTrader {
    AggregatorV3Interface feed;
    function go(uint256 amountIn) external {
        (, int256 answer,,,) = feed.latestRoundData();
        router.swapExactTokensForTokens(amountIn, uint256(answer), path, to, dl);
    }
}
"""

# A caller-parameter bound must stay quiet even when the function *also* contains
# an unrelated spot-read tuple destructuring (only the bound's own name resolves).
UNRELATED_TUPLE_PARAM_BOUND = """
contract SafeTrader {
    function go(uint256 amtIn, uint256 minOut) external {
        (uint256 amountOut,,,) = quoter.quoteExactInputSingle(qp);
        emit Quoted(amountOut);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

# A local helper whose body reads an ORACLE (the correct off-pool reference)
# must stay quiet even though the bound is produced by a helper call.
LOCAL_HELPER_ORACLE = """
contract SafeTrader {
    function _floor(uint256 a) internal view returns (uint256) {
        (, int256 px,,,) = oracle.latestRoundData();
        return a * uint256(px) / 1e8;
    }
    function go(uint256 amtIn) external {
        uint256 minOut = _floor(amtIn);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

# A local helper that returns a stored/param-derived floor (no spot read) is the
# correct pattern and must stay quiet.
LOCAL_HELPER_PARAM = """
contract SafeTrader {
    uint256 minBps;
    function _floor(uint256 a) internal view returns (uint256) {
        return a * minBps / 10000;
    }
    function go(uint256 amtIn) external {
        uint256 minOut = _floor(amtIn);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

# Transitive resolution must not lose the oracle exclusion: a forwarding helper
# chain that terminates in an oracle read stays quiet.
FORWARDING_HELPER_ORACLE = """
contract SafeTrader {
    function _inner(uint256 a) internal view returns (uint256) {
        (, int256 px,,,) = feed.latestRoundData();
        return uint256(px);
    }
    function _quote(uint256 a) internal view returns (uint256) { return _inner(a); }
    function go(uint256 amtIn) external {
        uint256 minOut = _quote(amtIn);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

# Mutually-recursive helpers with no spot read must terminate and stay quiet
# (the hop bound / seen-set guards against runaway recursion).
CYCLIC_HELPERS = """
contract SafeTrader {
    function _a(uint256 x) internal returns (uint256) { return _b(x); }
    function _b(uint256 x) internal returns (uint256) { return _a(x); }
    function go(uint256 amtIn) external {
        uint256 minOut = _a(amtIn);
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""

# The inline-arithmetic resolver must keep the oracle exclusion: an inline
# ``amtIn * px / 1e8`` bound whose ``px`` comes from an oracle read (no cast, so
# no parens to route it through the call branch) must stay quiet — it reads no
# spot source.
INLINE_ORACLE_ARITH = """
contract SafeTrader {
    AggregatorV3Interface feed;
    function go(uint256 amountIn) external {
        (, int256 px,,,) = feed.latestRoundData();
        router.swapExactTokensForTokens(amountIn, amountIn * px / 1e8, path, to, dl);
    }
}
"""

# A named struct field whose value nests a top-level comma but reads only an
# oracle / caller value must stay quiet even though the value is now captured
# whole (paren-aware) rather than truncated.
FIELD_ORACLE_AFTER_COMMA = """
contract Trader3 {
    function go(uint256 amtIn, uint256 floor) external {
        swapRouter.exactInputSingle(ISwapRouter.ExactInputSingleParams({
            tokenIn: a, tokenOut: b, fee: 3000, recipient: msg.sender, deadline: block.timestamp,
            amountIn: amtIn, amountOutMinimum: max(floor, oracle.latestAnswer()), sqrtPriceLimitX96: 0
        }));
    }
}
"""

NEGATIVES = {
    "param-minout": PARAM_MINOUT,
    "inline-oracle-arith": INLINE_ORACLE_ARITH,
    "field-oracle-after-comma": FIELD_ORACLE_AFTER_COMMA,
    "oracle-anchored": ORACLE_ANCHORED,
    "literal-zero": LITERAL_ZERO,
    "vault-defines-preview-only": VAULT_DEFINES_PREVIEW_ONLY,
    "constant-minout": CONSTANT_MINOUT,
    "tuple-oracle-anchored": TUPLE_ORACLE_ANCHORED,
    "unrelated-tuple-param-bound": UNRELATED_TUPLE_PARAM_BOUND,
    "local-helper-oracle": LOCAL_HELPER_ORACLE,
    "local-helper-param": LOCAL_HELPER_PARAM,
    "forwarding-helper-oracle": FORWARDING_HELPER_ORACLE,
    "cyclic-helpers": CYCLIC_HELPERS,
}


class TestPositives:
    def test_each_positive_fires_once(self):
        for label, src in POSITIVES.items():
            issues = find_slippage_issues([(f"{label}.sol", src)])
            assert len(issues) == 1, f"{label}: expected 1, got {issues}"
            assert issues[0].shape == "spoofable-slippage", label

    def test_finding_metadata(self):
        findings = scan_findings([("t.sol", INLINE_GETAMOUNTSOUT)])
        assert len(findings) == 1
        f = findings[0]
        assert f.detector == "spoofable-slippage"
        assert f.severity == "high"
        assert f.confidence == "medium"
        assert f.description.startswith("[mev-ordering]")
        assert f.line > 0

    def test_inline_arithmetic_reserve_bound_flagged(self):
        # Regression (#1865): an inline arithmetic bound at the sink
        # (``amountIn * r1 / r0`` over a destructured reserve) was dropped by the
        # ident-gate; the named-local form was already caught. It must now fire.
        issues = find_slippage_issues([("t.sol", INLINE_RESERVES_ARITH)])
        assert len(issues) == 1
        assert issues[0].shape == "spoofable-slippage"

    def test_inline_arithmetic_resolves_a_chained_local(self):
        # The inline branch resolves transitively (a = r1; r1 from getReserves).
        issues = find_slippage_issues([("t.sol", INLINE_ARITH_CHAINED)])
        assert len(issues) == 1

    def test_field_value_nested_comma_not_truncated(self):
        # Regression (#1865 nit): ``amountOutMinimum: max(1, quote(...))`` had its
        # value truncated at the inner comma to ``max(1``, hiding the spot read.
        issues = find_slippage_issues([("t.sol", FIELD_SPOT_AFTER_COMMA)])
        assert len(issues) == 1
        assert issues[0].snippet.startswith("amountOutMinimum")


class TestNegatives:
    def test_none_fire(self):
        for label, src in NEGATIVES.items():
            issues = find_slippage_issues([(f"{label}.sol", src)])
            assert issues == [], f"{label}: false positive {issues}"

    def test_inline_oracle_arithmetic_stays_quiet(self):
        # The inline-arithmetic resolver must not lose the oracle exclusion: an
        # inline ``amtIn * px / 1e8`` bound whose ``px`` is an oracle read reads
        # no spot source and must stay quiet.
        assert find_slippage_issues([("t.sol", INLINE_ORACLE_ARITH)]) == []

    def test_field_nested_comma_oracle_bound_stays_quiet(self):
        # Paren-aware value capture must not over-fire: a field value that nests a
        # top-level comma but reads only an oracle/caller value stays quiet.
        assert find_slippage_issues([("t.sol", FIELD_ORACLE_AFTER_COMMA)]) == []

    def test_spot_read_in_a_comment_or_string_is_ignored(self):
        # strip_noncode blanks comments/strings, so a spot call named only in a
        # comment beside a parameter-bounded swap must not trip the pass.
        src = """
contract Trader {
    function go(uint256 amountIn, uint256 minOut) external {
        // could use router.getAmountsOut(amountIn, path) here but we take a param
        router.swapExactTokensForTokens(amountIn, minOut, path, to, dl);
    }
}
"""
        assert find_slippage_issues([("c.sol", src)]) == []


class TestFold:
    def test_fold_appends_a_run(self):
        findings = scan_findings([("t.sol", RESOLVED_PREVIEW_REDEEM)])
        data = fold_into_static_analysis(None, findings)
        runs = data["runs"]
        assert any(r["tool"] == "slippage-scan" for r in runs)
        run = next(r for r in runs if r["tool"] == "slippage-scan")
        assert run["findings"] and run["findings"][0]["detector"] == "spoofable-slippage"

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(None, scan_findings([("t.sol", INLINE_GETAMOUNTSOUT)]))
        merged = fold_into_static_analysis(base, scan_findings([("u.sol", RESOLVED_SLOT0)]))
        assert sum(1 for r in merged["runs"] if r["tool"] == "slippage-scan") == 2


class TestFieldValue:
    """Paren-aware struct-field value extraction (#1865 nit at :73)."""

    def test_flat_value_matches_up_to_delimiter(self):
        # A flat value ends at the first top-level ``,``/``)``/``}``/newline.
        assert _field_value("minOut, next: 1", 0) == "minOut"
        assert _field_value("amountOut)", 0) == "amountOut"

    def test_nested_comma_and_parens_captured_whole(self):
        # The whole value is returned even though it nests a comma and parens.
        src = "max(1, quote(qp)), sqrtPriceLimitX96: 0"
        assert _field_value(src, 0) == "max(1, quote(qp))"

    def test_stops_at_struct_close_brace(self):
        assert _field_value("vault.convertToAssets(shares)}", 0) == (
            "vault.convertToAssets(shares)")


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.slippage_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(INLINE_GETAMOUNTSOUT)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", INLINE_GETAMOUNTSOUT)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.slippage_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.slippage_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(INLINE_GETAMOUNTSOUT)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]


# -- deterministic transitive resolution (#2633) ------------------------------
# ``minOut`` reads two locals that both lead back to the same quoter read: one
# branch needs more hops than the budget allows, the other reaches the spot read
# with hops to spare. The resolver used to iterate the bound's identifiers in
# hash order and mark every local a dead branch touched as visited, so the long
# branch poisoned the short one — whether this sandwich-able swap was reported
# depended on the process's string-hash seed. (#2633)
BRANCHING_LOCAL_CHAIN = """
contract Trader {
    function go(uint256 amtIn, bytes memory path) external {
        uint256 quoted = quoter.quoteExactInput(path);
        uint256 mid = quoted;
        uint256 bb = mid;
        uint256 aa = bb;
        uint256 zz = mid;
        uint256 minOut = aa + zz;
        router.swapExactTokensForTokens(amtIn, minOut, path, to, dl);
    }
}
"""


def test_branching_local_chain_is_flagged():
    # A bound whose short resolution path reaches the quoter read must fire even
    # when a longer path off the same bound exhausts the hop budget first. (#2633)
    issues = find_slippage_issues([("t.sol", BRANCHING_LOCAL_CHAIN)])
    assert len(issues) == 1, issues
    assert issues[0].shape == "spoofable-slippage"


def test_branching_local_chain_flags_under_every_hash_seed():
    # Same source, different string-hash seeds: the detector must return the
    # same verdict on every process. It used to alternate 1/0 across seeds, so a
    # re-run of the same audit silently dropped the finding. (#2633)
    import subprocess
    import sys

    script = (
        "from audit_core.phases.p3_automated_triage.slippage_scan "
        "import find_slippage_issues;"
        f"print(len(find_slippage_issues([('t.sol', {BRANCHING_LOCAL_CHAIN!r})])))"
    )
    counts = set()
    for seed in ("0", "1", "2", "3", "4", "5"):
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            env={"PYTHONHASHSEED": seed, "PATH": "/usr/bin:/bin"},
        )
        counts.add(proc.stdout.strip())
    assert counts == {"1"}, counts


def test_seen_memo_reexplores_a_local_reached_with_more_budget():
    # The visit memo is depth-aware: a local first explored by a nearly-exhausted
    # branch (depth 3) must be walked again when a shorter path reaches it
    # (depth 2), otherwise the dead branch hides the spot read. At an equal or
    # shallower recorded depth it still short-circuits. (#2633)
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode
    from audit_core.phases.p3_automated_triage.slippage_scan import (
        _local_func_bodies,
        _rhs_is_spot,
    )

    text = strip_noncode(BRANCHING_LOCAL_CHAIN)
    funcs = _local_func_bodies(text)
    assert _rhs_is_spot("mid", text, 0, len(text), funcs, 2, {"mid": 3})
    assert not _rhs_is_spot("mid", text, 0, len(text), funcs, 2, {"mid": 2})
