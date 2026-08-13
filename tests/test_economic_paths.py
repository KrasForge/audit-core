"""Tests for the Phase 6.8 economic attack-path search."""

from __future__ import annotations

import json

from audit_core.phases.p6_exploit_development.economic_paths import (
    _PATTERNS,
    PathContext,
    _num,
    extract_capabilities,
    maximise_net,
    run_economic_paths,
)

# A target with a flash-loan surface, a manipulable oracle/pool, and a fat sink.
_VALUE_FLOW = {
    "valueCustody": {"direct": [{"contract": "Vault", "address": "0xabc"}]},
    "oracleRisks": {"spot": ["getAmountsOut used as a price"]},
}
_ECON = {
    "economics": {
        "flashLoanCapacityUsd": 50_000_000,
        "poolDepthUsd": 2_000_000,
        "sinkCapacityUsd": 5_000_000,
        "priceSensitivity": 1.0,
    }
}
_ORACLE_FINDING = [{"id": "F1", "classification": "oracle-abuse",
                    "title": "spot price manipulable"}]


# ── capability extraction ────────────────────────────────────────────────────

def test_extracts_flashloan_price_and_sink():
    ctx = PathContext(config=_ECON, value_flow=_VALUE_FLOW, findings=_ORACLE_FINDING)
    caps = extract_capabilities(ctx)
    assert "flash-loan" in caps
    assert "price-move" in caps
    assert "extract" in caps
    assert caps["extract"].impact == "theft"
    assert caps["price-move"].confidence == "medium"  # poolDepth from config


def test_no_sink_when_nothing_drainable():
    ctx = PathContext(config={}, value_flow={}, findings=[])
    caps = extract_capabilities(ctx)
    assert "extract" not in caps


def test_config_only_sink_without_custody_is_not_theft():
    # A configured sink capacity but no drainable custody and no theft/drain/
    # insolvency impact class must NOT be classified as a critical theft sink.
    ctx = PathContext(config={"economics": {"sinkCapacityUsd": 250_000}},
                      value_flow={}, findings=[])
    caps = extract_capabilities(ctx)
    assert "extract" in caps
    assert caps["extract"].impact == "value-leak"
    assert caps["extract"].impact != "theft"


def test_reentrancy_capability_from_finding():
    ctx = PathContext(
        value_flow={"valueCustody": {"direct": [{"contract": "V"}]}},
        findings=[{"id": "R1", "classification": "reentrancy"}],
    )
    caps = extract_capabilities(ctx)
    assert "reenter" in caps
    assert "extract" in caps


# ── sizing optimiser ─────────────────────────────────────────────────────────

def test_maximise_net_finds_interior_optimum():
    # A concave-down parabola peaking at x = 3.
    x, val = maximise_net(lambda x: -(x - 3.0) ** 2 + 10.0, 0.0, 10.0)
    assert abs(x - 3.0) < 1e-3
    assert abs(val - 10.0) < 1e-3


def test_maximise_net_monotone_picks_endpoint():
    # Strictly increasing on the interval → optimum is the right endpoint.
    x, _ = maximise_net(lambda x: x, 0.0, 5.0)
    assert abs(x - 5.0) < 1e-6


# ── end-to-end search ────────────────────────────────────────────────────────

def test_oracle_manipulation_path_is_profitable_and_sized():
    res = run_economic_paths(_VALUE_FLOW, {}, _ECON, _ORACLE_FINDING)
    assert res["profitableCount"] >= 1
    path = next(p for p in res["paths"]
                if p["pattern"] == "flashloan-oracle-manipulation")
    assert path["profitable"] is True
    assert path["netProfitUsd"] > 0
    # The optimiser must NOT max out the flash-loan: beyond the optimum,
    # self-slippage outweighs the marginal gross gain.
    assert 0 < path["optimalSizeUsd"] < _ECON["economics"]["flashLoanCapacityUsd"]
    # net = gross - fee - gas - slippage.
    c = path["costs"]
    assert abs(
        path["netProfitUsd"]
        - (path["grossProfitUsd"] - c["flashLoanFeeUsd"] - c["gasUsd"] - c["slippageUsd"])
    ) < 1.0
    assert path["severity"] == "critical"  # theft sink
    assert path["confidence"] == "medium"  # config-sourced params


def test_reentrancy_drain_path():
    res = run_economic_paths(
        {"valueCustody": {"direct": [{"contract": "V"}]}}, {},
        {"economics": {"sinkCapacityUsd": 400_000}},
        [{"id": "R1", "classification": "reentrancy"}],
    )
    patterns = {p["pattern"] for p in res["paths"]}
    assert "reentrancy-drain" in patterns
    drain = next(p for p in res["paths"] if p["pattern"] == "reentrancy-drain")
    assert drain["optimalSizeUsd"] == 0.0  # nothing to size
    assert drain["netProfitUsd"] > 0


def test_config_only_sink_path_is_not_critical_theft():
    # flash-loan + price lever + a configured sink, but no drainable custody and
    # no theft/drain/insolvency finding: the path must be sized/emitted yet stay
    # below Critical (a value-leak sink, not fund theft).
    res = run_economic_paths(
        {}, {},
        {"economics": {
            "flashLoanCapacityUsd": 50_000_000,
            "poolDepthUsd": 2_000_000,
            "sinkCapacityUsd": 5_000_000,
            "priceSensitivity": 1.0,
        }},
        [],
    )
    path = next(p for p in res["paths"]
                if p["pattern"] == "flashloan-oracle-manipulation")
    assert path["profitable"] is True
    assert path["severity"] != "critical"
    assert path["severity"] == "medium"
    assert res["maxSeverity"] != "critical"


def test_paths_ranked_by_net_profit_descending():
    res = run_economic_paths(_VALUE_FLOW, {}, _ECON, _ORACLE_FINDING)
    nets = [p["netProfitUsd"] for p in res["paths"]]
    assert nets == sorted(nets, reverse=True)


def test_safe_target_yields_no_paths_but_records_why():
    res = run_economic_paths({}, {}, {}, [])
    assert res["profitableCount"] == 0
    assert res["paths"] == []
    assert res["patternsConsidered"] == _PATTERNS
    # The message points at the FIX, not at the target: "no value sink" reads
    # as a fact about the protocol, and on an accounting-bug target it is a fact
    # about this estimator's price-manipulation assumptions. (#3533)
    lims = res["coverageLimitations"]
    assert any("no PRICED value sink" in lim for lim in lims)
    assert any("No finding carries a passing PoC" in lim for lim in lims)


def test_unprofitable_when_sink_smaller_than_gas():
    # Tiny sink, no flash-loan/price lever → reentrancy net would be negative.
    res = run_economic_paths(
        {"valueCustody": {"direct": [{"contract": "V"}]}}, {},
        {"economics": {"sinkCapacityUsd": 0.01,
                       "gasPriceGwei": 500, "ethPriceUsd": 4000}},
        [{"id": "R1", "classification": "reentrancy"}],
    )
    assert res["profitableCount"] == 0
    assert any("not profitable" in lim for lim in res["coverageLimitations"])


def test_offline_defaults_are_low_confidence():
    # No economics params, but a manipulable-oracle finding + custody sink.
    res = run_economic_paths(
        {"valueCustody": {"direct": [{"contract": "V"}]}}, {},
        {}, _ORACLE_FINDING,
    )
    if res["paths"]:
        assert all(p["confidence"] == "low" for p in res["paths"])
        assert any("default economic params" in " ".join(p["limitations"])
                   for p in res["paths"])


def test_writes_artifact_and_poc_scaffolds(tmp_path):
    out = tmp_path / "p6"
    res = run_economic_paths(_VALUE_FLOW, {}, _ECON, _ORACLE_FINDING, output_dir=out)
    artifact = out / "economic-attack-paths.json"
    assert artifact.is_file()
    assert json.loads(artifact.read_text())["profitableCount"] == res["profitableCount"]
    # a fail-by-default PoC per profitable path
    poc_files = list((out / "economic-paths").glob("*.t.sol"))
    assert len(poc_files) == res["profitableCount"]
    poc = poc_files[0].read_text()
    assert "assertGt" in poc and "TODO" in poc


def test_cross_refs_source_findings():
    res = run_economic_paths(_VALUE_FLOW, {}, _ECON, _ORACLE_FINDING)
    path = res["paths"][0]
    assert "F1" in path["crossRefs"]


# ── regression: crossRefs are per-path, not identical (issue #1795 Medium) ────

def test_crossrefs_are_per_path_not_identical():
    # A target with two distinct paths whose capabilities come from *different*
    # findings. Before the fix, `_finalise_path` derived crossRefs from ALL
    # findings, so every path listed the same refs; now each path references only
    # the findings that built its own capabilities.
    value_flow = {
        "valueCustody": {"direct": [{"contract": "Vault"}]},
        "oracleRisks": {"spot": ["getAmountsOut used as a price"]},
    }
    econ = {"economics": {
        "flashLoanCapacityUsd": 50_000_000,
        "poolDepthUsd": 2_000_000,
        "sinkCapacityUsd": 5_000_000,
        "priceSensitivity": 1.0,
    }}
    findings = [
        {"id": "O1", "classification": "oracle-abuse", "title": "spot price manipulable"},
        {"id": "R1", "classification": "reentrancy", "title": "callback re-entry"},
    ]
    res = run_economic_paths(value_flow, {}, econ, findings)
    by_pattern = {p["pattern"]: p for p in res["paths"]}
    assert "flashloan-oracle-manipulation" in by_pattern
    assert "reentrancy-drain" in by_pattern
    oracle_refs = by_pattern["flashloan-oracle-manipulation"]["crossRefs"]
    reentry_refs = by_pattern["reentrancy-drain"]["crossRefs"]
    # each path cross-references only the finding that produced its capabilities
    assert oracle_refs == ["O1"]
    assert reentry_refs == ["R1"]
    # and the two paths must NOT share identical crossRefs (the reported bug)
    assert oracle_refs != reentry_refs


# ── regression: null economics field must not crash (issue #1795 Medium) ──────

def test_null_economics_fields_do_not_crash():
    # Present-but-null economics fields previously hit `float(None)` → TypeError,
    # aborting the whole tool. They must now degrade to documented defaults.
    econ = {"economics": {
        "flashLoanCapacityUsd": None,
        "flashLoanFeeBps": None,
        "poolDepthUsd": None,
        "priceSensitivity": None,
        "sinkCapacityUsd": None,
        "gasPriceGwei": None,
        "ethPriceUsd": None,
    }}
    value_flow = {
        "valueCustody": {"direct": [{"contract": "V"}]},
        "oracleRisks": {"spot": ["x"]},
    }
    res = run_economic_paths(
        value_flow, {}, econ,
        [{"id": "O1", "classification": "oracle-abuse"}],
    )
    assert isinstance(res, dict)
    # degraded to defaults rather than crashing; the oracle path is still found
    assert any(p["pattern"] == "flashloan-oracle-manipulation" for p in res["paths"])


def test_num_coerces_null_and_malformed_to_default():
    assert _num(None, 5.0) == 5.0          # missing/null → default
    assert _num("not-a-number", 7.0) == 7.0  # malformed → default
    assert _num([], 9.0) == 9.0             # non-numeric type → default
    assert _num("12.5", 0.0) == 12.5        # numeric string → coerced
    assert _num(3, 0.0) == 3.0              # int → float


# ── regression: sub-cent net agrees with the rounded figure (issue #1795 Nit) ─

def test_subcent_net_is_not_profitable():
    # Raw net of $0.004 rounds to $0.00, so the path must read profitable=False —
    # not profitable=true with netProfitUsd=$0.0. Gas is zeroed so the *only*
    # reason it's unprofitable is the rounding (before the fix it counted as 1).
    res = run_economic_paths(
        {"valueCustody": {"direct": [{"contract": "V"}]}}, {},
        {"economics": {"sinkCapacityUsd": 0.004,
                       "gasPriceGwei": 0, "ethPriceUsd": 0}},
        [{"id": "R1", "classification": "reentrancy"}],
    )
    assert res["profitableCount"] == 0
    assert all(p["pattern"] != "reentrancy-drain" for p in res["paths"])


class TestAnUnavailableFlashLoanBuildsNoFlashLoanPath:
    """#3760, second copy — capability extraction never read
    `economics.flashLoanAvailable`.

    The flash-loan capability came from four heuristics (a param key, a
    substring in value-flow / fingerprint / findings). An operator's explicit
    `false` is a measurement that no venue will lend against this target, and
    it lost to the substring: the search still built a flash-loan-funded path
    and priced its fee. Same missing check as the ledger's flash-loan fee.
    """

    ECON_FALSE = {"economics": {**_ECON["economics"], "flashLoanAvailable": False}}

    def test_the_capability_is_vetoed(self):
        ctx = PathContext(config=self.ECON_FALSE, value_flow=_VALUE_FLOW,
                          findings=_ORACLE_FINDING)
        caps = extract_capabilities(ctx)
        assert "flash-loan" not in caps
        # The rest of the surface is untouched: only the borrow is ruled out.
        assert "price-move" in caps
        assert "extract" in caps

    def test_the_veto_is_recorded_not_silent(self):
        ctx = PathContext(config=self.ECON_FALSE, value_flow=_VALUE_FLOW,
                          findings=_ORACLE_FINDING)
        extract_capabilities(ctx)
        assert any("economics.flashLoanAvailable is false" in lim
                   for lim in ctx.limitations)

    def test_no_flashloan_funded_path_is_reported(self):
        res = run_economic_paths(_VALUE_FLOW, None, self.ECON_FALSE,
                                 _ORACLE_FINDING)
        assert all(not p["pattern"].startswith("flashloan")
                   for p in res["paths"])

    def test_an_absent_key_leaves_detection_as_it_was(self):
        ctx = PathContext(config=_ECON, value_flow=_VALUE_FLOW,
                          findings=_ORACLE_FINDING)
        assert "flash-loan" in extract_capabilities(ctx)

    def test_an_explicit_true_leaves_detection_as_it_was(self):
        ctx = PathContext(
            config={"economics": {**_ECON["economics"], "flashLoanAvailable": True}},
            value_flow=_VALUE_FLOW, findings=_ORACLE_FINDING)
        assert "flash-loan" in extract_capabilities(ctx)
