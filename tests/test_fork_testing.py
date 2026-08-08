"""Tests for the Phase 5.2 fork-testing pass."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from audit_core.phases.p5_dynamic_analysis import fork_testing as ft
from audit_core.phases.p5_dynamic_analysis.fork_testing import run_fork_testing
from audit_core.render import render

_SCOPE = {
    "chains": [{
        "name": "ethereum", "chainId": 1,
        "addresses": {
            "ChainlinkFeed": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
            "UniswapRouter": "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
            "USDC": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        },
    }],
}
_VALUE_FLOW = {"oracleRisks": [{"feed": "ETH/USD"}],
               "accountingModel": "over-collateralized lending with liquidations"}


def _no_forge(monkeypatch):
    monkeypatch.setattr(ft.runner, "which", lambda name: False)


def test_binds_addresses_with_roles(monkeypatch):
    _no_forge(monkeypatch)
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, skip_tools=True)
    by_name = {b["name"]: b for b in res["boundAddresses"]}
    assert by_name["ChainlinkFeed"]["role"] == "oracle"
    assert by_name["UniswapRouter"]["role"] == "router"
    assert by_name["USDC"]["role"] == "token"
    assert res["chains"] == ["ethereum"]


def test_binds_deployment_set_proxy_pairs(monkeypatch):
    # #1130: the deployment set emits proxyImplementationPairs (proxy /
    # implementation / chain / proxyType), not `proxies` with a `name`.
    _no_forge(monkeypatch)
    ds = {"proxyImplementationPairs": [{
        "proxy": "0x1111111111111111111111111111111111111111",
        "implementation": "0x2222222222222222222222222222222222222222",
        "chain": "ethereum", "proxyType": "UUPS", "source": "onchain",
    }]}
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, deployment_set=ds,
                           skip_tools=True)
    by_addr = {b["address"]: b for b in res["boundAddresses"]}
    proxy = by_addr["0x1111111111111111111111111111111111111111"]
    assert proxy["role"] == "proxy"          # so the proxy-upgrade scenario fires
    assert "0x2222222222222222222222222222222222222222" in by_addr
    assert "proxy-upgrade" in {s["kind"] for s in res["scenarios"]}


def test_scenarios_from_signals(monkeypatch):
    _no_forge(monkeypatch)
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, skip_tools=True)
    kinds = {s["kind"] for s in res["scenarios"]}
    assert "oracle-staleness" in kinds          # oracle role + oracleRisks
    assert "liquidation-at-real-price" in kinds  # accountingModel mentions liquidations
    assert "integration-drift" in kinds          # router/token integrations
    assert all(s["id"].startswith("FT") for s in res["scenarios"])


def test_harness_scaffold_written(tmp_path, monkeypatch):
    _no_forge(monkeypatch)
    out = tmp_path / "out"
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, output_dir=out, skip_tools=True,
                           block_number=19000000)
    # Relative to the audit-output root, not an absolute local path: the fully
    # resolved path leaked the auditor's directory layout (and the client name
    # in it) into an artefact that feeds p8 report assembly. (#2339)
    rel = res["harnessScaffoldPath"]
    assert not Path(rel).is_absolute()
    assert rel == "p5_dynamic_analysis/fork-harness/ForkHarness.t.sol"
    path = out / rel
    assert path.is_file()
    code = path.read_text()
    assert "createSelectFork" in code and "19000000" in code
    assert "CHAINLINKFEED" in code


def test_rpc_required_flag(monkeypatch):
    _no_forge(monkeypatch)
    assert run_fork_testing(_SCOPE, skip_tools=True)["rpcRequired"] is True
    assert run_fork_testing(_SCOPE, skip_tools=True, rpc_url="http://rpc")["rpcRequired"] is False


def test_no_addresses_still_derives_scenarios(monkeypatch):
    _no_forge(monkeypatch)
    res = run_fork_testing({"chains": []}, value_flow=_VALUE_FLOW, skip_tools=True)
    assert res["boundAddresses"] == []
    # liquidation scenario still comes from the value-flow signal.
    assert any(s["kind"] == "liquidation-at-real-price" for s in res["scenarios"])
    assert "value-flow" in res["notes"]


def test_run_status_when_results_present(tmp_path, monkeypatch):
    _no_forge(monkeypatch)
    out = tmp_path / "out"
    (out / "p5_dynamic_analysis").mkdir(parents=True)
    # The file must actually carry outcomes: its mere existence used to flip the
    # status, and `reproduced` derives from it — so an empty `{}` from an errored
    # CI job (or a stale file from a previous engagement) folded into
    # forkSummary as fork-reproduced evidence. (#2253)
    results = out / "p5_dynamic_analysis" / "fork-results.json"
    results.write_text("{}")
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, output_dir=out, skip_tools=True)
    assert res["status"] == "planned"
    assert ft.summarize_for_test_results(res)["reproduced"] is False

    results.write_text(json.dumps({"results": [
        {"id": "FT-001", "outcome": "reproduced"},
    ]}))
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, output_dir=out, skip_tools=True)
    assert res["status"] == "run"
    assert ft.summarize_for_test_results(res)["reproduced"] is True


def test_skip_tools_never_invokes_forge(tmp_path, monkeypatch):
    calls: list = []
    monkeypatch.setattr(ft.runner, "which", lambda name: True)
    monkeypatch.setattr(ft.runner, "run", lambda *a, **k: calls.append(a))
    run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, repo=tmp_path, skip_tools=True)
    assert calls == []


def test_render_markdown(monkeypatch):
    _no_forge(monkeypatch)
    md = render("fork-testing.json", run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, skip_tools=True))
    assert "# Fork Testing" in md
    assert "Fork scenarios" in md


def test_cli_fork_test(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    (out / "p0_scoping").mkdir(parents=True)
    (out / "p1_fingerprinting").mkdir(parents=True)
    (out / "p0_scoping" / "scope.json").write_text(json.dumps(_SCOPE))
    (out / "p1_fingerprinting" / "value-flow.json").write_text(json.dumps(_VALUE_FLOW))
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(ft.runner, "which", lambda name: False)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "fork-test", str(repo), "--output-dir", str(out),
         "--skip-tools", "--markdown"],
    )
    main()
    artefact = out / "p5_dynamic_analysis" / "fork-testing.json"
    assert artefact.is_file()
    data = json.loads(artefact.read_text())
    assert data["scenarios"]
    assert (out / "p5_dynamic_analysis" / "fork-testing.md").is_file()


def test_artefact_passes_validate(tmp_path, monkeypatch):
    from audit_core.validate import validate_audit_output

    _no_forge(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, output_dir=out, skip_tools=True)
    (p5 / "fork-testing.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [i for i in report["issues"]
           if i["artefact"].endswith("fork-testing.json") and i["severity"] == "error"]
    assert bad == []


# ── fold into test-results (#1277) ───────────────────────────────────────


def test_fold_into_test_results_sets_fork_summary(monkeypatch):
    _no_forge(monkeypatch)
    res = run_fork_testing(_SCOPE, value_flow=_VALUE_FLOW, skip_tools=True)
    folded = ft.fold_into_test_results(None, res)
    summary = folded["forkSummary"]
    assert summary is not None
    assert summary["scenarioCount"] == len(res["scenarios"])
    assert summary["chains"] == ["ethereum"]
    assert summary["reproduced"] is False  # skip-tools → planned, not reproduced


def test_fold_into_test_results_absent_is_noop():
    existing = {"testRuns": [], "forkSummary": None}
    assert ft.fold_into_test_results(existing, {}) == existing


# ── EIP-55 checksummed harness address literals (#1816) ──────────────────


def test_harness_checksums_lowercase_address(tmp_path, monkeypatch):
    # #1816: an all-lowercase 40-hex-digit literal fails Solidity's EIP-55
    # checksum, so ForkHarness.t.sol (and the `forge build` smoke test) refuse
    # to compile. The harness must emit the checksummed form instead.
    _no_forge(monkeypatch)
    lower = "0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419"
    checksummed = "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419"
    scope = {"chains": [{"name": "ethereum", "chainId": 1,
                         "addresses": {"Feed": lower}}]}
    out = tmp_path / "out"
    res = run_fork_testing(scope, value_flow=_VALUE_FLOW, output_dir=out,
                           skip_tools=True)
    code = (out / res["harnessScaffoldPath"]).read_text()
    assert checksummed in code       # emitted checksummed
    assert lower not in code         # never the raw lowercase literal
    # and the checksum helper is idempotent on an already-checksummed value
    assert ft._checksum_address(checksummed) == checksummed


def test_solidity_address_falls_back_on_malformed():
    # Graceful degradation: anything that isn't a well-formed 20-byte address
    # renders as address(0) rather than an uncompilable literal — and never
    # crashes on non-str / short / non-hex input.
    assert ft._solidity_address("0x123") == "address(0)"          # too short
    assert ft._solidity_address("not-an-address") == "address(0)"
    assert ft._solidity_address("0x" + "z" * 40) == "address(0)"  # non-hex
    assert ft._solidity_address(None) == "address(0)"
    assert ft._solidity_address(12345) == "address(0)"


def test_harness_malformed_address_still_scaffolds(tmp_path, monkeypatch):
    # A garbage scope address must not break the scaffold; it degrades to
    # address(0) in the emitted constant.
    _no_forge(monkeypatch)
    scope = {"chains": [{"name": "ethereum", "chainId": 1,
                         "addresses": {"Weird": "0xNOPE"}}]}
    out = tmp_path / "out"
    res = run_fork_testing(scope, value_flow=_VALUE_FLOW, output_dir=out,
                           skip_tools=True)
    code = (out / res["harnessScaffoldPath"]).read_text()
    assert "address internal constant WEIRD = address(0);" in code


def test_cli_fork_test_folds_into_test_results(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    (out / "p0_scoping").mkdir(parents=True)
    (out / "p1_fingerprinting").mkdir(parents=True)
    (out / "p0_scoping" / "scope.json").write_text(json.dumps(_SCOPE))
    (out / "p1_fingerprinting" / "value-flow.json").write_text(json.dumps(_VALUE_FLOW))
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(ft.runner, "which", lambda name: False)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "fork-test", str(repo), "--output-dir", str(out),
         "--skip-tools"],
    )
    main()
    tr = json.loads(
        (out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert tr["forkSummary"]["scenarioCount"] >= 1


# ── Phase 5 review: fork-harness identifier regressions ──────────────────


def test_same_label_on_two_chains_gets_distinct_constants(tmp_path, monkeypatch):
    # The constant name was `b.name.upper()` while `_bound_addresses` dedupes on
    # (name, address), so one label across two chains — or two case variants of
    # it — produced repeated `address internal constant WETH = …` declarations
    # and `DeclarationError: Identifier already declared`. (#2251)
    _no_forge(monkeypatch)
    scope = {"chains": [
        {"name": "ethereum", "chainId": 1,
         "addresses": {"WETH": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"}},
        {"name": "arbitrum", "chainId": 42161,
         "addresses": {"WETH": "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
                       "weth": "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1"}},
    ]}
    out = tmp_path / "out"
    res = run_fork_testing(scope, value_flow=_VALUE_FLOW, output_dir=out,
                           skip_tools=True)
    code = (out / res["harnessScaffoldPath"]).read_text()
    names = re.findall(r"address internal constant (\w+) =", code)
    assert len(names) == len(set(names)), names


def test_digit_leading_label_is_a_valid_identifier(tmp_path, monkeypatch):
    # `1inch-router` became `1INCH_ROUTER`, which does not parse
    # (`ParserError: Expected identifier`) — the same compilability class as the
    # EIP-55 fix #1816, which addressed the value side only. (#2252)
    _no_forge(monkeypatch)
    scope = {"chains": [{
        "name": "ethereum", "chainId": 1,
        "addresses": {"1inch-router": "0x1111111254EEB25477B68fb85Ed929f73A960582"},
    }]}
    out = tmp_path / "out"
    res = run_fork_testing(scope, value_flow=_VALUE_FLOW, output_dir=out,
                           skip_tools=True)
    code = (out / res["harnessScaffoldPath"]).read_text()
    names = re.findall(r"address internal constant (\w+) =", code)
    assert names == ["A_1INCH_ROUTER"]
    assert not any(n[0].isdigit() for n in names)


# ── #3657: `oracleRisks` is always truthy ───────────────────────────────────


_EMPTY_ORACLE_RISKS = {"oracleRisks": {k: [] for k in (
    "multiOracleNoDeviation", "decimalMismatches", "twapShortWindows",
    "roundCompletenessGaps", "timeStalenessGaps", "unvalidatedZeroPrice",
    "l2GracePeriodMissing", "hasOracleFallback")}}


def test_all_empty_oracle_risks_produces_no_oracle_scenario():
    """`models.OracleRisks` is a dataclass of eight lists, serialised
    unconditionally, so the block is present-and-empty on EVERY target and
    `bool(...)` answers "is the field there". A delegated-PoS staking contract
    with no price feed got an invented oracle-staleness scenario as the only
    entry in its artifact, targeting "the price oracle" -- the fallback string,
    reached because no bound address has role `oracle`. The tool had already
    established there is no oracle. (#3657)"""
    from audit_core.phases.p5_dynamic_analysis.fork_testing import _scenarios

    assert not [s for s in _scenarios(_EMPTY_ORACLE_RISKS, [])
                if s.kind == "oracle-staleness"]


def test_one_populated_risk_still_yields_the_scenario():
    from audit_core.phases.p5_dynamic_analysis.fork_testing import _scenarios

    vf = {"oracleRisks": dict(_EMPTY_ORACLE_RISKS["oracleRisks"],
                              timeStalenessGaps=["no staleness check at L44"])}
    assert [s.kind for s in _scenarios(vf, []) if s.kind == "oracle-staleness"]


def test_a_bound_oracle_role_still_yields_the_scenario():
    from audit_core.phases.p5_dynamic_analysis.fork_testing import (
        BoundAddress,
        _scenarios,
    )

    bound = [BoundAddress(name="ChainlinkFeed", address="0x" + "11" * 20,
                          role="oracle")]
    got = [s for s in _scenarios(_EMPTY_ORACLE_RISKS, bound)
           if s.kind == "oracle-staleness"]
    assert got and got[0].target == "ChainlinkFeed"


def test_the_p6_price_capability_uses_the_same_test():
    """The identical expression, second site. A `price-move` capability was
    admitted on every target too."""
    import inspect

    from audit_core.phases.p6_exploit_development import economic_paths

    src = inspect.getsource(economic_paths)
    assert "bool(oracle_risks)" not in src
    assert "any(oracle_risks.values())" in src
