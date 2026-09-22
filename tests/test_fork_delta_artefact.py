"""Tests for the fork-delta artefact and its validate coverage (#230)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.init import init_output
from audit_core.phases.p1_fingerprinting.fork_delta import base_source, run_fork_delta
from audit_core.validate import validate_audit_output

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")


def test_public_state_variables_contribute_getter_selectors():
    from audit_core.keccak import function_selector
    from audit_core.phases.p1_fingerprinting.fork_delta import extract_selectors

    src = """
    contract T {
        uint8 public constant decimals = 18;
        mapping(address => uint) public balanceOf;
        mapping(address => mapping(address => uint)) public allowance;
        uint[] public items;
    }
    """
    sels = extract_selectors(src)
    assert function_selector("decimals()") in sels
    assert function_selector("balanceOf(address)") in sels
    assert function_selector("allowance(address,address)") in sels
    assert function_selector("items(uint256)") in sels


def test_run_fork_delta_reports_fork_and_hunks():
    fork = BASE.replace(
        "require(deadline >= block.timestamp",
        "require(deadline <= block.timestamp",
    )
    art = run_fork_delta([("src/Token.sol", fork)])
    assert len(art["forks"]) == 1
    entry = art["forks"][0]
    assert entry["forkBase"] == "uniswap-v2-core"
    assert entry["baseContract"] == "UniswapV2ERC20"
    assert entry["snapshotAvailable"] is True
    assert entry["changedHunks"]
    assert art["reviewOrder"]


def test_no_match_yields_empty_artefact():
    src = "contract C { function foo() external {} function bar() external {} }"
    art = run_fork_delta([("src/C.sol", src)])
    assert art["forks"] == []
    assert art["reviewOrder"] == []
    assert art["upstreams"] == {}
    # "0 forks" against a CURATED registry is a corpus miss or original code,
    # never a verified "not a fork" — so the artefact has to say which question
    # was actually asked, and over how much. (#3311)
    assert art["candidatesConsidered"] == 1
    assert art["upstreamsChecked"] > 0
    assert "UNKNOWN, not clean" in art["coverageLimitation"]


def test_identified_fork_without_snapshot_says_it_was_not_compared():
    # A Pair fork is identified, but no UniswapV2Pair snapshot is vendored yet.
    # This used to write `changedHunks: []`, which beside a high `confidence`
    # renders as "verified identical" — the opposite of what happened. (#3503)
    from tests.test_fork_delta_baseid import PAIR_FORK

    art = run_fork_delta([("src/CustomPair.sol", PAIR_FORK)])
    assert art["forks"][0]["baseContract"] == "UniswapV2Pair"
    assert art["forks"][0]["snapshotAvailable"] is False
    assert "changedHunks" not in art["forks"][0]
    assert "no upstream snapshot" in art["forks"][0]["skippedReason"]


class TestValidate:
    def _init(self, tmp_path: Path) -> Path:
        out = tmp_path / "audit-output"
        init_output(out)
        return out

    def test_fresh_init_includes_fork_delta_and_passes(self, tmp_path):
        out = self._init(tmp_path)
        assert (out / "p1_fingerprinting" / "fork-delta.json").is_file()
        assert validate_audit_output(out)["errorCount"] == 0

    def test_valid_artefact_passes(self, tmp_path):
        out = self._init(tmp_path)
        fork = BASE.replace("decimals = 18;", "decimals = 6;")
        art = run_fork_delta([("src/Token.sol", fork)])
        (out / "p1_fingerprinting" / "fork-delta.json").write_text(json.dumps(art))
        assert validate_audit_output(out)["errorCount"] == 0

    def test_fork_missing_forkbase_flagged(self, tmp_path):
        out = self._init(tmp_path)
        (out / "p1_fingerprinting" / "fork-delta.json").write_text(
            json.dumps({"forks": [{"contract": "X"}], "reviewOrder": []}))
        result = validate_audit_output(out)
        assert any(i["path"] == "forks[0]" for i in result["issues"])

    def test_review_order_non_string_flagged(self, tmp_path):
        out = self._init(tmp_path)
        (out / "p1_fingerprinting" / "fork-delta.json").write_text(
            json.dumps({"forks": [], "reviewOrder": [{"bad": 1}]}))
        result = validate_audit_output(out)
        assert any(i["path"] == "reviewOrder[0]" for i in result["issues"])


def test_missing_snapshot_names_the_path_the_loader_reads():
    """The remediation in `skippedReason` has to be actionable.

    It used to interpolate `_base_path` — the contract's path *inside the
    upstream repo*, empty for every descriptor written without one — into
    "Vendor the base source under {}", so the reader was told to vendor the file
    under nothing at all, and to "allow the fetch to run" for a base that
    registers no repo and can never be fetched.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import sources_root
    from tests.test_fork_delta_baseid import PAIR_FORK

    art = run_fork_delta([("src/CustomPair.sol", PAIR_FORK)])
    reason = art["forks"][0]["skippedReason"]
    expected = sources_root() / "uniswap-v2-core@1.0.0" / "UniswapV2Pair.sol"
    assert str(expected) in reason
    assert "under  " not in reason
    # uniswap-v2-core registers no `repo` block, so no fetch can supply it.
    assert "snapshot-only" in reason
