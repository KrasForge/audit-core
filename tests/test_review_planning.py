"""Tests for Phase 2.2 — Review Planning and Prioritization."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

import pytest

from audit_core.models import ReviewQueueEntry, ThreatModel
from audit_core.phases.p2_threat_modeling.review_planning import (
    _boost_by_complexity,
    _build_review_queue,
    _classify_entry_point,
    _extract_entry_points,
    _extract_untested_paths,
    _generate_trace_specs,
    _run_solidity_metrics,
    _scope_filter_paths,
    run_review_planning,
)

# ── _classify_entry_point ──────────────────────────────────────────────────


class TestClassifyEntryPoint:
    def test_deposit_is_critical(self):
        p, tier = _classify_entry_point("deposit")
        assert p == 1
        assert "deposit" in tier.lower()

    def test_withdraw_is_critical(self):
        p, _ = _classify_entry_point("withdraw")
        assert p == 1

    def test_borrow_is_critical(self):
        p, _ = _classify_entry_point("borrow")
        assert p == 1

    def test_liquidate_is_critical(self):
        p, tier = _classify_entry_point("liquidate")
        assert p == 1
        assert "liquidat" in tier.lower()

    def test_upgrade_is_critical(self):
        p, _ = _classify_entry_point("upgradeTo")
        assert p == 1

    def test_pause_is_high_not_critical(self):
        # #997: bare pause/unpause is HIGH per doc 2.2, not CRITICAL.
        assert _classify_entry_point("pause")[0] == 2
        assert _classify_entry_point("unpause")[0] == 2
        # An emergency-pause is still critical (matches "emergency").
        assert _classify_entry_point("emergencyPause")[0] == 1

    def test_getprice_is_high_not_critical(self):
        # #997: getPrice valuation is HIGH; only price mutations are critical.
        assert _classify_entry_point("getPrice")[0] == 2
        assert _classify_entry_point("updatePrice")[0] == 1

    def test_sweep_is_critical(self):
        p, _ = _classify_entry_point("sweep")
        assert p == 1

    def test_preview_is_high(self):
        # This used to accept `p in (1, 2)` and note that "previewDeposit
        # contains 'deposit' → critical" — that *was* the bug: a pure-view
        # preview is HIGH preview math, never a CRITICAL value movement.
        # (#2552)
        p, tier = _classify_entry_point("previewDeposit")
        assert (p, tier) == (2, "preview math")

    def test_totalassets_is_high(self):
        p, _ = _classify_entry_point("totalAssets")
        assert p == 2

    def test_earned_is_high(self):
        p, _ = _classify_entry_point("earned")
        assert p == 2

    def test_random_function_is_medium(self):
        p, tier = _classify_entry_point("getBalance")
        assert p == 3
        assert tier == "medium"

    def test_case_insensitive(self):
        p, _ = _classify_entry_point("DEPOSIT")
        assert p == 1

    def test_underscore_stripped(self):
        p, _ = _classify_entry_point("delegate_call")
        assert p == 1

    def test_bridge_is_critical(self):
        p, _ = _classify_entry_point("bridgeReceive")
        assert p == 1

    def test_oracle_is_critical(self):
        p, _ = _classify_entry_point("updateOracle")
        assert p == 1

    def test_harvest_is_critical(self):
        p, _ = _classify_entry_point("harvest")
        assert p == 1


# ── _extract_entry_points ──────────────────────────────────────────────────


class TestExtractEntryPoints:
    def test_empty(self):
        assert _extract_entry_points({}, {}) == []

    def test_from_attack_surface(self):
        surface = {"attackSurface": [
            {"target": "deposit(uint256)", "rationale": "public", "priority": "high"},
        ]}
        result = _extract_entry_points(surface, {})
        assert len(result) == 1
        assert result[0]["entryPoint"] == "deposit(uint256)"

    def test_from_structural_fingerprint(self):
        fp = {"structuralFingerprints": [
            {"functionBoundaries": [{"name": "withdraw"}]}
        ]}
        result = _extract_entry_points({}, fp)
        assert len(result) == 1

    def test_from_abi_fingerprint(self):
        fp = {"abiFingerprints": [
            {"recoveredABI": [{"name": "deposit", "mutability": "nonpayable"}]}
        ]}
        result = _extract_entry_points({}, fp)
        assert len(result) == 1

    def test_view_function_skipped(self):
        fp = {"abiFingerprints": [
            {"recoveredABI": [{"name": "totalSupply", "mutability": "view"}]}
        ]}
        result = _extract_entry_points({}, fp)
        assert len(result) == 0


# ── _extract_untested_paths ────────────────────────────────────────────────


class TestExtractUntestedPaths:
    def test_empty(self):
        assert _extract_untested_paths({}) == []

    def test_from_coverage(self):
        surface = {"testCoverage": {
            "untestedCriticalPaths": ["path1"],
            "untestedPrivilegedFunctions": ["adminFn"],
            "zeroCoverage": ["unused"],
        }}
        result = _extract_untested_paths(surface)
        assert len(result) == 3


# ── _build_review_queue ────────────────────────────────────────────────────


class TestBuildReviewQueue:
    def test_empty(self):
        assert _build_review_queue([], [], []) == []

    def test_sorts_by_priority(self):
        eps = [
            {"entryPoint": "totalAssets", "accessControl": ""},  # high
            {"entryPoint": "deposit", "accessControl": "public"},  # critical
            {"entryPoint": "getBalance", "accessControl": ""},  # medium
        ]
        result = _build_review_queue(eps, [], [])
        assert result[0].priority <= result[-1].priority
        assert result[0].entryPoint == "deposit"

    def test_deduplicates(self):
        eps = [
            {"entryPoint": "deposit", "accessControl": ""},
            {"entryPoint": "deposit", "accessControl": "public"},
        ]
        result = _build_review_queue(eps, [], [])
        assert len(result) == 1

    def test_untested_paths_boosted(self):
        result = _build_review_queue([], [], ["getBalance"])
        assert len(result) == 1
        # getBalance normally is p3, boosted by -1 → p2
        assert result[0].priority == 2
        assert result[0].accessControl == "untested"

    def test_untested_path_elevates_existing_entry(self):
        # #998: an untested path that is also an entry point must elevate and
        # relabel the existing entry rather than being skipped.
        eps = [{"entryPoint": "deposit", "accessControl": "public"}]
        result = _build_review_queue(eps, [], ["deposit"])
        deposit = [e for e in result if e.entryPoint == "deposit"]
        assert len(deposit) == 1  # not duplicated
        assert deposit[0].accessControl == "untested"  # relabeled
        assert deposit[0].priority == 1  # critical, stays at top

    def test_risk_cluster_entries(self):
        clusters = [{"relatedBoundaries": ["Protocol ↔ oracle"]}]
        result = _build_review_queue([], clusters, [])
        assert len(result) == 1
        assert result[0].priority == 2


# ── _generate_trace_specs ──────────────────────────────────────────────────


class TestGenerateTraceSpecs:
    def test_empty(self):
        assert _generate_trace_specs([], {}) == []

    def test_deposit_match(self):
        eps = [{"entryPoint": "deposit"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "deposit"

    def test_withdraw_match(self):
        eps = [{"entryPoint": "withdraw"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "withdraw"

    def test_multiple_flows(self):
        eps = [
            {"entryPoint": "deposit"},
            {"entryPoint": "withdraw"},
            {"entryPoint": "borrow"},
        ]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 3

    def test_no_duplicate_flows(self):
        eps = [
            {"entryPoint": "deposit"},
            {"entryPoint": "deposit2"},
        ]
        result = _generate_trace_specs(eps, {})
        # Only one deposit trace
        assert len(result) == 1

    def test_sweep_match(self):
        eps = [{"entryPoint": "emergencySweep"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "emergency sweep"

    def test_upgrade_match(self):
        eps = [{"entryPoint": "upgradeTo"}]
        result = _generate_trace_specs(eps, {})
        assert len(result) == 1
        assert result[0].flow == "upgrade"


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunReviewPlanning:
    def test_empty_inputs(self, tmp_path):
        result = run_review_planning(tmp_path, {}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.reviewQueue == []
        assert result.traceSpecs == []

    def test_with_attack_surface(self, tmp_path):
        surface = {"attackSurface": [
            {"target": "deposit", "rationale": "public", "priority": "high"},
            {"target": "withdraw", "rationale": "public", "priority": "high"},
        ]}
        result = run_review_planning(tmp_path, {}, {}, surface, {}, output_dir=tmp_path)
        assert len(result.reviewQueue) >= 2
        assert len(result.traceSpecs) >= 2

    def test_preserves_existing(self, tmp_path):
        existing = {"protocol": "MyProto", "riskClusters": [{"name": "x", "relatedBoundaries": []}]}
        result = run_review_planning(tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.protocol == "MyProto"

    def test_preserves_external_state_dependencies(self, tmp_path):
        # phase 2.1.3 (environment_audit) writes externalStateDependencies before
        # 2.2 runs; the merge must NOT drop it. Without this field in the preserve
        # tuple the fresh ThreatModel re-emits the default [] and to_dict() clobbers
        # 2.1.3's output at the call sites (out = tm.copy(); out.update(to_dict())).
        ext_deps = [
            {"contract": "PriceOracle", "dependency": "Chainlink feed", "risk": "manipulation"},
        ]
        existing = {"protocol": "MyProto", "externalStateDependencies": ext_deps}
        result = run_review_planning(tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.externalStateDependencies == ext_deps
        # And it must survive the to_dict() serialization the call sites merge with.
        assert result.to_dict()["externalStateDependencies"] == ext_deps

    def test_saves_raw(self, tmp_path):
        run_review_planning(tmp_path, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*review-planning*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        surface = {"attackSurface": [{"target": "deposit", "rationale": "x", "priority": "high"}]}
        result = run_review_planning(tmp_path, {}, {}, surface, {}, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["reviewQueue"]) >= 1

    def test_untested_paths_elevated(self, tmp_path):
        surface = {
            "attackSurface": [],
            "testCoverage": {"untestedCriticalPaths": ["withdraw"]},
        }
        result = run_review_planning(tmp_path, {}, {}, surface, {}, output_dir=tmp_path)
        # withdraw is in untested → should be in queue
        entry_names = [e.entryPoint for e in result.reviewQueue]
        assert "withdraw" in entry_names


# ── _run_solidity_metrics ──────────────────────────────────────────────────

MOD = "audit_core.phases.p2_threat_modeling.review_planning"


class TestRunSolidityMetrics:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_no_sol_files(self, mock_which, tmp_path):
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_with_dict_output(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps({"Vault": {"complexity": 15}}),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {"Vault": 15}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_with_list_output(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps([{"name": "Token", "complexity": 8}]),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {"Token": 8}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_invalid_json(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="not json", stderr="")
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_list_of_scalars_no_crash(self, mock_which, mock_run, tmp_path):
        # A top-level JSON array of scalars (e.g. a bare file list) must not raise
        # AttributeError (item.get on a str) and abort run_review_planning — the
        # list branch skips non-dict elements and degrades to {}.
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps(["Vault.sol", "Token.sol"]),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {}

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value="/usr/bin/solidity-code-metrics")
    def test_mixed_list_scalars_and_dicts(self, mock_which, mock_run, tmp_path):
        # Non-dict entries are skipped; valid dict entries are still extracted.
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps(["noise", {"name": "Vault", "complexity": 12}, 42]),
            stderr="",
        )
        result = _run_solidity_metrics(tmp_path, tmp_path)
        assert result == {"Vault": 12}


# ── _boost_by_complexity ──────────────────────────────────────────────────


class TestBoostByComplexity:
    def test_empty_complexity(self):
        queue = [ReviewQueueEntry(priority=3, entryPoint="deposit")]
        result = _boost_by_complexity(queue, {})
        assert result[0].priority == 3

    def test_high_complexity_boosts(self):
        queue = [
            ReviewQueueEntry(priority=3, entryPoint="Vault.deposit"),
            ReviewQueueEntry(priority=3, entryPoint="Token.transfer"),
        ]
        complexity = {"Vault": 20, "Token": 2}
        result = _boost_by_complexity(queue, complexity)
        vault_entry = [e for e in result if "Vault" in e.entryPoint][0]
        assert vault_entry.priority < 3

    def test_already_priority_1_not_boosted(self):
        queue = [ReviewQueueEntry(priority=1, entryPoint="Vault")]
        complexity = {"Vault": 50}
        result = _boost_by_complexity(queue, complexity)
        assert result[0].priority == 1

    def test_sorted_after_boost(self):
        queue = [
            ReviewQueueEntry(priority=3, entryPoint="LowComplex"),
            ReviewQueueEntry(priority=3, entryPoint="HighComplex"),
        ]
        complexity = {"HighComplex": 30, "LowComplex": 1}
        result = _boost_by_complexity(queue, complexity)
        assert result[0].priority <= result[-1].priority


# ── orchestrator with skip_tools ──────────────────────────────────────────


class TestRunReviewPlanningNewFeatures:
    # #2543: both tests below asserted nothing but `isinstance(result,
    # ThreatModel)` — a condition `run_review_planning` satisfies
    # unconditionally. Deleting the complexity boost entirely, or inverting the
    # `skip_tools` switch so `--skip-tools` shelled out to solidity-code-metrics
    # and mkdir'd inside the audited repo, both left the suite green. They now
    # assert the behaviour they claim to cover.

    # `Vault.totalAssets` classifies P2 (a HIGH valuation function); the boost
    # only moves entries with `priority > 1`, so a P1 entry point could never
    # show the effect at all.
    _SURFACE = {
        "attackSurface": [{"target": "Vault.totalAssets"}],
        "testCoverage": {},
    }

    def _priority_of(self, result, entry_point):
        return next(e.priority for e in result.reviewQueue
                    if e.entryPoint == entry_point)

    @patch(f"{MOD}._run_solidity_metrics", return_value={"Vault": 20})
    def test_skip_tools_runs_no_metrics_and_writes_no_tool_dir(
        self, mock_metrics, tmp_path,
    ):
        # `--skip-tools` must not shell out to solidity-code-metrics, and must
        # not create `review-tools/` — the un-skipped path mkdirs that inside
        # the audited repo when no output_dir is given. (#2543)
        result = run_review_planning(
            tmp_path, {}, {}, self._SURFACE, {},
            output_dir=tmp_path, skip_tools=True,
        )
        mock_metrics.assert_not_called()
        assert not (tmp_path / "review-tools").exists()
        # …and the queue is left unprioritised by complexity.
        assert self._priority_of(result, "Vault.totalAssets") == 2

    @patch(f"{MOD}._run_solidity_metrics", return_value={"Vault": 20})
    def test_complexity_boost_raises_priority_of_complex_contract(
        self, mock_metrics, tmp_path,
    ):
        # The complexity-driven prioritisation is the whole point of the
        # un-skipped path: a high-complexity contract must be pulled ahead in
        # the review queue. Replacing the `_boost_by_complexity` call with
        # `pass` used to change nothing observable. (#2543)
        result = run_review_planning(
            tmp_path, {}, {}, self._SURFACE, {},
            output_dir=tmp_path, skip_tools=False,
        )
        mock_metrics.assert_called_once()
        assert self._priority_of(result, "Vault.totalAssets") == 1

    @patch(f"{MOD}._run_solidity_metrics", return_value={})
    def test_no_complexity_data_leaves_priorities_untouched(
        self, mock_metrics, tmp_path,
    ):
        # Baseline for the test above — without metrics the same entry point
        # stays at its classified priority, so the boost is what moved it.
        # (#2543)
        result = run_review_planning(
            tmp_path, {}, {}, self._SURFACE, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert self._priority_of(result, "Vault.totalAssets") == 2


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_rp_subcommand_exists(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "rp", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_review_planning_alias(self):
        import sys
        from unittest.mock import patch

        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "review-planning", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0


def test_core_value_entrypoints_are_critical() -> None:
    # swap/stake and price-write verbs previously defaulted to MEDIUM (P3);
    # they are core value/oracle mutations and must rank P1.
    for fn in ("swap", "swapExactTokensForTokens", "stake", "unstake",
               "setPrice", "pushPrice", "transmit"):
        assert _classify_entry_point(fn)[0] == 1, fn
    # a plain getter stays low priority
    assert _classify_entry_point("getBalance")[0] == 3


def test_preview_functions_reach_the_high_tier() -> None:
    # `_CRITICAL_KEYWORDS` is scanned first and matches bare substrings, so
    # deposit/mint/withdraw/redeem swallowed the four `preview*` HIGH entries
    # and pure-view ERC-4626 previews were queued as CRITICAL — burning the
    # auditor's top review slots on functions that move no value. (#2552)
    for fn in ("previewDeposit", "previewMint", "previewWithdraw",
               "previewRedeem", "preview_redeem"):
        assert _classify_entry_point(fn) == (2, "preview math"), fn


def test_refining_high_keyword_does_not_downgrade_real_mutations() -> None:
    # The preview fix must only apply when the HIGH keyword *contains* the
    # matched critical keyword. `execute`/`pause` are HIGH but are not
    # superstrings of `swap`/`emergency`, so value movement and the
    # emergency path documented in `_CRITICAL_KEYWORDS` stay P1. (#2552)
    assert _classify_entry_point("executeSwap")[0] == 1
    assert _classify_entry_point("emergencyPause")[0] == 1
    assert _classify_entry_point("deposit") == (1, "deposit/mint")
    assert _classify_entry_point("redeem")[0] == 1
    # …and a HIGH keyword that matches no critical keyword is unaffected.
    assert _classify_entry_point("convertToShares") == (2, "preview math")


def test_complexity_boost_prefers_the_most_specific_contract_name() -> None:
    # `_boost_by_complexity` broke on the *first* substring-matching contract
    # name, so `Vault` (score 1) shadowed `VaultManager` (score 40) and the
    # genuinely complex contract never got boosted — an auditor's queue
    # ordering silently depended on metrics-JSON key order. (#2534)
    for complexity in ({"Vault": 1, "VaultManager": 40},
                       {"VaultManager": 40, "Vault": 1}):
        queue = [ReviewQueueEntry(priority=3, entryPoint="VaultManager.deposit")]
        result = _boost_by_complexity(queue, complexity)
        assert result[0].priority == 2, complexity


def test_complexity_boost_does_not_borrow_a_prefix_contracts_score() -> None:
    # The converse of the above: an entry point belonging to the *simple*
    # contract must not be boosted by a longer, more complex name that merely
    # shares its prefix. (#2534)
    for complexity in ({"Vault": 40, "VaultManager": 1},
                       {"VaultManager": 1, "Vault": 40}):
        queue = [ReviewQueueEntry(priority=3, entryPoint="VaultManager.deposit")]
        result = _boost_by_complexity(queue, complexity)
        assert result[0].priority == 3, complexity


def test_complexity_boost_matches_bare_entry_point_to_its_own_contract() -> None:
    # A bare `Vault` entry point must resolve to the `Vault` metrics key, not
    # to `VaultManager` via the reverse containment fallback — the fallback
    # only applies when no metrics key is contained in the entry point.
    # (#2534)
    queue = [ReviewQueueEntry(priority=3, entryPoint="Vault")]
    result = _boost_by_complexity(queue, {"Vault": 1, "VaultManager": 40})
    assert result[0].priority == 3
    # With no exact key, the reverse containment still supplies a score.
    queue = [ReviewQueueEntry(priority=3, entryPoint="Vault")]
    result = _boost_by_complexity(queue, {"VaultManager": 40, "Token": 1})
    assert result[0].priority == 2


def test_unlabeled_function_boundary_falls_back_to_its_selector() -> None:
    # `FunctionBoundary.name` is always serialised (dataclass default ""), so
    # the old `fb.get("name", fb.get("selector", ""))` default never fired and
    # every boundary of a contract with no recovered ABI was dropped — an
    # unverified on-chain target contributed zero entry points to the review
    # queue while looking like it had none. (#3221)
    fp = {"structuralFingerprints": [
        {"functionBoundaries": [
            {"offset": 0, "selector": "a9059cbb", "name": "",
             "entryBlock": 48, "exitBlocks": []},
        ]}
    ]}
    result = _extract_entry_points({}, fp)
    assert [e["entryPoint"] for e in result] == ["0xa9059cbb"]
    assert result[0]["unnamed"] is True


def test_labeled_boundary_keeps_its_name_and_stays_classifiable() -> None:
    # The selector fallback must not shadow a recovered ABI name: a labeled
    # boundary keeps its function name (and therefore its priority tier).
    # (#3221)
    fp = {"structuralFingerprints": [
        {"functionBoundaries": [
            {"selector": "b6b55f25", "name": "deposit", "entryBlock": 64},
        ]}
    ]}
    result = _extract_entry_points({}, fp)
    assert result[0]["entryPoint"] == "deposit"
    assert result[0]["unnamed"] is False
    queue = _build_review_queue(result, [], [])
    assert queue[0].priority == 1


def test_boundary_with_neither_name_nor_selector_is_dropped() -> None:
    # A boundary that carries no identity at all is still nothing to review —
    # the fallback must not queue an empty entry point. (#3221)
    fp = {"structuralFingerprints": [
        {"functionBoundaries": [{"offset": 0, "name": "", "selector": ""}]}
    ]}
    assert _extract_entry_points({}, fp) == []


def test_selector_only_entry_point_is_not_tiered_off_hex_digits() -> None:
    # A bare selector has no semantics to classify: "fee" is spelled from hex
    # digits, so keyword tiering would promote `0x1feeab12` to CRITICAL out of
    # coincidence and burn a top review slot on a guess. (#3221)
    fp = {"structuralFingerprints": [
        {"functionBoundaries": [
            {"selector": "1feeab12", "name": "", "entryBlock": 32},
        ]}
    ]}
    entries = _extract_entry_points({}, fp)
    assert entries[0]["entryPoint"] == "0x1feeab12"
    queue = _build_review_queue(entries, [], [])
    assert [(e.priority, e.entryPoint) for e in queue] == [(3, "0x1feeab12")]


# ── scope.json bounds the queue to the audited tree (#3301) ────────────────

class TestScopeFilter:
    """`run_review_planning` never took a scope, so anything in the coverage
    block became a review target.

    On a real run ``environment.json`` had been generated against a reconstructed
    dependency workspace, so its ``zeroCoverage`` listed 21 ``node_modules/``
    files — and 21 of the resulting 76 review-queue entries pointed a reviewer at
    dependency code that was not in scope, presented identically to the audited
    contracts. ``surface_sweep`` already filtered itself (#2483) and was
    unaffected on the same run.
    """

    ATTACK_SURFACE = {"testCoverage": {"zeroCoverage": [
        "contracts/PrizePool.sol",
        "contracts/Ticket.sol",
        "node_modules/@openzeppelin/contracts/token/ERC20/SafeERC20.sol",
        "node_modules/@pooltogether/fixed-point/contracts/FixedPoint.sol",
    ]}}
    SCOPE = {"inScope": ["contracts/PrizePool.sol", "contracts/Ticket.sol"],
             "outOfScope": ["node_modules/"]}

    def _queue(self, tmp_path, scope):
        result = run_review_planning(
            tmp_path, {}, {}, self.ATTACK_SURFACE, {}, scope=scope, skip_tools=True,
        )
        return result, [e.entryPoint for e in result.reviewQueue]

    def test_dependency_paths_are_dropped(self, tmp_path) -> None:
        _, eps = self._queue(tmp_path, self.SCOPE)
        assert not [e for e in eps if "node_modules" in e]
        assert set(eps) == {"contracts/PrizePool.sol", "contracts/Ticket.sol"}

    def test_the_drop_is_recorded_in_notes(self, tmp_path) -> None:
        """A scoped run must be distinguishable from an unscoped one."""
        result, _ = self._queue(tmp_path, self.SCOPE)
        assert "scope.json applied: 2 of 4 untested path(s) in scope, 2 dropped" in (
            result.notes
        )

    def test_no_scope_keeps_current_behaviour(self, tmp_path) -> None:
        """An absent scope must not start silently dropping work."""
        result, eps = self._queue(tmp_path, None)
        assert len([e for e in eps if "node_modules" in e]) == 2
        assert "scope.json applied" not in (result.notes or "")

    def test_an_empty_scope_is_not_treated_as_exclude_everything(
        self, tmp_path,
    ) -> None:
        result, eps = self._queue(tmp_path, {"inScope": [], "outOfScope": []})
        assert len(eps) == 4
        assert "scope.json applied" not in (result.notes or "")

    def test_notes_from_the_existing_threat_model_are_not_clobbered(
        self, tmp_path,
    ) -> None:
        """The scope note is appended after the existing-notes restore."""
        result = run_review_planning(
            tmp_path, {}, {}, self.ATTACK_SURFACE, {"notes": "prior note"},
            scope=self.SCOPE, skip_tools=True,
        )
        assert "prior note" in result.notes
        assert "scope.json applied" in result.notes


class TestScopeFilterPaths:
    """Semantics deliberately identical to surface_sweep._scope_filter (#2483)."""

    def test_out_of_scope_wins_over_in_scope(self) -> None:
        kept, note = _scope_filter_paths(
            ["contracts/test/Mock.sol"],
            {"inScope": ["contracts/"], "outOfScope": ["contracts/test/"]},
        )
        assert kept == []
        assert "1 of 1" not in note and "0 of 1" in note

    def test_null_lists_are_tolerated(self) -> None:
        """An explicit JSON null reaches .get as None, not as an absent key."""
        kept, note = _scope_filter_paths(
            ["a.sol"], {"inScope": None, "outOfScope": None},
        )
        assert kept == ["a.sol"]
        assert note == ""

    def test_non_string_entries_are_ignored(self) -> None:
        kept, _ = _scope_filter_paths(
            ["contracts/A.sol"], {"inScope": ["contracts/", 42, None, ""]},
        )
        assert kept == ["contracts/A.sol"]

    def test_substring_match_not_exact(self) -> None:
        """Matches on relative-path substrings, as select_sol_sources does."""
        kept, _ = _scope_filter_paths(
            ["src/contracts/PrizePool.sol"], {"inScope": ["contracts/PrizePool.sol"]},
        )
        assert kept == ["src/contracts/PrizePool.sol"]
