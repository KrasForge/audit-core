"""Sample provenance for the dynamic invariant miner (#3353, #3354).

The miner was complete and had exactly one supplier: the Foundry fuzz lane.
These cover the two on-chain suppliers, the transition model that lets what they
produce actually be promoted, and the discipline all of it inherits — every seed
stays a candidate, and a range over which nothing moved says so.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.logic.absint.invariant_synth import mine, synthesized_seeds
from audit_core.phases.p3_automated_triage.taint import state_writes_by_function
from audit_core.phases.p5_dynamic_analysis.invariant_samples import (
    SampleSet,
    _merge_coherent,
    changed_surface_cells,
    collect_block_delta_samples,
    collect_fork_history_samples,
    derivation_supply,
    gather_state_samples,
    parse_prestate_post,
    prioritise_over_changed_surface,
    samples_from_block_deltas,
    samples_from_fork_history,
    slot_names_from_layout,
)

NAMES = {"0": "fees", "1": "totalAssets"}


def _readings(*pairs: tuple[int, int, int]) -> list[dict]:
    return [
        {"block": block, "slots": {"0": hex(fees), "1": hex(assets)}}
        for block, fees, assets in pairs
    ]


class TestBlockDeltas:
    def test_named_ordered_samples(self):
        out = samples_from_block_deltas(
            _readings((12, 3, 100), (10, 1, 100)), slot_names=NAMES)
        assert out.status == "run"
        assert out.samples == (
            {"fees": 1, "totalAssets": 100}, {"fees": 3, "totalAssets": 100})
        assert out.ordered is True

    def test_the_block_height_is_never_a_sample_cell(self):
        out = samples_from_block_deltas(_readings((10, 1, 5), (11, 2, 5)))
        # Mining "block is non-decreasing" would be a property of the chain
        # reported as a property of the protocol.
        assert all("block" not in s for s in out.samples)

    def test_a_slot_the_layout_does_not_name_keeps_a_synthetic_name(self):
        out = samples_from_block_deltas(_readings((1, 1, 2), (2, 3, 2)))
        assert set(out.cells) == {"slot_0", "slot_1"}

    def test_a_cell_missing_from_one_reading_is_dropped_and_reported(self):
        readings = [
            {"block": 1, "slots": {"0": "0x1", "1": "0x2"}},
            {"block": 2, "slots": {"0": "0x3"}},
        ]
        out = samples_from_block_deltas(readings, slot_names=NAMES)
        assert out.cells == ("fees",)
        assert out.droppedCells == ("totalAssets",)
        assert "not present in every observation" in out.notes

    def test_a_growing_fee_accumulator_yields_a_monotonicity_seed(self):
        out = samples_from_block_deltas(
            _readings((1, 0, 100), (2, 5, 100), (3, 9, 100)), slot_names=NAMES)
        seeds = synthesized_seeds(list(out.samples), ordered=out.ordered)
        assert any(s["invariant"] == "fees is non-decreasing" for s in seeds)

    def test_a_decreasing_accumulator_yields_no_monotonicity_seed(self):
        out = samples_from_block_deltas(
            _readings((1, 0, 100), (2, 9, 100), (3, 4, 100)), slot_names=NAMES)
        seeds = synthesized_seeds(list(out.samples), ordered=out.ordered)
        assert not any("non-decreasing" in s["invariant"] for s in seeds)

    def test_every_seed_stays_unverified(self):
        out = samples_from_block_deltas(
            _readings((1, 0, 100), (2, 5, 100)), slot_names=NAMES)
        seeds = synthesized_seeds(list(out.samples), ordered=out.ordered)
        assert seeds and all(s["verified"] is False for s in seeds)

    def test_a_range_where_nothing_moved_reports_no_trend(self):
        out = samples_from_block_deltas(
            _readings((1, 7, 100), (2, 7, 100), (3, 7, 100)), slot_names=NAMES)
        assert out.trending is False
        assert "no trend observed" in out.notes
        # And the miner declines rather than reporting a spurious constant.
        assert mine(list(out.samples)).status == "skipped"

    def test_no_readable_word_is_skipped_not_empty(self):
        out = samples_from_block_deltas([{"block": 1, "slots": {"0": "zzz"}}])
        assert out.status == "skipped"
        assert out.skippedReason


class TestForkHistory:
    def test_diffs_are_folded_onto_the_baseline(self):
        out = samples_from_fork_history(
            {"0": "0x0", "1": "0xa"},
            [{"tx": "0xaa", "post": {"0": "0x2"}},
             {"tx": "0xbb", "post": {"0": "0x4"}}],
            slot_names=NAMES,
        )
        assert out.samples == (
            {"fees": 0, "totalAssets": 10},
            {"fees": 2, "totalAssets": 10},
            {"fees": 4, "totalAssets": 10},
        )

    def test_a_slot_outside_the_baseline_contributes_no_cell(self):
        out = samples_from_fork_history(
            {"0": "0x0"}, [{"tx": "0xaa", "post": {"0": "0x1", "9": "0xff"}}],
            slot_names=NAMES)
        assert out.cells == ("fees",)

    def test_no_baseline_is_skipped(self):
        out = samples_from_fork_history({}, [{"tx": "0xaa", "post": {"0": "0x1"}}])
        assert out.status == "skipped"
        assert "baseline" in out.skippedReason

    def test_history_the_fuzz_lane_could_not_have_produced(self):
        # Two years of mainnet where totalAssets never fell below totalSupply.
        out = samples_from_fork_history(
            {"0": "0x64", "1": "0x64"},
            [{"tx": f"0x{i:02x}", "post": {"0": hex(100 + i)}} for i in range(1, 5)],
            slot_names={"0": "totalAssets", "1": "totalSupply"},
        )
        seeds = synthesized_seeds(list(out.samples), ordered=out.ordered)
        assert any(s["invariant"] == "totalSupply <= totalAssets" for s in seeds)
        assert all(s["verified"] is False for s in seeds)


class TestPrestateTrace:
    RAW = json.dumps({
        "result": {
            "pre": {"0xabc": {"storage": {"0x0": "0x1"}}},
            "post": {"0xABC": {"storage": {"0x0": "0x2"}}},
        }
    })

    def test_post_storage_is_recovered_case_insensitively(self):
        assert parse_prestate_post(self.RAW, "0xabc") == {"0x0": "0x2"}

    def test_a_transaction_touching_nothing_is_an_empty_dict(self):
        raw = json.dumps({"pre": {}, "post": {}})
        assert parse_prestate_post(raw, "0xabc") == {}

    def test_unusable_output_is_none_not_empty(self):
        # None means "not replayed"; {} means "replayed, touched nothing".
        assert parse_prestate_post("not json", "0xabc") is None
        assert parse_prestate_post("", "0xabc") is None


class TestDegradation:
    def test_block_deltas_no_op_without_cast(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "audit_core.phases.p5_dynamic_analysis.invariant_samples.which",
            lambda _n: False)
        out = collect_block_delta_samples(
            tmp_path, address="0x" + "ab" * 20, slots=["0"], blocks=[1],
            rpc_url="http://rpc")
        assert out.status == "skipped"
        assert "cast" in out.skippedReason

    def test_block_deltas_no_op_without_an_archival_rpc(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "audit_core.phases.p5_dynamic_analysis.invariant_samples.which",
            lambda _n: True)
        out = collect_block_delta_samples(
            tmp_path, address="0x" + "ab" * 20, slots=["0"], blocks=[1])
        assert out.status == "skipped"
        assert "archival" in out.skippedReason

    def test_fork_history_no_op_without_an_address(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            "audit_core.phases.p5_dynamic_analysis.invariant_samples.which",
            lambda _n: True)
        out = collect_fork_history_samples(
            tmp_path, address="", slots=["0"], tx_hashes=["0xaa"],
            rpc_url="http://rpc")
        assert out.status == "skipped"
        assert "address" in out.skippedReason

    def test_skip_tools_is_honoured(self, tmp_path):
        out = collect_fork_history_samples(
            tmp_path, address="0x" + "ab" * 20, slots=["0"], tx_hashes=["0xaa"],
            rpc_url="http://rpc", skip_tools=True)
        assert out.status == "skipped"


class TestLayout:
    def test_slot_names_come_from_the_storage_map(self):
        viz = {"storageMaps": [
            {"contract": "Vault", "slots": [
                {"slot": "0", "label": "fees"},
                {"slot": "1", "name": "totalAssets"},
            ]},
        ]}
        assert slot_names_from_layout(viz) == {"0": "fees", "1": "totalAssets"}

    def test_a_contract_filter_keeps_slot_zero_unambiguous(self):
        viz = {"storageMaps": [
            {"contract": "Other", "slots": [{"slot": "0", "label": "wrong"}]},
            {"contract": "Vault", "slots": [{"slot": "0", "label": "fees"}]},
        ]}
        assert slot_names_from_layout(viz, "Vault") == {"0": "fees"}

    def test_a_missing_map_is_empty_not_an_error(self):
        assert slot_names_from_layout(None) == {}
        assert slot_names_from_layout({"storageMaps": "nope"}) == {}


FORK_DELTA = {
    "forks": [{
        "file": "src/Vault.sol",
        "changedHunks": [
            {"snippet": "fees += amount;", "noise": False},
            {"snippet": "// renamed totalHoldings", "noise": True},
        ],
    }],
}


class TestChangedSurface:
    def test_identifiers_come_from_the_non_noise_hunks(self):
        cells = changed_surface_cells(FORK_DELTA)
        assert "fees" in cells
        assert "totalHoldings" not in cells

    def test_seeds_over_the_changed_surface_rank_first(self):
        seeds = [
            {"invariant": "totalAssets >= totalSupply"},
            {"invariant": "fees >= 0"},
        ]
        ranked = prioritise_over_changed_surface(
            seeds, changed_surface_cells(FORK_DELTA))
        assert ranked[0]["invariant"] == "fees >= 0"
        assert ranked[0]["changedSurface"] == ["fees"]
        # Ranking only: nothing is dropped.
        assert len(ranked) == 2

    def test_no_fork_delta_leaves_the_order_alone(self):
        seeds = [{"invariant": "a >= b"}, {"invariant": "c >= d"}]
        assert prioritise_over_changed_surface(seeds, frozenset()) == seeds


VAULT = """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public fees;
    uint256 public totalAssets;
    function deposit(uint256 amount) external { totalAssets += amount; }
    function accrue(uint256 f) external { fees += f; }
    function preview(uint256 x) external view returns (uint256) { return x; }
}
"""


class TestWriteModel:
    def test_each_function_reports_the_cells_it_writes(self):
        writes = state_writes_by_function([("src/Vault.sol", VAULT)])
        assert writes["deposit"] == ["totalAssets"]
        assert writes["accrue"] == ["fees"]

    def test_a_read_only_function_contributes_no_transition(self):
        assert "preview" not in state_writes_by_function([("src/Vault.sol", VAULT)])


class TestSupply:
    def test_every_supplier_reports_even_when_it_produced_nothing(self, tmp_path):
        supply = gather_state_samples(tmp_path, tmp_path)
        sources = {s.source for s in supply.suppliers}
        assert sources == {"forge-fuzz", "fork-history", "block-deltas"}
        assert all(s.skippedReason for s in supply.suppliers)

    def test_forge_json_under_raw_is_read(self, tmp_path):
        raw = tmp_path / "p5_dynamic_analysis" / "raw"
        raw.mkdir(parents=True)
        (raw / "forge.json").write_text(json.dumps({
            "src/V.t.sol:VTest": {"test_results": {"testFoo": {"decoded_logs": [
                "fees: 1", "totalAssets: 100", "fees: 2", "totalAssets: 100",
            ]}}},
        }))
        supply = gather_state_samples(tmp_path, tmp_path)
        forge = next(s for s in supply.suppliers if s.source == "forge-fuzz")
        assert forge.status == "run"
        assert len(forge.samples) == 2

    def test_ordered_is_false_once_an_unordered_supplier_contributes(self, tmp_path):
        raw = tmp_path / "raw"
        raw.mkdir(parents=True)
        (raw / "forge.json").write_text(json.dumps({
            "a:B": {"test_results": {"t": {"decoded_logs": ["x: 1", "x: 2"]}}},
        }))
        supply = gather_state_samples(tmp_path, tmp_path)
        assert supply.ordered is False

    def test_a_txt_raw_file_holding_forge_json_is_read(self, tmp_path):
        # runner.save_raw pins the extension to .txt whatever the content is.
        raw = tmp_path / "raw"
        raw.mkdir(parents=True)
        (raw / "forge.txt").write_text(json.dumps({
            "a:B": {"test_results": {"t": {"decoded_logs": ["x: 1", "x: 2"]}}},
        }))
        supply = gather_state_samples(tmp_path, tmp_path)
        assert len(supply.samples) == 2

    def test_suppliers_with_different_vocabularies_are_not_merged(self):
        fuzz = SampleSet(
            samples=({"totalAssets": 1, "totalSupply": 1},
                     {"totalAssets": 2, "totalSupply": 2}),
            source="forge-fuzz", status="run", distinctStates=2,
            cells=("totalAssets", "totalSupply"))
        chain = SampleSet(
            samples=({"fees": 1},), source="block-deltas", status="run",
            distinctStates=1, cells=("fees",), ordered=True)
        merged = _merge_coherent([fuzz, chain])
        # Merging would leave the intersection {} and delete both relations.
        assert merged.samples == fuzz.samples
        dropped = next(s for s in merged.suppliers if s.source == "block-deltas")
        assert "not merged into the mined set" in dropped.notes

    def test_same_vocabulary_suppliers_do_merge(self):
        a = SampleSet(samples=({"fees": 1},), source="a", status="run",
                      distinctStates=1, cells=("fees",), ordered=True)
        b = SampleSet(samples=({"fees": 2},), source="b", status="run",
                      distinctStates=1, cells=("fees",), ordered=True)
        merged = _merge_coherent([a, b])
        assert len(merged.samples) == 2
        assert merged.ordered is True

    def test_derivation_supply_carries_samples_writes_and_seeds(self, tmp_path):
        supply, writes, seeds, changed = derivation_supply(
            Path(tmp_path), Path(tmp_path), [("src/Vault.sol", VAULT)],
            fork_delta=FORK_DELTA)
        assert writes["accrue"] == ["fees"]
        assert changed
        assert isinstance(seeds, list)
        assert supply.to_dict()["suppliers"]
