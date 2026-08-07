"""`visualizations.json` has five writers and each rewrites the whole file. (#3504)

Three of them carried the other fields forward from a HAND-MAINTAINED list of
field names, and entries were missing from those lists, so on one target:

    after storage_layout_viz    storageMaps 6   storageSlotMap 6 keys
    after storage_slot_map      storageMaps 0   storageSlotMap 6 keys
    after bytecode_arch_viz     storageMaps 0   storageSlotMap 0 keys

`storage_layout_viz` had resolved six real storage maps. Getting them back meant
re-running it LAST, which makes the correct content of the artefact a function of
tool ordering rather than of the target.
"""

from __future__ import annotations

import dataclasses

from audit_core.models import StorageMapEntry, Visualizations
from audit_core.phases.p1_fingerprinting._viz_merge import merge_visualizations


def _maps(n: int) -> list[StorageMapEntry]:
    return [StorageMapEntry(tool="sol2uml", contract=f"C{i}") for i in range(n)]


class TestTheFieldSetIsDerivedNotRemembered:
    """The three lists this replaced each omitted a different pair of fields.
    A list derived from the dataclass cannot have that failure."""

    def test_every_content_field_is_carried_forward(self):
        existing = {}
        for f in dataclasses.fields(Visualizations):
            if f.name in ("notes", "writtenBy"):
                continue
            existing[f.name] = (
                {"slot0": "x"} if f.name == "storageSlotMap"
                else [{"tool": "prior"}]
            )
        out = merge_visualizations(existing, Visualizations()).to_dict()
        for key, value in existing.items():
            assert out[key], f"{key} was dropped"
            if isinstance(value, dict):
                assert out[key] == value

    def test_a_new_model_field_needs_no_edit_here(self):
        # The guard for the class of bug: every declared field participates.
        names = {f.name for f in dataclasses.fields(Visualizations)}
        existing = {n: [{"tool": "prior"}] for n in names
                    if n not in ("notes", "writtenBy", "storageSlotMap")}
        out = merge_visualizations(existing, Visualizations())
        for name in existing:
            assert getattr(out, name), name


class TestAProducerWithNothingToSayDestroysNothing:
    """`bytecode_arch_viz` on a source-only target has nothing to contribute at
    all — it correctly self-reports that — and it zeroed both storage fields.
    Writing zero is never a valid way to express "not applicable"."""

    def test_an_empty_run_keeps_the_prior_value(self):
        existing = Visualizations(
            storageMaps=_maps(6), storageSlotMap={"C": {"0": "owner"}},
        ).to_dict()
        out = merge_visualizations(existing, Visualizations())
        assert len(out.storageMaps) == 6
        assert out.storageSlotMap == {"C": {"0": "owner"}}

    def test_a_populated_run_wins_over_the_prior_value(self):
        existing = Visualizations(storageMaps=_maps(6)).to_dict()
        out = merge_visualizations(existing, Visualizations(storageMaps=_maps(2)))
        assert len(out.storageMaps) == 2


class TestTheArtifactDoesNotDependOnToolOrder:
    """The stated regression test: run A then B, and B then A, and compare."""

    def _sequence(self, order):
        state: dict = {}
        for producer, produced in order:
            state = merge_visualizations(
                state, produced(), producer=producer).to_dict()
        return state

    def test_both_orders_agree(self):
        layout = ("storage_layout_viz", lambda: Visualizations(storageMaps=_maps(6)))
        slots = ("storage_slot_map",
                 lambda: Visualizations(storageSlotMap={"C": {"0": "owner"}}))
        bytecode = ("bytecode_arch_viz", lambda: Visualizations())

        forward = self._sequence([layout, slots, bytecode])
        backward = self._sequence([bytecode, slots, layout])
        assert forward == backward
        assert len(forward["storageMaps"]) == 6
        assert forward["storageSlotMap"] == {"C": {"0": "owner"}}

    def test_the_reported_three_step_sequence_loses_nothing(self):
        state = self._sequence([
            ("storage_layout_viz", lambda: Visualizations(storageMaps=_maps(6))),
            ("storage_slot_map",
             lambda: Visualizations(storageSlotMap={"C": {"0": "owner"}})),
            ("bytecode_arch_viz", lambda: Visualizations()),
        ])
        assert len(state["storageMaps"]) == 6
        assert len(state["storageSlotMap"]) == 1


class TestProvenanceMakesAClobberLegible:
    """Which tool last wrote each key, in the artefact, so it does not have to
    be reconstructed by re-running tools in a different order."""

    def test_each_key_names_its_producer(self):
        state = merge_visualizations(
            {}, Visualizations(storageMaps=_maps(1)),
            producer="storage_layout_viz").to_dict()
        assert state["writtenBy"]["storageMaps"] == "storage_layout_viz"

    def test_a_later_producer_that_writes_nothing_does_not_claim_the_key(self):
        state = merge_visualizations(
            {}, Visualizations(storageMaps=_maps(1)),
            producer="storage_layout_viz").to_dict()
        state = merge_visualizations(
            state, Visualizations(), producer="bytecode_arch_viz").to_dict()
        assert state["writtenBy"]["storageMaps"] == "storage_layout_viz"

    def test_an_overwrite_is_recorded(self):
        state = merge_visualizations(
            {}, Visualizations(storageMaps=_maps(1)),
            producer="storage_layout_viz").to_dict()
        state = merge_visualizations(
            state, Visualizations(storageMaps=_maps(3)),
            producer="viz_arch_extraction").to_dict()
        assert state["writtenBy"]["storageMaps"] == "viz_arch_extraction"


class TestMalformedInput:
    def test_no_existing_artifact_is_fine(self):
        assert merge_visualizations(None, Visualizations()).storageMaps == []

    def test_a_non_dict_provenance_block_is_ignored(self):
        out = merge_visualizations(
            {"writtenBy": "nope"}, Visualizations(storageMaps=_maps(1)),
            producer="p")
        assert out.writtenBy == {"storageMaps": "p"}

    def test_an_entry_with_unknown_keys_survives_verbatim(self):
        out = merge_visualizations(
            {"storageMaps": [{"tool": "x", "futureKey": 1}]}, Visualizations())
        assert out.to_dict()["storageMaps"] == [{"tool": "x", "futureKey": 1}]
