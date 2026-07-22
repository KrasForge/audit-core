"""Protocol state-machine → Quint model scaffold (#2083)."""

from __future__ import annotations

from audit_core.modelcheck.scaffold import (
    Transition,
    scaffold_from_artifact,
    scaffold_spec,
    transitions_from_artifact,
)


class TestScaffoldSpec:
    def test_module_and_state_var(self):
        spec = scaffold_spec("Vault", ["Open", "Paused"],
                             [Transition("pause", "Open", "Paused")])
        assert "module Vault {" in spec
        assert "var state: str" in spec

    def test_init_uses_first_state(self):
        spec = scaffold_spec("V", ["Open", "Closed"], [])
        assert 'state\' = "Open"' in spec

    def test_action_per_transition(self):
        spec = scaffold_spec("V", ["A", "B"], [Transition("go", "A", "B")])
        assert "action go = all {" in spec
        assert 'state == "A"' in spec
        assert 'state\' = "B"' in spec

    def test_step_aggregates_actions(self):
        spec = scaffold_spec("V", ["A", "B"], [
            Transition("go", "A", "B"), Transition("back", "B", "A"),
        ])
        assert "action step = any {" in spec
        assert "go," in spec and "back," in spec

    def test_extra_vars(self):
        spec = scaffold_spec("V", ["A"], [], extra_vars={"balance": "int"})
        assert "var balance: int" in spec

    def test_identifier_sanitization(self):
        spec = scaffold_spec("My Protocol", ["state-1", "2nd"], [Transition("do it", "state-1", "2nd")])
        assert "module My_Protocol {" in spec
        assert 'state == "state_1"' in spec
        assert 'state\' = "s_2nd"' in spec


class TestFromArtifact:
    def test_transitions_from_artifact(self):
        art = {"transitions": [{"action": "pause", "from": "Open", "to": "Paused"}]}
        ts = transitions_from_artifact(art)
        assert ts == [Transition("pause", "Open", "Paused")]

    def test_alternate_field_names(self):
        art = {"transitions": [{"name": "go", "src": "A", "dst": "B"}]}
        assert transitions_from_artifact(art) == [Transition("go", "A", "B")]

    def test_scaffold_from_artifact_derives_states(self):
        art = {"name": "M", "transitions": [{"action": "go", "from": "A", "to": "B"}]}
        spec = scaffold_from_artifact(art)
        assert "module M {" in spec
        assert 'state\' = "A"' in spec  # first-seen state is init
