"""#3548 — an artefact belongs to the phase whose tool writes it.

The economics-lane split (#3545, #3546) retagged three tools — `economic_attack_paths`
to p2, `economic_optimum` and `exploit_frontier` to p7 — and left all three
writing into `p6_exploit_development/`. So a run that stopped after p2 grew a
`p6_exploit_development/` directory holding one file, which `validate` counts as
p6 having partly run, and a p7 ranking was filed under the phase that produced
the evidence rather than the phase that ranked it.

Their INPUTS stay p6 on purpose: p7 ranks what p6 measured, which is the split
the umbrella issue describes.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.mcp_server import _ARTIFACT_MAP
from audit_core.phase_inputs import PHASE_INPUTS
from audit_core.phase_surface import TOOLS


def _phase_of(tool: str) -> str:
    for name, _cli, phase in TOOLS:
        if name == tool:
            return phase
    raise AssertionError(f"{tool} is not in phase_surface.TOOLS")


_MOVED = {
    "economic_attack_paths": ("p2", "economic-attack-paths.json",
                              "p2_threat_modeling"),
    "economic_optimum": ("p7", "economic-optimum.json", "p7_severity_triage"),
    "exploit_frontier": ("p7", "exploit-frontier.json", "p7_severity_triage"),
}


class TestTheArtefactFollowedTheTool:

    def test_the_phase_gate_and_the_output_directory_agree(self):
        for tool, (phase, artefact, phase_dir) in _MOVED.items():
            assert _phase_of(tool) == phase, tool
            assert _ARTIFACT_MAP[artefact][0] == phase_dir, artefact

    def test_the_golden_template_moved_too(self):
        root = Path("src/audit_core/json")
        for _tool, (_phase, artefact, phase_dir) in _MOVED.items():
            assert (root / phase_dir / artefact).is_file(), artefact
            assert not (root / "p6_exploit_development" / artefact).exists(), \
                artefact

    def test_the_declared_spec_agrees(self):
        spec = PHASE_INPUTS["exploit_frontier"]
        assert spec.output_phase == "p7_severity_triage"
        # ...and its inputs are still p6, which is the point of the split.
        assert {a.phase_dir for a in spec.artifacts} == {
            "p6_exploit_development"}

    def test_the_economics_tools_that_stay_in_p6_stayed(self):
        # Net profitability needs attacker capital, gas profile and flash-loan
        # availability, none concrete until the PoC exists. p6's graduation gate
        # is "a runnable PoC AND an economic verdict".
        for tool, artefact in (
            ("economic_modeling", "economic-modeling.json"),
            ("profitability_ledger", "profitability-ledger.json"),
        ):
            assert _phase_of(tool) == "p6", tool
            assert _ARTIFACT_MAP[artefact][0] == "p6_exploit_development"

    def test_incentive_sim_is_still_p5(self):
        # #3547 was closed as a deliberate decision, not a move.
        assert _phase_of("incentive_sim") == "p5"


class TestTheP7ReaderStillResolvesAnOldRun:

    def _write(self, root: Path, phase_dir: str) -> None:
        (root / phase_dir).mkdir(parents=True, exist_ok=True)
        (root / phase_dir / "economic-attack-paths.json").write_text(
            json.dumps({"paths": [{"id": "EP-1", "profitable": True}]}))

    def test_the_new_location_is_read(self, tmp_path: Path):
        self._write(tmp_path, "p2_threat_modeling")
        loaded = self._load(tmp_path)
        assert [p["id"] for p in loaded["paths"]] == ["EP-1"]

    def test_the_old_location_still_resolves(self, tmp_path: Path):
        # An audit-output written before the move must stay readable, or the
        # migration silently drops a p7 escalation signal.
        self._write(tmp_path, "p6_exploit_development")
        loaded = self._load(tmp_path)
        assert [p["id"] for p in loaded["paths"]] == ["EP-1"]

    def _load(self, root: Path) -> dict:
        from audit_core.cli import _load_json

        return _load_json(
            None, root / "p2_threat_modeling" / "economic-attack-paths.json",
            root / "p6_exploit_development" / "economic-attack-paths.json",
            "economic-attack-paths.json",
        )
