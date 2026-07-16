"""The per-phase skill checklists must match the live tool surface.

Each `.claude/skills/pN-*/checklist.md` is generated from the MCP tool registry
and the external-binary registry by `.claude/skills/_generate_phase_checklists.py`.
This guards them the way `test_readme_counts.py` guards the headline counts: if
someone adds/removes an MCP tool or changes a tool's phase without regenerating,
the committed checklist goes stale and this test fails with the fix instructions.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GEN = _REPO_ROOT / ".claude" / "skills" / "_generate_phase_checklists.py"


def _load_generator():
    spec = importlib.util.spec_from_file_location("_gen_phase_checklists", _GEN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPhaseChecklists:
    def test_generator_exists(self):
        assert _GEN.is_file()

    def test_every_phase_skill_has_both_files(self):
        gen = _load_generator()
        for _phase, (dirname, *_rest) in gen.PHASES.items():
            d = _GEN.parent / dirname
            assert (d / "SKILL.md").is_file(), f"{dirname}/SKILL.md missing"
            assert (d / "checklist.md").is_file(), f"{dirname}/checklist.md missing"

    def test_committed_checklists_match_live_surface(self):
        gen = _load_generator()
        rc = gen.main(["--check"])
        assert rc == 0, (
            "phase-skill checklists are stale — regenerate and commit:\n"
            "  PYTHONPATH=src python .claude/skills/_generate_phase_checklists.py"
        )

    def test_all_eleven_phases_present(self):
        gen = _load_generator()
        assert set(gen.PHASES) == {f"p{i}" for i in range(11)}
