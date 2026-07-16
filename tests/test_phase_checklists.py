"""The per-phase skill checklists must match the live tool surface.

Each `.claude/skills/pN-*/checklist.md` is generated from the MCP tool registry
and the external-binary registry by `.claude/skills/_generate_phase_checklists.py`.
This guards them the way `test_readme_counts.py` guards the headline counts: if
someone adds/removes an MCP tool or changes a tool's phase without regenerating,
the committed checklist goes stale and this test fails with the fix instructions.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GEN = _REPO_ROOT / ".claude" / "skills" / "_generate_phase_checklists.py"


def _load_generator():
    name = "_gen_phase_checklists"
    spec = importlib.util.spec_from_file_location(name, _GEN)
    mod = importlib.util.module_from_spec(spec)
    # Register before exec: the module defines a @dataclass, which resolves
    # cls.__module__ via sys.modules during class creation.
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestPhaseChecklists:
    def test_generator_exists(self):
        assert _GEN.is_file()

    def test_every_skill_has_both_files(self):
        gen = _load_generator()
        for spec in gen.SKILLS:
            d = _GEN.parent / spec.dirname
            assert (d / "SKILL.md").is_file(), f"{spec.dirname}/SKILL.md missing"
            assert (d / "checklist.md").is_file(), f"{spec.dirname}/checklist.md missing"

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

    def test_p3_split_into_three_subphases(self):
        gen = _load_generator()
        subs = [s for s in gen.SKILLS if s.kind == "p3-sub"]
        assert {s.set_phase for s in subs} == {
            "p3-scan:erc", "p3-scan:aa", "p3-scan:crypto"
        }
        # Every subphase is a child of the p3-triage parent.
        assert all(s.parent == "p3-triage" for s in subs)

    def test_p3_parent_excludes_specialized_scanners(self):
        # The parent lists orchestration + p3-scan:core only; the specialized
        # groups live in the subphase skills.
        gen = _load_generator()
        p3 = gen.PHASES["p3"]
        assert p3.mcp_groups == ("p3", "p3-scan:core")
