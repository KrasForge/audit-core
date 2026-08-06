"""`docs/external-tools.md`'s registry tables must match `tools_report.py::TOOLS`.

The doc calls itself the authoritative inventory and says its categories and
phase wiring "are exactly those in `tools_report.py::TOOLS`" — while the tables
were typed by hand and drifted in every direction at once: category headers
counting tools the rows below no longer listed, phase columns missing a phase
the registry tags, and six registered tools (Anvil, Vertigo-rs,
universalmutator, npm, …) that were never added to any table at all. Nothing
compared the two, so three separate cleanups in one cycle each missed
something.

This guards the generated regions the way `test_phase_checklists.py` guards the
phase-skill checklists: a stale doc fails here rather than being merged. (#3383)
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from audit_core.tools_report import (
    CATEGORY_HEADINGS,
    CATEGORY_NOTES,
    TOOLS,
    categories,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GEN = _REPO_ROOT / ".claude" / "skills" / "sync-references" / "generate_external_tools.py"
_DOC = _REPO_ROOT / "docs" / "external-tools.md"


def _load_generator():
    name = "_gen_external_tools"
    spec = importlib.util.spec_from_file_location(name, _GEN)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestRegistryHasRoles:
    def test_every_tool_says_what_it_does(self):
        # The registry could say how to *install* a tool but not what it was
        # for, so that sentence lived only in the doc — which is why it could
        # be typed twice and disagree. A tool with no role generates an empty
        # table cell.
        missing = [t.name for t in TOOLS if not t.role.strip()]
        assert not missing, f"tools with no `role`: {missing}"

    def test_notes_and_headings_name_real_categories(self):
        known = set(categories())
        assert set(CATEGORY_NOTES) <= known
        assert set(CATEGORY_HEADINGS) <= known


class TestGeneratedDoc:
    def test_generator_exists(self):
        assert _GEN.is_file()

    def test_committed_doc_matches_the_live_registry(self):
        gen = _load_generator()
        rc = gen.main(["--check"])
        assert rc == 0, (
            "docs/external-tools.md is stale — regenerate and commit:\n"
            "  PYTHONPATH=src python "
            ".claude/skills/sync-references/generate_external_tools.py"
        )

    def test_generation_is_idempotent(self):
        gen = _load_generator()
        once = gen.render_doc(_DOC.read_text(encoding="utf-8"))
        assert gen.render_doc(once) == once

    def test_a_hand_edit_inside_the_markers_is_caught(self):
        # The point of the guard: editing a generated table by hand must fail,
        # not merge.
        gen = _load_generator()
        text = _DOC.read_text(encoding="utf-8")
        tampered = text.replace("| Slither | `slither` |", "| Slitherr | `slither` |")
        assert tampered != text
        assert gen.render_doc(tampered) == text

    def test_hand_written_prose_outside_the_markers_is_untouched(self):
        # "Keep the hand-written prose — only the registry tables are
        # generated." A generator that reflowed the whole page would make the
        # curated sections unreviewable.
        gen = _load_generator()
        text = _DOC.read_text(encoding="utf-8")
        marker = "**Naming gotcha: `tools` vs `doctor`.**"
        tampered = text.replace(marker, "**Naming gotcha: hand edited.**")
        assert "hand edited" in gen.render_doc(tampered)

    def test_missing_markers_fail_loudly(self):
        # A generator that silently appended, or silently did nothing, would
        # leave the doc looking generated while carrying whatever was typed
        # into it.
        gen = _load_generator()
        try:
            gen.render_doc("# External tools\n\nno markers here\n")
        except ValueError as exc:
            assert "marker pair" in str(exc)
        else:
            raise AssertionError("a doc with no markers must not render silently")


class TestDocContent:
    def _doc(self) -> str:
        return _DOC.read_text(encoding="utf-8")

    def test_every_registered_tool_appears(self):
        text = self._doc()
        for t in TOOLS:
            assert f"| `{t.binary}` |" in text, f"{t.name} is missing from the doc"

    def test_the_six_previously_missing_tools_appear(self):
        # Named in the issue: registered but never added to any table.
        text = self._doc()
        for binary in ("anvil", "vertigo", "mutate", "npm", "cargo-contract"):
            assert f"| `{binary}` |" in text

    def test_category_counts_match_the_registry(self):
        text = self._doc()
        for category in categories():
            n = sum(1 for t in TOOLS if t.category == category)
            heading = CATEGORY_HEADINGS.get(category, category)
            assert f"### {heading} ({n})" in text

    def test_the_grand_total_matches_the_registry(self):
        assert f"**{len(TOOLS)} tools in all.**" in self._doc()
        assert f"orchestrates {len(TOOLS)} industry analysis tools" in self._doc()

    def test_phase_columns_match_the_registry(self):
        # Foundry is tagged p4 in the registry (the storage-layout upgrade
        # check shells `forge inspect`) and the hand-written table said
        # "0, 1, 3, 5, 6" — dropping exactly the phase whose checklist the
        # omission had already broken once. (#2469)
        text = self._doc()
        forge = next(t for t in TOOLS if t.binary == "forge")
        assert "4" in forge.phases[3]
        assert f"| Foundry (forge) | `forge` | {', '.join(p[1:] for p in forge.phases)} |" in text
