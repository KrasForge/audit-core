"""Guards for the Phase-3 detector counts an agent sizes the phase from.

`README.md`, `CLAUDE.md`, the wiki in `openwiki/`
and `.claude/commands/triage.md` all restate how big Phase 3 is — how many
`*_scan` detectors exist, how many `scan_all` runs, and what survives
`set_phase("p3")`. None of it was pinned, so the same number was published five
different ways at once. Phase 3 is where the completeness contract bites hardest
(`scan_all`, not a hand-picked subset), so an under-stated surface is an agent
quietly closing the phase with detectors unrun. These pin every phrasing to the
live registry.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_README = _ROOT / "README.md"
_GENERATOR = _ROOT / ".claude" / "skills" / "sync-references" / "generate_references.py"


def _generator():
    """Load the sync-references generator by path (it is not an importable pkg)."""
    spec = importlib.util.spec_from_file_location("_gen_refs", _GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _live_counts(gen) -> dict:
    core, packs = gen.collect_cli()
    tools, group_map, _ = gen.collect_mcp()
    artefacts = gen.collect_artefacts()
    return {
        "core_cli": len(core),
        "with_packs": len(core) + len(packs),
        "pack_only": len(packs),
        "mcp_tools": len(tools),
        "artefacts": len(artefacts),
        **gen.collect_p3_scan(group_map),
    }


def _p3_scanners() -> set[str]:
    from audit_core import mcp_server

    return {n for n, g in mcp_server._GROUP_MAP.items() if g.startswith("p3-scan")}


def _p3_gate() -> set[str]:
    """The tools `set_phase("p3")` actually leaves visible (p3 + always-on core)."""
    from audit_core import mcp_server

    return {n for n, g in mcp_server._GROUP_MAP.items() if g in ("p3", "core")}


def test_p3_detector_count_is_one_number_everywhere() -> None:
    # The Phase-3 detector count was published as 58 (README, docs/README,
    # detectors.md, phases.md, external-tools.md), ~58 (tool-surface.md), 63
    # (mcp-reference.md, the p3 phase page), ~54 (CLAUDE.md, detectors.md) and
    # ~53 (/triage) while the registry gated 66 — and no drift rule covered any
    # of those phrasings, so all five could co-exist. An agent sizing p3 off the
    # low number closes the phase believing it ran everything. (#2809)
    gen = _generator()
    lines = gen.run_drift_check(_live_counts(gen))
    drifted = [ln for ln in lines if ln.strip().startswith("DRIFT")]
    assert not drifted, "stated counts drifted from the live surface:\n" + "\n".join(drifted)


def test_the_p3_drift_rules_actually_fire() -> None:
    # A silent rule is worse than no rule: if a rewrite drops the phrasings the
    # p3 rules key on, the drift check reports "no drift" for docs that state
    # nothing at all. Assert the sweep positively observes the detector count,
    # the p3 gate size and the `scan_all` pass count. (#2809)
    gen = _generator()
    lines = gen.run_drift_check(_live_counts(gen))
    for label in ("(p3 detectors)", "(p3 gate)", "'scan_all runs N of them'"):
        assert any(label in ln for ln in lines), (
            f"no doc states the {label} count any more — the drift rule went silent"
        )


def test_p3_drift_rules_cover_the_phase_page_and_the_slash_command() -> None:
    # The phase page and `.claude/commands/triage.md` were
    # outside the drift sweep, which is why they held 63 and ~53 unchallenged.
    # They are exactly the two documents a run is driven from. (#2809)
    gen = _generator()
    swept = {p.relative_to(_ROOT).as_posix() for p in gen._p3_drift_files()}
    assert "openwiki/pipeline/phases.md" in swept
    assert ".claude/commands/triage.md" in swept


def test_readme_headline_detector_count_matches_the_registry() -> None:
    # README.md:30 is the number every downstream doc was copied from. (#2809)
    text = _README.read_text(encoding="utf-8")
    stated = re.search(r"\*\*(\d+) source-level detectors\*\*", text)
    assert stated, "README.md lost its '**N source-level detectors**' headline"
    assert int(stated.group(1)) == len(_p3_scanners())
