"""Guards for the Phase-3 detector counts an agent sizes the phase from.

`README.md`, `CLAUDE.md`, the `docs/` tree, `docs/phases/p3-automated-triage.md`
and `.claude/commands/triage.md` all restate how big Phase 3 is — how many
`*_scan` detectors exist, how many `scan_all` runs, and what survives
`set_phase("p3")`. None of it was pinned, so the same number was published five
different ways at once. Phase 3 is where the completeness contract bites hardest
(`scan_all`, not a hand-picked subset), so an under-stated surface is an agent
quietly closing the phase with detectors unrun. These pin every phrasing to the
live registry the way `test_p2_docs_review.py` pins the Phase-2 page.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_README = _ROOT / "README.md"
_P3_DOC = _ROOT / "docs" / "phases" / "p3-automated-triage.md"
_MCP_REF = _ROOT / "docs" / "mcp-reference.md"
_DETECTORS = _ROOT / "docs" / "detectors.md"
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
    # `docs/phases/p3-automated-triage.md` and `.claude/commands/triage.md` were
    # outside the drift sweep, which is why they held 63 and ~53 unchallenged.
    # They are exactly the two documents a run is driven from. (#2809)
    gen = _generator()
    swept = {p.relative_to(_ROOT).as_posix() for p in gen._p3_drift_files()}
    assert "docs/phases/p3-automated-triage.md" in swept
    assert ".claude/commands/triage.md" in swept


def test_p3_phase_page_orchestration_table_covers_the_whole_gate() -> None:
    # The page said `set_phase("p3")` leaves "7 tools" and its table named 7 of
    # the 14 registered p3 orchestration tools, while telling the reader that is
    # the visible set. Reconciling the completeness contract against that table
    # closes the phase with `correlate`, `triage_output`, `fp_classification`,
    # `cross_referencing`, `custom_pattern_matching`, `bytecode_evm_analysis`
    # and `viz_arch_extraction` unrun and unrecorded. (#2809)
    from audit_core import mcp_server

    text = _P3_DOC.read_text(encoding="utf-8")
    orchestration = {n for n, g in mcp_server._GROUP_MAP.items() if g == "p3"}

    # The separator between the two counts is prose, not contract: the page has
    # said "(14 tools; 27 counting …)" and "— 14 tools, or 27 counting …". Both
    # state the same two numbers, and those numbers are what this guard checks,
    # so the pattern accepts either rather than pinning the punctuation.
    # Bold and the separator are both prose here; the two COUNTS are the claim.
    stated = re.search(r"keeps the (?:\*\*)?orchestration(?:\*\*)? group visible "
                       r"[(\u2014-]?\s*(\d+) tools[;,] (?:or )?(\d+) counting", text)
    assert stated, "the p3 page lost its orchestration/gate tool-count claim"
    assert int(stated.group(1)) == len(orchestration)
    assert int(stated.group(2)) == len(_p3_gate())

    missing = sorted(t for t in orchestration if f"`{t}`" not in text)
    assert not missing, f"p3 orchestration tools with no row on the p3 page: {missing}"


def test_p3_phase_page_subgroup_table_matches_the_registry() -> None:
    # The sub-group table is the map an agent uses to pick a targeted re-run; its
    # `p3-scan:core` row said 33 against a live 36, so three detectors looked
    # like they did not exist. (#2809)
    from audit_core import mcp_server

    text = _P3_DOC.read_text(encoding="utf-8")
    for group in ("p3-scan:core", "p3-scan:erc", "p3-scan:aa", "p3-scan:crypto"):
        live = sum(1 for g in mcp_server._GROUP_MAP.values() if g == group)
        row = re.search(rf"\| `{re.escape(group)}` \| (\d+) \|", text)
        assert row, f"the p3 page has no `{group}` row"
        assert int(row.group(1)) == live, (
            f"the p3 page states {row.group(1)} `{group}` scanners, registry has {live}"
        )


def test_scan_all_holdouts_are_named_in_full() -> None:
    # `scan_all` is not the whole scanner surface, and the docs listed only three
    # or four of the held-out passes. A pass an auditor never hears about is one
    # they never run and never records as N/A — the same "empty reads as clean"
    # failure the phase reconciliation exists to prevent. (#2809)
    from audit_core.phases.p3_automated_triage.scan_all import _PASSES

    aggregated = {name.replace("-", "_") for name, _, _ in _PASSES}
    heldout = sorted(_p3_scanners() - aggregated)
    assert heldout, "no detector is held out of scan_all any more — update the docs"

    for doc in (_DETECTORS, _ROOT / "docs" / "glossary.md",
                _ROOT / "docs" / "cli-reference.md", _P3_DOC):
        text = doc.read_text(encoding="utf-8")
        absent = [t for t in heldout
                  if t not in text and t.replace("_", "-") not in text]
        assert not absent, (
            f"{doc.relative_to(_ROOT)} lists the scan_all hold-outs but omits {absent}"
        )


def test_mcp_reference_p3_header_states_the_live_scanner_total() -> None:
    # `test_readme_counts.py` skips the `p3` header because it is spelled
    # "(14 + N scanners)"; that exemption is why it sat at 63. (#2809)
    from audit_core import mcp_server

    text = _MCP_REF.read_text(encoding="utf-8")
    orchestration = sum(1 for g in mcp_server._GROUP_MAP.values() if g == "p3")

    header = re.search(r"### `p3`[ ]?[—:] Automated triage \((\d+) \+ (\d+) scanners\)", text)
    assert header, "docs/mcp-reference.md lost its `p3` section header"
    assert int(header.group(1)) == orchestration
    assert int(header.group(2)) == len(_p3_scanners())


def test_readme_headline_detector_count_matches_the_registry() -> None:
    # README.md:30 is the number every downstream doc was copied from. (#2809)
    text = _README.read_text(encoding="utf-8")
    stated = re.search(r"\*\*(\d+) source-level detectors\*\*", text)
    assert stated, "README.md lost its '**N source-level detectors**' headline"
    assert int(stated.group(1)) == len(_p3_scanners())
