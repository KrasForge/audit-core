#!/usr/bin/env python3
"""Generate the per-phase (and p3 subphase) tool `checklist.md` for each skill.

Each phase skill (`.claude/skills/p0-scope/`, …, `.claude/skills/p10-monitor/`)
carries a `checklist.md`: the **exhaustive** list of that phase's tools so the
agent runs the full applicable surface, not a hand-picked few. Phase 3 — the one
fat phase — is additionally split into subphase skills that match the MCP tool
gating: the parent `p3-triage` holds orchestration + the `p3-scan:core`
detectors, and three subphase skills mirror the specialized scan sub-groups
(`p3-scan:erc`, `p3-scan:aa`, `p3-scan:crypto`).

The lists are derived from the live surface — the MCP tool registry (grouped by
its `_GROUP_MAP` phase gate) and the external-binary registry
(`audit_core.tools_report.TOOLS`) — so they cannot drift from the code.

This writes only the `checklist.md` files (the curated `SKILL.md` beside each is
hand-written). Re-run after adding/removing an MCP tool or changing a tool's
phase gate, then commit — `tests/test_phase_checklists.py` fails CI when a
committed checklist no longer matches the live surface.

    PYTHONPATH=src python .claude/skills/_generate_phase_checklists.py [--check]

`--check` writes nothing and exits non-zero if any committed checklist is stale.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path

_SKILLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SKILLS_DIR.parents[1]


@dataclass(frozen=True)
class SkillSpec:
    dirname: str            # skill directory under .claude/skills/
    title: str              # human title for the checklist header
    set_phase: str          # argument to set_phase() for this skill
    lead: str               # phase lead subagent
    command: str            # driving slash command
    mcp_groups: tuple[str, ...]  # _GROUP_MAP group ids whose tools this skill lists
    ext_phase: str | None   # phase key for external-binary lookup ("p3"…) or None
    kind: str = "phase"     # "phase" | "p3-sub"
    parent: str | None = None  # parent skill dir (for p3-sub)
    applies: str = ""       # "applies when" note (p3-sub)
    scan_group: str = ""    # gated scan group id (p3-sub), for the opt-in note


# The 11 phases. p3's parent covers orchestration + the core scanners; the three
# specialized scan sub-groups become subphase skills (below).
_PHASES: list[SkillSpec] = [
    SkillSpec("p0-scope", "Scoping", "p0", "scope-analyst", "/scope", ("p0",), "p0"),
    SkillSpec("p1-fingerprint", "Fingerprinting", "p1", "fingerprint-analyst",
              "/fingerprint", ("p1",), "p1"),
    SkillSpec("p2-threat-model", "Threat modeling", "p2", "threat-modeler",
              "/threat-model", ("p2",), "p2"),
    SkillSpec("p3-triage", "Automated triage", "p3", "triage-analyst", "/triage",
              ("p3", "p3-scan:core"), "p3"),
    SkillSpec("p4-review", "Manual review", "p4", "manual-reviewer", "/review",
              ("p4",), "p4"),
    SkillSpec("p5-dynamic", "Dynamic analysis", "p5", "dynamic-analyst", "/dynamic",
              ("p5",), "p5"),
    SkillSpec("p6-exploit", "Exploit development", "p6", "exploit-dev", "/exploit",
              ("p6",), "p6"),
    SkillSpec("p7-severity", "Severity triage", "p7", "severity-analyst", "/severity",
              ("p7",), "p7"),
    SkillSpec("p8-report", "Reporting", "p8", "report-writer", "/report", ("p8",), "p8"),
    SkillSpec("p9-remediate", "Remediation", "p9", "remediation-verifier",
              "/remediate", ("p9",), "p9"),
    SkillSpec("p10-monitor", "Monitoring", "p10", "monitoring-engineer", "/monitor",
              ("p10",), "p10"),
]

# Phase-3 subphase skills — one per specialized p3 scan sub-group. Pure `*_scan`
# detectors (no external binaries); all run under scan_all in the parent, so a
# subphase skill is for opting into just its group for a targeted re-run.
_P3_SUBS: list[SkillSpec] = [
    SkillSpec(
        "p3-triage-erc", "Automated triage — ERC & token-standard detectors",
        "p3-scan:erc", "triage-analyst", "/triage", ("p3-scan:erc",), None,
        kind="p3-sub", parent="p3-triage", scan_group="p3-scan:erc",
        applies="the target implements token standards — ERC-20 / permit / EIP-2612 / "
        "ERC-4626 vaults / NFTs (721/1155) / ERC-3009 / ERC-2771 / xERC20 / token-bound "
        "accounts / signature flows.",
    ),
    SkillSpec(
        "p3-triage-aa", "Automated triage — account-abstraction detectors",
        "p3-scan:aa", "triage-analyst", "/triage", ("p3-scan:aa",), None,
        kind="p3-sub", parent="p3-triage", scan_group="p3-scan:aa",
        applies="the target touches account abstraction — ERC-4337 accounts/paymasters, "
        "ERC-6900 / ERC-7579 modular accounts, EIP-7702 delegated EOAs, Safe modules, "
        "ERC-6492 / ERC-7739 smart-account signatures.",
    ),
    SkillSpec(
        "p3-triage-crypto", "Automated triage — cryptography & cross-chain detectors",
        "p3-scan:crypto", "triage-analyst", "/triage", ("p3-scan:crypto",), None,
        kind="p3-sub", parent="p3-triage", scan_group="p3-scan:crypto",
        applies="the target does on-chain cryptography or cross-domain composition — "
        "crypto precompiles / ZK verifiers / Fiat-Shamir, cross-chain messaging, "
        "Uniswap-V4 hooks, restaking, intents, transient storage, Vyper.",
    ),
]

SKILLS: list[SkillSpec] = _PHASES + _P3_SUBS
# Back-compat/introspection: phase-id → spec for the 11 main phases.
PHASES: dict[str, SkillSpec] = {s.set_phase: s for s in _PHASES}


def _load_collect_mcp():
    """Import ``collect_mcp`` from the hyphenated sync-references generator path."""
    gen = _SKILLS_DIR / "sync-references" / "generate_references.py"
    spec = importlib.util.spec_from_file_location("_gen_refs", gen)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.collect_mcp


#: Tools from the always-on ``core`` group that are genuine *phase* work items.
#: The checklist advertised as Phase 0's exhaustive tool list omitted both,
#: because the generator only read the gated ``p0`` group and these live in
#: ``core`` — so a checklist-driven agent had no line item for the
#: report→install→re-verify pre-flight and could close Phase 0 having never
#: probed the toolchain, which is exactly the silently-thinned-later-phase
#: failure the pre-flight exists to prevent. The rest of ``core``
#: (``export_sarif``, ``run_pipeline``, ``set_verbosity``, the ``list_*``
#: helpers, …) are cross-phase utilities, not per-phase steps, and listing them
#: on all eleven checklists would manufacture spurious unreconciled items.
#: (#2937)
_CORE_PREFLIGHT = ("tools_report", "check_external_server_env")


def _standalone_passes() -> tuple[str, ...]:
    """p3 detectors ``scan_all`` deliberately does not run, from the live code.

    Derived (``phase_surface.SCAN_ALL_STANDALONE``, itself generated by
    subtracting ``scan_all._PASSES`` from the ``p3-scan:*`` surface) rather than
    restated. Every hand-maintained copy of this list has drifted: the p3 skill
    said seven while nine were excluded, and `openwiki/pipeline/phases.md` said six. A
    checklist that lists a standalone pass flat beside the aggregated ones —
    under a header saying ``scan_all`` runs everything below — is how a
    deliberate exclusion becomes an accidental omission. (#3301)
    """
    sys.path.insert(0, str(_REPO_ROOT / "src"))
    from audit_core.phase_surface import SCAN_ALL_STANDALONE

    return SCAN_ALL_STANDALONE


def _mcp_tools_for(grouped: dict, group_ids, extra: tuple[str, ...] = ()) -> \
        list[tuple[str, str]]:
    """(name, one-line desc) for the given gating group ids, sorted by name.

    *extra* names tools from other groups (in practice the ``core`` pre-flight
    pair) that belong on this phase's list. (#2937)
    """
    rows: list[tuple[str, str]] = []
    for grp in group_ids:
        for name, desc, _params in grouped.get(grp, []):
            rows.append((name, desc))
    if extra:
        wanted = set(extra)
        for rows_in_group in grouped.values():
            for name, desc, _params in rows_in_group:
                if name in wanted:
                    rows.append((name, desc))
    return sorted(set(rows))


def _external_bins_for(phase: str | None) -> list[tuple[str, str, str, str]]:
    """(display name, binary, install hint, applies-when) for this phase's tools.

    The fourth element is the tool's **target-side** precondition, empty for the
    unconditional majority. Without it the p1 checklist listed the bytecode
    suite flat beside slither and forge, so an auditor on a source-shipping
    contest repo hand-reconciled the same tools as N/A on every run — and a
    block that is habitually skipped trains the reader to skip blocks, which
    erodes the completeness contract this checklist exists to enforce. (#3393)
    """
    if phase is None:
        return []
    from audit_core.tools_report import APPLICABILITY, TOOLS

    out = [
        (t.name, t.binary, t.install,
         APPLICABILITY.get(t.applies_when, t.applies_when))
        for t in TOOLS if phase in t.phases
    ]
    return sorted(out, key=lambda r: r[1])


#: How the preamble tells the agent to decide which of the phase's tools apply.
#: The p1/p2-derived wording was emitted unconditionally for all 14 skills, so
#: the p0 checklist — the pipeline entry point, whose own docs say its inputs
#: are "almost entirely external" — routed tool selection by artifacts that
#: cannot exist yet (`audit-output/p1_fingerprinting/`, `p2_threat_modeling/`).
#: The agent either stalled looking for them or ignored the only routing
#: guidance it had and fell back to hand-picking, which is the exact failure
#: the completeness contract targets. p0/p1 now route by what the repo itself
#: shows; p2 routes by p1 alone (p1 has run, p2 is what p2 produces); p3+ keep
#: the fingerprint + threat-model routing. (#3107)
_ROUTE_BY_REPO = (
    "route by what the target repo itself shows (framework and build system, "
    "contract layout, upgrade model, engagement type, whether an RPC endpoint "
    "or client answers are available)"
)
_ROUTE_BY_P1 = (
    "route by what p1 fingerprinting found (protocol category, ERCs, upgrade "
    "model, cross-chain/bridge surface, oracle/AMM usage)"
)
_ROUTE_BY_P1_P2 = (
    "route by what p1 fingerprinting and the p2 threat model found (protocol "
    "category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM "
    "usage)"
)


def _routing_clause(spec: SkillSpec) -> str:
    """The "how do I decide which tools apply" clause for this skill's phase."""
    phase = spec.set_phase.split(":")[0]
    if phase in ("p0", "p1"):
        return _ROUTE_BY_REPO
    if phase == "p2":
        return _ROUTE_BY_P1
    return _ROUTE_BY_P1_P2


def _header_note(spec: SkillSpec, grouped: dict) -> list[str]:
    """The phase-specific note block under the standard preamble."""
    if spec.kind == "p3-sub":
        in_group = {n for n, _d, _p in grouped.get(spec.scan_group, [])}
        mine = [t for t in _standalone_passes() if t in in_group]
        note = [
            f"> **Subphase of `{spec.parent}`.** These are the `{spec.scan_group}` "
            f"gated detectors. Every one **except the standalone passes marked below** "
            f"already runs as part of `scan_all` in the parent `{spec.parent}` skill — "
            f"opt into this group with `set_phase(\"{spec.set_phase}\")` only for a "
            f"**targeted re-run** of just these detectors. **Applies when** "
            f"{spec.applies}",
            "",
        ]
        if mine:
            note += [
                f"> **`scan_all` does NOT run {len(mine)} of these:** "
                + ", ".join(f"`{t}`" for t in mine)
                + ". Run each explicitly where it applies, or waive it N/A with a "
                "reason — the phase ledger holds them open until you do.",
                "",
            ]
        return note
    if spec.set_phase == "p3":
        standalone = _standalone_passes()
        return [
            "> **p3 is the one fat phase.** `scan_all` runs the whole *curated* "
            "`*_scan` aggregate in one shot — across the **core** scanners below "
            "**and** the three specialized subphase skills (`p3-triage-erc`, "
            "`p3-triage-aa`, `p3-triage-crypto`). **Default to `scan_all`.** This "
            "checklist lists the orchestration tools + the `p3-scan:core` detectors; "
            "the specialized domains are gated into `p3-scan:{erc,aa,crypto}` and "
            "detailed in their subphase skills. Drop into a single group only for a "
            "targeted re-run.",
            "",
            f"> **`scan_all` is not exhaustive: {len(standalone)} standalone passes "
            f"are deliberately outside it**, so the curated aggregate stays "
            f"zero-false-positive — "
            + ", ".join(f"`{t}`" for t in standalone)
            + ". They are marked **standalone** in the lists below (here and in the "
            "subphase checklists). Each is a separate reconciliation item: run it "
            "where its precondition holds, or waive it N/A with a reason. A "
            "`scan_all` run does **not** close them in the phase ledger.",
            "",
        ]
    return []


def render_checklist(spec: SkillSpec, grouped: dict) -> str:
    mcp_tools = _mcp_tools_for(
        grouped, spec.mcp_groups,
        _CORE_PREFLIGHT if spec.set_phase == "p0" else ())
    bins = _external_bins_for(spec.ext_phase)
    # "p3-scan:erc" → "3", "p10" → "10", "p3" → "3".
    phase_num = spec.set_phase.split(":")[0].removeprefix("p").removesuffix("-scan")

    L: list[str] = []
    label = "subphase" if spec.kind == "p3-sub" else "phase"
    heading = (
        f"Phase {phase_num} subphase — {spec.title}"
        if spec.kind == "p3-sub"
        else f"Phase {phase_num} — {spec.title}"
    )
    L.append(f"# {heading} · tool checklist")
    L.append("")
    L.append(
        "> **Generated** from the live MCP + external-tool registries by "
        "`.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — "
        "re-run the generator after changing the tool surface, then commit."
    )
    L.append("")
    L.append(
        f"Call `set_phase(\"{spec.set_phase}\")` first. **Run every tool below whose "
        f"precondition the target meets** — {_routing_clause(spec)}. A tool is left "
        "unrun only when it is genuinely **N/A** for the target (record why) or its "
        "external binary is **absent** (it no-ops with a `skippedReason`). Close the "
        f"{label} by reconciling **run / N/A / skipped**. Lead: `{spec.lead}` · "
        f"command: `{spec.command}`."
    )
    L.append("")
    L += _header_note(spec, grouped)

    from audit_core.phase_surface import SCAN_ALL_DEMOTED

    standalone, demoted = set(_standalone_passes()), set(SCAN_ALL_DEMOTED)
    L.append(f"## MCP tools ({len(mcp_tools)})")
    L.append("")
    if mcp_tools:
        for name, desc in mcp_tools:
            # A standalone pass listed flat beside the aggregated ones reads as
            # covered by `scan_all`. It is not, in either direction: the
            # aggregate never runs it and (since the phase surface stopped
            # deriving `SATISFIED_BY` from group membership) never closes it.
            mark = (
                " **standalone — `scan_all` does not run this**" if name in standalone
                else " **demoted — not owed; run it only when the question comes up**"
                if name in demoted else "")
            L.append(f"- [ ] `{name}`{mark} — {desc}" if desc
                     else f"- [ ] `{name}`{mark}")
    else:
        L.append("_(none — this phase's work is driven by the lead subagent + core tools)_")
    L.append("")

    L.append(f"## External binaries this phase invokes ({len(bins)})")
    L.append("")
    L.append(
        "From `tools_report` / the Phase-0 pre-flight. A missing binary degrades "
        "gracefully (its tool records a `skippedReason`); install it to un-degrade."
    )
    conditional = [b for b in bins if b[3]]
    if conditional:
        L.append("")
        L.append(
            "An entry marked **only when** carries a *target-side* precondition: "
            "it is **N/A** unless that condition holds, and it reconciles as N/A "
            "for free. Run `tools_report(repo=...)` / "
            "`audit-core tools --repo <repo>` and it answers each one against "
            "this target instead of leaving it to you."
        )
    L.append("")
    if bins:
        for name, binary, hint, applies in bins:
            tail = f" — install: `{hint}`" if hint else ""
            if applies:
                # The condition comes first: it decides whether the install hint
                # is worth reading at all.
                tail = f" — **only when:** {applies}{tail}"
            L.append(f"- [ ] `{binary}` ({name}){tail}")
    elif spec.kind == "p3-sub":
        L.append("_(none — these are pure source-level detectors; no external binary)_")
    else:
        L.append("_(none — pure reasoning/reporting phase; no external binary to install)_")
    L.append("")

    return "\n".join(L).rstrip() + "\n"


#: SKILL.md files are hand-written, with one exception: a delimited block whose
#: content is derived from the code. `p3-triage/SKILL.md` restated the standalone
#: -pass list by hand and it drifted twice; the skill is what the agent actually
#: reads at run time, so "see checklist.md" is not an adequate substitute for
#: having the names in front of it. The block is regenerated in place and
#: `--check` fails when the committed copy is stale, exactly like a checklist.
_SKILL_BLOCKS_OWNER = "p3-triage"


def _english_list(names: tuple[str, ...] | list[str]) -> str:
    marked = [f"`{n}`" for n in names]
    if len(marked) < 2:
        return "".join(marked)
    return ", ".join(marked[:-1]) + " and " + marked[-1]


def _skill_blocks() -> dict[str, list[str]]:
    """Generated-block id → its body lines, for `p3-triage/SKILL.md`."""
    standalone = _standalone_passes()
    return {
        "standalone-passes": [
            f"**`scan_all` is not exhaustive.** **{len(standalone)}** gated "
            "detectors are deliberately kept out of `scan_all._PASSES` so the "
            "curated aggregate stays zero-false-positive: "
            + _english_list(standalone) + ".",
            "They are opt-in standalone passes. A `scan_all` run does **not** "
            "account for them in the phase ledger, so each is its own "
            "reconciliation item: run it where its precondition holds, or "
            "`phase_waive` it N/A with a reason. Treating `scan_all` as "
            "exhaustive is how they get silently skipped in an audit. (#2571)",
        ],
        "standalone-passes-inline": [
            f"   Then run the {len(standalone)} standalone passes it excludes "
            "where they apply: " + _english_list(standalone) + ". They stay "
            "**open** in `phase_status` until each is run or waived.",
        ],
    }


def _apply_skill_blocks(text: str, blocks: dict[str, list[str]]) -> str:
    """Rewrite each ``<!-- GENERATED:id -->`` … ``<!-- /GENERATED:id -->`` region."""
    out = text
    for block_id, body in blocks.items():
        start = f"<!-- GENERATED:{block_id}"
        end = f"<!-- /GENERATED:{block_id} -->"
        i = out.find(start)
        j = out.find(end)
        if i < 0 or j < 0 or j < i:
            raise SystemExit(
                f"error: {_SKILL_BLOCKS_OWNER}/SKILL.md is missing the "
                f"{block_id!r} generated block markers"
            )
        head_end = out.find("-->", i)
        out = (
            out[: head_end + 3] + "\n" + "\n".join(body) + "\n" + out[j:]
        )
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit 1 if any committed checklist is stale")
    args = ap.parse_args(argv)

    collect_mcp = _load_collect_mcp()
    _tools, _group_map, grouped = collect_mcp()

    stale: list[str] = []
    for spec in SKILLS:
        body = render_checklist(spec, grouped)
        path = _SKILLS_DIR / spec.dirname / "checklist.md"
        if args.check:
            current = path.read_text(encoding="utf-8") if path.exists() else ""
            if current != body:
                stale.append(str(path.relative_to(_REPO_ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
            print(f"  wrote {path.relative_to(_REPO_ROOT)}")

    skill_path = _SKILLS_DIR / _SKILL_BLOCKS_OWNER / "SKILL.md"
    current_skill = skill_path.read_text(encoding="utf-8")
    updated_skill = _apply_skill_blocks(current_skill, _skill_blocks())
    if args.check:
        if updated_skill != current_skill:
            stale.append(str(skill_path.relative_to(_REPO_ROOT)))
    elif updated_skill != current_skill:
        skill_path.write_text(updated_skill, encoding="utf-8")
        print(f"  wrote {skill_path.relative_to(_REPO_ROOT)} (generated block)")

    if args.check:
        if stale:
            print("STALE phase checklists (re-run the generator and commit):",
                  file=sys.stderr)
            for s in stale:
                print(f"  {s}", file=sys.stderr)
            return 1
        print("  all phase checklists match the live surface.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
