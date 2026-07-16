#!/usr/bin/env python3
"""Generate the per-phase tool `checklist.md` for each `pN-*` phase skill.

Each phase skill (`.claude/skills/p0-scope/`, …, `.claude/skills/p10-monitor/`)
carries a `checklist.md`: the **exhaustive** list of that phase's tools so the
agent runs the full applicable surface, not a hand-picked few. Those lists are
derived from the live surface — the MCP tool registry (grouped by its
`_GROUP_MAP` phase gate) and the external-binary registry
(`audit_core.tools_report.TOOLS`) — so they cannot drift from the code.

This script writes only the `checklist.md` files (the curated `SKILL.md` beside
each is hand-written). Re-run it after adding/removing an MCP tool or changing a
tool's phase, then commit the regenerated checklists — `tests/test_phase_checklists.py`
fails CI when a committed checklist no longer matches the live surface.

    PYTHONPATH=src python .claude/skills/_generate_phase_checklists.py [--check]

`--check` writes nothing and exits non-zero if any committed checklist is stale
(used by the test); the default rewrites them in place.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

_SKILLS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SKILLS_DIR.parents[1]

# Phase metadata: group id → (skill dir, title, set_phase arg, lead agent, command).
PHASES: dict[str, tuple[str, str, str, str, str]] = {
    "p0": ("p0-scope", "Scoping", "p0", "scope-analyst", "/scope"),
    "p1": ("p1-fingerprint", "Fingerprinting", "p1", "fingerprint-analyst", "/fingerprint"),
    "p2": ("p2-threat-model", "Threat modeling", "p2", "threat-modeler", "/threat-model"),
    "p3": ("p3-triage", "Automated triage", "p3", "triage-analyst", "/triage"),
    "p4": ("p4-review", "Manual review", "p4", "manual-reviewer", "/review"),
    "p5": ("p5-dynamic", "Dynamic analysis", "p5", "dynamic-analyst", "/dynamic"),
    "p6": ("p6-exploit", "Exploit development", "p6", "exploit-dev", "/exploit"),
    "p7": ("p7-severity", "Severity triage", "p7", "severity-analyst", "/severity"),
    "p8": ("p8-report", "Reporting", "p8", "report-writer", "/report"),
    "p9": ("p9-remediate", "Remediation", "p9", "remediation-verifier", "/remediate"),
    "p10": ("p10-monitor", "Monitoring", "p10", "monitoring-engineer", "/monitor"),
}


def _load_collect_mcp():
    """Import ``collect_mcp`` from the hyphenated sync-references generator path."""
    gen = _SKILLS_DIR / "sync-references" / "generate_references.py"
    spec = importlib.util.spec_from_file_location("_gen_refs", gen)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.collect_mcp


def _mcp_tools_for(grouped: dict, phase: str) -> list[tuple[str, str]]:
    """(name, one-line desc) for a phase, folding p3's scan sub-groups into p3."""
    rows: list[tuple[str, str, list]] = []
    for grp, entries in grouped.items():
        if grp == phase or (phase == "p3" and grp.startswith("p3-scan:")):
            rows.extend(entries)
    return sorted((name, desc) for name, desc, _params in rows)


def _external_bins_for(phase: str) -> list[tuple[str, str, str]]:
    """(display name, binary, install hint) for external tools this phase invokes."""
    from audit_core.tools_report import TOOLS

    out = [
        (t.name, t.binary, t.install)
        for t in TOOLS
        if phase in t.phases
    ]
    return sorted(out, key=lambda r: r[1])


def render_checklist(phase: str, grouped: dict) -> str:
    _dir, title, sp, lead, command = PHASES[phase]
    mcp_tools = _mcp_tools_for(grouped, phase)
    bins = _external_bins_for(phase)

    L: list[str] = []
    L.append(f"# Phase {phase[1:]} — {title} · tool checklist")
    L.append("")
    L.append(
        "> **Generated** from the live MCP + external-tool registries by "
        "`.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — "
        "re-run the generator after changing the tool surface, then commit."
    )
    L.append("")
    L.append(
        f"Call `set_phase(\"{sp}\")` first. **Run every tool below whose "
        "precondition the target meets** — route by what p1 fingerprinting and "
        "the p2 threat model found (protocol category, ERCs, upgrade model, "
        "cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun "
        "only when it is genuinely **N/A** for the target (record why) or its "
        "external binary is **absent** (it no-ops with a `skippedReason`). "
        f"Close the phase by reconciling **run / N/A / skipped**. Lead: "
        f"`{lead}` · command: `{command}`."
    )
    L.append("")
    if phase == "p3":
        L.append(
            "> **p3 is the one fat phase.** `scan_all` runs *every* `*_scan` "
            "detector below in one shot — **default to it**; drop to a single "
            "scanner only for a targeted re-run. The scanners are gated into "
            "`p3-scan:{core,erc,aa,crypto}` sub-groups (`set_phase(\"p3-scan:core\")`)."
        )
        L.append("")

    L.append(f"## MCP tools ({len(mcp_tools)})")
    L.append("")
    if mcp_tools:
        for name, desc in mcp_tools:
            L.append(f"- [ ] `{name}` — {desc}" if desc else f"- [ ] `{name}`")
    else:
        L.append("_(none — this phase's work is driven by the lead subagent + core tools)_")
    L.append("")

    L.append(f"## External binaries this phase invokes ({len(bins)})")
    L.append("")
    L.append(
        "From `tools_report` / the Phase-0 pre-flight. A missing binary degrades "
        "gracefully (its tool records a `skippedReason`); install it to un-degrade."
    )
    L.append("")
    if bins:
        for name, binary, hint in bins:
            tail = f" — install: `{hint}`" if hint else ""
            L.append(f"- [ ] `{binary}` ({name}){tail}")
    else:
        L.append("_(none — pure reasoning/reporting phase; no external binary to install)_")
    L.append("")

    return "\n".join(L).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit 1 if any committed checklist is stale")
    args = ap.parse_args(argv)

    collect_mcp = _load_collect_mcp()
    _tools, _group_map, grouped = collect_mcp()

    stale: list[str] = []
    for phase, (dirname, *_rest) in PHASES.items():
        body = render_checklist(phase, grouped)
        path = _SKILLS_DIR / dirname / "checklist.md"
        if args.check:
            current = path.read_text(encoding="utf-8") if path.exists() else ""
            if current != body:
                stale.append(str(path.relative_to(_REPO_ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
            print(f"  wrote {path.relative_to(_REPO_ROOT)}")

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
