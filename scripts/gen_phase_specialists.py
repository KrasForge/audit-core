#!/usr/bin/env python3
"""Generate ``src/audit_core/phase_specialists.py`` — each phase's fan-out.

Every phase has a lead subagent that fans out to domain specialists, and the
roster lives in exactly one place: the ``## Specialists`` section of the lead's
brief under ``.claude/agents/``. Nothing read it. So a lead that dispatched two
of its four specialists and did the other two's work itself produced a phase
that closed clean with no record of the narrowing — measured on a real run,
where Phase 5 spawned ``mutation-coverage-analyst`` and ``formal-verifier``,
absorbed ``invariant-harness-engineer`` and ``fuzzing-engineer``, and the
phase's own post-hoc note said four high-value invariants were budget
casualties rather than technical walls.

Phase 4 is the counter-example and the model: it records a ``lane`` on every
finding and reports ``unattributedFindings`` / ``independentLanes``, which is
exactly what made its fan-out checkable. This table is what lets the other ten
phases answer the same question.

The roster is parsed rather than restated so it cannot drift from the briefs the
agents actually read. ``tests/test_phase_specialists.py`` regenerates and
compares, the same contract as ``phase_surface.py``.

    PYTHONPATH=src python scripts/gen_phase_specialists.py [--check]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_AGENTS = _REPO_ROOT / ".claude" / "agents"
_TARGET = _REPO_ROOT / "src" / "audit_core" / "phase_specialists.py"

#: phase → the lead subagent whose brief owns that phase's roster.
#:
#: Explicit rather than inferred from the skill directory: the mapping is small,
#: it changes rarely, and a wrong guess here would silently give a phase an
#: empty roster — which reads exactly like "this phase has no specialists" and
#: is the failure this table exists to prevent. A stale entry fails generation.
_LEADS: dict[str, str] = {
    "p0": "scope-analyst",
    "p1": "fingerprint-analyst",
    "p2": "threat-modeler",
    "p3": "triage-analyst",
    "p4": "manual-reviewer",
    "p5": "dynamic-analyst",
    "p6": "exploit-dev",
    "p7": "severity-analyst",
    "p8": "report-writer",
    "p9": "remediation-verifier",
    "p10": "monitoring-engineer",
}

#: A ``## Specialists`` bullet: ``- `agent-name` — what it does``.
_BULLET = re.compile(r"^\s*-\s+`([a-z0-9][a-z0-9-]*)`")

#: How a brief marks a specialist that only applies to some targets. Such a
#: specialist reconciles as N/A for free rather than being a standing open item
#: — `cross-chain-reviewer` on a target with no bridge is not a coverage gap.
_CONDITIONAL = re.compile(r"\(if applicable\)|\bconditional\b", re.IGNORECASE)

_HEADER = '''"""Each phase's specialist fan-out, and which of them a run accounted for.

GENERATED FILE — do not edit by hand. Regenerate with:

    PYTHONPATH=src python scripts/gen_phase_specialists.py

``LEADS`` maps a phase to its lead subagent; ``SPECIALISTS`` maps a phase to the
specialists that lead fans out to, parsed from the ``## Specialists`` section of
the lead's brief in ``.claude/agents/``. ``CONDITIONAL`` names the ones whose
brief marks them as applying only to some targets, so they reconcile as N/A
without a recorded decision.

The phase ledger records participation against this roster
(``audit_core.phase_closure.record_specialist``) and ``phase_status`` reports
what is unaccounted. A lead doing a specialist's work itself is a legitimate
call; it is recorded as ``lead`` so it is visible rather than invisible.
"""

from __future__ import annotations
'''


def _roster(lead: str) -> tuple[list[str], list[str]]:
    """(specialists, conditional subset) from a lead brief's roster section."""
    path = _AGENTS / f"{lead}.md"
    if not path.is_file():
        raise SystemExit(f"error: no such lead brief: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    try:
        start = next(i for i, ln in enumerate(lines)
                     if ln.strip().lower().startswith("## specialists"))
    except StopIteration:
        raise SystemExit(
            f"error: {path.name} has no '## Specialists' section, so its phase "
            "would silently get an empty roster"
        ) from None
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].startswith("## ")), len(lines))

    names: list[str] = []
    conditional: list[str] = []
    for ln in lines[start:end]:
        m = _BULLET.match(ln)
        if not m:
            continue
        name = m.group(1)
        # A bullet naming a non-existent agent is a dangling roster entry: the
        # lead cannot dispatch it, so it would sit open in every run forever.
        if not (_AGENTS / f"{name}.md").is_file():
            raise SystemExit(
                f"error: {path.name} lists specialist {name!r}, but "
                f".claude/agents/{name}.md does not exist"
            )
        names.append(name)
        if _CONDITIONAL.search(ln):
            conditional.append(name)
    if not names:
        raise SystemExit(
            f"error: {path.name}'s '## Specialists' section parsed to zero "
            "specialists — the bullet format changed"
        )
    return names, conditional


def _build() -> str:
    sys.path.insert(0, str(_REPO_ROOT / "src"))
    rosters = {phase: _roster(lead) for phase, lead in _LEADS.items()}

    out = [_HEADER, "LEADS: dict[str, str] = {"]
    out += [f'    "{p}": "{lead}",' for p, lead in _LEADS.items()]
    out.append("}")
    out.append("")
    out.append("SPECIALISTS: dict[str, tuple[str, ...]] = {")
    for phase in _LEADS:
        names, _cond = rosters[phase]
        out.append(f'    "{phase}": (')
        out += [f'        "{n}",' for n in names]
        out.append("    ),")
    out.append("}")
    out.append("")
    out.append("#: Specialists their own brief marks as target-conditional.")
    out.append("CONDITIONAL: frozenset[str] = frozenset({")
    conditional = sorted({n for _n, cond in rosters.values() for n in cond})
    out += [f'    "{n}",' for n in conditional]
    out.append("})")
    out.append("")
    out.append("#: Substrate-specific p4 blind specialist lane rosters (ADR-0015 / BASANOS-232).")
    out.append("SUBSTRATE_P4_LANES: dict[str, tuple[str, ...]] = {")
    out.append('    "evm_protocol": (')
    out.append('        "access-control-reviewer",')
    out.append('        "accounting-reviewer",')
    out.append('        "oracle-pricing-reviewer",')
    out.append('        "mev-ordering-reviewer",')
    out.append('        "reentrancy-composition-reviewer",')
    out.append("    ),")
    out.append('    "systems_native": (')
    out.append('        "memory-lifetime-ffi-reviewer",')
    out.append('        "concurrency-barrier-reviewer",')
    out.append('        "arithmetic-parser-bounds-reviewer",')
    out.append('        "privilege-sandbox-reviewer",')
    out.append("    ),")
    out.append('    "app_service": (')
    out.append('        "tenant-isolation-rls-reviewer",')
    out.append('        "input-deserialization-injection-reviewer",')
    out.append('        "crypto-signature-session-reviewer",')
    out.append('        "agentic-mcp-boundary-reviewer",')
    out.append("    ),")
    out.append('    "infra_policy": (')
    out.append('        "network-iam-reachability-reviewer",')
    out.append('        "container-kernel-privilege-reviewer",')
    out.append("    ),")
    out.append('    "supply_chain": (')
    out.append('        "cicd-provenance-buildhook-reviewer",')
    out.append('        "dependency-reachability-reviewer",')
    out.append("    ),")
    out.append('    "hw_rtl": (')
    out.append('        "privilege_mmio",')
    out.append('        "crypto_constant_time",')
    out.append('        "cdc_reset_glitch",')
    out.append('        "bus_dma_isolation",')
    out.append('        "debug_jtag_lifecycle",')
    out.append("    ),")
    out.append("}")
    out.append("")
    out.append("")
    out.append("def p4_lanes_for_substrates(substrates: tuple[str, ...] | list[str]) -> tuple[str, ...]:")
    out.append('    """Return the deduplicated, ordered p4 blind lane roster for *substrates*."""')
    out.append("    ordered: list[str] = []")
    out.append("    seen: set[str] = set()")
    out.append("    for sub in substrates:")
    out.append("        for lane in SUBSTRATE_P4_LANES.get(str(sub), ()):" )
    out.append("            if lane not in seen:")
    out.append("                seen.add(lane)")
    out.append("                ordered.append(lane)")
    out.append("    return tuple(ordered)")
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit non-zero if the committed file is stale")
    args = ap.parse_args()

    generated = _build()
    if args.check:
        current = _TARGET.read_text() if _TARGET.is_file() else ""
        if current != generated:
            print(f"stale: {_TARGET.relative_to(_REPO_ROOT)} — regenerate with "
                  "`python scripts/gen_phase_specialists.py`", file=sys.stderr)
            return 1
        print("phase_specialists.py is up to date")
        return 0
    _TARGET.write_text(generated)
    print(f"wrote {_TARGET.relative_to(_REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
