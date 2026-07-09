"""External-tool availability report (``audit-core tools`` / ``doctor``).

The framework orchestrates ~40 *optional* external tools that degrade
gracefully when missing — so how much of each phase actually runs depends
silently on what is installed. This module curates the tool registry (the
source of truth is the README "External Tools" table plus the per-phase
``which(...)`` probes in the phase modules) and reports what is present.

Pairs with ``validate``: one checks the artefacts, the other the environment.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.runner import which


@dataclass(frozen=True)
class ToolSpec:
    name: str  # human display name
    binary: str  # binary probed on PATH
    category: str  # README-aligned category
    phases: tuple[str, ...]  # pipeline phases that invoke it (p0..p9)


# Ordered phase labels for grouping/summary.
PHASE_LABELS: dict[str, str] = {
    "p0": "Phase 0 — Scoping",
    "p1": "Phase 1 — Fingerprinting",
    "p2": "Phase 2 — Threat modeling",
    "p3": "Phase 3 — Automated triage",
    "p4": "Phase 4 — Manual review",
    "p5": "Phase 5 — Dynamic analysis",
    "p6": "Phase 6 — Exploit development",
    "p9": "Phase 9 — Remediation",
}


# Registry. Phases are derived from where each binary's ``which(...)`` call
# lives in the phase modules; category follows the README "External Tools" table.
TOOLS: list[ToolSpec] = [
    # ── Static analysis ──────────────────────────────────────────────────
    ToolSpec("Slither", "slither", "Static analysis", ("p1", "p3", "p4")),
    ToolSpec("Aderyn", "aderyn", "Static analysis", ("p3",)),
    ToolSpec("Wake", "wake", "Static analysis", ("p3",)),
    ToolSpec("Solhint", "solhint", "Static analysis", ("p3",)),
    ToolSpec("Mythril", "myth", "Static analysis", ("p3",)),
    ToolSpec("Semgrep", "semgrep", "Static analysis", ("p3",)),
    ToolSpec("4naly3er", "4naly3er", "Static analysis", ("p3",)),
    ToolSpec("c4udit", "c4udit", "Static analysis", ("p3",)),
    ToolSpec("Pyrometer", "pyrometer", "Static analysis", ("p1", "p3")),
    ToolSpec("Olympix", "olympix", "Static analysis", ("p3",)),
    ToolSpec("CodeQL", "codeql", "Static analysis", ("p3",)),
    # ── Bytecode ─────────────────────────────────────────────────────────
    ToolSpec("Heimdall", "heimdall", "Bytecode", ("p1", "p3")),
    ToolSpec("Panoramix", "panoramix", "Bytecode", ("p3",)),
    ToolSpec("Ethpector", "ethpector", "Bytecode", ("p1", "p3")),
    ToolSpec("EVMole", "evmole", "Bytecode", ("p1", "p3")),
    ToolSpec("evm-cfg-builder", "evm-cfg-builder", "Bytecode", ("p1", "p3")),
    ToolSpec("Ethersolve", "ethersolve", "Bytecode", ("p1", "p3")),
    ToolSpec("Erever", "erever", "Bytecode", ("p1",)),
    # ── Visualization ────────────────────────────────────────────────────
    ToolSpec("sol2uml", "sol2uml", "Visualization", ("p1",)),
    ToolSpec("Surya", "surya", "Visualization", ("p1", "p3")),
    ToolSpec("Solgraph", "solgraph", "Visualization", ("p1",)),
    ToolSpec("Ethersplay", "ethersplay", "Visualization", ("p1",)),
    ToolSpec("sol2seq", "sol2seq", "Visualization", ("p1",)),
    # ── Dynamic / fuzzing ────────────────────────────────────────────────
    ToolSpec("Foundry (forge)", "forge", "Dynamic", ("p1", "p3", "p5", "p6")),
    ToolSpec("Echidna", "echidna", "Dynamic", ("p2", "p5")),
    ToolSpec("Medusa", "medusa", "Dynamic", ("p2", "p5")),
    ToolSpec("fuzz-utils", "fuzz-utils", "Dynamic", ("p5",)),
    ToolSpec("ityfuzz", "ityfuzz", "Dynamic", ("p2",)),
    ToolSpec("slither-prop", "slither-prop", "Dynamic", ("p5",)),
    ToolSpec("Ape", "ape", "Dynamic", ("p5",)),
    ToolSpec("InvCon+", "invcon-plus", "Dynamic", ("p5",)),
    ToolSpec("InvSol", "invsol", "Dynamic", ("p5",)),
    ToolSpec("Trace2Inv", "trace2inv", "Dynamic", ("p5",)),
    # ── Formal verification ──────────────────────────────────────────────
    ToolSpec("Halmos", "halmos", "Formal verification", ("p2", "p5")),
    ToolSpec("Certora", "certoraRun", "Formal verification", ("p5",)),
    ToolSpec("Kontrol", "kontrol", "Formal verification", ("p2",)),
    ToolSpec("Kani", "kani", "Formal verification", ("p5",)),
    ToolSpec("Scribble", "scribble", "Formal verification", ("p2",)),
    ToolSpec("solc SMTChecker", "solc", "Formal verification", ("p3", "p5")),
    # ── Metrics ──────────────────────────────────────────────────────────
    ToolSpec("tokei", "tokei", "Metrics", ("p1",)),
    ToolSpec("cloc", "cloc", "Metrics", ("p1",)),
    ToolSpec("solidity-metrics", "solidity-metrics", "Metrics", ("p1",)),
    ToolSpec("solidity-code-metrics", "solidity-code-metrics", "Metrics", ("p2",)),
    # ── Threat modeling ──────────────────────────────────────────────────
    ToolSpec("Threagile", "threagile", "Threat modeling", ("p2",)),
    ToolSpec("Threatspec", "threatspec", "Threat modeling", ("p2",)),
    ToolSpec("STRIDE-GPT", "stride-gpt", "Threat modeling", ("p2",)),
    ToolSpec("Horus", "horus", "Threat modeling", ("p2",)),
    ToolSpec("erc20-verifier", "erc20-verifier", "Threat modeling", ("p2",)),
    # ── Coverage / mutation / dependencies ───────────────────────────────
    ToolSpec("Gambit", "gambit", "Coverage / mutation", ("p3",)),
    ToolSpec("cargo-tarpaulin", "cargo-tarpaulin", "Coverage / mutation", ("p1",)),
    ToolSpec("cargo-audit", "cargo-audit", "Dependencies", ("p3", "p4")),
    ToolSpec("osv-scanner", "osv-scanner", "Dependencies", ("p4",)),
    ToolSpec("Diffyscan", "diffyscan", "Dependencies", ("p1",)),
    # ── Toolchain (EVM + non-EVM packs) ──────────────────────────────────
    ToolSpec("cast", "cast", "Toolchain", ("p0", "p1", "p9")),
    ToolSpec("Bulloak", "bulloak", "Toolchain", ("p1", "p2")),
    ToolSpec("git-cliff", "git-cliff", "Toolchain", ("p1",)),
    ToolSpec("cargo", "cargo", "Toolchain", ("p0", "p1", "p3", "p5")),
    ToolSpec("cargo-call-stack", "cargo-call-stack", "Toolchain", ("p1", "p3")),
    ToolSpec("cargo-fuzz", "cargo-fuzz", "Toolchain", ("p5",)),
    ToolSpec("Scarb (Cairo)", "scarb", "Toolchain", ("p1",)),
    ToolSpec("snforge (Starknet)", "snforge", "Toolchain", ("p5",)),
    ToolSpec("Soroban CLI", "soroban", "Toolchain", ("p1", "p2")),
    ToolSpec("Stellar CLI", "stellar", "Toolchain", ("p0", "p1")),
    ToolSpec("Aptos CLI (Move)", "aptos", "Toolchain", ("p1",)),
    ToolSpec("cargo-contract (ink!)", "cargo-contract", "Toolchain", ("p1",)),
    ToolSpec("cosmwasm-check", "cosmwasm-check", "Toolchain", ("p1",)),
]


def probe_tools(tools: list[ToolSpec] | None = None) -> list[dict]:
    """Probe each tool with ``which`` and return availability records."""
    registry = TOOLS if tools is None else tools
    return [
        {
            "name": t.name,
            "binary": t.binary,
            "category": t.category,
            "phases": list(t.phases),
            "available": which(t.binary),
        }
        for t in registry
    ]


def _phase_summary(results: list[dict]) -> list[dict]:
    """Per-phase available/total counts, in pipeline order."""
    summary: list[dict] = []
    for phase, label in PHASE_LABELS.items():
        in_phase = [r for r in results if phase in r["phases"]]
        if not in_phase:
            continue
        available = sum(1 for r in in_phase if r["available"])
        summary.append(
            {
                "phase": phase,
                "label": label,
                "available": available,
                "total": len(in_phase),
            }
        )
    return summary


def report_dict(tools: list[ToolSpec] | None = None) -> dict:
    """Structured report for ``--json`` / MCP consumption."""
    results = probe_tools(tools)
    available = sum(1 for r in results if r["available"])
    return {
        "tools": results,
        "phaseSummary": _phase_summary(results),
        "available": available,
        "total": len(results),
    }


def format_report(tools: list[ToolSpec] | None = None) -> str:
    """Human-readable ✓/✗ table grouped by category, with per-phase summary."""
    results = probe_tools(tools)
    lines: list[str] = []

    # Detailed table, grouped by category (each tool listed once).
    categories: list[str] = []
    for r in results:
        if r["category"] not in categories:
            categories.append(r["category"])
    for cat in categories:
        rows = [r for r in results if r["category"] == cat]
        avail = sum(1 for r in rows if r["available"])
        lines.append(f"{cat}  ({avail}/{len(rows)})")
        for r in rows:
            mark = "✓" if r["available"] else "✗"
            phases = ",".join(p[1:] for p in r["phases"])  # p3 -> 3
            lines.append(f"  {mark} {r['name']:<24} {r['binary']:<20} phases {phases}")
        lines.append("")

    # Per-phase summary.
    lines.append("Per-phase availability:")
    for s in _phase_summary(results):
        lines.append(f"  {s['label']}: {s['available']}/{s['total']} tools available")

    available = sum(1 for r in results if r["available"])
    lines.append("")
    lines.append(f"Total: {available}/{len(results)} external tools installed")
    return "\n".join(lines)
