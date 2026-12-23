"""Phase-based tool gating for the audit-core MCP server.

The server exposes ~180 tools. Driven end-to-end that is a lot of surface for an
MCP client to hold at once, so tools are tagged into **groups** — one per audit
phase (``p0``..``p10``), plus the ``core`` utilities — and the client can narrow
the visible set to the phase it is working in via the ``set_phase`` tool (or the
``--phase`` / ``AUDIT_CORE_MCP_PHASES`` startup selector).

Phase 3 (automated triage) is the one fat phase — ~54 of its tools are the
individual source-level ``*_scan`` producers. Since ``scan_all`` runs them all
anyway, those are split off into ``p3-scan:*`` sub-groups (by vulnerability
domain), leaving ``p3`` itself as the small orchestration set. Every other phase
is already small enough to gate as-is.

Gating is **opt-in**: with no phase selected the full set is exposed (unchanged
behaviour). Nothing is ever deleted — a hidden tool is one ``set_phase`` away.
"""

from __future__ import annotations

import re

#: Where the HTTP server's token check leaves the caller's name in the request, for
#: the state that is kept per client.
CLIENT_KEY = "audit_core.client"

# Groups always visible regardless of the active phase, so the control tools and
# cross-phase utilities are never stranded.
ALWAYS_ON_GROUPS = frozenset({"core"})

#: Tools that survive every gating, whatever phase group they belong to.
#:
#: Phase gating is process-global and physically removes tools from the shared
#: server, so a ``set_phase`` from ONE agent disarms every other concurrently
#: connected agent. When that removes a recording sink from a review lane
#: mid-run, the lane's findings and invariants are lost outright — the work is
#: done, the tool call fails with ``Unknown tool``, and nothing is persisted.
#: That happened across all six Phase-4 lanes in a real audit: ~20 proposed
#: invariants and 15 findings had to be recovered by hand from agent transcripts,
#: and ``untested-invariants.json`` was never written at all.
#:
#: These are pure write sinks — cheap, side-effect-free for the surface an agent
#: reasons about, and catastrophic to lose. They stay listed in their own phase
#: group (so the generated phase checklists are unchanged); they are simply never
#: gated away.
ALWAYS_ON_TOOLS = frozenset({
    "add_finding",
    "add_suspicious_site",
    "promote_to_exploit_candidate",
    "add_untested_invariant",
})

# p3 ``*_scan`` producers are bucketed by vulnerability domain. Ordered: the
# first matching domain wins, so more specific keys (account-abstraction) are
# listed before the broad ERC/token ones. Anything unmatched falls to "core".
_P3_SCAN_DOMAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("aa", ("aa_scan", "aa_ext", "modular_account", "account_compat",
            "account_sig", "safe_module", "eip7702")),
    ("erc", ("erc20", "erc2771", "erc3009", "erc777", "permit", "vault",
             "token", "xerc20", "tba", "signature", "nft")),
    ("crypto", ("precompile_crypto", "fiat_shamir", "checkpoint", "transient",
                "blob", "zk", "circom", "cross_chain", "hook", "restaking", "intent",
                "attested", "vyper", "code_hygiene", "process_defect",
                "composability", "integration_packs")),
)


def _p3_scan_domain(name: str) -> str:
    for domain, keys in _P3_SCAN_DOMAINS:
        if any(k in name for k in keys):
            return domain
    return "core"


def group_for(name: str, description: str | None) -> str:
    """Return the gating group id for a tool, e.g. ``p1`` / ``p3-scan:erc`` / ``core``."""
    m = re.search(r"Phase\s+(\d+)", description or "")
    phase = f"p{m.group(1)}" if m else None
    if phase == "p3" and name.endswith("_scan"):
        return f"p3-scan:{_p3_scan_domain(name)}"
    if phase:
        return phase
    return "core"


def build_group_map(tools: dict) -> dict[str, str]:
    """Map every registered tool name → its group id."""
    return {name: group_for(name, getattr(t, "description", "")) for name, t in tools.items()}


def groups_summary(group_map: dict[str, str]) -> dict[str, list[str]]:
    """Group id → sorted list of tool names in it."""
    out: dict[str, list[str]] = {}
    for name, grp in sorted(group_map.items()):
        out.setdefault(grp, []).append(name)
    return out


def _normalise(active: set[str]) -> set[str]:
    """Expand shorthands: ``p3`` implies only ``p3`` (not its scan sub-groups);
    ``p3-scan`` (no domain) implies every ``p3-scan:*`` sub-group."""
    expanded: set[str] = set()
    for g in active:
        expanded.add(g)
    return expanded


#: Tools whose loop legitimately runs in more than one phase, mapped to the
#: EXTRA groups they are visible in beyond their docstring's phase.
#:
#: The refutation loop is the case that forced this. `lane_convergence` runs in
#: **p4** and emits a `refutationQueue`, and the p4 playbook says to send those
#: entries to `refutation-reviewer` -- whose only persistence tools are these
#: two, both gated to p6, behind a p5 that has not started. The agent did the
#: work, reached a verdict, and had nowhere to put it; the verdicts were
#: recorded as suspicious-sites instead, which loses the semantics (a refuted
#: finding and a suspicious site are different claims, and the artifact could no
#: longer tell "we argued this down and it did not survive" from "worth another
#: look"). A phase instructed to produce a class of output must have a tool that
#: can persist it, or the instruction is unfulfillable. (#3522)
_EXTRA_GROUPS: dict[str, frozenset[str]] = {
    "prepare_refutations": frozenset({"p4"}),
    "apply_refutations": frozenset({"p4"}),
}


#: The phase the ORDER gate holds a tool to, when it differs from the tool's
#: docstring phase. The order gate takes the EARLIEST phase a tool may
#: legitimately run in: a later phase is never blocked from using an earlier
#: tool, so gating at the earliest one is what makes a multi-phase loop
#: reachable from every phase it belongs to. Read by
#: ``scripts/gen_phase_surface.py``, which writes ``phase_surface.TOOLS``.
#: (#3522)
GATE_PHASE_OVERRIDE: dict[str, str] = {
    "prepare_refutations": "p4",
    "apply_refutations": "p4",
    # The Phase-0 tool pre-flight. Both live in the always-on `core` group, so
    # they stay visible in every phase — but they are genuine p0 work items, and
    # #2937 put them on the p0 CHECKLIST without putting them in the LEDGER. The
    # checklist then declared 15 tools while `phase_status` expected 13, so the
    # completeness contract had two denominators that disagreed by exactly these
    # two. A pre-flight that is invisible to closure is one a run can skip while
    # still reporting the phase closed, which is the failure it exists to
    # prevent. (#3555, #2937)
    "tools_report": "p0",
    "check_external_server_env": "p0",
}


def gate_phase(name: str, group: str) -> str:
    """The phase the order gate holds *name* to. (#3522)"""
    return GATE_PHASE_OVERRIDE.get(name, group.split("-", 1)[0])


def active_tool_names(group_map: dict[str, str], active_groups: set[str]) -> set[str]:
    """Names of tools visible for *active_groups* (∪ the always-on groups).

    ``p3-scan`` with no domain suffix matches every ``p3-scan:*`` sub-group.
    """
    wanted = _normalise(active_groups) | set(ALWAYS_ON_GROUPS)
    keep: set[str] = set()
    for name, grp in group_map.items():
        if (
            name in ALWAYS_ON_TOOLS
            or grp in wanted
            or (grp.startswith("p3-scan:") and "p3-scan" in wanted)
            or bool(_EXTRA_GROUPS.get(name, frozenset()) & wanted)
        ):
            keep.add(name)
    return keep


def external_server_groups(phases: list[str] | None) -> set[str]:
    """Map an external server's ``phases`` entries to gating group ids (``p0``..``p10``).

    Each entry is a free-form label whose leading integer is its phase number —
    ``"3.2.2 cross-referencing"`` → ``p3``, ``"6A exploit-prep"`` → ``p6``,
    ``"10 monitoring"`` → ``p10``. Entries with no leading number are ignored; a
    server that maps to nothing is treated as cross-cutting → ``{"core"}`` (shown
    in every phase), mirroring how a tool with no ``Phase N`` marker falls to
    ``core``. This lets ``list_external_servers`` gate the external surface by the
    active phase the same way ``set_phase`` gates the internal tools.
    """
    groups: set[str] = set()
    for p in phases or ():
        m = re.match(r"\s*(\d+)", str(p))
        if m:
            groups.add(f"p{int(m.group(1))}")
    return groups or {"core"}


def parse_phase_selector(raw: str | None) -> set[str] | None:
    """Parse a ``--phase`` / env selector into a set of groups, or ``None`` for all.

    Accepts a comma/space-separated list: ``"p3"``, ``"p1,p2,p3"``,
    ``"p3-scan:erc"``, ``"core"``. ``None``/empty/``"all"`` → ``None`` (full set).
    """
    if not raw:
        return None
    tokens = {t.strip() for t in re.split(r"[,\s]+", raw) if t.strip()}
    if not tokens or "all" in tokens:
        return None
    return tokens
