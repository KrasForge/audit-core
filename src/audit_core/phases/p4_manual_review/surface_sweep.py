"""Phase 4 — surface-sweep: enumerate every downstream consequence of each entrypoint.

Depth ≫ breadth is the empirical weak axis: where audit-core commits it is
excellent, but it finds **one** flagship consequence of an attacker-controlled
input / privileged entrypoint and stops. Karak F-002 reported *one* consequence
of attacker-controlled ``extraData``; H-02 is *another* consequence of the *same*
input, never enumerated. Under-enumeration within a found surface, not a
detection gap.

This pass makes the enumeration exhaustive: for each external/public entrypoint
it lists *every* security-relevant downstream consequence reachable in its body —
external calls, value transfers, mint/burn, delegatecall/selfdestruct, critical
state writes, access checks — and flags the entrypoints with more than one, so a
reviewer works the whole surface instead of stopping at the first strong finding.
Deterministic; emits a review-completeness map (``surface-sweep.json``), not
findings. (#1968)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import EntrypointSweep, SurfaceConsequence, SurfaceSweep
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p3_automated_triage._solparse import line_of as _line_of
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.runner import log

PHASE = "4-surface-sweep"

_FUNC_SIG_RE = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)", re.DOTALL,
)
_CONTRACT_RE = re.compile(r"\b(?:contract|library|abstract\s+contract)\s+(\w+)")

# A consequence is a security-relevant sink an entrypoint's body reaches. Each
# (kind, regex) fires per matching statement in the body.
_CONSEQUENCES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("delegatecall", re.compile(r"\.delegatecall\s*\("),
     "delegatecall — executes external code in this contract's context"),
    ("selfdestruct", re.compile(r"\bselfdestruct\s*\(|\bsuicide\s*\("),
     "selfdestruct — can destroy the contract"),
    ("value-transfer", re.compile(
        r"\.transfer\s*\(|\.transferFrom\s*\(|\.send\s*\(|\bsafeTransfer\b"
        r"|\bsafeTransferFrom\b|\bsendValue\b|\.call\s*\{\s*value"),
     "token/ETH value moves"),
    ("mint-burn", re.compile(r"\b_?mint\s*\(|\b_?burn\s*\("),
     "mint/burn changes token supply or balances"),
    ("external-call", re.compile(r"\.call\s*\(|\.call\s*\{|\.staticcall\s*\("),
     "low-level external call"),
)

# Critical state writes: an assignment/increment to a value/authority-ish state
# variable. Kept name-gated so the sweep highlights the security-relevant writes.
_CRITICAL_WRITE_RE = re.compile(
    r"\b(\w*(?:owner|admin|role|auth|balance|reward|fee|debt|collateral|price"
    r"|rate|allowance|paused|nonce|implementation|beacon)\w*)\s*"
    r"(?:\[[^\]]*\])*\s*(?:=(?!=)|\+=|-=)",
    re.IGNORECASE,
)

# An access check inside the body (the guard that makes an entrypoint privileged).
_ACCESS_CHECK_RE = re.compile(
    r"\bonly[A-Z]\w+\b|\brequire\s*\(\s*msg\.sender|_checkOwner|_checkRole"
    r"|hasRole\s*\(|\bonlyRole\b",
)
_MODIFIER_ACCESS_RE = re.compile(
    r"\bonly[A-Z]\w+\b|\bonlyRole\s*\(",
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _func_bodies(text: str):
    """Yield (name, params, tail, body, decl_pos) for every function with a body."""
    for m in _FUNC_SIG_RE.finditer(text):
        brace = text.find("{", m.end() - 1)
        semi = text.find(";", m.end() - 1)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        yield m.group(1), m.group(2), m.group(3), text[brace:j + 1], m.start()


def _contract_at(text: str, pos: int) -> str:
    name = ""
    for m in _CONTRACT_RE.finditer(text):
        if m.start() > pos:
            break
        name = m.group(1)
    return name


def _param_names(params: str) -> list[str]:
    out: list[str] = []
    for part in params.split(","):
        part = part.strip()
        if not part:
            continue
        # last token is the name (after type [+ location])
        name = part.split()[-1]
        if name.isidentifier():
            out.append(name)
    return out


def _consequences(body: str) -> list[SurfaceConsequence]:
    out: list[SurfaceConsequence] = []
    seen: set[tuple[str, int]] = set()
    for kind, rx, note in _CONSEQUENCES:
        for m in rx.finditer(body):
            line = body.count("\n", 0, m.start())
            key = (kind, line)
            if key in seen:
                continue
            seen.add(key)
            snippet = body[m.start():m.start() + 60].splitlines()[0].strip()
            out.append(SurfaceConsequence(
                kind=kind, line=line, snippet=snippet, note=note))
    for m in _CRITICAL_WRITE_RE.finditer(body):
        line = body.count("\n", 0, m.start())
        key = ("state-write", line)
        if key in seen:
            continue
        seen.add(key)
        snippet = body[m.start():m.start() + 60].splitlines()[0].strip()
        out.append(SurfaceConsequence(
            kind="state-write", line=line, snippet=snippet,
            note=f"writes critical state '{m.group(1)}'"))
    return out


def run_surface_sweep(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 4 — enumerate every downstream consequence of each external entrypoint.

    Deterministic. Writes ``surface-sweep.json`` when *output_dir* is given.
    """
    _log("sweeping entrypoint consequence surfaces")
    sources = gather_sources(Path(repo))

    entrypoints: list[EntrypointSweep] = []
    for path, raw in sources or ():
        if not isinstance(raw, str):
            continue
        text = strip_noncode(raw)
        for name, params, tail, body, pos in _func_bodies(text):
            vis = ""
            if re.search(r"\bexternal\b", tail):
                vis = "external"
            elif re.search(r"\bpublic\b", tail):
                vis = "public"
            else:
                continue  # internal/private — not a direct entrypoint
            privileged = bool(
                _MODIFIER_ACCESS_RE.search(tail) or _ACCESS_CHECK_RE.search(body)
            )
            pnames = _param_names(params)
            cons = _consequences(body)
            if not cons:
                continue  # no security-relevant sink — nothing to enumerate
            # Attacker-controlled: a permissionless entrypoint taking params.
            attacker_controlled = bool(pnames) and not privileged
            entrypoints.append(EntrypointSweep(
                contract=_contract_at(text, pos),
                function=name,
                file=path,
                line=_line_of(text, pos),
                visibility=vis,
                attackerControlled=attacker_controlled,
                privileged=privileged,
                params=pnames,
                consequences=cons,
                multiConsequence=len({c.kind for c in cons}) > 1,
            ))

    # Rank: attacker-controlled multi-consequence entrypoints first — those are
    # where a flagship finding most likely left a second consequence unreviewed.
    entrypoints.sort(
        key=lambda e: (
            0 if (e.attackerControlled and e.multiConsequence) else
            1 if e.multiConsequence else
            2 if e.attackerControlled else 3
        )
    )
    multi = sum(1 for e in entrypoints if e.multiConsequence)
    note = (
        f"{len(entrypoints)} entrypoint(s) with security-relevant consequences; "
        f"{multi} have >1 distinct consequence — enumerate ALL of each, not just "
        f"the first (the under-enumeration gap #1968)"
        if entrypoints else
        "no external/public entrypoints with security-relevant consequences found"
    )
    _log(note)
    result = SurfaceSweep(
        status="run",
        entrypointCount=len(entrypoints),
        multiConsequenceCount=multi,
        entrypoints=entrypoints,
        notes=note,
    )
    if output_dir is not None:
        out = output_dir / "surface-sweep.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()
