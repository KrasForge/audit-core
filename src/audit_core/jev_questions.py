"""Typed-decision questions that more than one phase asks. (#3710)

A question that two phases ask must be asked with the same words, or the two
answers are about different propositions and the decision record cannot tell
them apart. Each shared question lives here once, beside the small helpers its
consumers need to build the state it is asked about. A phase-local question
stays in its own module.

Nothing here talks to the model: the consumers call :func:`audit_core.jev.ask`
with these questions, which records every answer.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.jev import Choice, Noul, Question

# ── Phase 2, rows 2.16 to 2.30 (#3714) ─────────────────────────────────────
#
# Shared with Phase 4: the lane routing (2.16, read by 4.16's briefing routes),
# the terminal-state signal (2.28, read by 4.11's lifecycle review), and the
# expression-encodability triage (2.30, read by 4.21's untested-invariant
# tasks). The privilege danger flags (2.23) feed privilege minimisation and the
# escalation hypotheses, and Phase 7 asks the same three about a power.

#: The ten p4 review lanes, each with the proposition the lane Noul asks. The
#: order is ``review_allocation.P4_LANES``; a test holds the two together.
LANE_QUESTIONS: dict[str, str] = {
    "access-control": (
        "Does reviewing this function belong to the access-control lane: who "
        "may call it, which role or modifier guards it, and whether that guard "
        "is sufficient?"),
    "accounting": (
        "Does this function move, mint, burn or account for value (balances, "
        "shares, debt, fees) so that its bookkeeping must be checked?"),
    "oracle-pricing": (
        "Does this function read, set or depend on a price, rate or oracle "
        "value?"),
    "reentrancy-composition": (
        "Does this function make an external call or callback while state it "
        "relies on is mid-update, so reentrancy or composition must be checked?"),
    "upgradeability": (
        "Does this function concern proxy upgrades, implementation slots, "
        "initializers or storage layout?"),
    "cross-chain": (
        "Does this function send, receive or verify a cross-chain or bridged "
        "message?"),
    "mev-ordering": (
        "Is this function's outcome sensitive to transaction ordering, front-"
        "running, sandwiching or liquidation races?"),
    "business-logic": (
        "Does this function implement protocol-specific rules whose "
        "correctness can only be judged against the protocol's intent?"),
    "spec-conformance": (
        "Does this function implement a documented policy or formula that the "
        "review must diff against the specification?"),
    "account-abstraction": (
        "Is this function part of an account-abstraction surface: ERC-4337 "
        "validation or execution, a paymaster, a modular-account hook, or "
        "smart-account signature validation?"),
}


def lane_key(lane: str) -> str:
    """The request-local question name for *lane*."""
    return "lane_" + lane.replace("-", "_")


def lane_questions() -> dict[str, Question]:
    """One Noul per p4 lane, plus a Choice of the primary lane. (2.16)"""
    qs: dict[str, Question] = {lane_key(lane): Noul(text) for lane, text in LANE_QUESTIONS.items()}
    qs["primaryLane"] = Choice.of(
        "Which single review lane is most likely to find a bug in this function?",
        {lane: text for lane, text in LANE_QUESTIONS.items()},
    )
    return qs


#: The rubric for a locus's review risk (2.17), lowest first.
LOCUS_RISK_LEVELS: tuple[str, ...] = (
    "negligible: a view, an event or a constant; nothing an attacker can use",
    "low: touches state, but no value and no privilege",
    "moderate: moves or accounts for value behind a sound guard",
    "high: moves value, reads a price or makes an external call with weak or "
    "unclear guarding",
    "critical: an unprivileged caller can reach value movement, a price or an "
    "upgrade path",
)

#: The rubric for a locus's review effort (2.17), one level per reviewer-hour
#: up to the allocator's per-locus ceiling.
LOCUS_HOURS_LEVELS: tuple[str, ...] = (
    "about 1 hour: short, self-contained body",
    "about 2 hours: a few branches or one external call",
    "about 3 hours: several internal calls or state variables",
    "about 4 hours: a call chain across contracts",
    "about 5 hours: dense arithmetic or several external calls",
    "6 hours or more: long, stateful, cross-contract logic",
)


#: canSteal / canFreeze / canBrick per privileged power (2.23).
DANGER_FLAG_QUESTIONS: dict[str, str] = {
    "canSteal": (
        "Can the holder of this power, by calling it, move or redirect user or "
        "protocol value to an address it chooses, directly or by changing a "
        "price, fee, oracle or recipient that value later flows through?"),
    "canFreeze": (
        "Can the holder of this power, by calling it, stop users from "
        "withdrawing, transferring or otherwise using their funds?"),
    "canBrick": (
        "Can the holder of this power, by calling it, leave the contract "
        "permanently unusable or unrecoverable?"),
}


def danger_flag_questions() -> dict[str, Question]:
    return {k: Noul(v) for k, v in DANGER_FLAG_QUESTIONS.items()}


def terminal_state_question(enum_name: str, state: str) -> Noul:
    """Is a dead-end state a terminal state by design? (2.28, read by 4.11)"""
    return Noul(
        f"The state machine {enum_name} has no transition out of {state}. Is "
        f"{state} a terminal state by design (the lifecycle is meant to end "
        f"there), rather than a missing transition?")


#: Encodability labels for a blank invariant expression (2.30, read by 4.21).
ENCODABILITY_LABELS: dict[str, str] = {
    "predicate": "encodable as a boolean predicate over one contract's state",
    "scenario": "needs a call sequence (a scenario test) to state",
    "not-encodable": "cannot be stated as a Solidity check",
}


def encodability_question() -> Choice:
    return Choice.of(
        "How can this invariant be written as a machine-checkable Solidity "
        "check?", ENCODABILITY_LABELS)


def expression_question(description: str, expression: str) -> Noul:
    """Does an invariant expression state its description? (2.20)

    Asked by spec reconstruction over its own expressions and by
    ``apply_invariant_expressions`` over an agent's proposal. A validator
    only: nothing that asks it writes an expression.
    """
    return Noul(
        f"Does the expression `{expression}` state the property described as "
        f"{description!r}, with the same variables in the same relation?")


def run_skeleton(output_dir: Path | str | None, *, max_chars: int = 60_000) -> str:
    """The run's p1 ``skeleton.md`` when it exists and fits, else ``""``."""
    from audit_core.jev import audit_root

    root = audit_root(output_dir)
    if root is None:
        return ""
    path = root / "p1_fingerprinting" / "skeleton.md"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text if len(text) <= max_chars else ""


# ── locating code from a name ──────────────────────────────────────────────
#
# From p2 onward a producer holds a name (``Vault.withdraw``, ``withdraw()``),
# not a ``file:line``; :mod:`audit_core.jev_state` wants the file. One index of
# the in-scope sources per repo, built once.

_DECL_RE = r"\b(?:function|modifier)\s+{name}\s*\("
_index: dict[str, list[tuple[str, str]]] = {}
_index_lock = threading.Lock()


def reset_index() -> None:
    """Forget the per-repo source index (tests, and between runs)."""
    with _index_lock:
        _index.clear()


def _sources(repo: Path | str) -> list[tuple[str, str]]:
    key = str(Path(repo))
    with _index_lock:
        hit = _index.get(key)
    if hit is not None:
        return hit
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    try:
        srcs = gather_sources(Path(repo))
    except OSError:
        srcs = []
    with _index_lock:
        _index[key] = srcs
    return srcs


def split_name(name: str) -> tuple[str, str]:
    """``(contract, function)`` from ``Contract.fn(args)`` / ``fn`` / ``File.sol:fn``."""
    text = str(name or "").strip()
    text = text.split("(", 1)[0].strip()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    if "." in text:
        contract, fn = text.rsplit(".", 1)
        contract = contract.rsplit("/", 1)[-1]
        return (contract if contract.lower() != "sol" else ""), fn
    return "", text


def locate(repo: Path | str, name: str) -> tuple[str, int] | None:
    """``(relative file, 1-based line)`` of the declaration *name* names, or ``None``.

    A ``Contract.fn`` name binds only inside a file that declares that
    contract; a bare name takes the first declaration in source order. A name
    that is not an identifier (prose, a path) locates nothing rather than
    matching something by accident.
    """
    contract, fn = split_name(name)
    if not re.fullmatch(r"[A-Za-z_]\w*", fn or ""):
        return None
    pat = re.compile(_DECL_RE.format(name=re.escape(fn)))
    con = re.compile(rf"\b(?:contract|library|abstract\s+contract)\s+{re.escape(contract)}\b") \
        if contract else None
    for rel, text in _sources(repo):
        if con is not None and not con.search(text):
            continue
        m = pat.search(text)
        if m:
            return rel, text.count("\n", 0, m.start()) + 1
    return None


def code_state(repo: Path | str | None, name: str,
               context: Mapping[str, Any] | None = None) -> dict:
    """The :func:`audit_core.jev_state.function_state` for the function *name* names.

    Carries a ``skippedReason`` when there is no repo or the name locates
    nothing, so a caller treats it exactly like an over-cap state.
    """
    from audit_core import jev_state

    if repo is None:
        return {"skippedReason": "no repository to read the code from"}
    loc = locate(repo, name)
    if loc is None:
        return {"skippedReason": f"no declaration found for {name!r}"}
    return jev_state.function_state(repo, loc[0], loc[1], context=context)


def bodies(repo: Path | str | None, names: list[str], *, limit: int = 12) -> dict[str, str]:
    """``{name: body}`` for up to *limit* names that locate; the rest are omitted."""
    out: dict[str, str] = {}
    for n in names:
        if len(out) >= limit:
            break
        s = code_state(repo, n)
        if "function" in s:
            out[n] = s["function"]
    return out


def signatures(repo: Path | str | None, *, limit: int = 400) -> list[str]:
    """``Contract.fn`` for the in-scope functions, in source order, up to *limit*."""
    if repo is None:
        return []
    out: list[str] = []
    seen: set[str] = set()
    con_re = re.compile(r"\b(?:contract|library|abstract\s+contract)\s+(\w+)")
    fn_re = re.compile(r"\bfunction\s+(\w+)\s*\(")
    for _rel, text in _sources(repo):
        marks = [(m.start(), m.group(1)) for m in con_re.finditer(text)]
        for m in fn_re.finditer(text):
            owner = ""
            for pos, nm in marks:
                if pos <= m.start():
                    owner = nm
            q = f"{owner}.{m.group(1)}" if owner else m.group(1)
            if q not in seen:
                seen.add(q)
                out.append(q)
                if len(out) >= limit:
                    return out
    return out


def contract_skeleton(repo: Path | str | None, contract: str) -> str:
    """The skeleton (bodies elided) of *contract*, or ``""``."""
    if repo is None or not contract:
        return ""
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.source_bodies import match_brace

    pat = re.compile(
        rf"\b(?:abstract\s+contract|contract|interface|library)\s+{re.escape(contract)}\b[^{{;]*\{{")
    for _rel, text in _sources(repo):
        m = pat.search(text)
        if m:
            close = match_brace(text, m.end() - 1)
            return skeletonize_solidity(text[m.start():close + 1]).strip()
    return ""


def contract_names(repo: Path | str | None, *, limit: int = 200) -> list[str]:
    """The in-scope contract and library names, in source order."""
    if repo is None:
        return []
    out: list[str] = []
    for _rel, text in _sources(repo):
        for m in re.finditer(r"\b(?:abstract\s+contract|contract|library)\s+(\w+)", text):
            if m.group(1) not in out:
                out.append(m.group(1))
                if len(out) >= limit:
                    return out
    return out


def safe_key(text: str, prefix: str = "q") -> str:
    """A request-local question name derived from *text*."""
    return prefix + "_" + re.sub(r"\W+", "_", str(text)).strip("_")[:60]
