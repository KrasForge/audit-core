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
from typing import NamedTuple

from audit_core import jev as jev_mod
from audit_core.artifact_io import write_text
from audit_core.models import EntrypointSweep, SurfaceConsequence, SurfaceSweep
from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
from audit_core.phases.p3_automated_triage._solparse import line_of as _line_of
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.runner import log
from audit_core.source_bodies import match_brace

PHASE = "4-surface-sweep"

# Entrypoint signatures. Solidity >=0.6 *forbids* the ``function`` keyword on
# ``receive`` / ``fallback``, so a keyword-only pattern dropped both — and they
# are the two unconditionally attacker-reachable entrypoints there are (a
# proxy's whole dispatch surface is its ``fallback``, a payable ``receive`` is
# reachable by anyone with 1 wei). They were silently absent from every sweep,
# under-counting ``entrypointCount``. The second alternative matches them by
# their fixed names; the lookbehind keeps a call (``token.receive(x)``) and an
# internal helper (``_fallback()``) from being read as a declaration.
# (#2401, #2403)
_FUNC_SIG_RE = re.compile(
    r"\bfunction\s+(?P<name>\w+)\s*\((?P<params>[^)]*)\)(?P<tail>[^{;]*)"
    r"|(?<![.\w])(?P<special>receive|fallback)\s*\((?P<sparams>[^)]*)\)"
    r"(?P<stail>[^{;]*)",
    re.DOTALL,
)
_CONTRACT_RE = re.compile(r"\b(?:contract|library|abstract\s+contract)\s+(\w+)")

# A consequence is a security-relevant sink an entrypoint's body reaches. Each
# (kind, regex) fires per matching statement in the body.
_CONSEQUENCES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("delegatecall", re.compile(r"\.delegatecall\s*\("),
     "delegatecall: executes external code in this contract's context"),
    ("selfdestruct", re.compile(r"\bselfdestruct\s*\(|\bsuicide\s*\("),
     "selfdestruct: can destroy the contract"),
    ("value-transfer", re.compile(
        r"\.transfer\s*\(|\.transferFrom\s*\(|\.send\s*\(|\bsafeTransfer\b"
        r"|\bsafeTransferFrom\b|\bsendValue\b|\.call\s*\{\s*value"),
     "token/ETH value moves"),
    ("mint-burn", re.compile(r"\b_?mint\s*\(|\b_?burn\s*\("),
     "mint/burn changes token supply or balances"),
    ("external-call", re.compile(r"\.call\s*\(|\.call\s*\{|\.staticcall\s*\("),
     "low-level external call"),
    # A typed cast then a call — ``IStrategy(t).harvest(amt)``. The low-level
    # forms above are a small minority of the external calls a body actually
    # makes, so an entrypoint whose only sink was a typed interface call
    # produced no consequence at all and never reached the sweep, and one whose
    # *second* consequence was a typed call read as multiConsequence=False and
    # sank in the ranking. (#2405)
    ("external-call", re.compile(
        r"\b[A-Z]\w*\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*\w+\s*\("),
     "typed external call: hands control to another contract"),
)

# A receiver-qualified call, ``router.swap(...)`` / ``strategies[i].harvest()``.
# Only reported when the receiver is declared with a contract/interface type in
# the same file (see ``_contract_typed_names``): a bare ``x.f(...)`` is just as
# often an internal library call (``a.mul(b)`` under ``using SafeMath``,
# ``set.add(x)`` under ``using EnumerableSet``), and calling one of those an
# external call costs the reviewer exactly what missing a real one does. (#2405)
_QUALIFIED_CALL_RE = re.compile(
    r"(?<![.\w])(\w+)\s*(?:\[[^\]]*\])?\s*\.\s*\w+\s*\(",
)

# Identifiers this file declares with a contract/interface type — i.e. the
# receivers a qualified call is genuinely external on. (#2405)
_TYPED_DECL_RE = re.compile(
    r"(?<![.\w])[A-Z]\w*\s+"
    r"(?:(?:public|private|internal|immutable|constant|memory|calldata"
    r"|storage)\s+)*"
    r"(\w+)\s*(?=[;,=)])",
)
_MAPPING_VALUE_DECL_RE = re.compile(
    r"\bmapping\s*\([^)]*=>\s*[A-Z]\w*\s*\)\s*"
    r"(?:(?:public|private|internal)\s+)*(\w+)\b",
)
# Words the declaration patterns can capture off a non-declaration (``contract
# V is Owned``, ``using SafeERC20 for IERC20``) — never a receiver.
_NOT_A_RECEIVER = frozenset({
    "is", "for", "public", "private", "internal", "external", "returns",
    "memory", "calldata", "storage", "payable", "override", "virtual",
})

# Critical state writes: an assignment/increment to a value/authority-ish state
# variable. Kept name-gated so the sweep highlights the security-relevant writes.
_CRITICAL_WRITE_RE = re.compile(
    r"\b(\w*(?:owner|admin|role|auth|balance|reward|fee|debt|collateral|price"
    r"|rate|allowance|paused|nonce|implementation|beacon)\w*)\s*"
    r"(?:\[[^\]]*\])*\s*(?:=(?!=)|\+=|-=)",
    re.IGNORECASE,
)

# An access check inside the body (the guard that makes an entrypoint
# privileged). Two corrections over the original ``require\s*\(\s*msg\.sender``:
#   * it must be a comparison against a *global* authority. A per-record check
#     like ``require(msg.sender == positions[id].owner)`` gates nothing at the
#     protocol level — every user passes it for their own record — yet it marked
#     a permissionless entrypoint privileged and demoted it out of rank 0, which
#     is where the reviewer looks first. The lookahead rejects an indexed field.
#   * the 0.8.4+ ``if (msg.sender != owner) revert NotOwner();`` spelling of the
#     same guard was matched by nothing, so genuinely gated entrypoints came
#     back ``attackerControlled``.
# (#2459)
_SENDER_RE = r"(?:msg\.sender|_msgSender\s*\(\s*\))"
# Leading whitespace lives *inside* the lookahead: as a separate ``\s*`` the
# engine backtracks it to zero width and the lookahead then trivially succeeds.
_NOT_INDEXED = r"(?!\s*\w+\s*\[)"
_ACCESS_CHECK_RE = re.compile(
    r"\bonly[A-Z]\w+\b"
    r"|\brequire\s*\(\s*" + _SENDER_RE + r"\s*[!=]=" + _NOT_INDEXED
    + r"|\bif\s*\(\s*" + _SENDER_RE + r"\s*[!=]=" + _NOT_INDEXED
    + r"[^;{]*?\)\s*(?:\{\s*)?revert\b"
    + r"|_checkOwner|_checkRole|hasRole\s*\(|\bonlyRole\b",
)
# Privilege is not spelled ``only*`` everywhere: Solmate's ``requiresAuth``,
# DSAuth's ``auth`` and project-local ``restricted`` / ``authorized`` guards gate
# just as hard. Recognising only ``only[A-Z]``/``onlyRole(`` left every one of
# them ``privileged=False, attackerControlled=True``, sorting admin-only
# entrypoints *above* the permissionless ones the ranking exists to surface.
# (#2459, #2460)
_MODIFIER_ACCESS_RE = re.compile(
    r"\bonly[A-Z]\w+\b|\bonlyRole\s*\("
    r"|\b(?:requiresAuth|requireAuth|isAuthorized|authorized|restricted"
    r"|permissioned|auth|gated)\b",
)
# ``returns (...)`` and an explicit ``override(...)`` list are part of the
# signature tail, so a return parameter named ``auth`` would otherwise read as
# an auth modifier. Strip them before looking for one. (#2460)
_TAIL_NOISE_RE = re.compile(r"\breturns\s*\([^)]*\)|\boverride\s*\([^)]*\)")

# ``access-check`` was listed as a consequence kind in the module docstring, the
# MCP tool docstring and the ``SurfaceConsequence.kind`` comment, but nothing
# ever emitted it — the guard patterns fed only the ``privileged`` boolean, so
# the completeness map told the reviewer an entrypoint was gated without ever
# saying *where*. It is emitted per matched guard site now, and kept out of the
# sink accounting: a guard is what stops the sinks below it from being reached,
# not a downstream consequence of its own. Counting it would flip every guarded
# single-sink entrypoint to ``multiConsequence`` — lifting admin-only functions
# above the permissionless ones the ranking exists to surface — and would keep a
# guard-only body in the sweep with nothing to enumerate. (#2482)
_GUARD_KIND = "access-check"


def _log(msg: str) -> None:
    log(PHASE, msg)


class _Func(NamedTuple):
    """One function-with-a-body lifted out of a source file.

    ``special`` marks a keyword-less ``receive`` / ``fallback``: it declares no
    parameters, but ``msg.value`` / ``msg.data`` are the attacker's input all
    the same, so the entrypoint classification has to treat it apart. (#2403)
    """

    name: str
    params: str
    tail: str
    body: str
    decl_pos: int
    brace_pos: int
    tail_pos: int
    special: bool


def _func_bodies(text: str):
    """Yield a :class:`_Func` for every function with a body.

    Includes the ``receive`` / ``fallback`` entrypoints, which carry no
    ``function`` keyword in Solidity >=0.6. (#2401, #2403)
    """
    for m in _FUNC_SIG_RE.finditer(text):
        special = m.group("special") is not None
        brace = text.find("{", m.end() - 1)
        semi = text.find(";", m.end() - 1)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        j = match_brace(text, brace)
        yield _Func(
            name=m.group("special") if special else m.group("name"),
            params=m.group("sparams") if special else m.group("params"),
            tail=m.group("stail") if special else m.group("tail"),
            body=text[brace:j + 1],
            decl_pos=m.start(),
            brace_pos=brace,
            # absolute offset of the signature tail, so a modifier guard found
            # in it can be reported at its real file line (#2482)
            tail_pos=m.start("stail") if special else m.start("tail"),
            special=special,
        )


def _contract_typed_names(text: str) -> frozenset[str]:
    """Identifiers *text* declares with a contract/interface type. (#2405)"""
    names = {m.group(1) for m in _TYPED_DECL_RE.finditer(text)}
    names |= {m.group(1) for m in _MAPPING_VALUE_DECL_RE.finditer(text)}
    return frozenset(names - _NOT_A_RECEIVER)


def _contract_at(text: str, pos: int) -> str:
    name = ""
    for m in _CONTRACT_RE.finditer(text):
        if m.start() > pos:
            break
        name = m.group(1)
    return name


# An unnamed parameter's type looks exactly like a name to a last-token rule —
# ``"address".isidentifier()`` is True — so ``function f(address, uint256)``
# reported ``params: ["address", "uint256"]``, presenting the *types* to the
# reviewer as the entrypoint's attacker-controlled variable names. (#2461)
_PARAM_TYPE_RE = re.compile(
    r"^(?:address|bool|string|bytes\d*|byte|u?int\d*|u?fixed\d*(?:x\d+)?)"
    r"(?:\[[^\]]*\])*$",
)
_PARAM_QUALIFIERS = frozenset({"memory", "calldata", "storage", "payable"})


def _param_names(params: str) -> list[str]:
    """One entry per declared parameter — ``""`` where it has no name.

    The empty placeholder keeps the list length equal to the arity (which is
    what drives ``attackerControlled``) without letting a bare type masquerade
    as a parameter name. (#2461)
    """
    out: list[str] = []
    for part in params.split(","):
        part = part.strip()
        if not part:
            continue
        # last token is the name (after type [+ location]) — unless the
        # parameter is unnamed, in which case it is the type or its location
        tokens = part.split()
        name = tokens[-1]
        if (len(tokens) == 1 or name in _PARAM_QUALIFIERS
                or _PARAM_TYPE_RE.match(name) or not name.isidentifier()):
            out.append("")
        else:
            out.append(name)
    return out


def _consequences(
    body: str, base_line: int, contract_typed: frozenset[str],
) -> list[SurfaceConsequence]:
    """Enumerate the security-relevant sinks *body* reaches.

    *base_line* is the 1-based file line of the body's opening brace, so the
    emitted ``line`` is an absolute file line — the same coordinate system as
    the enclosing ``EntrypointSweep.line``. It used to be a 0-based
    body-relative newline count, so anyone joining ``file`` with
    ``consequences[].line`` landed in unrelated code near the top of the file.
    (#2407, #2409)
    """
    out: list[SurfaceConsequence] = []
    seen: set[tuple[str, int]] = set()

    def _emit(kind: str, start: int, note: str) -> None:
        line = base_line + body.count("\n", 0, start)
        key = (kind, line)
        if key in seen:
            return
        seen.add(key)
        snippet = body[start:start + 60].splitlines()[0].strip()
        out.append(SurfaceConsequence(
            kind=kind, line=line, snippet=snippet, note=note))

    for kind, rx, note in _CONSEQUENCES:
        for m in rx.finditer(body):
            _emit(kind, m.start(), note)
    for m in _QUALIFIED_CALL_RE.finditer(body):
        if m.group(1) in contract_typed:
            _emit("external-call", m.start(),
                  "typed external call: hands control to another contract")
    for m in _CRITICAL_WRITE_RE.finditer(body):
        _emit("state-write", m.start(),
              f"writes critical state '{m.group(1)}'")
    # In-body guards, e.g. ``if (msg.sender != owner) revert NotOwner();`` —
    # recorded so the map shows where the gate is, never counted as a sink.
    # (#2482)
    for m in _ACCESS_CHECK_RE.finditer(body):
        _emit(_GUARD_KIND, m.start(),
              "access check: gates the consequences below it")
    # Emitted kind-by-kind, so report them in body order: a reviewer walks the
    # body top-to-bottom, and a guard has to read before what it gates. (#2482)
    out.sort(key=lambda c: c.line)
    return out


def _clean_tail(tail: str) -> str:
    """Signature tail with ``returns(...)``/``override(...)`` blanked out.

    Blanks rather than deletes, so an offset into the result is still an offset
    into the original tail and a modifier guard can be reported at its real file
    line. (#2460, #2482)
    """
    return _TAIL_NOISE_RE.sub(lambda m: " " * len(m.group(0)), tail)


def _modifier_guards(text: str, fn: _Func) -> list[SurfaceConsequence]:
    """The access modifiers on *fn*'s signature, as ``access-check`` entries.

    The guard on a ``function sweep(...) external onlyOwner`` lives in the
    signature, not the body, so the in-body pass cannot see it. (#2482)
    """
    out: list[SurfaceConsequence] = []
    seen: set[int] = set()
    for m in _MODIFIER_ACCESS_RE.finditer(_clean_tail(fn.tail)):
        line = _line_of(text, fn.tail_pos + m.start())
        if line in seen:
            continue
        seen.add(line)
        out.append(SurfaceConsequence(
            kind=_GUARD_KIND, line=line, snippet=m.group(0).strip(),
            note="access modifier: gates every consequence below it",
        ))
    return out


def _scope_filter(
    sources: list[tuple[str, str]], scope: dict | None,
) -> tuple[list[tuple[str, str]], str]:
    """Narrow *sources* to the p0 scope's file lists, with the drop recorded.

    ``run_surface_sweep`` accepted *scope* and never read it, so ``--scope`` and
    the ``scope.json`` the MCP wrapper loads were silently ignored and the sweep
    always covered everything ``gather_sources`` found — a reviewer working an
    engagement with an explicit out-of-scope list got entrypoints they were not
    paid to review, presented identically to the in-scope ones. Matches on the
    same relative-path substrings ``sol_scope.select_sol_sources`` uses. (#2483)
    """
    scope = scope or {}
    # an explicit ``null`` in scope.json reaches ``.get`` as None, not as an
    # absent key, so ``or []`` is required here
    in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str) and s]
    out_scope = [s for s in (scope.get("outOfScope") or []) if isinstance(s, str) and s]
    if not in_scope and not out_scope:
        return list(sources), ""
    kept: list[tuple[str, str]] = []
    for path, raw in sources:
        if any(o in path for o in out_scope):
            continue
        if in_scope and not any(s in path for s in in_scope):
            continue
        kept.append((path, raw))
    dropped = len(sources) - len(kept)
    note = (
        f"scope.json applied: {len(kept)} of {len(sources)} source file(s) in "
        f"scope, {dropped} dropped"
    )
    return kept, note



#: A `view`/`pure` declaration in a function's tail. A function that writes
#: nothing is not surface, whatever it reads.
_VIEW_RE = re.compile(r"\b(?:view|pure)\b")


def _is_view(tail: str) -> bool:
    return bool(_VIEW_RE.search(tail or ""))


#: How far to follow internal dispatch. One level catches the dominant shape --
#: a public entrypoint looping over an array and calling a same-contract helper
#: that does the transfer -- without turning the sweep into a call-graph
#: analysis whose cost is unbounded on a large contract.
_CALLEE_DEPTH = 2


def _internal_bodies(text: str) -> dict[str, _Func]:
    """Same-file functions an entrypoint can dispatch to, by name. (#3519)"""
    out: dict[str, _Func] = {}
    for fn in _func_bodies(text):
        if fn.name and fn.name not in out:
            out[fn.name] = fn
    return out


#: A bare same-contract call: `initiateZcTokenFillingZcTokenInitiate(...)`, i.e.
#: an identifier followed by `(` with no receiver before it.
_INTERNAL_CALL_RE = re.compile(r"(?<![.\w])([a-z_]\w*)\s*\(")


def _callee_consequences(
    fn: _Func, text: str, bodies: dict[str, _Func],
    contract_typed: frozenset[str], depth: int = _CALLEE_DEPTH,
) -> list[SurfaceConsequence]:
    """The sinks *fn* reaches through same-contract internal calls. (#3519)

    Each consequence keeps the CALLEE's own file line, so the evidence still
    points at the code that does the thing, and its note names the hop so a
    reader is not left wondering why a line outside the entrypoint is attributed
    to it.
    """
    out: list[SurfaceConsequence] = []
    seen: set[str] = {fn.name}
    frontier = [(fn, 0)]
    while frontier:
        current, level = frontier.pop()
        if level >= depth:
            continue
        for m in _INTERNAL_CALL_RE.finditer(current.body):
            name = m.group(1)
            callee = bodies.get(name)
            if callee is None or name in seen:
                continue
            seen.add(name)
            for con in _consequences(
                callee.body, _line_of(text, callee.brace_pos), contract_typed,
            ):
                if con.kind == _GUARD_KIND:
                    continue
                out.append(SurfaceConsequence(
                    kind=con.kind, line=con.line, snippet=con.snippet,
                    note=f"{con.note} (reached via {current.name} -> {name})",
                ))
            frontier.append((callee, level + 1))
    return out


# ── typed-model labels and rank (#3907, #3908) ──────────────────────────────
#
# Every label above is a regex: a sink kind from `_CONSEQUENCES`, a critical
# write only when the variable is NAMED like owner / fee / balance, and
# privilege from a guard spelling (#2459, #2460, #2482). With the model on,
# each entrypoint is asked about from its own body, modifiers and callees:
# privileged?, attacker-controlled?, a sink-kind Choice per consequence
# statement, a "security-critical?" Noul per state write the name gate did not
# admit, and one exposure Score that orders the sweep. All entrypoints of a
# file go in one request. A confident answer replaces the regex label and the
# regex label stays beside it as `heuristicValue`; an unsure one keeps it.

#: The seven consequence kinds, as the sink-kind Choice offers them.
SINK_KINDS: dict[str, str] = {
    "external-call": "hands control to another contract",
    "value-transfer": "moves tokens or ETH",
    "mint-burn": "changes token supply or balances by mint or burn",
    "delegatecall": "runs external code in this contract's context",
    "selfdestruct": "can destroy the contract",
    "state-write": "writes security-critical state",
    _GUARD_KIND: "checks the caller's authority",
}

#: Exposure levels for the rank Score (#3908), lowest first. The four buckets
#: map onto levels 4..1, so a missing Score sorts where its bucket always did.
EXPOSURE_LEVELS: tuple[str, ...] = (
    "none: nothing of value or privilege reachable",
    "low: state an unprivileged caller can change, no value",
    "moderate: value moves, behind a sound guard or bounded by the caller's own balance",
    "high: an unprivileged caller steers value movement or a privileged setting",
    "critical: an unprivileged caller can move others' value or seize a privilege",
)
_BUCKET_LEVEL = (4.0, 3.0, 2.0, 1.0)

#: At most this many statements per entrypoint are asked about; past it the
#: rest keep their regex label.
_MAX_STATEMENTS = 24

_ASSIGN_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:=(?!=)|\+=|-=)")
_LOCAL_DECL_RE = re.compile(
    r"\b[\w.]+(?:\[\])?\s+(?:memory\s+|storage\s+|calldata\s+)?([A-Za-z_]\w*)\s*[=;]")


def _bucket(attacker: bool, multi: bool) -> int:
    if attacker and multi:
        return 0
    if multi:
        return 1
    return 2 if attacker else 3


def _order_key(bucket: int, jev_rec: dict) -> tuple[float, int]:
    """Sort key: the exposure Score when answered, else the bucket's level."""
    rank = (jev_rec or {}).get("rank") if isinstance(jev_rec, dict) else None
    try:
        level = float(rank["answer"]) if isinstance(rank, dict) else _BUCKET_LEVEL[bucket]
    except (KeyError, TypeError, ValueError):
        level = _BUCKET_LEVEL[bucket]
    return -level, bucket


def _neutral_writes(
    body: str, base_line: int, pnames: list[str],
) -> list[tuple[int, str, str]]:
    """State writes the name-gated `_CRITICAL_WRITE_RE` did not admit.

    ``(line, variable, snippet)`` for every assignment whose target is not a
    parameter, a local declared in the body, or already a critical-write hit.
    These are the candidates the "security-critical?" Noul is asked about.
    """
    locals_ = {m.group(1) for m in _LOCAL_DECL_RE.finditer(body)} | {p for p in pnames if p}
    gated = {m.start() for m in _CRITICAL_WRITE_RE.finditer(body)}
    out: list[tuple[int, str, str]] = []
    seen: set[str] = set()
    for m in _ASSIGN_RE.finditer(body):
        name = m.group(1)
        if m.start() in gated or name in locals_ or name in seen:
            continue
        seen.add(name)
        out.append((base_line + body.count("\n", 0, m.start()), name,
                    body[m.start():m.start() + 60].splitlines()[0].strip()))
    return out


def _callee_texts(fn: _Func, text: str, bodies: dict[str, _Func]) -> dict[str, str]:
    """The same-file helpers *fn* reaches, to ``_CALLEE_DEPTH``, as source."""
    out: dict[str, str] = {}
    frontier = [(fn, 0)]
    while frontier:
        current, level = frontier.pop()
        if level >= _CALLEE_DEPTH:
            continue
        for m in _INTERNAL_CALL_RE.finditer(current.body):
            callee = bodies.get(m.group(1))
            if callee is None or callee.name == fn.name or callee.name in out:
                continue
            out[callee.name] = text[callee.decl_pos:callee.brace_pos] + callee.body
            frontier.append((callee, level + 1))
    return out


def _entrypoint_questions(i: int, n_cons: int, n_writes: int) -> dict:
    from audit_core.jev import Choice, Noul, Score

    k = f"e{i}"
    qs: dict = {
        f"{k}_privileged": Noul(
            f"Is entrypoint {k} privileged: can only an owner, a role holder or "
            f"another specific trusted caller reach its effects? A check on the "
            f"caller's own record, or a pause check, is not privilege."),
        f"{k}_attackerControlled": Noul(
            f"Can an unprivileged caller of entrypoint {k} choose the receiver, "
            f"the amount or another input that steers its effects?"),
        f"{k}_rank": Score(
            f"How much value or privilege does entrypoint {k} expose to an "
            f"unprivileged caller?", EXPOSURE_LEVELS),
    }
    for j in range(n_cons):
        qs[f"{k}_c{j}_kind"] = Choice.of(
            f"Statement {k}.c{j}: which kind of security-relevant consequence "
            f"is it?", {**SINK_KINDS, "unknown": "none of these, or unclear"})
    for j in range(n_writes):
        qs[f"{k}_w{j}_critical"] = Noul(
            f"State write {k}.w{j}: is this write security-critical (authority, "
            f"value, accounting, pricing or a limit an attacker would want to "
            f"change), whatever the variable is named?")
    return qs


def _jev_label_entrypoints(
    repo: Path,
    entrypoints: list[EntrypointSweep],
    labelled: list[tuple[int, str, str, _Func, dict[str, _Func], list[str]]],
    output_dir: Path | None,
) -> None:
    """Ask the per-file requests and apply the answers in place. (#3907, #3908)"""
    from audit_core import jev
    from audit_core.jev_state import function_state

    if not jev.enabled() or not labelled:
        return
    by_file: dict[str, list[tuple[int, str, _Func, dict[str, _Func], list[str]]]] = {}
    for idx, path, text, fn, bodies, pnames in labelled:
        by_file.setdefault(path, []).append((idx, text, fn, bodies, pnames))

    reqs: list[tuple[dict, dict, dict]] = []
    plans: list[list[tuple[int, list[SurfaceConsequence], list[tuple[int, str, str]]]]] = []
    for path, rows in by_file.items():
        contexts: dict[str, str] = {}
        state_rows: list[dict] = []
        questions: dict = {}
        consumers: dict[str, str] = {}
        plan: list[tuple[int, list[SurfaceConsequence], list[tuple[int, str, str]]]] = []
        for i, (idx, text, fn, bodies, pnames) in enumerate(rows):
            ep = entrypoints[idx]
            if ep.contract and ep.contract not in contexts:
                ctx = function_state(repo, path, ep.line)
                contexts[ep.contract] = str(ctx.get("contract_context") or "")
            cons = ep.consequences[:_MAX_STATEMENTS]
            writes = _neutral_writes(
                fn.body, _line_of(text, fn.brace_pos), pnames)[:_MAX_STATEMENTS]
            k = f"e{i}"
            state_rows.append({
                "key": k, "contract": ep.contract, "function": ep.function,
                "line": ep.line,
                "source": text[fn.decl_pos:fn.brace_pos] + fn.body,
                "callees": _callee_texts(fn, text, bodies),
                "statements": [{"key": f"{k}.c{j}", "line": c.line, "snippet": c.snippet}
                               for j, c in enumerate(cons)],
                "stateWrites": [{"key": f"{k}.w{j}", "line": ln, "variable": var,
                                 "snippet": snip}
                                for j, (ln, var, snip) in enumerate(writes)],
            })
            base = f"p4_manual_review/surface-sweep.json#entrypoints[{ep.contract}.{ep.function}]"
            for name, q in _entrypoint_questions(i, len(cons), len(writes)).items():
                questions[name] = q
                consumers[name] = f"{base}.{name.split('_', 1)[1]}"
            plan.append((idx, cons, writes))
        reqs.append(({"file": path, "contracts": contexts, "entrypoints": state_rows},
                     questions, consumers))
        plans.append(plan)

    results = jev.ask_many(reqs, output_dir=output_dir, phase="p4")
    for plan, res in zip(plans, results, strict=True):
        if not res:
            continue
        for i, (idx, cons, writes) in enumerate(plan):
            _apply_entrypoint(entrypoints[idx], f"e{i}", res, cons, writes)


def _apply_entrypoint(
    ep: EntrypointSweep, k: str, res: jev_mod.JevResult,
    cons: list[SurfaceConsequence], writes: list[tuple[int, str, str]],
) -> None:
    """Fold one entrypoint's answers into its row. Pure over its arguments."""
    from audit_core import jev

    get = res.get
    record: dict = {}
    old_bucket = _bucket(ep.attackerControlled, ep.multiConsequence)
    for attr in ("privileged", "attackerControlled"):
        a = get(f"{k}_{attr}")
        if a is None:
            continue
        old = bool(getattr(ep, attr))
        state = jev.noul_state(a)
        record[attr] = a.record(state=state, heuristicValue=old)
        if state != "unknown":
            setattr(ep, attr, state == "yes")
    for j, c in enumerate(cons):
        a = get(f"{k}_c{j}_kind")
        if a is None:
            continue
        label = jev.choice_label(a)
        c.jev = {"kind": a.record(heuristicValue=c.kind)}
        if label in SINK_KINDS:
            c.kind = label
    added = False
    for j, (line, var, snippet) in enumerate(writes):
        a = get(f"{k}_w{j}_critical")
        if a is None or jev.noul_state(a) != "yes":
            continue
        added = True
        ep.consequences.append(SurfaceConsequence(
            kind="state-write", line=line, snippet=snippet,
            note=f"writes state '{var}', which the typed model judged security-critical",
            jev={"critical": a.record(state="yes", heuristicValue=False)},
        ))
    if added:
        ep.consequences.sort(key=lambda c: c.line)
    # Relabelled or added sinks can change how many distinct kinds there are.
    ep.multiConsequence = len({c.kind for c in ep.consequences if c.kind != _GUARD_KIND}) > 1
    r = get(f"{k}_rank")
    if r is not None:
        record["rank"] = r.record(heuristicValue=old_bucket)
    ep.jev = record


def run_surface_sweep(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 4 — enumerate every downstream consequence of each external entrypoint.

    Deterministic. Writes ``surface-sweep.json`` when *output_dir* is given.
    *scope* (the p0 ``scope.json``) narrows the swept file set to the engagement's
    ``inScope``/``outOfScope`` lists; the applied filter is recorded in
    ``notes``. (#2483)
    """
    _log("sweeping entrypoint consequence surfaces")
    sources, scope_note = _scope_filter(gather_sources(Path(repo)), scope)
    if scope_note:
        _log(scope_note)

    entrypoints: list[EntrypointSweep] = []
    # What the typed-model pass needs per entrypoint: (index, file, stripped
    # text, the function, its file's internal bodies, its parameter names).
    labelled: list[tuple[int, str, str, _Func, dict[str, _Func], list[str]]] = []
    considered = 0
    for path, raw in sources or ():
        if not isinstance(raw, str):
            continue
        text = strip_noncode(raw)
        contract_typed = _contract_typed_names(text)
        internal_bodies = _internal_bodies(text)
        for fn in _func_bodies(text):
            vis = ""
            if re.search(r"\bexternal\b", fn.tail):
                vis = "external"
            elif re.search(r"\bpublic\b", fn.tail):
                vis = "public"
            elif fn.special:
                # >=0.6 requires ``external`` on receive/fallback; even where
                # the token is absent they are the most reachable entrypoint the
                # contract has, never an internal one. (#2401)
                vis = "external"
            else:
                continue  # internal/private — not a direct entrypoint
            considered += 1
            pnames = _param_names(fn.params)
            guards = _modifier_guards(text, fn)
            cons = _consequences(
                fn.body, _line_of(text, fn.brace_pos), contract_typed)
            # An entrypoint's consequences include its CALLEES' consequences.
            # `Swivel.initiate` and `Swivel.exit` — the orderbook, through which
            # 100% of that protocol's value flows — contain only a loop and
            # internal dispatch; every external sink lives one level down in the
            # eight `initiateZcTokenFilling*` / `exitVaultFilling*` helpers. A
            # sink extractor that looks only at the body found none and dropped
            # both. (#3519)
            cons += _callee_consequences(
                fn, text, internal_bodies, contract_typed)
            privileged = bool(
                guards or any(c.kind == _GUARD_KIND for c in cons))
            # Guards are reported but never counted, and only sinks decide
            # ``multiConsequence``. (#2482)
            sinks = [c for c in cons if c.kind != _GUARD_KIND]
            # Enumerate on REACHABILITY AND MUTABILITY, not on sink presence. A
            # state-writing function with no external call is still surface:
            # `setFee` writes an unbounded fee denominator, makes no call, and a
            # sink-driven enumeration never saw it — nor did any other
            # privileged setter in the protocol. The tool's stated job is every
            # consequence per attacker-controlled or privileged entrypoint, and
            # dropping the mutating functions inverts it. (#3519)
            mutating = not _is_view(fn.tail)
            if not sinks and not (mutating and (pnames or guards or fn.special)):
                continue
            # Attacker-controlled: a permissionless entrypoint taking params —
            # or a receive/fallback, whose attacker input is msg.value/msg.data
            # rather than a declared parameter list. (#2403)
            attacker_controlled = (
                (bool(pnames) or fn.special) and not privileged
            )
            labelled.append((len(entrypoints), path, text, fn, internal_bodies, pnames))
            entrypoints.append(EntrypointSweep(
                contract=_contract_at(text, fn.decl_pos),
                function=fn.name,
                file=path,
                line=_line_of(text, fn.decl_pos),
                visibility=vis,
                attackerControlled=attacker_controlled,
                privileged=privileged,
                params=pnames,
                consequences=guards + cons,
                multiConsequence=len({c.kind for c in sinks}) > 1,
            ))

    # With the typed model on, label each entrypoint from its body (#3907) and
    # score its exposure (#3908). Off, this returns without reading anything.
    _jev_label_entrypoints(repo, entrypoints, labelled, output_dir)

    # Rank: attacker-controlled multi-consequence entrypoints first — those are
    # where a flagship finding most likely left a second consequence unreviewed.
    # A typed exposure Score orders inside and across those buckets when one
    # was answered; without one the key is the bucket alone. (#3908)
    entrypoints.sort(key=lambda e: _order_key(_bucket(
        e.attackerControlled, e.multiConsequence), e.jev))
    multi = sum(1 for e in entrypoints if e.multiConsequence)
    note = (
        f"{len(entrypoints)} of {considered} external/public function(s) "
        f"enumerated; {multi} have >1 distinct consequence: enumerate ALL of "
        f"each, not just the first (the under-enumeration gap #1968)"
        if entrypoints else
        f"no external/public entrypoint enumerated out of {considered} "
        f"considered"
    )
    # The considered-vs-emitted ratio makes a large drop visible. It was not
    # reported, and the run that omitted a protocol's two primary entrypoints
    # looked like a complete sweep of 26. (#3519)
    # An empty sweep of a scope-narrowed file set is not the same result as an
    # empty sweep of the whole repo — say which one it was. (#2483)
    if scope_note:
        note = f"{note}; {scope_note}"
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
        write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


# ── Markdown view ────────────────────────────────────────────────────────────
# ``surface-sweep.json`` was the only registered p4 artifact with no entry in
# ``render._RENDERERS``: no ``.md`` sibling was ever written, and the CLI had to
# drop ``--markdown`` outright because the flag could only ever be a silent
# no-op. The body lives here, in the module that owns the artifact's shape, so
# wiring it up is a one-line registration in ``render._RENDERERS``.
# (#2464, #2484)
_SWEEP_HEADERS = (
    "Contract", "Function", "File:line", "Vis", "Attacker", "Priv", "Sinks",
)


def _cell(value: object) -> str:
    """One GFM table cell — the two characters that break a row neutralised.

    Same rule ``render._cell`` applies: an unescaped ``|`` ends the cell (even
    inside backticks) and a newline shatters the row. Backslashes are escaped
    first, so a value ending in ``\\`` right before a ``|`` cannot leave the pipe
    live.
    """
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _table(headers: tuple[str, ...], rows: list[list[str]]) -> str:
    if not rows:
        return "_None._\n"
    lines = ["| " + " | ".join(_cell(h) for h in headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def _rank(e: dict) -> tuple[float, int]:
    """The artifact's own ranking, re-applied to a loaded dict.

    ``run_surface_sweep`` already sorts, but a renderer is handed whatever JSON
    it is given — a re-serialised or hand-edited artifact must still put the
    attacker-controlled multi-consequence entrypoints at the top, because that
    ordering *is* the signal. (#2484) A recorded exposure Score is re-applied
    the same way. (#3908)
    """
    jev_rec = e.get("jev")
    return _order_key(
        _bucket(bool(e.get("attackerControlled")), bool(e.get("multiConsequence"))),
        jev_rec if isinstance(jev_rec, dict) else {})


def render_markdown(d: dict) -> str:
    """Markdown for ``surface-sweep.json`` — the review-completeness map.

    Lists *every* consequence of each entrypoint, multi-consequence ones first:
    a view that showed only a per-entrypoint count would reproduce the
    under-enumeration gap the sweep exists to close (#1968). Present-but-null
    ``entrypoints`` / ``consequences`` degrade to empty rather than raising —
    ``.get(k, default)`` covers an absent key, not an explicit ``null``.
    (#2464, #2484)
    """
    d = d or {}
    eps = [e for e in (d.get("entrypoints") or []) if isinstance(e, dict)]
    eps.sort(key=_rank)
    parts: list[str] = ["# Surface Sweep: Entrypoint Consequences\n"]
    parts.append(
        f"**Entrypoints:** {d.get('entrypointCount', len(eps))} | "
        f"**Multi-consequence:** {d.get('multiConsequenceCount', 0)} | "
        f"**Status:** {d.get('status', '')}"
    )
    # "empty ≠ clean": a sweep that could not run must never render as a repo
    # with no attacker-reachable consequences.
    if d.get("skippedReason"):
        parts.append(f"\n**Skipped:** {d['skippedReason']}")

    rows: list[list[str]] = []
    for e in eps:
        cons = [c for c in (e.get("consequences") or []) if isinstance(c, dict)]
        kinds = sorted({
            str(c.get("kind", "")) for c in cons if c.get("kind") != _GUARD_KIND
        })
        rows.append([
            e.get("contract", ""), e.get("function", ""),
            f"{e.get('file', '')}:{e.get('line', 0)}",
            e.get("visibility", ""),
            "yes" if e.get("attackerControlled") else "",
            "yes" if e.get("privileged") else "",
            ", ".join(k for k in kinds if k),
        ])
    parts.append("\n## Entrypoints\n")
    parts.append(_table(_SWEEP_HEADERS, rows))

    parts.append("\n## Consequences per entrypoint\n")
    if not eps:
        parts.append("_None._\n")
    for e in eps:
        cons = [c for c in (e.get("consequences") or []) if isinstance(c, dict)]
        flag = (", **multi-consequence: enumerate ALL of these**"
                if e.get("multiConsequence") else "")
        parts.append(
            f"\n### `{e.get('contract', '')}.{e.get('function', '')}` "
            f"({e.get('file', '')}:{e.get('line', 0)}){flag}\n"
        )
        for c in cons:
            parts.append(
                f"- **{c.get('kind', '')}** L{c.get('line', 0)}: "
                f"`{c.get('snippet', '')}`, {c.get('note', '')}"
            )
    if d.get("notes"):
        parts.append(f"\n---\n**Notes:** {d['notes']}\n")
    return "\n".join(parts)
