"""Phase 3 — effect-ordered CEI / reentrancy checker (#2106).

The reentrancy detectors (``reentrancy``, ``read_only_reentrancy``,
``callback_auth_scan``) walk call chains bespoke per case. An **effect system**
composes by inference — a function's effect signature is the join of its
instructions' effects — so the CEI rule *checks → effects → interactions* falls
out of one algebra: **no external-call effect may dominate a later state-write on
the same path** unless the function carries a declared guard. This detector runs
that ordering rule over the typed IR (#2101), folding into ``static-analysis.json``
like any other pass. Solidity's own ``view``/``pure``/``payable`` is a coarse
effect system; this makes it fine-grained and ordering-aware.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.frontend import ContractNode, FunctionNode, parse_sources
from audit_core.logic.typed_ir import Effect, Instr, TypedFunction, lower_function
from audit_core.models import StaticAnalysis, StaticAnalysisFinding, StaticAnalysisRun

_DASP = "DASP-1 Reentrancy"

# ── Inter-procedural effect propagation (#3647) ────────────────────────────
#
# `lower_function` lowers ONE body. The docstring above states the contract as
# "a function's effect signature is the join of its instructions' effects", and
# a call instruction's effect is the callee's signature — that join was the
# missing piece. A contract that routes all token movement through internal
# helpers had its TRANSFER effect trapped in the helper and stripped from every
# caller, and the guard below then discarded the callers as call-free. On a
# 27-function staking contract not one function reached
# `extcall_before_write()`: TRANSFER appeared on exactly two functions, both
# pure movers that write no state, and the row reported a clean CEI result it
# had never computed.

#: A call to a same-contract function: `_pay(to, amount)`. The negative
#: lookbehind keeps `t.transfer(...)` and `this.f()` out — those are external
#: and already carry their own effect.
_CALL_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\(")

#: A member call on a state variable: `token.approve(...)`. External iff the
#: receiver's declared type is not elementary — a struct has no methods, and a
#: `using X for uint256` library call has an elementary receiver.
_MEMBER_CALL_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(")

_ELEMENTARY_RE = re.compile(
    r"^(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string|mapping\b)")

#: How deep the inline walk goes. A cycle is cut by `seen`; this bounds the
#: fan-out of a deep helper chain so one pathological contract cannot make the
#: pass quadratic.
_MAX_INLINE_DEPTH = 6

# ── The inherited mover → own-override hook edge (#3745) ───────────────────
#
# `_inline` resolves a callee by looking it up in `lowered`, which holds only
# the functions DECLARED in the contract under analysis. `_burn(...)` is
# declared in ERC20Upgradeable, so it is absent from `lowered` and the walk
# stops there — while Solidity's virtual dispatch sends it straight back into
# the contract's OWN `_update` override, which IS in `lowered` and which this
# pass can already read. The edge exists in the compiled program and was the
# one edge the resolution could not name.
#
# So a token that appends an external call to its `_update` override — vote
# tracking, a transfer fee, an allowlist, a receiver hook — makes every
# `_mint`/`_burn`/`_transfer` in that contract an external-call site, and this
# pass read all of them as call-free. Measured on a 4626 vault whose `_update`
# ends in `gaugeVotes.transferVotingUnits(...)`: two exit functions burned
# shares and then wrote accounting state, neither reached
# `extcall_before_write()`, while the sibling exit whose `safeTransfer` is
# written in its own body was flagged high. Same detector, same run — the
# discriminator was only whether the call was syntactically local.
#
# This is a resolution fix, not a widening: the spliced instructions are the
# hook's real body, and a hook with no external call still yields no EXTCALL
# and no finding.
_TRANSFER_HOOKS = ("_update", "_beforeTokenTransfer", "_afterTokenTransfer")

#: The inherited internal movers that reach a transfer hook. All of them are
#: declared in the OZ base, never in the overriding contract, which is exactly
#: why a same-contract call graph loses the edge.
_HOOK_MOVERS = frozenset({
    "_mint", "_burn", "_transfer", "_transferFrom",
    "_safeMint", "_safeTransfer", "_safeTransferFrom",
    "_mintBatch", "_burnBatch",
})


def _hook_edges(declared: frozenset[str]) -> dict[str, tuple[str, ...]]:
    """Mover name → the transfer hooks *declared* overrides, or ``{}``.

    Keyed on the co-occurrence of a hook override and a mover call rather than
    on the `override` keyword, which the frontend does not retain. A contract
    that declares `_update` for some unrelated purpose only gains an edge if it
    ALSO calls `_mint`/`_burn`/`_transfer`, and even then the edge is inert
    unless the hook body makes an external call.
    """
    hooks = tuple(h for h in _TRANSFER_HOOKS if h in declared)
    if not hooks:
        return {}
    return dict.fromkeys(_HOOK_MOVERS, hooks)


#: A modifier whose NAME says mutex. `if fn.modifiers` used to exempt any
#: modifier at all, with the comment "a declared guard (nonReentrant / onlyX)
#: discharges it" — and the `onlyX` half is simply wrong. `onlyOwner` restricts
#: WHO may call, not whether the call may re-enter, so it discharges nothing
#: about CEI. On the staking target it silently exempted 8 of 27 functions,
#: including the two that move tokens under admin control. An access-restricted
#: function is also not out of reach: a compromised admin, a multisig-executed
#: batch, or a callee that re-enters through a different unrestricted entry
#: point all reach the same violation. (#3647)
_GUARD_NAME_RE = re.compile(r"reentran|mutex", re.IGNORECASE)

#: The modifier body's `_;` placeholder.
_PLACEHOLDER_RE = re.compile(r"(?<![\w.])_\s*;")
_ASSIGN_TARGET_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*=(?!=)")


def _modifier_is_mutex(body: str) -> bool:
    """Whether *body* sets a lock slot before ``_;`` and clears it after.

    The structural form of a hand-rolled mutex, and better evidence than any
    name list: a modifier that assigns the same variable on both sides of its
    placeholder is holding a lock across the call.
    """
    m = _PLACEHOLDER_RE.search(body or "")
    if m is None:
        return False
    before = set(_ASSIGN_TARGET_RE.findall(body[:m.start()]))
    after = set(_ASSIGN_TARGET_RE.findall(body[m.end():]))
    return bool(before & after)


def _reentrancy_guard(fn: FunctionNode, mutexes: frozenset[str]) -> str:
    """The name of the reentrancy guard on *fn*, or ``""`` if it carries none."""
    for name in fn.modifiers:
        if _GUARD_NAME_RE.search(name) or name in mutexes:
            return name
    return ""


def _external_receivers(contract: ContractNode) -> frozenset[str]:
    """State variables whose declared type can receive an external call."""
    return frozenset(
        v.name for v in contract.state_vars
        if not _ELEMENTARY_RE.match(v.type.strip()) and "[" not in v.type
    )


def _inline(
    name: str, lowered: dict[str, TypedFunction], receivers: frozenset[str],
    viewy: frozenset[str], seen: frozenset[str], depth: int = 0,
    static: bool = False, hooks: dict[str, tuple[str, ...]] | None = None,
    readonly: dict[str, frozenset[tuple[str, str]]] | None = None,
    local_receivers: dict[str, frozenset[str]] | None = None,
) -> tuple[Instr, ...]:
    """*name*'s instructions with its callees' instructions spliced in.

    Ordering is what CEI is about, so the callee's effects are placed AT the
    call site rather than merely unioned into the signature — otherwise
    `_pay(...)` then `total -= a` would join to {TRANSFER, SWRITE} with no way
    to tell which came first.

    *static* marks a frame reached through a ``view``/``pure`` function. Every
    external call inside one compiles to STATICCALL — the compiler enforces it
    — so it cannot re-enter and mutate, and propagating it as an EXTCALL turns
    correct CEI into a violation. `_sharesFromAssets()` calling `totalAssets()`
    calling `asset.balanceOf(this)` is how the clean corpus's inflation-safe
    vault reads its own price, and it must stay quiet.
    """
    tf = lowered.get(name)
    if tf is None:
        return ()
    out: list[Instr] = []
    for instr in tf.instrs:
        # An unresolved external interface call. `_classify` knows
        # `.call`/`.transfer`/`safeTransfer` and nothing else, so
        # `oracle.latestRoundData()` and `token.approve(...)` read as PURE.
        #
        # Emitted BEFORE the host instruction: a call is an expression, so it
        # is evaluated before the enclosing statement's assignment completes.
        # `price = oracle.latestRoundData();` is a call followed by a write,
        # and `_classify` collapsed the whole statement to one SWRITE.
        active_receivers = receivers | (local_receivers or {}).get(name, frozenset())
        safe_calls = (readonly or {}).get(name, frozenset())
        if not static and any(
                recv in active_receivers and (recv, method) not in safe_calls
                for recv, method in _MEMBER_CALL_RE.findall(instr.text)):
            out.append(Instr(Effect.EXTCALL, instr.text, instr.line))
        if static and instr.effect in (Effect.EXTCALL, Effect.TRANSFER):
            out.append(Instr(Effect.SREAD, instr.text, instr.line))
        else:
            out.append(instr)
        if depth >= _MAX_INLINE_DEPTH:
            continue
        for callee in _CALL_RE.findall(instr.text):
            # `callee` first, then whatever virtual dispatch sends it to. An
            # inherited mover resolves ONLY through the hook edge — it is not
            # in `lowered` at all — so the two are alternatives, not a
            # duplicate walk. (#3745)
            for target in (callee, *(hooks or {}).get(callee, ())):
                if target in lowered and target not in seen:
                    out.extend(_inline(
                        target, lowered, receivers, viewy, seen | {target},
                        depth + 1, static or target in viewy, hooks,
                        readonly, local_receivers))
    return tuple(out)


@dataclass(frozen=True, slots=True)
class EffectViolation:
    """A CEI/effect-ordering violation: an external call dominating a later write."""

    contract: str
    function: str
    line: int
    detail: str
    #: Source file the violation is in. It was omitted, so every finding shipped
    #: with ``file: ""`` and the locus survived only inside the description
    #: prose — unroutable, and dropped or misrouted by anything keyed on
    #: ``file`` (the cross-tier dedup, the p8 per-finding renderer). The path was
    #: on ``SourceUnit`` all along. (#3348)
    file: str = ""

    def to_dict(self) -> dict:
        return {"contract": self.contract, "function": self.function,
                "line": self.line, "detail": self.detail, "file": self.file}


def find_effect_violations(sources: list[tuple[str, str]]) -> list[EffectViolation]:
    """Flag functions whose effect signature has an unguarded extcall-before-write."""
    out: list[EffectViolation] = []
    units = list(parse_sources(sources))
    declarations: dict[str, list[ContractNode]] = {}
    for unit in units:
        for contract in unit.contracts:
            declarations.setdefault(contract.name, []).append(contract)
    # Only suppress an interaction when all known overloads are read-only.
    readonly_methods: dict[str, set[str]] = {}
    for typename, contracts in declarations.items():
        methods: dict[str, list[FunctionNode]] = {}
        for contract in contracts:
            for fn in contract.functions:
                methods.setdefault(fn.name, []).append(fn)
        readonly_methods[typename] = {
            name for name, overloads in methods.items()
            if all(fn.mutability in ("view", "pure") for fn in overloads)
        }
    for unit in units:
        for contract in unit.contracts:
            state_vars = {v.name for v in contract.state_vars}
            receivers = _external_receivers(contract)
            readonly: dict[str, frozenset[tuple[str, str]]] = {}
            local_receivers: dict[str, frozenset[str]] = {}
            for fn in contract.functions:
                types = {v.name: v.type.strip() for v in contract.state_vars}
                types.update({p.name: p.type.strip() for p in fn.params})
                # Explicit local interface bindings; unknown casts stay unresolved.
                types.update({name: typename for typename, name in re.findall(
                    r"\b(\w+)\s+(\w+)\s*(?:=|;)", fn.body)
                    if typename in declarations})
                readonly[fn.name] = frozenset(
                    (name, method) for name, typename in types.items()
                    for method in readonly_methods.get(typename, set()))
                local_receivers[fn.name] = frozenset(
                    name for name, typename in types.items()
                    if typename in declarations
                    and all(c.kind != "library" for c in declarations[typename]))
            lowered = {
                fn.name: lower_function(fn, state_vars)
                for fn in contract.functions if fn.name and fn.body.strip()
            }
            mutexes = frozenset(
                fn.name for fn in contract.functions
                if fn.kind == "modifier" and _modifier_is_mutex(fn.body)
            )
            viewy = frozenset(
                fn.name for fn in contract.functions
                if fn.mutability in ("view", "pure")
            )
            hooks = _hook_edges(frozenset(lowered))
            for fn in contract.functions:
                if fn.kind == "modifier" or not fn.name or fn.name in viewy:
                    continue
                guard = _reentrancy_guard(fn, mutexes)
                if guard:
                    continue
                instrs = _inline(
                    fn.name, lowered, receivers, viewy, frozenset({fn.name}),
                    hooks=hooks, readonly=readonly, local_receivers=local_receivers)
                tf = TypedFunction(fn.name, instrs)
                if Effect.EXTCALL not in tf.effects() and Effect.TRANSFER not in tf.effects():
                    continue
                if tf.extcall_before_write():
                    others = list(fn.modifiers)
                    detail = (
                        "external-call effect dominates a later state-write on "
                        "the same path with no reentrancy guard (CEI violation)")
                    if others:
                        # Named so triage can downgrade it on the evidence
                        # rather than the pass silently exempting it.
                        detail += (
                            f". The function carries {', '.join(others)}, which "
                            f"restricts who may call it but does not prevent "
                            f"re-entry")
                    out.append(EffectViolation(
                        contract.name, fn.name, fn.line, detail, file=unit.path,
                    ))
    return out


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    """Effect-ordering violations as StaticAnalysisFindings."""
    out: list[StaticAnalysisFinding] = []
    for v in find_effect_violations(sources):
        out.append(StaticAnalysisFinding(
            detector="effect-ordering-cei",
            severity="high",
            file=v.file,
            line=v.line,
            description=f"[{_DASP}] {v.contract}.{v.function}: {v.detail}",
            confidence="medium",
        ))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    """Gather the repo's Solidity and run :func:`scan_findings` over it.

    The uniform CLI (`_SCAN_SPECS`) and MCP (`_SCAN_TOOL_SPECS`) registration
    tables both call ``scan_repo``. This module only ever exposed
    ``scan_findings(sources)``, so it could not be registered in either — and
    with no entrypoint it was unreachable from a CLI or an agent-driven audit
    even though ``build_run`` already advertised ``command="audit-core
    effect-scan"``. The p3-triage skill's own checklist listed seven opt-in standalone
    passes while ``scan_all`` excludes nine, so the two omitted detectors were
    invisible from both directions. (#3301)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


#: Text that says the contract moves value, deliberately WIDER than the IR's
#: own `_EXTCALL_RE` / `_TRANSFER_RE`. The gap between the two is the point:
#: `Address.sendValue(...)` and an assembly `call(...)` move ether and the
#: classifier reads them as PURE, so a contract built on them produces an empty
#: effect signature and a CEI verdict that was never computed.
_MOVES_VALUE_RE = re.compile(
    r"\.transfer\s*\(|\.send\s*\(|safeTransfer(?:From)?\s*\(|\.call\s*\{"
    r"|\bsendValue\s*\(|\bfunctionCallWithValue\s*\(|\bcall\s*\(\s*gas\s*\(")


def coverage_limitation_for(repo: Path) -> str:
    """State it when the CEI rule was never actually evaluated. (#3647)

    A contract whose source visibly moves tokens, and for which not one
    function's effect signature carries EXTCALL or TRANSFER, did not get a
    clean CEI result — it got no CEI result. That is the shape the reported run
    had on all 27 of its functions, and the row said `status: ok`.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    try:
        sources = gather_sources(Path(repo))
        units = list(parse_sources(sources))
    except (OSError, ValueError):
        return ""
    blind: list[str] = []
    for unit in units:
        for contract in unit.contracts:
            body = "\n".join(fn.body for fn in contract.functions)
            if not _MOVES_VALUE_RE.search(body):
                continue
            state_vars = {v.name for v in contract.state_vars}
            reached = any(
                {Effect.EXTCALL, Effect.TRANSFER}
                & lower_function(fn, state_vars).effects()
                for fn in contract.functions if fn.body.strip()
            )
            if not reached:
                blind.append(contract.name)
    if not blind:
        return ""
    return (
        f"the effect lowering recovered no external-call or transfer effect in "
        f"{', '.join(sorted(blind))}, whose source moves value. The CEI rule "
        f"was not evaluated there, so absence of a finding is UNKNOWN rather "
        f"than clean"
    )

def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool="effect-scan",
        command="audit-core effect-scan",
        pathFilters=[],
        findings=findings,
    )


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding]
) -> dict:
    """Append an effect-scan run to a static-analysis artefact dict."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
