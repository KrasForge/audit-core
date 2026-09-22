"""Phase 5 - Certora CVL specification scaffolding + prover run.

Fuzzing (see :mod:`invariant_harness`) and symbolic execution (see
:mod:`halmos_harness`) both drive the protocol's own bytecode. The Certora
Prover instead compiles each contract to its internal representation and
discharges CVL (Certora Verification Language) *rules* and *invariants* with an
SMT backend, proving a property over every reachable state or returning a
concrete counterexample call trace.

This module emits a ``<Contract>.spec`` CVL scaffold whose ``rule`` / ``invariant``
blocks are derived from the discovered invariants (``invariants_from_artefacts``
plus the p2 threat-model invariants), a matching ``certora.conf`` (files, verify
target, solc version taken from the p1 fingerprint when available), then wraps
``certoraRun`` with graceful degradation: the scaffold is always written, but the
prover only runs when both the ``certoraRun`` binary is on ``PATH`` *and* a
``CERTORAKEY`` is present in the environment. Rule results fold into
``provenProperties`` / ``violations`` of the p5 artefacts.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

from audit_core.dyn_dedupe import dedupe_dynamic_results, record_undecided
from audit_core.phases.p5_dynamic_analysis._sol_lower import (
    strip_self_casts,
    unwrap_assertions,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    P4Verdicts,
    _augment_with_library,
    _blank_sol,
    _contract_body,
    _ident,
    invariants_from_artefacts,
    p4_verdicts,
    select_target_contract,
)
from audit_core.runner import PROVER_ENV, run, save_raw

_SPEC_REL_DIR = "certora/specs"
_CONF_REL_DIR = "certora"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


# -- CVL spec generation -----------------------------------------------------


#: A Solidity scientific-notation literal: `1e18`, `2e6`, `1_000e18`.
_SCI_LITERAL_RE = re.compile(r"\b(\d[\d_]*)e(\d+)\b", re.IGNORECASE)


def _expand_scientific(expr: str) -> str:
    """Expand ``1e18`` to its decimal literal. Pure.

    CVL has no scientific-notation literal, and the lowering copied Solidity
    literals through verbatim: ``Syntax error: unexpected token near `e18` ``,
    which fails the whole spec at typecheck. For a DeFi target most invariant
    expressions carry an ``NeM`` literal, so this is not an edge case. (#3427)
    """
    def _expand(m: re.Match[str]) -> str:
        mantissa = m.group(1).replace("_", "")
        return mantissa + "0" * int(m.group(2))

    return _SCI_LITERAL_RE.sub(_expand, expr)


def _cvl_expression(expr: str) -> str:
    """Best-effort rewrite of a Solidity assertion into CVL surface syntax.

    Discovered invariant expressions are written against a Solidity harness
    handle (``target.totalAssets()``); in a CVL invariant the contract methods
    are referenced bare and the contract under verification is ``currentContract``.
    Stripping only the ``target.``/``t.`` handle left ``target`` undefined
    wherever it was not a member-access qualifier -- the router invariant
    ``address(target).balance == 0`` and an ``address(this)`` holder both
    survived, producing an ill-typed CVL invariant (#1138). We therefore, in
    order: map ``address(target|t|this).balance`` to CVL's native-balance idiom
    ``nativeBalances[currentContract]``; resolve the contract's own address
    ``address(target|t|this)`` to ``currentContract``; strip a leading
    ``target.``/``t.`` handle so getter calls land bare; and bind any residual
    bare ``target`` to ``currentContract``. Anything more exotic is left for the
    reviewer.
    """
    if not isinstance(expr, str):
        return ""
    expr = _expand_scientific(expr)
    s = re.sub(
        r"\baddress\(\s*(?:target|t|this)\s*\)\s*\.\s*balance\b",
        "nativeBalances[currentContract]", expr)
    s = re.sub(r"\baddress\(\s*(?:target|t|this)\s*\)", "currentContract", s)
    s = re.sub(r"\b(?:target|t)\.", "", s)
    s = re.sub(r"\btarget\b", "currentContract", s)
    # The authored expressions are Solidity STATEMENTS -- `assert(a); assert(b);`
    # -- because the same string has to drop into a Foundry harness. CVL wants
    # one expression. Without this the whole spec was 999 lines carrying 0
    # active rules, every real invariant discarded as unbindable. (#3485)
    return unwrap_assertions(s).strip()


def bind_to_current_contract(expr: str, declared: set[str]) -> str:
    """``ITempusPool(pool).totalFees()`` → ``totalFees()``. (#3485)

    Valid Solidity-harness notation, and not expressible in CVL without a
    ``methods`` entry or a dispatcher -- so ``unbound_identifiers`` reported
    ``ITempusPool`` and ``pool`` and the rule was correctly refused. The
    diagnosis was right and the refusal was right; what was missing is that the
    cast is to the verified contract's OWN interface, where CVL already
    references the member bare.

    Only rewritten when the ``methods`` block actually declares the member, so a
    cast to a genuinely different contract is left alone and still refused --
    that one really is unbindable, and arming it would fail typechecking and
    take every other rule in the file with it.
    """
    return strip_self_casts(expr, declared)


def _cvl_safe(fragment: object) -> str:
    """Neutralise a fragment before it is interpolated into the CVL spec.

    Invariant ids, descriptions, and expressions originate in threat-model /
    discovered-invariant artefacts, i.e. attacker-influenced text. A raw newline
    would break out of the ``//`` comment or the ``invariant ...;`` statement the
    fragment lands in, and a stray ``"`` could open an unterminated CVL string —
    either malforms the generated block (#1813). We collapse any newline /
    carriage-return run (with its surrounding whitespace) to a single space and
    escape double quotes before interpolation. Non-string input degrades to ``""``.
    """
    if not isinstance(fragment, str):
        return ""
    collapsed = re.sub(r"\s*[\r\n]+\s*", " ", fragment)
    return collapsed.replace('"', '\\"').strip()


#: Identifiers CVL provides itself: keywords, types, builtins and the handle the
#: lowering binds the contract to. Anything else in an expression must be a
#: method the `methods` block declares.
_CVL_BUILTINS = frozenset({
    "currentContract", "nativeBalances", "lastReverted", "lastStorage",
    "forall", "exists", "to_mathint", "to_uint256", "assert_uint256",
    "require_uint256", "require", "assert", "havoc", "sinvoke", "invoke",
    "true", "false", "e", "env", "calldataarg", "method", "mathint",
    "max_uint", "max_uint256", "max_uint128", "max_uint64", "max_uint32",
    "address", "bool", "bytes32", "uint", "int", "storage", "return",
})
_CVL_TYPE_RE = re.compile(r"^(?:u?int\d*|bytes\d*|string)$")
_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b\s*(\()?")


def unbound_identifiers(expr: str, declared: set[str]) -> list[str]:
    """Names *expr* uses that neither CVL nor the ``methods`` block provides.

    A rule referencing an undeclared getter, or a free variable with no binder,
    fails the CVL typechecker and takes the WHOLE spec down with it — so one
    unbindable rule costs every other rule in the file. Two shapes were shipping:
    ``ibRatio()`` where the state-variable regex had not declared the getter
    (#3428), and ``token.allowance(currentContract, spender)`` where ``token``
    and ``spender`` are simply undefined. Emitting a rule that cannot typecheck
    is strictly worse than emitting none. (#3428, #3430)
    """
    if not expr:
        return []
    out: list[str] = []
    for m in _IDENT_RE.finditer(expr):
        name, called = m.group(1), bool(m.group(2))
        if name in _CVL_BUILTINS or _CVL_TYPE_RE.match(name):
            continue
        if name in declared:
            continue
        # A member access (`x.f(...)`) is qualified by whatever precedes it; the
        # qualifier itself is the thing that must be bound, and it is caught on
        # its own iteration.
        if m.start() and expr[m.start() - 1] == ".":
            continue
        if name not in out:
            out.append(f"{name}()" if called else name)
    return out


def env_dependent_calls(expr: str, non_envfree: set[str]) -> list[str]:
    """Methods *expr* calls that the ``methods`` block did NOT declare ``envfree``.

    A CVL ``invariant`` body is evaluated with no ``env`` in scope, so every
    method it names has to be callable env-free. ``_methods_block`` already works
    out which getters are not -- it reads their bodies for ``block.``/``msg.``/
    ``tx.`` and deliberately withholds ``envfree`` (#3655) -- but that result was
    computed for the declaration and then never consulted when deciding whether
    an invariant expression was bindable. So the generator emitted, in one file,
    ``function totalAssets() external returns (uint256);  // NOT envfree`` and
    ``invariant INV_041() totalAssets() >= 0;``, and the typechecker rejected the
    WHOLE spec with "Missing environment parameter to non-envfree function"
    before any rule reached a solver. Being *declared* is not the same as being
    *callable here*, and only the first was being checked. (#3697)

    A qualified call (``currentContract.totalAssets()``) is flagged too. The
    qualifier could in principle name some other contract whose same-named method
    is env-free, but the cost is asymmetric in exactly the way
    :func:`env_reading_functions` describes: over-refusing loses one rule, and
    under-refusing loses the entire file.
    """
    if not expr or not non_envfree:
        return []
    out: list[str] = []
    for m in _IDENT_RE.finditer(expr):
        name, called = m.group(1), bool(m.group(2))
        if not called or name not in non_envfree:
            continue
        if name not in out:
            out.append(f"{name}()")
    return out


def _spec_block(
    inv: Invariant, seen: set[str], declared: set[str] | None = None,
    verdicts: P4Verdicts | None = None,
    non_envfree: set[str] | None = None,
) -> tuple[list[str], bool]:
    """Render one invariant as a CVL block. Returns ``(lines, encoded)``.

    ``encoded`` is False when the invariant carried no machine-checkable
    expression, in which case the block is emitted **commented out**.

    This used to emit a live ``rule <id>() { assert true; }`` stub, on the
    reasoning that it kept the spec structurally complete for a reviewer to fill
    in. A rule whose body is ``assert true`` cannot fail: the prover discharges
    it and reports a PASS. On the reference target that produced 46 of 47 rules
    passing while proving nothing about the protocol, and the count of proven
    properties is exactly what a reader uses to judge whether the lane did any
    work. A stub that reports success is worse than no stub at all, so an
    unencodable invariant now leaves a reviewable comment the prover never sees,
    and is counted as unencoded rather than proven. (#3313)
    """
    ident = _ident(inv.id)
    base = ident
    n = 1
    while ident in seen:
        n += 1
        ident = f"{base}_{n}"
    seen.add(ident)

    desc = _cvl_safe(inv.description)
    # Bind BEFORE the unbindable check, and against the same `declared` set that
    # check consults, so a cast to the verified contract's own interface is
    # reduced rather than refused. It was the dominant rejection: 248 rules
    # commented out and 0 active, including the invariants covering the three
    # highest-value findings on the reported target. (#3485)
    expr = _cvl_safe(bind_to_current_contract(
        _cvl_expression(inv.expression), declared or set(),
    ))
    # A property the p4 lane already hand-checked and recorded as NOT holding is
    # not a proof obligation: submitting it burns prover budget re-deciding a
    # decided question and returns a "violation" the audit already knows about.
    # (#3429)
    refuted = verdicts.refuted_by(inv.id) if verdicts is not None else ""
    if expr and refuted:
        return [
            f"// p4: REFUTED by {_cvl_safe(refuted)} - {desc or _cvl_safe(inv.id)}",
            "// The manual lane already checked this property and recorded that",
            "// it does NOT hold, so a counterexample here is expected rather",
            "// than news. Left out of the proof obligations deliberately;",
            "// uncomment only to reproduce the known counterexample.",
            f"// invariant {ident}()",
            f"//     {expr};",
        ], False
    # `declared is not None`, not `declared` — an EMPTY methods block is exactly
    # the case where no method call can bind, and skipping the check there is
    # how an unbindable rule shipped in the first place.
    unbound = (
        unbound_identifiers(expr, declared) if declared is not None else []
    )
    # Declared is not the same as callable from an env-less invariant body: a
    # getter the methods block withheld `envfree` from needs an `env` argument,
    # and supplying one is not something this generator can do for an arbitrary
    # expression. Refuse it the same way an unbindable name is refused. (#3697)
    env_calls = env_dependent_calls(expr, non_envfree or set())
    if expr and not unbound and env_calls:
        return [
            f"// ENV-DEPENDENT INVARIANT: {desc or _cvl_safe(inv.id)}",
            f"// {', '.join(env_calls)} reads block/msg/tx, so the methods block",
            "// above declares it WITHOUT envfree. A CVL invariant body has no",
            "// env in scope, so the rule below would fail typechecking with",
            "// 'Missing environment parameter' and take every other rule in",
            "// this file with it. Rewrite it as a rule that takes an env and",
            "// passes it to the call, then uncomment.",
            f"// invariant {ident}()",
            f"//     {expr};",
        ], False
    if expr and not unbound:
        lines = []
        if desc:
            lines.append(f"// {desc}")
        lines.append(f"invariant {ident}()")
        lines.append(f"    {expr};")
        return lines, True
    if expr and unbound:
        # Commented out, not emitted: an unbindable rule fails the CVL
        # typechecker and takes the whole spec with it. (#3428)
        return [
            f"// UNBINDABLE INVARIANT: {desc or _cvl_safe(inv.id)}",
            f"// {', '.join(unbound)} is not declared by this contract's",
            "// methods block and is not a CVL builtin, so the rule below would",
            "// fail typechecking and take every other rule in this file with",
            "// it. Declare the member (or bind the free name) and uncomment.",
            f"// invariant {ident}()",
            f"//     {expr};",
        ], False
    # "No machine-checkable expression was available" is the wrong sentence
    # when one WAS authored and this backend could not lower it: it tells the
    # reader the property is outstanding, and they redo work that is done. Say
    # which of the two it is. (#3654)
    authored = str(getattr(inv, "expression", "") or "").strip()
    if authored:
        return [
            f"// UNLOWERED INVARIANT: {desc or _cvl_safe(inv.id)}",
            "// An expression WAS authored, and this generator could not lower",
            "// it to CVL. It is reproduced below so the property is not lost:",
            *[f"//   {line}" for line in authored.splitlines()[:6]],
            "// Left commented out deliberately: a rule body that asserts a",
            "// tautology is discharged by the prover and reported as a PASS,",
            "// which counts an unwritten property as a proven one.",
            f"// rule {ident}() {{",
            "//     assert <the CVL form of the above>;",
            "// }",
        ], False
    return [
        f"// UNENCODED INVARIANT: {desc or _cvl_safe(inv.id)}",
        "// No machine-checkable expression was available. Write the assertion,",
        "// then uncomment. Left commented out deliberately: a rule body that",
        "// asserts a tautology is discharged by the prover and reported as a",
        "// PASS, which counts an unwritten property as a proven one.",
        f"// rule {ident}() {{",
        "//     assert <your property here>;",
        "// }",
    ], False


#: A Solidity type CVL names with the same token. `bytes`/`string` and a
#: trailing array suffix are included: CVL accepts them in a `methods` entry.
_CVL_PRIMITIVE_RE = re.compile(
    r"^(?:u?int\d*|address|bool|bytes\d*|string)(?:\[\s*\d*\s*\])*$")
#: `enum Status { … }` anywhere in the verified file — including inside another
#: contract in the same file, which is where Mochi declares its.
_ENUM_DECL_RE = re.compile(r"\benum\s+(\w+)\s*\{")
#: Data-location keywords a return/param type may carry; CVL takes the bare type.
_LOCATION_RE = re.compile(r"\b(?:memory|calldata|storage|payable)\b")


def declared_enums(source_text: str) -> frozenset[str]:
    """Enum type names *source_text* declares. Pure. (#3600)"""
    if not isinstance(source_text, str):
        return frozenset()
    return frozenset(_ENUM_DECL_RE.findall(source_text))


def cvl_type(sol_type: object, enums: frozenset[str] | set[str] = frozenset()) -> str:
    """The CVL spelling of a Solidity type, or ``""`` when there is none. (#3600)

    CVL's type namespace is not Solidity's: it knows the value types and the
    array/dynamic types, and nothing a contract declares. An enum is the one
    non-primitive with a total mapping — Solidity encodes it as its underlying
    type, ``uint8`` by default, which is exactly what the ABI carries and what a
    hand-written spec declares. Everything else (a struct, a contract or
    interface handle, a user-defined value type) has no CVL spelling here, and
    the caller must DROP the method rather than emit a name the typechecker
    cannot resolve.

    That distinction is load-bearing because a ``methods`` block does not fail
    per-entry: one unresolvable type fails the block, the block fails the file,
    and the file's every hand-authored rule goes with it. On the reported target
    a single ``returns (Status)`` cost all 883 lines and all 12 rules.
    """
    if not isinstance(sol_type, str):
        return ""
    text = _LOCATION_RE.sub(" ", sol_type)
    text = re.sub(r"\s+", "", text)
    if not text:
        return ""
    if _CVL_PRIMITIVE_RE.match(text):
        return text
    base, _, suffix = text.partition("[")
    if base in enums:
        # Solidity's default enum underlying type. A `uint8` array stays an
        # array, so the suffix is carried through unchanged.
        return "uint8" + (f"[{suffix}" if suffix else "")
    return ""


def _cvl_signature(
    ep: EntryPoint, enums: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, str, str]:
    """``(params, returns_clause, rejected_type)`` for a ``methods`` entry.

    *rejected_type* is non-empty when some param or return type has no CVL
    spelling, in which case the caller drops the method. (#3600)
    """
    params: list[str] = []
    for t in ep.param_types:
        mapped = cvl_type(t, enums)
        if not mapped:
            return "", "", str(t)
        params.append(mapped)
    # No explicit returns clause in the source: keep the old `uint256` fallback,
    # which the `// TODO: confirm return type` note already flags.
    rets: list[str] = []
    for t in ep.return_types or ("uint256",):
        mapped = cvl_type(t, enums)
        if not mapped:
            return "", "", str(t)
        rets.append(mapped)
    return ", ".join(params), f"returns ({', '.join(rets)})", ""


#: A public state variable whose compiler-generated getter takes NO argument:
#: not a mapping, not an array. Those getters are exactly what a discovered or
#: seeded invariant calls, and they were never declared. (#2249, #2270)
#: The modifier run is order-free and open: Solidity writes `public override`,
#: `public immutable`, `public constant override`, and any order of them. Only
#: `public [constant|immutable]` matched, so `uint256 public override ibRatio;`
#: declared no getter — and the generated rules then called `ibRatio()`, which
#: the CVL typechecker rejects as undeclared. On the reported target that took
#: out `INV_056`, the single highest-value property in the file. (#3428)
_VAR_MODIFIERS = r"(?:public|override|constant|immutable|internal|private)"
_PUBLIC_VAR_RE = re.compile(
    r"^[ \t]*(?P<type>[A-Za-z_]\w*(?:\s*\.\s*\w+)?)\s+"
    r"(?P<mods>(?:" + _VAR_MODIFIERS + r"\s+)*public(?:\s+" + _VAR_MODIFIERS
    + r")*)\s+(?P<name>\w+)\s*(?:=|;)",
    re.MULTILINE,
)
#: Solidity value types whose CVL return type is the same token.
_CVL_VALUE_TYPES = re.compile(r"^(?:u?int\d*|address|bool|bytes\d+)$")


def _public_state_getters(
    source_text: str, contract: str,
    enums: frozenset[str] | set[str] = frozenset(),
) -> list[EntryPoint]:
    """Zero-arg getters generated for the target's public state variables. (#2249)

    ``_methods_block`` was built only from ``extract_entry_points``, which parses
    explicit ``function`` declarations — so ``uint256 public totalAssets;`` was
    never declared, and a CVL ``invariant`` body calling ``totalAssets()`` bare
    (env-less, which requires an ``envfree`` declaration) made the Prover reject
    the whole spec: the Certora lane then produced nothing at all.

    Only value-typed variables are emitted: a struct/mapping/array getter's CVL
    signature is not derivable from the declaration alone, and a wrong one is as
    fatal as a missing one.
    """
    if not source_text or not contract:
        return []
    body = _contract_body(source_text, contract)
    out: list[EntryPoint] = []
    seen: set[str] = set()
    for m in _PUBLIC_VAR_RE.finditer(body):
        sol_type = m.group("type").replace(" ", "")
        name = m.group("name")
        if name in seen:
            continue
        # An enum-typed public variable generates a getter like any other, and
        # its CVL type is the enum's underlying `uint8`. It used to be dropped
        # here along with the struct/mapping cases. (#3600)
        if not _CVL_VALUE_TYPES.match(sol_type):
            if sol_type not in enums:
                continue
            sol_type = "uint8"
        seen.add(name)
        out.append(EntryPoint(
            name=name, param_types=(), mutability="view",
            return_types=(sol_type,)))
    return out


#: `function name(...)` — the head of a definition, wherever it sits.
_FN_HEAD_RE = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")

#: Reading any of these makes a function environment-dependent, so `envfree`
#: is a lie about it.
_ENV_READ_RE = re.compile(r"\b(?:block|msg|tx)\s*\.")


#: A call site. `Math.mulDiv(...)`, `this.f()` and a bare `f()` all yield the
#: callee's own name, which is the key the body index is built on.
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _function_bodies(source_text: str) -> dict[str, list[str]]:
    """``name -> every DEFINED body of that name`` in *source_text*.

    Overloads and a base/override pair share one key on purpose: the union is
    the conservative reading, and CVL declares a getter by name too.
    """
    text = _blank_sol(source_text)
    out: dict[str, list[str]] = {}
    for m in _FN_HEAD_RE.finditer(text):
        open_brace = text.find("{", m.end())
        if open_brace < 0:
            continue
        # A `;` before the brace means this is a declaration, not a definition.
        if ";" in text[m.end():open_brace]:
            continue
        depth, end = 0, len(text)
        for i in range(open_brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        out.setdefault(m.group(1), []).append(text[open_brace:end])
    return out


def env_reading_functions(source_text: str) -> frozenset[str]:
    """Names that reach ``block.`` / ``msg.`` / ``tx.``, transitively. Pure.

    `certora_prep` declared every `view` getter `envfree` and appended its own
    warning that this may be wrong, instead of checking the body it already had
    in hand. Certora's `envfreeFuncsStaticCheck` is a hard gate that runs BEFORE
    rule verification, so one wrong `envfree` costs the whole spec rather than
    one rule -- and a `// TODO` that has to be actioned before the tool that
    wrote it can start is not a note to a human, it is a defect. (#3655)

    The check was OWN-BODY-ONLY, which is unsound for exactly the shape a
    4626-style vault has: `previewStartExit` names no env member, calls
    `convertToAssets`, which calls `totalAssets()`, whose body subtracts
    `block.timestamp`. The tool already knew `totalAssets` was env-reading --
    it withheld `envfree` from that one and wrote the reason in band -- and
    then declared its CALLER envfree anyway, so `envfreeFuncsStaticCheck`
    failed on `previewStartExit(uint256)` and NO property was decided for the
    whole target. The seed set is now propagated backwards over the call graph
    to a fixpoint. (#3801)

    Resolution is by NAME over the text handed in, so give it the inherited
    bodies too (see `write_certora_scaffold`) or an inherited callee is
    invisible. A callee defined nowhere in that text -- a library, or a call
    out to another contract -- is still assumed env-neutral: assuming otherwise
    would strip `envfree` from nearly every getter and refuse the rules that
    call them.

    Conservative in the safe direction: a false positive here costs nothing (the
    rule takes an `env` argument), a false negative aborts the prover.
    """
    if not isinstance(source_text, str) or not source_text:
        return frozenset()
    bodies = _function_bodies(source_text)
    out = {
        name for name, bs in bodies.items()
        if any(_ENV_READ_RE.search(b) for b in bs)
    }
    callees = {
        name: {c for b in bs for c in _CALL_RE.findall(b)} & set(bodies)
        for name, bs in bodies.items()
    }
    changed = True
    while changed:
        changed = False
        for name, called in callees.items():
            if name not in out and called & out:
                out.add(name)
                changed = True
    return frozenset(out)


def _methods_block(
    entry_points: list[EntryPoint],
    enums: frozenset[str] | set[str] = frozenset(),
    source_text: str = "",
    env_text: str = "",
) -> tuple[list[str], set[str]]:
    """``(lines, declared)`` — the CVL ``methods`` block and the names in it.

    Zero-arg *and* arg-taking getters are declared with their real return
    types. ``pure`` getters are provably env-independent and marked ``envfree``.
    A ``view`` getter is marked ``envfree`` only when its body does NOT read
    ``block.``/``msg.``/``tx.`` -- see :func:`env_reading_functions`. One that
    does is declared without it, with the reason in band.

    Every type is gated through :func:`cvl_type` first, and a getter carrying a
    type CVL cannot name is DROPPED with an in-band comment rather than declared
    verbatim. The block is all-or-nothing to the typechecker, so one
    ``returns (Status)`` used to fail the whole file — 883 lines and 12
    hand-authored rules on the reported target, from one entry. Dropping the
    method costs only the rules that call it, which are then correctly refused
    as UNBINDABLE. The returned *declared* set is what feeds that check, so a
    dropped method is never treated as available. (#3600)
    """
    getters = [ep for ep in entry_points if ep.mutability in ("view", "pure")]
    if not getters:
        return [], set()
    env_readers = env_reading_functions(env_text or source_text)
    lines = ["methods {"]
    declared: set[str] = set()
    dropped = 0
    for ep in getters:
        params, returns, rejected = _cvl_signature(ep, enums)
        if rejected:
            dropped += 1
            lines.append(
                f"    // DROPPED {ep.name}: '{_cvl_safe(rejected)}' has no CVL "
                f"type. Declaring it verbatim fails the methods block, and a"
            )
            lines.append(
                "    // failed methods block fails EVERY rule in this file. "
                "Add a CVL"
            )
            lines.append(
                "    // summary (or a struct/interface binding) and re-declare "
                "it by hand."
            )
            continue
        envfree = ep.name not in env_readers
        decl = (
            f"    function {ep.name}({params}) external {returns}"
            + (" envfree;" if envfree else ";")
        )
        declared.add(ep.name)
        notes = []
        if not ep.return_types:
            notes.append("confirm return type")
        if not envfree:
            notes.append(
                "NOT envfree: it reads block/msg/tx, in its own body or "
                "through a callee, and envfreeFuncsStaticCheck aborts the "
                "prover before any rule runs. Rules calling it take an env "
                "argument")
        elif ep.mutability == "view" and not source_text:
            # No body to read, so this is the old optimistic guess and it is
            # labelled as one. A `pure` getter needs no caveat: the compiler
            # already proves it env-independent.
            notes.append(
                "TODO: no source was available to check; drop envfree if it "
                "reads block/msg env")
        if notes:
            decl += "  // " + "; ".join(notes)
        lines.append(decl)
    lines.append("}")
    if dropped:
        lines.append(
            f"// audit-core: {dropped} getter(s) were dropped from the methods "
            f"block above because a parameter or return type is not expressible "
            f"in CVL. Rules calling them are emitted commented out."
        )
    return lines, declared


def generate_cvl_spec(
    invariants: list[Invariant],
    contract: str,
    entry_points: list[EntryPoint] | None = None,
    source_text: str = "",
    verdicts: P4Verdicts | None = None,
    inherited_text: str = "",
) -> str:
    """Emit a ``<Contract>.spec`` CVL scaffold from the discovered invariants.

    Each invariant carrying an expression becomes a live CVL ``invariant`` block.
    The rest are emitted **commented out**, because a rule the prover can only
    pass inflates the proven count with unwritten properties (#3313). A
    ``methods`` block declares the contract's view/pure getters with their real
    ABI return types (``envfree`` so invariant expressions can call them
    directly), covering both zero-arg and arg-taking getters.
    """
    # Public state variables generate zero-arg getters that discovered and seeded
    # invariants overwhelmingly reference, but `extract_entry_points` only parses
    # explicit `function` declarations — so they were never declared `envfree`
    # and the Prover rejected the whole spec. (#2249)
    enums = declared_enums(source_text)
    eps = list(entry_points or [])
    seen_names = {ep.name for ep in eps}
    eps += [
        g for g in _public_state_getters(source_text, contract, enums)
        if g.name not in seen_names
    ]
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        f"// Certora CVL specification for {contract}.",
        "// Generated by audit-core (p5). Fill in every // TODO before running",
        "// the prover: envfree signatures, rule bodies, and preserved blocks.",
        "// Invariants with no machine-checkable expression are emitted COMMENTED",
        "// OUT. Do not 'complete' one with a tautology: the prover discharges it",
        "// and reports a PASS, which counts an unwritten property as proven.",
    ]
    # `envfree` is decided over the target's body PLUS its inherited bodies:
    # the call that reaches `block.timestamp` is routinely an inherited one
    # (`previewStartExit` -> `convertToAssets` -> `totalAssets`), and a
    # name-keyed call graph cannot follow it if the callee's text is absent.
    # Only the env analysis sees the wider text; entry points, enums and the
    # public-state getters stay derived from the verified file alone. (#3801)
    env_text = f"{source_text}\n{inherited_text}" if inherited_text else source_text
    methods, declared_names = _methods_block(eps, enums, source_text, env_text)
    if methods:
        lines.append("")
        lines += methods

    # Every name the spec itself declares. A rule may reference these and the
    # CVL builtins, and nothing else (#3428) — and a getter DROPPED for an
    # un-nameable type is not declared, so it is correctly absent here (#3600).
    # The methods block withheld `envfree` from these; an invariant body cannot
    # call them at all. Same source of truth `_methods_block` used, so the two
    # halves of the file cannot contradict each other. (#3697)
    non_envfree = declared_names & set(env_reading_functions(env_text))
    seen: set[str] = set()
    encoded = 0
    for inv in invariants:
        lines.append("")
        block, is_encoded = _spec_block(
            inv, seen, declared_names, verdicts, non_envfree)
        lines += block
        encoded += int(is_encoded)
    lines.append("")
    lines.append(
        f"// audit-core: {encoded} of {len(invariants)} invariant(s) encoded; "
        f"{len(invariants) - encoded} left commented out as unencoded."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


#: A CVL rule whose body asserts a constant. `assert true` is the shape the
#: generator used to emit; `assert 1 == 1` and `assert !false` are the same
#: mistake written differently.
_VACUOUS_BODY = re.compile(
    r"\bassert\s+(?:true|!\s*false|1\s*==\s*1|0\s*==\s*0)\s*(?:,[^;]*)?;")
#: `rule` AND `invariant`. The filter used to match only `rule`, which put every
#: CVL `invariant` block outside it entirely -- and an invariant is the shape
#: this generator emits for a discovered property, so the one construct it
#: produces most was the one construct never checked for vacuity. (#3698)
_SPEC_HEAD = re.compile(
    r"^[ \t]*(?P<kind>rule|invariant)\s+(?P<name>\w+)\s*\(", re.MULTILINE)
#: A comparison that holds for every value of an unsigned operand, so it decides
#: nothing. `x >= 0` on a `uint256` is the natural (wrong) lowering of every
#: "must not revert" liveness property: the author means "the CALL completes",
#: and what reaches the prover is a type-level tautology it discharges as a PASS.
_UNSIGNED_TAUTOLOGY = re.compile(
    r"""^(?:
          .+?\s*>=\s*0
        | 0\s*<=\s*.+
        | .+?\s*<=\s*max_uint(?:8|16|32|64|128|256)?
        | max_uint(?:8|16|32|64|128|256)?\s*>=\s*.+
        | .+?\s*<\s*2\s*(?:\^|\*\*)\s*256
    )$""",
    re.VERBOSE,
)
#: Splits a compound property. A conjunct that is vacuous does not make the whole
#: property vacuous, so anything with one of these is left alone.
_COMPOUND_RE = re.compile(r"&&|\|\||<=>|=>")


def _is_type_tautology(expr: str) -> bool:
    """True when *expr* is a comparison no unsigned value can fail. (#3698)

    Deliberately narrow. ``mathint`` is excluded because a mathint really can be
    negative, so ``to_mathint(a) - to_mathint(b) >= 0`` is a genuine no-underflow
    property rather than a tautology -- and flagging it would discard real work.
    That does mean ``to_mathint(x) >= 0`` on an unsigned ``x`` is missed; without
    the operand's type this is the honest cut.
    """
    e = " ".join(expr.split()).strip()
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    if not e or "mathint" in e or _COMPOUND_RE.search(e):
        return False
    return bool(_UNSIGNED_TAUTOLOGY.match(e))


def _assert_expression(stmt: str) -> str:
    """The asserted expression in an ``assert <expr>[, "msg"];`` statement."""
    body = re.sub(r"^\s*assert\b", "", stmt).strip().rstrip(";").strip()
    # A trailing `, "message"` is the reporting label, not part of the property.
    return re.sub(r',\s*"(?:[^"\\]|\\.)*"\s*$', "", body).strip()


def _invariant_expression(text: str, after: int) -> str:
    """The body of the ``invariant`` block whose ``(`` closed at *after*.

    ``invariant NAME(args)\\n    <expr>;`` -- the parameter list is skipped by
    paren depth, then the expression runs to the terminating ``;`` (a
    ``{ preserved ... }`` clause can only follow that ``;``).
    """
    depth, i = 1, after
    while i < len(text) and depth:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
        i += 1
    end = text.find(";", i)
    return text[i:end if end >= 0 else len(text)].strip()


def vacuous_rule_names(spec_path: Path) -> set[str]:
    """Rules and invariants in *spec_path* whose body can only pass.

    Read back from the spec that was actually verified rather than from the
    invariant list, so a hand-edited or stale spec is caught too. A rule is
    vacuous when every assertion in its body is a tautology (#3313); an
    ``invariant`` is vacuous when its expression is one (#3698).
    """
    try:
        text = spec_path.read_text(errors="replace")
    except OSError:
        return set()
    names: set[str] = set()
    heads = list(_SPEC_HEAD.finditer(text))
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        if m.group("kind") == "invariant":
            expr = _invariant_expression(text[:end], m.end())
            if expr and _is_type_tautology(expr):
                names.add(m.group("name"))
            continue
        body = text[m.end():end]
        asserts = re.findall(r"\bassert\b[^;]*;", body)
        if asserts and all(
            _VACUOUS_BODY.search(a) or _is_type_tautology(_assert_expression(a))
            for a in asserts
        ):
            names.add(m.group("name"))
    return names


def count_encoded_invariants(invariants: list[Invariant]) -> int:
    """How many invariants carry an expression the prover can actually check.

    The honest denominator for a Certora run: rules the spec really asserts, as
    opposed to invariants merely present in the threat model. (#3313)
    """
    return sum(
        1 for inv in invariants
        if _cvl_safe(_cvl_expression(inv.expression))
    )


# -- certora.conf generation -------------------------------------------------


def _solc_binary(solc_version: str) -> str:
    """Map a semver like ``0.8.19`` to Certora's solc binary name ``solc8.19``.

    Certora selects the compiler by a ``solcMAJORMINOR`` (or ``solcMAJOR.MINOR.PATCH``)
    binary on PATH; the leading ``0.`` is dropped. A value that is already a
    binary name (or unparseable) is passed through unchanged.
    """
    m = _SEMVER_RE.search(solc_version)
    if not m:
        return solc_version
    major, minor, patch = m.group(1), m.group(2), m.group(3)
    if major == "0":
        return f"solc{minor}.{patch}"
    return f"solc{major}.{minor}.{patch}"


def _solc_from_fingerprint(fingerprint: dict | None) -> str:
    """Pull the first compiler version out of a fingerprint.json dict.

    A project-wide candidate only. The list is every compiler the build config
    declares, in the order it declares them, so on a multi-compiler project
    element 0 has nothing to do with the file being verified: pass the result
    through :func:`solc_for_verified_file` before it reaches a conf. (#3689)
    """
    if not fingerprint:
        return ""
    compiler = fingerprint.get("compiler") or {}
    versions = compiler.get("versions") if isinstance(compiler, dict) else None
    if isinstance(versions, list) and versions:
        return str(versions[0])
    return ""


def _pragma_specs(source: Path) -> list[str]:
    """Every distinct ``pragma solidity`` expression in *source*.

    A FLATTENED file carries one pragma per inlined source, and solc enforces
    them ALL over the single compilation unit. Reading only the first one
    (``pragma_of``) picked ``^0.6.0`` for a file whose last section pins
    ``0.6.9`` exactly, so the conf named solc 0.6.12 and certoraRun aborted in
    compilation: ``ParserError: Source file requires different compiler
    version``. The prover decided nothing and the artefact recorded a degraded,
    undecided run. (#3721)
    """
    from audit_core.phases.p5_dynamic_analysis.smtchecker import _PRAGMA_RE

    try:
        text = source.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    specs: list[str] = []
    for m in _PRAGMA_RE.finditer(text):
        spec = m.group(1).strip()
        if spec and spec not in specs:
            specs.append(spec)
    return specs


def solc_for_source(source: Path) -> str:
    """The newest installed solc *source*'s own pragma admits, or ``""``.

    The fingerprint is the preferred source of the compiler version, but it is
    optional and was absent on the reported run -- which is how the conf ended
    up with a bare ``"solc"``. The verified file states its own requirement, and
    the resolution machinery already exists for slither and mythril, so falling
    back to the pragma costs nothing and is exact. (#3485)
    """
    from audit_core.phases.p5_dynamic_analysis.smtchecker import pragma_allows
    from audit_core.runner import installed_solc_versions

    specs = _pragma_specs(source)
    if not specs:
        return ""
    for ver in sorted(installed_solc_versions(), reverse=True):
        if all(pragma_allows(spec, ver) for spec in specs):
            return ".".join(str(part) for part in ver)
    return ""


def solc_for_verified_file(source: Path, fingerprint_version: str = "") -> str:
    """The compiler for the file ``certoraRun`` will actually compile.

    The fingerprint's compiler list is a *project* fact, and #3485 made it the
    preferred one. On a multi-compiler project it is not a fact about the file
    under verification at all: a Hardhat config declaring four compilers because
    the tree also builds vendored 0.4.x mocks yields
    ``versions == ["0.4.18", "0.5.16", "0.6.6", "0.8.27"]``, and
    :func:`_solc_from_fingerprint` takes element **0**. The conf for a
    ``pragma solidity 0.8.27`` contract was therefore pinned to ``solc4.18``,
    and certoraRun aborted at argument validation with
    ``attribute/flag 'solc': Cannot run solc4.18`` -- the whole phase recorded
    as undecided with nothing proved. The pragma is the only per-FILE fact, so
    it decides: the fingerprint version survives only when the pragma admits it.
    (#3689)
    """
    from audit_core.phases.p5_dynamic_analysis.smtchecker import (
        _suggested_version,
        pragma_allows,
    )

    specs = _pragma_specs(source)
    if not specs:
        return fingerprint_version
    m = _SEMVER_RE.search(fingerprint_version or "")
    if m:
        ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if all(pragma_allows(spec, ver) for spec in specs):
            return fingerprint_version
    # Nothing installed satisfies the pragma either: name the version the pragma
    # asks for so `_resolve_solc` can say which compiler to install. Falling back
    # to the rejected fingerprint version would re-pin the compiler that cannot
    # parse the file.
    return solc_for_source(source) or _suggested_version(specs)


def _solc_is_runnable(solc: str) -> bool:
    """Whether ``certoraRun`` can actually run the compiler the conf names.

    The conf value is either a name certoraRun looks up on PATH or the absolute
    path `_resolve_solc` fell back to. (#3689)
    """
    if shutil.which(solc):
        return True
    path = Path(solc)
    return path.is_file() and os.access(path, os.X_OK)


def _newest_installed_solc() -> tuple[str, Path] | None:
    """``(version, absolute path)`` of the newest solc-select artifact. (#3485)"""
    from audit_core.runner import installed_solc_versions, local_solc_binary

    for ver in sorted(installed_solc_versions(), reverse=True):
        text = ".".join(str(part) for part in ver)
        binary = local_solc_binary(text)
        if binary is not None:
            return text, binary
    return None


def generate_certora_conf(
    repo: Path,
    contract: str,
    solc_version: str = "",
    source_rel: str = "",
    spec_rel: str = "",
) -> dict:
    """Build a ``certora.conf`` dict (files, verify target, solc, msg).

    ``verify`` binds the contract to its generated spec; ``solc`` is derived from
    *solc_version* (a fingerprint compiler version) when supplied. Paths are kept
    relative to *repo* so ``certoraRun`` resolves them from the repo root — an
    absolute *source_rel*/*spec_rel* is re-expressed relative to *repo*, which
    the parameter previously only implied. (#2331)
    """
    def _rel(path: str) -> str:
        if not path:
            return path
        try:
            return str(Path(path).relative_to(Path(repo)))
        except ValueError:
            return path

    source_rel = _rel(source_rel)
    spec_rel = _rel(spec_rel)
    spec = spec_rel or f"{_SPEC_REL_DIR}/{contract}.spec"
    # certoraRun derives the contract name of an UNQUALIFIED file entry from the
    # file stem, so a flattened `contracts/lockquidity.sol` holding
    # `LockquidityToken` was rejected before compiling anything: "'verify'
    # argument, LockquidityToken, doesn't match any contract name. Maybe you
    # meant contract lockquidity?" — recorded as a degraded, undecided prover
    # run. `file.sol:Contract` is the form the CLI's own hint names. (#3721)
    file_entry = source_rel
    if source_rel and Path(source_rel).stem != contract:
        file_entry = f"{source_rel}:{contract}"
    conf: dict = {
        "files": [file_entry] if source_rel else [],
        "verify": f"{contract}:{spec}",
        "msg": f"audit-core p5 Certora verification of {contract}",
        "rule_sanity": "basic",
    }
    # The verified file's own pragma decides, because the fingerprint version is
    # a project-wide fact that a multi-compiler project does not hold for every
    # file (#3689). It is also optional, and was absent on the run that produced
    # a bare name (#3485); both cases end at the pragma.
    if source_rel:
        solc_version = solc_for_verified_file(
            Path(repo) / source_rel, solc_version)
    solc, solc_note = _resolve_solc(solc_version)
    conf["solc"] = solc
    # Certora auto-discovers dependency prefixes from BOTH package.json and
    # remappings.txt, and errors out in build-config resolution when the two
    # declare the same key. A repo carrying both (every Hardhat project that has
    # also been given a foundry.toml) therefore aborted before compiling
    # anything, which reads as "the prover found nothing". Declaring `packages`
    # explicitly makes one source authoritative and removes the conflict. (#3313)
    packages = _certora_packages(Path(repo))
    if packages:
        conf["packages"] = packages
    # `_auditCoreNotes` used to be written into the conf here. certora-cli 8.x
    # validates conf keys against a CLOSED set and refuses an unknown one
    # outright: "Error when reading certora/Basket.conf: _auditCoreNotes appears
    # in the conf file but is not a known attribute." The run aborted before
    # solc was invoked, so 0 rules reached a solver — on every target, since the
    # key was written unconditionally. The note is real signal and is kept; it
    # travels in the audit-output artefact instead of in a file another tool
    # parses. (#3426)
    return conf


def conf_notes(solc_version: str = "") -> list[str]:
    """The advisory notes that used to ride inside the conf. (#3426)"""
    return [n for n in (_resolve_solc(solc_version)[1],) if n]


def _resolve_solc(solc_version: str) -> tuple[str, str]:
    """Certora's compiler name for *solc_version*, plus a note when it is absent.

    Certora selects the compiler by name on PATH, so a conf naming ``solc6.6``
    on a host that only has ``solc`` and ``~/.solc-select`` artifacts aborts the
    run before any rule is checked. Prefer the conventional name when it is
    resolvable, fall back to a solc-select artifact by absolute path, and only
    then emit the bare name with a note saying what has to be installed. (#3313)
    """
    name = _solc_binary(solc_version)
    if not name:
        # NEVER a bare "solc". On PATH that resolves through solc-select to
        # whatever the global default happens to be -- 0.6.12 on the reported
        # host, against a `pragma solidity 0.8.6` target -- so the Prover would
        # not have compiled the file regardless of how good the spec was. A
        # present-but-wrong compiler is worse than an absent one: it fails at
        # compile time rather than at argument validation. (#3485)
        installed = _newest_installed_solc()
        if installed:
            return str(installed[1]), (
                f"no compiler version was supplied, so the newest installed "
                f"solc ({installed[0]}) was pinned by absolute path. A bare "
                f"'solc' would resolve to whatever solc-select's global default "
                f"is, which is unrelated to this target's pragma"
            )
        return "solc", (
            "no compiler version was supplied and no solc-select artifact was "
            "found, so the conf falls back to a bare 'solc'. That resolves to "
            "solc-select's current global default, which is unrelated to this "
            "target's pragma: pin it before running certoraRun"
        )
    if shutil.which(name):
        return name, ""
    m = _SEMVER_RE.search(solc_version)
    if m:
        exact = m.group(0)
        candidate = (
            Path.home() / ".solc-select" / "artifacts" / f"solc-{exact}"
            / f"solc-{exact}"
        )
        if candidate.is_file():
            return str(candidate), (
                f"'{name}' is not on PATH; using the solc-select artifact at "
                f"{candidate} instead"
            )
    return name, (
        f"'{name}' is not on PATH. certoraRun resolves the compiler by name, so "
        f"install it (or a solc-select artifact for {solc_version}) or the run "
        f"aborts before checking any rule"
    )


_IMPORT_PREFIX_RE = re.compile(r"""import\s+[^"';]*["']([^"'./][^"']*)["']""")


def _certora_packages(repo: Path) -> list[str]:
    """Explicit ``name=path`` package list, from ONE source of truth.

    Built from the same dependency-remapping resolution the static analyzers
    use, so Certora is not left to merge ``package.json`` against
    ``remappings.txt`` and fail on a duplicate key.

    Restricted to prefixes the Solidity actually imports. The remapping helper
    synthesises one entry per vendored directory, which on a Hardhat repo is
    every transitive npm package: 869 of them here, against the two the
    contracts import. A conf listing all of them is unusable and states
    dependencies that are not real. Paths are repo-relative so the conf stays
    portable. (#3313)

    Resolved through :func:`project_remappings`, the shared selector, NOT
    through ``_dependency_remappings`` alone. The narrow reader sees only what
    *this* directory declares — its ``foundry.toml`` key, its
    ``remappings.txt``, its top-level ``node_modules`` / ``lib`` — so a mapping
    a DEPENDENCY declares and ``forge`` composes against the parent path is
    invisible to it (``@uniswap/v4-core/=lib/v4-periphery/lib/v4-core/``, which
    exists only because ``lib/v4-periphery/remappings.txt`` says
    ``@uniswap/v4-core/=lib/v4-core/``). An imported prefix with no entry here
    is simply absent from the conf, and certoraRun falls back to its own
    ``package.json``/``remappings.txt`` discovery — which is the discovery
    #3313 wrote this function to REPLACE — and aborts in build-config
    resolution, so no rule reaches a solver and the row reads as "the prover
    found nothing". ``project_remappings`` is a strict superset (it unions
    ``forge remappings`` over the same reader), and it is the selector the p3
    wrappers and ``smtchecker.gather_remappings`` were consolidated onto for
    this exact failure. (#3849)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        project_remappings,
    )

    root = Path(repo).resolve()
    imported: set[str] = set()
    for _path, text in gather_sources(root):
        for m in _IMPORT_PREFIX_RE.finditer(text):
            spec = m.group(1)
            parts = spec.split("/")
            # `@scope/pkg/...` is a two-segment prefix; `pkg/...` is one.
            imported.add("/".join(parts[:2]) if spec.startswith("@") else parts[0])

    out: list[str] = []
    seen: set[str] = set()
    for entry in project_remappings(root):
        prefix, _, target = entry.partition("=")
        prefix = prefix.rstrip("/")
        if not prefix or not target or prefix in seen:
            continue
        if prefix not in imported:
            continue
        # `project_remappings` reports what the project COMPILES under, and
        # `forge remappings` will happily name a directory that is not checked
        # out. The narrow reader filtered those; certoraRun errors on a
        # `packages` entry whose path is absent, so keep filtering them.
        if not Path(target.rstrip("/")).exists():
            continue
        seen.add(prefix)
        path = Path(target.rstrip("/"))
        try:
            path = path.relative_to(root)
        except ValueError:
            pass
        out.append(f"{prefix}={path}")
    return out


# -- run integration ---------------------------------------------------------

#: The report link certoraRun prints once the cloud prover accepts the job.
_REPORT_URL_RE = re.compile(r"https://\S*prover\.certora\.com/\S+")
#: `run()` returns this instead of raising when it kills a child on timeout.
_TIMEOUT_RC = 124


def _report_url(text: str) -> str:
    """The Certora report URL in *text*, or ``""``. Pure. (#3601)"""
    m = _REPORT_URL_RE.search(text or "")
    return m.group(0).rstrip(".,);'\"") if m else ""

_STATUS_PASS = ("SUCCESS", "SUCCEEDED", "PASSED", "VERIFIED", "PASS")
_STATUS_FAIL = ("VIOLATED", "FAILED", "FAIL")
#: "Not proven" is not "violated". ERROR/TIMEOUT/UNKNOWN mean the rule was never
#: decided — and `[ERROR]` also matches a *setup* failure line, so a
#: `[ERROR] Compilation failed: could not find solc8.19 on PATH` became a
#: high-severity formal-verification finding named `Compilation`. (#2250)
_STATUS_INCONCLUSIVE = ("ERROR", "TIMEOUT", "UNKNOWN")
_ALL_STATUSES = _STATUS_PASS + _STATUS_FAIL + _STATUS_INCONCLUSIVE
_STATUS_ALT = "|".join(_ALL_STATUSES)
# "name: STATUS" / "name = STATUS" (Certora verification summary lines).
_KV_RE = re.compile(
    rf"^\s*\"?(?P<name>[A-Za-z_]\w*)\"?\s*[:=]\s*\"?(?P<status>{_STATUS_ALT})\b",
    re.IGNORECASE,
)
# "[STATUS] name" / "rule name STATUS" style console lines.
_BRACKET_RE = re.compile(
    rf"\[(?P<status>{_STATUS_ALT})\]\s*(?P<name>[A-Za-z_]\w*)", re.IGNORECASE)
_RULE_RE = re.compile(
    rf"(?:rule|invariant)\s+(?P<name>[A-Za-z_]\w*)\b.*?"
    rf"(?P<status>{_STATUS_ALT})\b",
    re.IGNORECASE)

#: certoraRun's end-of-run violation report, which is where a run that found
#: violations names them. The header is followed by one block per violated
#: property.
_VIOLATION_REPORT_RE = re.compile(r"Prover found violations", re.IGNORECASE)
#: A verdict block inside that report: `[rule] NAME:` on a line of its own.
#: A plain CVL *rule* prints its verdict on one line, but an *invariant* prints
#: `[rule] NAME:` and then one indented `[func] <signature>` line per violating
#: method — a MULTI-line shape none of the three single-line matchers above can
#: see, because each of them needs the status token on the same line and this
#: shape has no status token at all. So every invariant verdict was dropped, and
#: a run whose console said "ERROR: Prover found violations: [rule] INV_044:"
#: was recorded as "emitted no rule verdicts ... UNDECIDED". That is
#: self-defeating for this tool in particular: `generate_cvl_spec` emits its
#: properties as `invariant NAME()`, so the generator produces exactly the
#: output shape the parser could not read and the tool could never report a
#: verdict on its own specs. (#3860)
_RULE_BLOCK_RE = re.compile(
    rf"^\s*\[rule\]\s+(?P<name>[A-Za-z_]\w*)\s*:?\s*"
    rf"(?P<status>{_STATUS_ALT})?\s*$",
    re.IGNORECASE)
#: One violating method under a `[rule]` block, always indented under it.
_FUNC_LINE_RE = re.compile(r"^\s+\[func\]\s*(?P<sig>\S.*?)\s*$")


def _parse_violation_report(text: str) -> list[dict]:
    """Rules named under certoraRun's "Prover found violations" report. (#3860)

    Returns ``[{"name", "counterexample"}]`` in the order printed. Only the
    region that starts at the header is read, and the region ends at the first
    line that is neither a `[rule]` block nor an indented `[func]` line (in
    practice the `report url:` line) — so the header's own claim, "these are
    violations", is what licenses the verdict. Scoping it that way is why no
    PASS can be manufactured here: this parser can only ever ADD violations.

    A block with no `[func]` lines under it stays a violation rather than being
    reclassified as undecided. The `[func]` lines are the per-method breakdown
    an invariant gets, not the verdict; a plain rule is violated with no method
    listed. Dropping such a block would turn a stated violation into silence,
    which is the failure this whole function exists to undo.
    """
    out: list[dict] = []
    methods: dict[str, list[str]] = {}
    order: list[str] = []
    in_report = False
    current = ""
    for line in (text or "").splitlines():
        if not in_report:
            if _VIOLATION_REPORT_RE.search(line):
                in_report = True
            continue
        if not line.strip():
            # The header is followed by a blank line, and blank lines separate
            # nothing else in the report, so they do not end it.
            continue
        m = _RULE_BLOCK_RE.match(line)
        if m:
            current = m.group("name")
            if current not in methods:
                methods[current] = []
                order.append(current)
            continue
        f = _FUNC_LINE_RE.match(line)
        if f and current:
            methods[current].append(f.group("sig"))
            continue
        # Anything else (the `report url:` line, a trailing summary) is past the
        # end of the report.
        in_report = False
        current = ""
    for name in order:
        sigs = methods[name]
        counterexample = (
            f"violating methods: {', '.join(sigs)}" if sigs
            else "reported under \"Prover found violations\" with no "
                 "violating method listed")
        out.append({"name": name, "counterexample": counterexample})
    return out


def parse_certora_output(
    text: str, known_rules: set[str] | frozenset[str] | None = None,
) -> dict:
    """Extract per-rule pass/fail/undecided from ``certoraRun`` output.

    Returns ``{"proven": [...names], "violations": [{"name", "counterexample"}],
    "inconclusive": [{"name", "verdict"}]}``. Several console shapes are
    tolerated (``name: SUCCESS``, ``[VIOLATED] name``, ``rule name VIOLATED``,
    and the multi-line ``Prover found violations`` report); the first status
    seen for a name wins, with that report read first because it is the run's
    final verdict rather than a progress line. (#3860)

    *known_rules*, when given, is the set of rule/invariant names the generated
    spec actually declares. ``_KV_RE`` matches ANY ``identifier: STATUS`` line
    anywhere in the console stream, so a JSON progress payload containing
    ``"status": "VERIFIED"`` produced ``proven: ["status"]`` — a fabricated proof
    that also satisfied the #1139 "recognised verdict" guard and let ``ok: true``
    through. Cross-checking against the spec's own rule names removes that whole
    class. (#2293)
    """
    proven: list[str] = []
    violations: list[dict] = []
    inconclusive: list[dict] = []
    seen: set[str] = set()
    # The multi-line "Prover found violations" report is read FIRST, and its
    # names are added to `seen`, so a per-method `SUCCESS` printed earlier in
    # the progress stream cannot outrank the run's final verdict on that
    # property. An invariant that passes on 14 methods and fails on 2 IS
    # violated. (#3860)
    for block in _parse_violation_report(text):
        name = block["name"]
        if name in seen or (known_rules and name not in known_rules):
            continue
        seen.add(name)
        violations.append(block)
    for line in text.splitlines():
        m = _KV_RE.match(line) or _BRACKET_RE.search(line) or _RULE_RE.search(line)
        if not m:
            continue
        name = m.group("name")
        if name in seen:
            continue
        # Fail open on an empty set (nothing declared ⇒ nothing to cross-check
        # against); otherwise only a name the generated spec actually declares
        # may become a verdict. (#2293)
        if known_rules and name not in known_rules:
            continue
        status = m.group("status").upper()
        seen.add(name)
        if status in _STATUS_PASS:
            proven.append(name)
        elif status in _STATUS_INCONCLUSIVE:
            inconclusive.append({"name": name, "verdict": status.lower()})
        else:
            violations.append({"name": name, "counterexample": line.strip()})
    return {
        "proven": proven,
        "violations": violations,
        "inconclusive": inconclusive,
    }


def _verdict_status(verdict: object) -> str:
    """Extract an uppercase status token from a JSON rule verdict.

    Certora's machine-readable ``output.json`` records each rule's verdict either
    as a bare status string (``"VIOLATED"``) or as an object carrying a
    ``result``/``status``/``verdict`` field. Returns ``""`` when no status can be
    read, which the caller treats as *not* clean.
    """
    if isinstance(verdict, str):
        return verdict.strip().upper()
    if isinstance(verdict, dict):
        for key in ("result", "status", "verdict"):
            val = verdict.get(key)
            if isinstance(val, str):
                return val.strip().upper()
    return ""


def _parse_certora_report_json(report: dict) -> dict | None:
    """Parse Certora's machine-readable results report into proven/violations.

    Reads the ``rules`` map (``name -> verdict``) from ``output.json``. Only a
    verdict that is explicitly a PASS status counts as proven; every other
    verdict — VIOLATED, ERROR, TIMEOUT, or anything unrecognised — is recorded
    as a violation, so a VIOLATED rule can never be misread as clean (#1139).
    Returns ``None`` when *report* doesn't look like a Certora results report so
    the caller can fall back to console parsing.
    """
    rules = report.get("rules")
    if not isinstance(rules, dict):
        return None
    proven: list[str] = []
    violations: list[dict] = []
    inconclusive: list[dict] = []
    for name, verdict in rules.items():
        status = _verdict_status(verdict)
        if status in _STATUS_PASS:
            proven.append(str(name))
        elif status in _STATUS_INCONCLUSIVE or not status:
            # ERROR / TIMEOUT / an unrecognised verdict means the rule was never
            # *decided*. Calling it a violation manufactured a high-severity
            # formal finding out of a setup failure. (#2250)
            inconclusive.append(
                {"name": str(name), "verdict": (status or "unknown").lower()})
        else:
            violations.append(
                {"name": str(name), "counterexample": f"{name}: {status}"})
    return {
        "proven": proven, "violations": violations, "inconclusive": inconclusive}


# Clock / mtime-granularity slack when scoping reports to the current run start.
_REPORT_MTIME_SLACK = 2.0


def _find_certora_report(repo: Path, min_mtime: float | None = None) -> Path | None:
    """Locate the machine-readable Certora results JSON written by *this* run.

    ``certoraRun`` writes reports under ``.certora_internal/**/Reports/`` (the
    per-rule verdicts land in ``output.json``) and accumulates a timestamped
    subtree per invocation. So a run that fails before emitting a report (a
    compile/setup error, or a run targeting a different contract) leaves the
    newest *surviving* ``output.json`` belonging to a **previous** run; naively
    taking the newest-by-mtime match would fold that earlier run's — possibly a
    different contract's — verdicts into the current artifacts (#1813).

    When *min_mtime* (the current run's start time) is supplied we therefore
    ignore any report older than it, minus a small slack for clock / mtime
    granularity. The most recently modified remaining match wins. Returns
    ``None`` when no in-window report is present. With *min_mtime* left ``None``
    the historical newest-wins behaviour is preserved.
    """
    internal = repo / ".certora_internal"
    if not internal.is_dir():
        return None
    cutoff = None if min_mtime is None else min_mtime - _REPORT_MTIME_SLACK
    reports: list[tuple[float, Path]] = []
    for p in internal.glob("**/output.json"):
        if not p.is_file():
            continue
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if cutoff is not None and mtime < cutoff:
            continue
        reports.append((mtime, p))
    if not reports:
        return None
    return max(reports, key=lambda r: r[0])[1]


def parse_certora_results(
    repo: Path,
    text: str,
    min_mtime: float | None = None,
    known_rules: set[str] | frozenset[str] | None = None,
) -> dict:
    """Parse rule results, preferring Certora's JSON report over console text.

    The console log is only a progress stream plus a report URL and may name no
    verdicts at all, so a genuinely VIOLATED run could otherwise read as clean
    (#1139). When ``.certora_internal`` holds a machine-readable ``output.json``
    it is authoritative; otherwise we fall back to tolerant console parsing.

    *min_mtime* (the current run's start time, when known) scopes the report
    search to this run so a **stale** ``output.json`` left by a previous
    invocation is never mis-attributed to the current one (#1813); left ``None``
    the newest report on disk is used.
    """
    import json

    report_path = _find_certora_report(Path(repo), min_mtime)
    if report_path is not None:
        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError):
            report = None
        if isinstance(report, dict):
            parsed = _parse_certora_report_json(report)
            if parsed is not None:
                return parsed
    return parse_certora_output(text, known_rules)


def _to_violations(violations: list[dict]) -> list[dict]:
    return [
        {
            "property": v["name"],
            "method": "formal",
            "tool": "certora",
            "counterexample": v.get("counterexample", ""),
            "severity": "high",
            "findingId": "",
        }
        for v in violations
    ]


def _to_proven(proven: list[str]) -> list[dict]:
    return [
        {"property": name, "tool": "certora", "scope": "formal"}
        for name in proven
    ]


def _to_test_runs(parsed: dict, contract: str) -> list[dict]:
    runs: list[dict] = []
    for name in parsed["proven"]:
        runs.append({
            "method": "formal", "tool": "certora", "target": contract,
            "property": name, "result": "pass", "counterexample": "",
            "duration": "", "coverage": "", "notes": "",
        })
    for v in parsed["violations"]:
        runs.append({
            "method": "formal", "tool": "certora", "target": contract,
            "property": v["name"], "result": "fail",
            "counterexample": v.get("counterexample", ""),
            "duration": "", "coverage": "", "notes": "",
        })
    # An undecided rule is recorded so it is not silently absent, but with
    # `result: inconclusive`, which the p5 consumers exclude from the
    # tested/verified sets. It is neither a proof nor a violation. (#2250)
    for u in parsed.get("inconclusive") or []:
        runs.append({
            "method": "formal", "tool": "certora", "target": contract,
            "property": u["name"], "result": "inconclusive", "counterexample": "",
            "duration": "", "coverage": "",
            "notes": f"certora reported {u['verdict']}: rule not decided",
        })
    return runs


def write_certora_scaffold(
    repo: Path,
    contract: str,
    source_rel: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
    solc_version: str = "",
    source_text: str = "",
    verdicts: P4Verdicts | None = None,
) -> dict:
    """Write ``<Contract>.spec`` and ``<Contract>.conf`` under ``certora/``.

    Returns a manifest recording the target, asserted invariants, the generated
    file paths (relative to *repo*), and the conf dict.
    """
    import json

    from audit_core.phases.p5_dynamic_analysis.scribble_instrument import (
        inherited_source_text,
    )

    repo = Path(repo)
    spec_rel = f"{_SPEC_REL_DIR}/{contract}.spec"
    conf_rel = f"{_CONF_REL_DIR}/{contract}.conf"
    (repo / _SPEC_REL_DIR).mkdir(parents=True, exist_ok=True)
    (repo / _CONF_REL_DIR).mkdir(parents=True, exist_ok=True)
    # The bases' bodies, for the envfree call-graph fixpoint only. An inherited
    # callee is where the env read usually hides on a 4626-style vault. (#3801)
    inherited = ""
    if source_rel:
        try:
            inherited = inherited_source_text(repo, source_rel, contract)
        except OSError:
            inherited = ""
    (repo / spec_rel).write_text(
        generate_cvl_spec(invariants, contract, entry_points, source_text,
                          verdicts, inherited_text=inherited))
    # Resolve once here so the conf and `confNotes` below describe the SAME
    # compiler. The note used to be computed from the raw fingerprint version
    # while the conf carried the resolved one, so once the two could differ the
    # note would explain a compiler the conf does not name. (#3689)
    if source_rel:
        solc_version = solc_for_verified_file(repo / source_rel, solc_version)
    conf = generate_certora_conf(
        repo, contract, solc_version, source_rel=source_rel, spec_rel=spec_rel)
    (repo / conf_rel).write_text(json.dumps(conf, indent=2) + "\n")
    return {
        "contract": contract,
        "invariants": [inv.id for inv in invariants],
        "generatedFiles": [spec_rel, conf_rel],
        "specPath": spec_rel,
        "confPath": conf_rel,
        "conf": conf,
        # Kept out of the conf itself, which certora-cli rejects unknown keys
        # in, and surfaced here where a reader of the artefact still sees it.
        # (#3426)
        "confNotes": conf_notes(solc_version),
        "status": "generated",
    }


def run_certora(
    repo: Path,
    *,
    invariants: list[Invariant] | None = None,
    invariants_data: dict | None = None,
    fingerprint: dict | None = None,
    manual_findings: dict | None = None,
    untested_invariants: dict | None = None,
    target_name: str | None = None,
    seed_library: bool = True,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    # Raised from 1800s with `--wait_for_results`: the budget now has to cover
    # the prover deciding every rule, not just the cloud accepting the job.
    # (#3601)
    timeout: int = 5400,
) -> dict:
    """Generate the CVL spec + conf and run the Certora Prover over them.

    *manual_findings* / *untested_invariants* are the p4 artefacts. A property
    the manual lane already recorded as NOT holding is left out of the proof
    obligations, tagged with the finding that refuted it. (#3429)

    Picks the busiest in-scope contract, writes ``<Contract>.spec`` and
    ``<Contract>.conf`` under ``certora/`` from the supplied invariants (seeded
    with protocol-type library invariants when *seed_library* is set), then runs
    ``certoraRun`` and folds violated rules into ``violations`` and proven rules
    into ``provenProperties``. The scaffold is always written; the run degrades
    gracefully (``available: false``) when *skip_tools* is set, the ``certoraRun``
    binary is absent, or no ``CERTORAKEY`` is present in the environment.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    repo = Path(repo)
    result: dict = {
        "tool": "certora", "available": False, "ran": False, "ok": False,
        "skippedReason": "", "contract": "", "generatedFiles": [],
        "violations": [], "provenProperties": [], "inconclusiveProperties": [],
        "testRuns": [],
    }

    selected = select_target_contract(gather_sources(repo), target_name)
    if selected is None:
        # Naming the requested contract keeps a target-argument miss from
        # reading as a codebase-wide "nothing here to verify". (#3602, #3595)
        result["skippedReason"] = (
            f"requested contract '{target_name}' exposes no state-changing "
            f"entry point, or is not declared anywhere in scope"
            if target_name else "no suitable target contract found")
        result["skipReasonKind"] = "no-target"
        return result

    path, text, contract, eps = selected
    # A caller that named nothing gets the busiest contract, which is a fine
    # default and a terrible surprise: `certora_prep(target="MochiVault")`
    # followed by `formal_verify()` prepped one spec and verified another, and
    # the artefact recorded only the contract, never that it had been chosen
    # rather than requested. (#3602)
    result["contractSelection"] = (
        f"requested target {target_name}" if target_name else
        "busiest in-scope contract (no target requested)")
    invs = list(invariants) if invariants is not None else invariants_from_artefacts(
        invariants_data or {})
    if seed_library:
        invs = _augment_with_library(invs, text)

    solc_version = _solc_from_fingerprint(fingerprint)
    verdicts = p4_verdicts(manual_findings, untested_invariants)
    manifest = write_certora_scaffold(
        repo, contract, path, eps, invs, solc_version, source_text=text,
        verdicts=verdicts)
    refuted = [i.id for i in invs if verdicts.refuted_by(i.id)]
    if refuted:
        result["refutedByPhase4"] = refuted
    result["contract"] = contract
    result["generatedFiles"] = manifest["generatedFiles"]
    result["specPath"] = manifest["specPath"]
    result["confPath"] = manifest["confPath"]

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if shutil.which("certoraRun") is None:
        result["skippedReason"] = "certoraRun not found on PATH"
        return result
    if not os.environ.get("CERTORAKEY"):
        result["skippedReason"] = "CERTORAKEY not set in environment"
        return result
    # certoraRun resolves the compiler by name on PATH and rejects a name it
    # cannot run, before it compiles anything. The whole console output of such
    # a run is one line -- `attribute/flag 'solc': Cannot run solc4.18` -- which
    # the artefact then recorded as a degraded, undecided prover run, as if the
    # prover had been unable to decide the properties. Check the name here so
    # the reason says which compiler is missing. (#3689)
    conf_solc = str(manifest["conf"].get("solc") or "")
    if conf_solc and not _solc_is_runnable(conf_solc):
        result["skippedReason"] = (
            f"the conf pins compiler '{conf_solc}' for {contract}, and it is "
            f"neither on PATH nor an executable file. certoraRun rejects the "
            f"name before it compiles anything, so no rule would be checked. "
            f"Install that compiler and put it on PATH under that name, then "
            f"run this tool again"
        )
        result["skipReasonKind"] = "not-installed"
        return result

    # Every CVL block was emitted commented out, so the spec carries no live
    # rule and the prover would discharge nothing while reporting success. The
    # scaffold above is still written for hand-completion. (#3348)
    if count_encoded_invariants(invs) == 0:
        result["skippedReason"] = (
            f"{len(invs)} invariant(s) reached the spec and NONE carried a "
            f"machine-checkable expression, so every CVL block is commented out "
            f"and there is no rule to discharge. This is UNDECIDED, not verified. "
            f"Run `audit-core consolidate-invariants <repo>` to pick up the "
            f"p4/p5/p6 expressions, or author `expression` on the p2 entries"
        )
        return result

    result["available"] = True
    # Record run start so a stale .certora_internal report left by a previous
    # invocation isn't mis-attributed to this run (#1813).
    run_start = time.time()
    # The gate above proves CERTORAKEY is in *our* environment; without
    # declaring it the child never saw it, so the precondition passed and the
    # prover then failed to authenticate — a "ran and proved nothing" that is
    # indistinguishable from a genuine inconclusive result. (#3333)
    # `--wait_for_results all` is what makes the verdicts reachable at all.
    # Without it certoraRun returns as soon as the CLOUD PROVER ACCEPTS the job,
    # printing a report URL; the per-rule verdicts are produced afterwards, in
    # the cloud. So `proc.stdout` could not contain them and `.certora_internal`
    # had not been written either — the prover computed verdicts this process
    # never retrieved, and `ran: True` with zero proven properties is
    # indistinguishable from a genuine inconclusive. Every guard around the
    # parser (#2293, #1139, #1813) is downstream of a stream that had nothing in
    # it. (#3601)
    proc = run(
        ["certoraRun", manifest["confPath"], "--wait_for_results", "all"],
        cwd=repo,
        timeout=timeout,
        env_passthrough=PROVER_ENV,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # The report URL is the ONLY way to recover a submitted-but-unretrieved run,
    # so it is lifted out of the raw console log onto the result. (#3601)
    report_url = _report_url(out)
    if report_url:
        result["reportUrl"] = report_url
    # certoraRun's console output carries the report URL and the rule verdicts;
    # `output_dir` existed purely for interface parity, so the only copy was
    # discarded after parsing and the "inspect the Certora report" instruction
    # below could not be followed. Persist it under `raw/`. (#2340)
    save_raw(output_dir, "certora", out)
    # Only the rule names the generated spec declares may become verdicts: the
    # console parser otherwise matched any `identifier: STATUS` line and invented
    # proven properties from JSON progress payloads. (#2293)
    known_rules = {_ident(inv.id) for inv in invs} | {inv.id for inv in invs}
    parsed = parse_certora_results(
        repo, out, min_mtime=run_start, known_rules=known_rules)
    result["ran"] = True
    # A rule the prover cannot fail is not evidence. The generator no longer
    # emits `assert true` stubs, but a spec on disk may be hand-edited or left
    # over from an older run, so vacuous rule names are dropped from `proven`
    # here too and recorded separately. Dropping them is what keeps
    # `degraded_reason`'s "discharged nothing" check able to fire. (#3313)
    vacuous = vacuous_rule_names(Path(manifest["specPath"]))
    if vacuous:
        kept = [n for n in parsed["proven"] if n not in vacuous]
        dropped = sorted(set(parsed["proven"]) - set(kept))
        parsed["proven"] = kept
        result["vacuousRules"] = dropped
        result["coverageLimitation"] = (
            f"{len(dropped)} rule(s) in the spec assert a tautology and were "
            f"discharged without deciding anything, so they are NOT counted as "
            f"proven: {', '.join(dropped[:8])}"
        )
    result["violations"] = _to_violations(parsed["violations"])
    result["provenProperties"] = _to_proven(parsed["proven"])
    result["inconclusiveProperties"] = [
        {"property": u["name"], "tool": "certora", "verdict": u["verdict"]}
        for u in parsed.get("inconclusive") or []
    ]
    result["testRuns"] = _to_test_runs(parsed, contract)
    recognised = bool(
        parsed["proven"] or parsed["violations"] or parsed.get("inconclusive"))
    # A returncode of 0 with no recognised verdicts is NOT a clean result:
    # certoraRun's console output is a progress log + report URL that may name
    # no rules, which would otherwise let a genuinely VIOLATED run read as clean
    # (#1139). Require at least one recognised verdict and no violations.
    # An undecided rule is not a clean result either. (#2250)
    result["ok"] = (
        proc.returncode == 0
        and not parsed["violations"]
        and not parsed.get("inconclusive")
        and bool(parsed["proven"])
    )
    saved = (f"; console output saved under {output_dir / 'raw' / 'certora.txt'}"
             if output_dir else "")
    if proc.returncode == 0 and not recognised:
        result["skippedReason"] = (
            "certoraRun exited 0 but emitted no parseable rule verdicts; "
            "not treating as clean (inspect the Certora report" + saved + ")")
    elif proc.returncode == _TIMEOUT_RC and not recognised:
        # Distinct from "exited and emitted nothing": the job was very likely
        # accepted and is still being decided in the cloud, so the report URL is
        # the recovery path rather than a re-run. Waiting for real verdicts made
        # `timeout` the TOTAL prover budget rather than a submission budget, so
        # this branch is now reachable on a healthy run. (#3601)
        where = f"; the report is at {report_url}" if report_url else (
            "; no report URL was printed, so the job may not have been accepted")
        result["skippedReason"] = (
            f"certoraRun was killed after {timeout}s while waiting for the "
            f"prover, so NO verdict was retrieved: this is UNDECIDED, not "
            f"verified{where}{saved}")
    elif proc.returncode != 0 and not recognised:
        # A non-zero exit with nothing parseable had NO branch at all, so the
        # run returned an empty result with an empty `skippedReason` — a prover
        # that never started, reported as a prover that decided nothing. The
        # usual cause is the one below: certoraRun re-reads the repo's own
        # `package.json` and `remappings.txt` and aborts on a key present in
        # both, printing nothing useful. We already write an explicit `packages`
        # into the conf, but that does not stop it re-reading those files, so
        # name the conflict rather than leaving a silent zero. (#3312)
        #
        # That cause was then asserted as FACT without ever reading `out`.
        # `_conflicting_package_keys` inspects only file contents, so it fires
        # on nearly every Hardhat+Foundry repo, and it claimed a remappings
        # collision on a run whose console said, in as many words, "Contract
        # IGmxV2Facet has no bytecode … the contract is abstract". A wrong
        # explanation is worse than none: it sent the phase-5 follow-up chasing
        # remappings and hid the real selector defect behind it. Read the
        # console the tool itself saved FIRST, and demote the static guess to a
        # candidate whenever the console named nothing. (#3737)
        diagnostic = _console_diagnostic(out)
        clash = _conflicting_package_keys(repo)
        if diagnostic:
            cause = f'certoraRun reported: "{diagnostic}"'
        elif clash:
            cause = (
                f"the console output names no cause; a likely candidate is that "
                f"the same package key(s) appear in both package.json and "
                f"remappings.txt ({', '.join(clash[:5])}), which certoraRun "
                f"rejects while merging them. Run the prover from a workspace "
                f"that carries only one of the two"
            )
        else:
            cause = (
                "certoraRun exited before producing verdicts; the console output "
                "is the only diagnostic"
            )
        result["skippedReason"] = (
            f"certoraRun exited {proc.returncode} and emitted no rule verdicts, "
            f"so NO property was decided: this is UNDECIDED, not verified. "
            f"{cause}{saved}"
        )
    return result


#: Console lines that carry no diagnosis: certora-cli's own upgrade nag (and its
#: two continuation lines), log-level prefixes, and the per-file compile
#: progress. What survives the filter is what certoraRun had to say about the
#: failure. (#3737)
_CONSOLE_NOISE_RE = re.compile(
    r"^\s*(?:WARNING|INFO|DEBUG|NOTE)\b"
    r"|^\s*(?:or|pip3?\s+install)\b"
    r"|^\s*Compiling\b",
    re.IGNORECASE,
)
#: Cap on the quoted excerpt. A `skippedReason` is read in an artefact summary,
#: so the whole console log cannot go in it.
_CONSOLE_DIAGNOSTIC_CHARS = 400


def _console_diagnostic(out: str) -> str:
    """The tail of *out* with progress and warning noise removed. (#3737)

    certoraRun does not prefix its fatal messages with `Error:` — the abstract
    contract abort is a bare three-line sentence — so this keeps whatever is
    left after the known-uninformative lines rather than matching a list of
    error shapes it would have to be taught one failure at a time.
    """
    kept = [
        ln.strip() for ln in (out or "").splitlines()
        if ln.strip() and not _CONSOLE_NOISE_RE.search(ln)
    ]
    if not kept:
        return ""
    text = " ".join(kept[-6:])
    if len(text) > _CONSOLE_DIAGNOSTIC_CHARS:
        text = text[:_CONSOLE_DIAGNOSTIC_CHARS].rstrip() + "..."
    return text


#: Dependency-manifest keys a Certora run merges. certoraRun reads *both* the
#: repo's ``package.json`` and its ``remappings.txt`` and refuses a key declared
#: in each — the audit-core Foundry harness makes that collision routine at a
#: repo root, and the abort is exit 1 with no diagnostic. (#3312)
def _conflicting_package_keys(repo: Path) -> list[str]:
    """Package names declared in both ``package.json`` and ``remappings.txt``."""
    import json

    root = Path(repo)
    pkg_names: set[str] = set()
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(errors="replace"))
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict):
            for key in ("dependencies", "devDependencies"):
                section = data.get(key)
                if isinstance(section, dict):
                    pkg_names.update(str(k) for k in section)

    remapped: set[str] = set()
    txt = root / "remappings.txt"
    if txt.is_file():
        for line in txt.read_text(errors="replace").splitlines():
            prefix, _, target = line.strip().partition("=")
            if prefix and target:
                remapped.add(prefix.rstrip("/"))

    return sorted(pkg_names & remapped)


# -- folding -----------------------------------------------------------------


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append a Certora run's testRuns, violations and provenProperties."""
    from audit_core.models import DynamicAnalysisResults

    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    runs.extend(result.get("testRuns") or [])
    data["testRuns"] = runs
    viols = list(data.get("violations") or [])
    viols.extend(result.get("violations") or [])
    data["violations"] = viols
    proven = list(data.get("provenProperties") or [])
    proven.extend(result.get("provenProperties") or [])
    data["provenProperties"] = proven
    # A tool that decided nothing must leave a NAMED trace, and `degraded`
    # must follow: zero runs is by definition a degraded result, and
    # `testRuns: 0` beside `degraded: false` is the one shape the p5 skill says
    # must never read as clean. (#3528, #3529)
    if not (result.get("testRuns") or result.get("violations")
            or result.get("provenProperties") or result.get("strategies")):
        return record_undecided(
            data, "certora",
            str(result.get("skippedReason") or result.get("notes")
                or "no property was checked"),
            lane="formal")
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
