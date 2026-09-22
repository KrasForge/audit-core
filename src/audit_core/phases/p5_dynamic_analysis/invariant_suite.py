"""Phase 5B — compile the consolidated invariants into fuzz and formal harnesses.

The tool this replaces (``gen_invariants``) generated a property *stub* per
derived invariant and left the fixture as a ``// TODO``. Measured across ten
engagements it encoded **0 of 2705** properties: 346 functions on the reference
run, every one a ``revert("… not implemented")``, no ``targetContract``
registered, and 11 of 11 ``setUp()`` bodies unimplemented. A directory of
``InvariantTest_*.t.sol`` that asserts nothing reads as coverage at a glance,
which is worse than emitting nothing at all.

This module inverts both halves of that.

**Only real assertions are emitted.** An entry earns a harness function by
carrying a machine-checkable ``expression``; everything else is reported as
descriptive-only and no Solidity is written for it. When *nothing* is encodable
the module writes **no files at all** and says so — an empty p5 lane is an
honest one, and the alternative is a suite that passes vacuously.

**The fixture is an extension point, not a TODO.** Deployment wiring is the
expensive half (on the reference target: 8 contracts and 13 wiring calls, about
a thousand hand-written lines) and it is the half a generator cannot guess. So
the emitted contract is abstract over exactly one hook — ``_deployTarget()`` —
which an existing fixture satisfies in one line. Nothing reverts, nothing is
stubbed, and a suite that cannot be bound is never written.

Three engines are driven from the one set, so a property is stated once:

``foundry``   ``invariant_<id>()`` under ``StdInvariant`` — the stateful baseline.
``echidna``   ``echidna_<id>()`` returning bool — property fuzzing.
``halmos``    ``check_<id>()`` — symbolic proof over the same predicate.

Entries whose evidence is ``proven-violable`` get a fourth output: a regression
test naming the PoC that already demonstrates the violation. Those properties
are known false today, so they belong in a suite that must go green on the fix
branch rather than in a campaign hunting for new counterexamples.
"""

from __future__ import annotations

import contextlib
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from audit_core.models import InvariantSuite, InvariantSuiteFile
from audit_core.phases.p5_dynamic_analysis._sol_lower import (
    is_assertion_call,
    lower_assertion_call,
)
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME as TEST_SHIM_FILE,
)
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    invariant_base_import,
    needs_shim,
    shim_source,
    test_import,
)
from audit_core.phases.p5_dynamic_analysis.invariant_bindings import (
    ghost_types,
    resolve_binder_types,
    resolve_return_types,
)
from audit_core.phases.p5_dynamic_analysis.invariant_families import IERC20_LIKE
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    DischargeGate,
    _blank_sol,
    _contract_body,
    gate_on_discharge,
)
from audit_core.phases.p5_dynamic_analysis.invariant_library import (
    _strip_comments,
)
from audit_core.runner import audit_core_test_dir

PHASE = "5B"

#: Solidity identifiers are the only thing an invariant id may become.
_IDENT_RE = re.compile(r"[^0-9a-zA-Z_]+")

#: An expression must call through ``target`` to be bindable to the fixture. One
#: that does not is not a property over the contract under test — it is prose
#: that happens to contain an operator, and emitting it produces a build error
#: inside the target's own test tree.
_TARGET_CALL_RE = re.compile(r"\b(?:target|handler)\s*\.")

#: Every receiver the emitted harness declares. An expression calling through
#: anything else (``token.allowance(target, spender)`` needs a ``token`` and a
#: ``spender`` the generator has no way to bind) would compile to "Undeclared
#: identifier" inside the target's own test tree, so it is skipped instead.
BOUND_RECEIVERS = frozenset({"target", "handler"})
_RECEIVER_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.")


#: Notation Phase 2 writes that names something the fixture cannot supply. Each
#: maps to the reason a reader needs in order to act on the skip. Ordered most
#: to least specific so the reported reason is the useful one.
_UNSUPPORTED_NOTATION: tuple[tuple[str, str], ...] = (
    ("pre_", "references a pre-state snapshot (pre_X), which needs a "
             "before/after hook the stateless fixture does not provide"),
    ("count(", "counts emitted events; the fixture has no event-log oracle"),
    ("sumWhere(", "sums a filtered array; needs a handler-side accumulator"),
    ("sum(", "sums over an array argument, which is call-local, not state"),
    ("forall", "quantifies over a domain the fixture cannot enumerate"),
    ("exists", "quantifies over a domain the fixture cannot enumerate"),
)

#: A bare identifier, so a rebind can find the ones that name a target member.
_BARE_IDENT_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)")

#: Solidity's reserved and keyword vocabulary. A binder named from one of these
#: is not a fixture variable, it is a `solc` error — `Error (2314): Expected
#: identifier but got reserved keyword 'after'` — and one of them anywhere in
#: the file costs every property in it. Emitting the declaration and finding
#: out at `solc` is the wrong order. (#3653)
_SOLIDITY_RESERVED = frozenset({
    "abstract", "after", "alias", "anonymous", "apply", "as", "assembly",
    "auto", "break", "byte", "case", "catch", "constructor", "continue",
    "contract", "copyof", "days", "default", "define", "delete", "do", "else",
    "enum", "ether", "event", "external", "fallback", "final", "finney", "for",
    "from", "function", "gwei", "hex", "hours", "if", "immutable", "implements",
    "import", "in", "indexed", "inline", "interface", "internal", "is", "let",
    "library", "macro", "mapping", "match", "minutes", "modifier", "mutable",
    "new", "null", "of", "override", "partial", "private", "promise", "public",
    "pure", "receive", "reference", "relocatable", "return", "returns",
    "revert", "sealed", "seconds", "sizeof", "static", "struct", "supports",
    "switch", "szabo", "throw", "try", "typedef", "typeof", "unchecked",
    "using", "var", "view", "virtual", "weeks", "wei", "while", "years",
})
#: Words that look like identifiers but are Solidity syntax, never members.
_NOT_A_MEMBER = frozenset({
    "address", "uint", "uint256", "int", "int256", "bool", "bytes", "bytes32",
    "true", "false", "this", "msg", "block", "tx", "type", "new", "return",
    "if", "else", "for", "while", "require", "assert", "revert", "emit",
    "target", "handler", "keccak256", "abi", "IERC20", "IERC721",
})


def rebind_expression(expr: str, members: Sequence[str]) -> str:
    """Qualify bare references to *members* as calls through ``target``.

    Phase 2 writes invariants in protocol notation, against the contract's own
    vocabulary: ``state_lastValsetNonce > pre_state_lastValsetNonce``. The
    harness binds exactly one receiver, ``target``, so an expression that names
    a member bare cannot compile and was skipped — 32 expressions, 0 encodable,
    with a reason ("does not call through target") that reads as the author's
    mistake rather than a missing translation step.

    Rebinding belongs here rather than in Phase 2 because the threat model
    should stay readable by a human: ``state_lastValsetNonce`` is the name in
    the source, and ``target.state_lastValsetNonce()`` is an artefact of this
    harness. A public state variable's getter is a function, so a bare name
    becomes a call and a mapping index becomes an argument. (#3313)
    """
    known = {m for m in members if m and m not in _NOT_A_MEMBER}
    if not known:
        return expr

    # Mapping index first: `state_lastBatchNonces[t]` -> `target.state_…(t)`.
    def _index(m: re.Match[str]) -> str:
        return f"target.{m.group(1)}({m.group(2)})"

    out = re.sub(
        r"(?<![.\w])(" + "|".join(sorted(map(re.escape, known), key=len, reverse=True))
        + r")\s*\[([^\[\]]*)\]",
        lambda m: _index(m) if m.group(1) in known else m.group(0),
        expr,
    )

    # Then bare names, including ones already followed by a call.
    def _bare(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in known:
            return name
        rest = out[m.end():m.end() + 1]
        return f"target.{name}" if rest == "(" else f"target.{name}()"

    return _BARE_IDENT_RE.sub(_bare, out)


def unsupported_notation(expr: str) -> str:
    """Why *expr* cannot be encoded regardless of rebinding, or ``""``."""
    for token, reason in _UNSUPPORTED_NOTATION:
        if token in expr:
            return reason
    return ""


#: Calls that are legal in a rebound expression without naming a target member:
#: Solidity builtins, casts, and the interfaces the harness already imports.
_CALLABLE_WITHOUT_TARGET = frozenset({
    "address", "uint256", "uint128", "uint64", "uint32", "uint8", "int256",
    "bool", "bytes32", "bytes", "string", "keccak256", "sha256", "ecrecover",
    "abi", "require", "assert", "type", "IERC20", "IERC721", "IERC1155",
    "payable", "new",
})
_UNQUALIFIED_CALL_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\(")


def unbindable_calls(expr: str, members: Sequence[str]) -> list[str]:
    """Calls in a rebound *expr* that no receiver can satisfy.

    A rebind that leaves ``makeCheckpoint(...)`` — a **private** helper — or an
    invented ``snapshot(...)`` in place produces an expression that binds
    ``target`` correctly and then fails to compile. Encoding that is worse than
    skipping it: the suite stops building, so every other property goes with it.
    Only members the target actually exposes, plus Solidity's own builtins and
    casts, may appear as a bare call. (#3313)
    """
    known = set(members) | _CALLABLE_WITHOUT_TARGET
    out: list[str] = []
    for m in _UNQUALIFIED_CALL_RE.finditer(expr):
        name = m.group(1)
        # A qualified call (`target.foo(`) is excluded by the lookbehind on `.`.
        if name in known or name in out:
            continue
        out.append(name)
    return out


def _depth0_semicolons(text: str) -> int:
    """Count ``;`` outside any bracket, so a ``for`` header is not a sequence."""
    depth = n = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ";" and depth <= 0:
            n += 1
    return n


def _balanced(text: str) -> bool:
    """Whether every bracket in *text* closes — a greedy unwrap can break this."""
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


#: A Solidity STATEMENT keyword in leading position. `\b` matters: `for_(…)` is
#: an identifier, and an existing test pins that it stays an expression.
_STMT_KEYWORD_RE = re.compile(
    r"^(?:for|while|if|do|try|unchecked|return|revert|emit)\b|^\{")


def normalise_property(expr: str) -> tuple[str, str]:
    """``(text, kind)`` for a property: a predicate, or a scenario to run.

    Every renderer wrapped the property text in ``assertTrue(<text>)``, which
    cannot hold a ``;``. But an auditor states a great many real invariants as a
    *scenario* — ``vm.prank(notOwner); vm.expectRevert(); c.f(); assert(...)`` —
    and on one target 43 of the 66 rejected invariants were exactly that. They
    were well-formed Solidity thrown away for being the wrong shape.

    A lone ``assert(x);`` is the other half of the same mistake: it is one
    statement, so wrapping it produced ``assertTrue(assert(x);, "INV-043")`` and
    the syntax error ``Expected ',' but got ';'``. Unwrap it back to ``x`` and it
    is a predicate again — worth doing rather than filing as a scenario, because
    a predicate is checked by all three engines and driven by the fuzzer. (#3312)
    """
    text = expr.strip()
    # A leading statement keyword settles it before anything else looks at the
    # shape. `for (uint256 i = …; …; …) { … } assertTrue(…)` has no top-level
    # `;` (the loop header's are inside parens, the body's inside braces) and
    # does not end in `;` or `}`, so it read as an EXPRESSION and was emitted as
    # `return for (uint256 i = …` in the Echidna file and `assert(for (…` in the
    # Halmos file. Both are parse errors, and solc aborts at parse, so they were
    # the only three diagnostics the whole suite ever got to report. (#3764)
    if _STMT_KEYWORD_RE.match(text):
        return text, "scenario"
    if len(_statements(text)) > 1:
        return text, "scenario"
    # An already-asserted expression, in every spelling forge-std offers rather
    # than only `assert(`. Recovering the predicate keeps it fuzzer-driven and
    # keeps Echidna and Halmos able to take it; wrapping it a second time was a
    # type error in all three files. (#3763)
    lowered = lower_assertion_call(text)
    if lowered and _balanced(lowered):
        return lowered, "expression"
    # Recognised as an assertion but not reducible to a predicate
    # (`assertApproxEqAbs`): emit it as the statement it already is.
    if is_assertion_call(text):
        return text, "scenario"
    if text.endswith((";", "}")):
        return text, "scenario"
    return text, "expression"


def is_statement_sequence(expr: str) -> bool:
    """Whether *expr* needs to run as statements rather than be asserted."""
    return normalise_property(expr)[1] == "scenario"


def split_top_level(expr: str, op: str) -> list[str]:
    """*expr* split on *op* outside any bracket. Pure."""
    parts: list[str] = []
    depth = start = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth <= 0 and expr.startswith(op, i):
            parts.append(expr[start:i])
            i += len(op)
            start = i
            continue
        i += 1
    parts.append(expr[start:])
    return parts


#: ``<something> == 0`` — the antecedent of a guarded property, and the exact
#: shape that makes a fresh fixture answer "true" without evaluating anything
#: after the ``||``.
_ZERO_TEST_RE = re.compile(r"^(?P<lhs>.+?)\s*==\s*0$", re.DOTALL)


def vacuity_guard(expr: str) -> str:
    """The disjunct whose truth makes the rest of *expr* unevaluated, or ``""``.

    ``A == 0 || P`` is how an auditor states "either the system is empty, or the
    property holds", and it is correct. It is also vacuous against the fixture a
    generator can build: deploy the system and assert, and ``totalSupply()`` is
    ``0``, so the left disjunct is true and **P is never evaluated**. Measured on
    one run, 17 of 70 authored expressions were state predicates over an
    all-zeros fixture and five of them had exactly this shape. Seventeen green
    properties, none of which asked anything — and they read as "17 held", which
    is evidence of correctness the run had not earned.

    Returning the guard rather than rejecting the property is the whole point.
    The property is right; the state is not. So the emitted form reports "not
    evaluated" for the states where the guard holds and asserts normally for
    every state where it does not — which, under a stateful campaign that drives
    the protocol, is most of them. A property that is *legitimately* trivially
    true in a reachable state is therefore still checked in that state, and
    still passes; it just no longer counts as evidence when it was not
    exercised. Rejecting it here would trade a false green for a false red.
    """
    parts = split_top_level(expr.strip(), "||")
    if len(parts) < 2:
        return ""
    first = parts[0].strip()
    # A parenthesised whole (`(a == 0)`) is the same shape written differently.
    while first.startswith("(") and first.endswith(")") and _balanced(first[1:-1]):
        first = first[1:-1].strip()
    m = _ZERO_TEST_RE.match(first)
    if not m:
        return ""
    lhs = m.group("lhs").strip()
    # `==` binds tighter than `||`, so anything with its own boolean operator is
    # not a simple emptiness test and reasoning about it here would be guessing.
    if not lhs or any(op in lhs for op in ("&&", "||", "==", "!=", "<", ">")):
        return ""
    return f"{lhs} == 0"


#: ``SomeContract(var)`` — an explicit cast, which is how a multi-contract
#: protocol's invariants name a receiver the single-``target`` model has no slot
#: for. The cast already carries the type, so the binder itself is an address.
_CAST_BINDER_RE = re.compile(r"\b([A-Z]\w*)\s*\(\s*([A-Za-z_]\w*)\s*\)")
#: A cheatcode taking an actor address, the other common way a free name enters.
_ACTOR_ARG_RE = re.compile(r"\bvm\.(?:prank|startPrank|deal)\s*\(\s*([A-Za-z_]\w*)")
#: A pre-state snapshot the fixture has to take; typed as a number by default.
_GHOST_PREFIX = "ghost_"

#: Names that are Solidity itself, a cheatcode, or something the harness already
#: declares — never a free variable in need of a declaration.
_NEVER_A_BINDER = _NOT_A_MEMBER | _CALLABLE_WITHOUT_TARGET | frozenset({
    "vm", "console", "console2", "memory", "storage", "calldata", "returns",
    "public", "internal", "external", "private", "view", "pure", "payable",
    "constant", "immutable", "uint112", "uint120", "int128", "uint16",
    "assertTrue", "assertEq", "assertFalse", "assertGt", "assertLt", "expectRevert",
    "prank", "startPrank", "stopPrank", "deal", "warp", "roll", "load", "store",
})


#: Free names whose *use* fixes the type: a cast operand and a cheatcode actor
#: are addresses whatever they are called.
#: Everything else is typed from the name, because nothing else is available
#: without resolving the callee's ABI. A wrong guess costs that one property —
#: the compile-isolation pass drops it and keeps the rest — so a readable
#: heuristic beats an elaborate one.
_BYTES32_HINT_RE = re.compile(r"salt|root|hash|digest|selector|domain", re.I)
#: Single letters are deliberately NOT numeric here beyond the loop-counter
#: names: in the invariants measured, `a`/`b`/`p` are addresses far more often
#: than numbers (`transferOwner(a, false)`, `poolsCount(a, b)`), so address is
#: the better default and `i`/`j`/`k`/`n` are the exceptions.
_NUMERIC_HINT_RE = re.compile(
    r"amount|value|fee|supply|balance|total|delta|count|shares|liquidity|"
    r"price|rate|nonce|deadline|timestamp|burn|mint|swap|^lp|"
    r"^(?:in|out|min|max|len|idx|i|j|k|n)$",
    re.I,
)


def _binder_type(name: str) -> str:
    """The Solidity type to declare a free name as."""
    if _BYTES32_HINT_RE.search(name):
        return "bytes32"
    if _NUMERIC_HINT_RE.search(name):
        return "uint256"
    return "address"


#: A type declared by the TARGET's own sources: struct / contract / interface /
#: library / enum. Read from source, because a fixture binding that collides
#: with one is a compile error and the extractor cannot see it any other way.
_DECLARED_TYPE_RE = re.compile(
    r"\b(?:struct|contract|interface|library|enum)\s+(\w+)")

#: `float memory f = …`, `uint256 before = …` — a local DECLARED inside the
#: expression being hoisted. It is bound, not free.
_LOCAL_DECL_RE = re.compile(
    r"\b(?:[A-Za-z_]\w*(?:\s*\[\s*\])*)"
    r"(?:\s+(?:memory|storage|calldata))?"
    r"\s+(\w+)\s*=(?!=)")


def declared_type_names(sources: Sequence[tuple[str, str]] | None) -> frozenset[str]:
    """Every type name the target's own sources declare. Pure. (#3592)

    A generated fixture binding that collides with one does not compile, and it
    is the purest form of the namespace assumption this generator keeps making:
    `address internal float;` against Mochi's `struct float { … }` produced
    `Error (6933): Expected primary expression` and cost all 51 encoded
    properties. A lowercase struct name is legal Solidity, and `float` is the
    type Mochi's whole fee and factor surface returns.
    """
    out: set[str] = set()
    for entry in (sources or ()):
        try:
            _path, raw = entry
        except (TypeError, ValueError):
            continue
        if isinstance(raw, str):
            out.update(_DECLARED_TYPE_RE.findall(raw))
    return frozenset(out)


def expression_locals(expr: str) -> frozenset[str]:
    """Names DECLARED inside *expr*, which are bound rather than free. (#3592)

    The hoister treated a local declared inside the expression it was hoisting
    as a free variable needing a fixture binding, so `uint256 before = …` in 16
    authorization scenarios produced `address internal before;` at file scope
    and shadowed all of them.
    """
    return frozenset(_LOCAL_DECL_RE.findall(expr or ""))


#: A type that can be a *receiver* — something with members to call. A struct,
#: enum or library cannot be an instance the fixture assigns, so they are
#: deliberately absent (`declared_type_names` collects all five for the
#: shadowing check, which is a different question).
_CONTRACT_DECL_RE = re.compile(
    r"\b(?:abstract\s+contract|contract|interface)\s+(\w+)")

#: `TCGRToken public immutable tcgrToken;` — a contract-typed variable, which is
#: how a protocol names the other half of itself. Visibility and mutability are
#: optional and may appear in any order, and the initialiser form (`= …`) counts
#: because an `immutable` assigned in the constructor is declared the same way.
_INSTANCE_DECL_RE = re.compile(
    r"(?<![.\w])([A-Z]\w*)\s+"
    r"(?:(?:public|internal|private|immutable|constant|override)\s+)*"
    r"([a-z_]\w*)\s*[;=]")


def instance_types(
    sources: Sequence[tuple[str, str]] | None,
) -> dict[str, str]:
    """``{instance name: contract type}`` for the protocol's own wiring. Pure.

    The generator binds exactly one receiver, ``target``, so every invariant
    stated *across* contracts was skipped as unbindable — on one ten-contract
    protocol that was 69 of 166 invariants, each carrying working Solidity, each
    dropped with a reason ("expression names no member of the target contract")
    that describes a limitation of this generator as though it were a property
    of the invariant.

    The names it could not bind — ``founderNFT``, ``tcgrToken``, ``converter``,
    ``buyRouter`` — are not free variables at all: they are contract-typed state
    variables the target's own sources declare, so their type is recoverable by
    reading. Once the type is known the existing binder machinery does the rest:
    the instance is declared ``FounderNFT internal founderNFT;``, its type is
    imported, and the fixture assigns it. The auditor still supplies the
    deployment, which is the expensive half a generator cannot guess.

    A single-contract target has few cross-contract invariants to lose. A
    ten-contract protocol has almost nothing else, which is why this bit hardest
    exactly where the harness mattered most.
    """
    texts: list[str] = []
    for entry in (sources or ()):
        try:
            _path, raw = entry
        except (TypeError, ValueError):
            continue
        if isinstance(raw, str):
            texts.append(raw)
    contracts: set[str] = set()
    for raw in texts:
        contracts.update(_CONTRACT_DECL_RE.findall(raw))
    out: dict[str, str] = {}
    for raw in texts:
        for m in _INSTANCE_DECL_RE.finditer(_blank_sol(raw)):
            type_name, name = m.group(1), m.group(2)
            # Only a declared contract/interface. Anything else — a struct, a
            # user-defined value type, an enum — has no members to call through
            # and declaring it would trade one compile error for another.
            if type_name in contracts and name not in out:
                out[name] = type_name
    return out


def bound_instances(expr: str, types: Mapping[str, str] | None) -> list[str]:
    """Receivers in *expr* the fixture can supply as a typed instance."""
    if not types:
        return []
    return sorted({
        r for r in _RECEIVER_RE.findall(expr or "")
        if r in types and r not in BOUND_RECEIVERS and r not in _BUILTIN_RECEIVERS
    })


def free_bindings(
    expr: str,
    members: Sequence[str],
    type_hints: Mapping[str, str] | None = None,
    ghost_hints: Mapping[str, str] | None = None,
    declared_types: frozenset[str] | None = None,
    instance_map: Mapping[str, str] | None = None,
) -> tuple[list[str], list[str]]:
    """``(declarations, ghost names)`` for what *expr* names but nothing declares.

    A multi-contract protocol states its invariants across several instances —
    ``MasterDeployer(md).barFee()``, ``vm.prank(notOwner)``,
    ``IPool(pool).mint(abi.encode(recipient))`` — so ``md``, ``notOwner`` and
    ``recipient`` are all free names the fixture supplies. Emitting them
    undeclared is the "Undeclared identifier" failure that deletes the whole
    suite, and rejecting them threw away 66 already-written invariants on one
    target. Collecting only the *cast* operands was not enough: the plain call
    arguments are just as free. Every bare name that is not a known member,
    a Solidity builtin or a type is declared, and the fixture is told to assign
    it. (#3312)

    *type_hints* are types read from the **callee's own signature**
    (:func:`invariant_bindings.resolve_binder_types`) and outrank the name
    heuristic below, which is consulted only for a value no call site
    constrains. *ghost_hints* type an indexed ghost as the mapping it is
    rather than as the ``uint256`` every ghost used to get. (#3312)
    """
    # Three things a free-variable extractor could not tell apart from an
    # unbound fixture name, each needing a different action and all four taking
    # the same path: a TYPE the target declares (skip), a local declared INSIDE
    # the expression (skip), and a caller-supplied argument used verbatim as a
    # type (rejected at the call site). (#3592)
    known = (
        set(members) | _NEVER_A_BINDER | set(BOUND_RECEIVERS)
        | set(declared_types or ()) | set(expression_locals(expr))
    )
    forced_address: set[str] = set()
    names: list[str] = []
    ghosts: list[str] = []

    for m in _CAST_BINDER_RE.finditer(expr):
        forced_address.add(m.group(2))
    for m in _ACTOR_ARG_RE.finditer(expr):
        forced_address.add(m.group(1))

    # The identifier scan runs over CODE, not prose. Every authored property
    # carries English inside its `assert*` message and its
    # `vm.expectRevert('...')` reason, and tokenising the whole string turned
    # each of those words into a fixture binding: on one real target, 233
    # binders of which 210 occurred ONLY inside string literals, seven of them
    # Solidity reserved words. The unit did not parse, no subset of it parsed —
    # the compile-isolation search drops offending PROPERTIES while the bad
    # binders are the union over all kept ones — and all 55 encoded properties
    # were lost.
    #
    # `_blank_sol` is length-preserving, so `expr[m.end():]` below still indexes
    # the original text. This is the same lesson `gas_dos_testing` learned at
    # #2263: the generator knows the difference between code and prose
    # everywhere else it looks. (#3653, root cause of #3484)
    code = _blank_sol(expr)

    for m in _BARE_IDENT_RE.finditer(code):
        name = m.group(1)
        if not name or name in known or name in _SOLIDITY_RESERVED:
            continue
        # A capitalised name is a contract, interface or library; the shell
        # resolves an import for it rather than declaring a variable.
        if name[:1].isupper():
            continue
        # A name immediately followed by `(` is a call, not a value.
        rest = expr[m.end():].lstrip()
        if rest.startswith("("):
            continue
        if name.startswith(_GHOST_PREFIX):
            if name not in ghosts:
                ghosts.append(name)  # typed below
        elif name not in names:
            names.append(name)

    # Most authoritative source first: a name USED as a receiver whose contract
    # type the target's own sources declare (`founderNFT.balanceOf(a)` can only
    # be a `FounderNFT`, and declaring it `address` produces "Member balanceOf
    # not found"), then Solidity's own semantics (a cast operand and a cheatcode
    # actor are addresses), then the callee's declared parameter type, then the
    # name.
    hints = dict(type_hints or {})
    receivers = set(bound_instances(expr, instance_map))
    instances = dict(instance_map or {})

    def _typed(name: str) -> str:
        if name in receivers:
            return instances[name]
        if name in forced_address:
            return "address"
        return hints.get(name) or _binder_type(name)

    decls = sorted(f"{_typed(n)} {n}" for n in names)
    # A ghost is a uint256 snapshot unless the expressions INDEX it, in which
    # case it is a mapping — declaring that as uint256 produced "Indexed
    # expression has to be a type, mapping or array". (#3312)
    gh = dict(ghost_hints or {})
    ghost_decls = sorted(f"{gh.get(g) or 'uint256'} {g}" for g in ghosts)
    return decls, ghost_decls


def binder_names(decls: Sequence[str]) -> set[str]:
    """The identifiers a set of ``"<type> <name>"`` declarations introduces."""
    return {d.rsplit(" ", 1)[-1] for d in decls if d}


#: How a declared binding is rendered. Ghosts are numeric snapshots; everything
#: else the invariants name across instances is an address the fixture assigns.
def render_bindings(binders: Sequence[str], ghosts: Sequence[str]) -> str:
    """Declarations for the names the fixture must supply, or ``""``."""
    if not binders and not ghosts:
        return ""
    lines = [
        "",
        "    // Fixture-supplied bindings. Assign each in your subclass's setUp()",
        "    // before calling super.setUp(): these are the instances and actors",
        "    // the invariants name, which a generator cannot deploy for you.",
    ]
    # `<type> internal <name>;` — a state variable, so the fixture subclass can
    # assign it. Without `internal` these were package-default and unreachable
    # from the subclass that has to supply them.
    lines += [
        f"    {b.rsplit(' ', 1)[0]} internal {b.rsplit(' ', 1)[-1]};"
        for b in binders
    ]
    if ghosts:
        lines.append(
            "    // Pre-state snapshots. A property comparing against an unset"
        )
        lines.append(
            "    // ghost asserts against zero, so take these in your fixture."
        )
        lines += [
            f"    {g.rsplit(' ', 1)[0]} internal {g.rsplit(' ', 1)[-1]};"
            for g in ghosts
        ]
    return "\n".join(lines) + "\n"


@dataclass(frozen=True, slots=True)
class Property:
    """One consolidated invariant that is machine-checkable."""

    id: str
    fn: str
    expression: str
    description: str
    evidence: str
    witness: str = ""
    accessors: tuple[str, ...] = ()
    #: ``"expression"`` (a predicate every engine can assert) or ``"scenario"``
    #: (a statement sequence only the Foundry suite can run).
    kind: str = "expression"
    binders: tuple[str, ...] = ()
    ghosts: tuple[str, ...] = ()

    @property
    def is_scenario(self) -> bool:
        return self.kind == "scenario"

    @property
    def needs_wiring(self) -> bool:
        """Whether asserting this depends on the fixture assigning something."""
        return bool(self.binders or self.ghosts)

    @property
    def foundry_function(self) -> str:
        """The function name ``render_foundry`` actually emits for this.

        ``fn`` is the identifier STEM. What lands in the harness prefixes it: a
        predicate becomes the ``invariant_`` the fuzzer drives, a scenario a
        ``test_`` that runs its own call sequence. ``invariant-suite.json``
        records THIS rather than the stem, because its consumer matches the
        value against the test names ``forge test --json`` reports — and against
        the stem nothing ever matched, so ``invariant_kill_rate`` excluded every
        property as "did not run in the baseline" and its score was
        structurally unmeasurable. (#3372)
        """
        return f"test_{self.fn}" if self.is_scenario else f"invariant_{self.fn}"


def function_name(invariant_id: str, description: str) -> str:
    """A stable, unique Solidity identifier for an invariant."""
    base = _IDENT_RE.sub("_", invariant_id or "").strip("_")
    if not base:
        base = _IDENT_RE.sub("_", description[:40]).strip("_")
    if base and base[0].isdigit():
        base = f"inv_{base}"
    return base or "inv"


#: Artefacts whose entries are statements about an ABSTRACT MODEL rather than
#: predicates over the code — "State 'Initialized' can only be entered via
#: [initialize()]". Not encoding one of those is correct and costs nothing.
_DESIGN_LEVEL_ARTIFACTS = frozenset({
    "p5_dynamic_analysis/temporal-invariants.json",
})

#: The two reasons an entry carries no expression. They need opposite actions,
#: and pooling them is what let 20 precise, code-level Phase-4 properties be
#: discarded alongside 66 model statements that were never meant to compile.
SKIP_NO_EXPRESSION = "no-expression-authored"
SKIP_NOT_A_PREDICATE = "not-a-state-predicate"


def expressionless_skip(entry: Mapping) -> tuple[str, str]:
    """``(kind, reason)`` for an entry that carries no expression.

    All 92 expression-less invariants on the reference run got one label —
    "descriptive only: no machine-checkable expression to assert" — over two
    populations that need opposite treatment. 66 were design-level model-checker
    output, where not encoding is correct. 20 were hand-recorded by a Phase-4
    review lane: precise, concrete, about the code, and containing the encodable
    forms of four confirmed findings. An auditor who trusts one label discards
    both, and loses the 20 that mattered.

    The distinction is already on the entry: ``sources[].artifact`` says which
    producer stated it.
    """
    artifacts = {
        str(s.get("artifact") or "")
        for s in (entry.get("sources") or ())
        if isinstance(s, Mapping)
    }
    if artifacts and artifacts <= _DESIGN_LEVEL_ARTIFACTS:
        return SKIP_NOT_A_PREDICATE, (
            "not a state predicate: a design-level statement about the abstract "
            "model, so there is nothing for a harness to assert. This is not a "
            "coverage gap"
        )
    return SKIP_NO_EXPRESSION, (
        "no expression authored: this states a property over the code and "
        "nothing wrote a machine-checkable form of it, so it is UNTESTED rather "
        "than untestable. Author one (invariant_expressions_prepare for p2, "
        "untested_invariant_expressions_prepare for p4) and re-run"
    )


def encodable(
    entries: Sequence[Mapping],
    members: Sequence[str] = (),
    type_hints: Mapping[str, str] | None = None,
    ghost_hints: Mapping[str, str] | None = None,
    declared_types: frozenset[str] | None = None,
    instance_map: Mapping[str, str] | None = None,
    foreign_accessors: Mapping[str, str] | None = None,
) -> tuple[list[Property], list[dict]]:
    """Split consolidated entries into encodable properties and skipped ones.

    The skip list carries a reason per entry. Silence here is what let a lane
    that asserted nothing look like a lane that found nothing.

    *members* are the target contract's public members. When supplied, an
    expression written in the protocol's own vocabulary is rebound onto the
    harness receiver first (see :func:`rebind_expression`), so a translatable
    invariant is encoded instead of skipped. (#3313)

    *instance_map* is ``{name: contract type}`` for the target's own
    contract-typed state variables (:func:`instance_types`), which is what makes
    a property stated *across* a multi-contract protocol bindable at all.

    *foreign_accessors* is ``{member: owning contract}`` from
    :func:`foreign_accessor_members` — ghost-accessor members that belong to
    some other contract entirely. A property whose accessors name one is
    dropped, because the handler generated from it asserts a real relation
    between two quantities of the target's that do not exist. (#3737)
    """
    props: list[Property] = []
    skipped: list[dict] = []
    seen: set[str] = set()
    by_expression: dict[str, str] = {}
    for e in entries:
        if not isinstance(e, Mapping):
            continue
        inv_id = str(e.get("id") or "")
        desc = str(e.get("description") or "")
        expr = str(e.get("expression") or "").strip()
        if not expr:
            kind, reason = expressionless_skip(e)
            skipped.append({
                "id": inv_id, "reason": reason, "kind": kind,
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        # The ghost accessors are a claim about the contract under test too, so
        # they are checked against it before anything is emitted. (#3737)
        off_target: Mapping[str, str] = foreign_accessors or {}
        elsewhere = sorted({
            (m, off_target[m])
            for acc in (e.get("handlerAccessors") or [])
            if isinstance(acc, str)
            for m in _TARGET_MEMBER_RE.findall(acc)
            if off_target.get(m)
        })
        if elsewhere:
            named = ", ".join(f"{m} (declared by {owner})" for m, owner in elsewhere)
            skipped.append({
                "id": inv_id,
                "kind": "accessor-off-target",
                "reason": f"REFUSED, not unencodable: the ghost accessors this "
                          f"property needs read {named}, which the contract "
                          f"under test does not have. The accessor was "
                          f"instantiated against the whole repository's source, "
                          f"so it named a member of a different contract; "
                          f"asserting over it would state a real relation "
                          f"between quantities that are not the target's. "
                          f"Re-state the property against a member of the bound "
                          f"contract, or bind the suite to the contract that "
                          f"owns these",
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        binders, ghosts = free_bindings(
            expr, members, type_hints, ghost_hints, declared_types, instance_map)
        if not _TARGET_CALL_RE.search(expr):
            # Say WHY it cannot be encoded. "Does not call through target" reads
            # as an authoring mistake even when the expression is perfectly
            # well-formed protocol notation that simply needs translating, or
            # names something the fixture structurally cannot supply. (#3313)
            blocker = unsupported_notation(expr)
            if blocker:
                skipped.append({
                    "id": inv_id,
                    "reason": f"not encodable as written: {blocker}",
                    "evidence": str(e.get("evidence") or ""),
                })
                continue
            rebound = rebind_expression(expr, members)
            if _TARGET_CALL_RE.search(rebound):
                loose = unbindable_calls(rebound, members)
                if loose:
                    skipped.append({
                        "id": inv_id,
                        "reason": f"calls {', '.join(loose)}, which the target "
                                  f"does not expose publicly, so the rebound "
                                  f"expression would not compile",
                        "evidence": str(e.get("evidence") or ""),
                    })
                    continue
                expr = rebound
                binders, ghosts = free_bindings(
                    expr, members, type_hints, ghost_hints, declared_types,
                    instance_map)
            elif not _CAST_BINDER_RE.search(expr) and not bound_instances(
                expr, instance_map,
            ):
                # Not the single-target form, not the explicit-cast form, and
                # naming no instance whose contract type the target declares:
                # nothing here names a receiver anyone could bind.
                #
                # The reason says the FIXTURE is missing, not that the invariant
                # is defective. It used to read "expression names no member of
                # the target contract", which describes a limitation of this
                # generator as a property of the property — and on a
                # ten-contract protocol that reason was attached to 69
                # invariants, every one of them carrying working Solidity.
                # (#3705)
                skipped.append({
                    "id": inv_id,
                    "kind": "unbound-fixture",
                    "reason": "unbound, not unencodable: the expression is "
                              "well-formed but names no member of the target "
                              "contract, casts no instance the fixture could "
                              "supply, and none of its receivers resolves to a "
                              "contract-typed state variable this generator can "
                              "find, so it cannot bind. The FIXTURE is what is "
                              "missing. Cast the receiver to its type "
                              "(`Vault(v).totalAssets()`) and the binding is "
                              "generated for you",
                    "evidence": str(e.get("evidence") or ""),
                })
                continue
            # else: a multi-contract property — `MasterDeployer(md).barFee()`.
            # The cast carries the type and `md` is declared as a binder, so
            # this is bindable even though no member of `target` appears.
        # `vm` is Test's cheatcode handle, `abi`/`msg`/`block` are Solidity's
        # own, a capitalised receiver is a library or type whose import the
        # shell resolves, and every binder is declared above the properties. A
        # bare lowercase name with no type anywhere is the only real unbound
        # case — `abi.encode(...)` and `TridentMath.sqrt(...)` were both being
        # rejected as unbindable receivers. (#3312)
        unbound = sorted(
            r for r in set(_RECEIVER_RE.findall(expr))
            if r not in BOUND_RECEIVERS
            and r not in _BUILTIN_RECEIVERS
            and r not in binder_names(binders)
            and not r[:1].isupper()
        )
        if unbound:
            skipped.append({
                "id": inv_id,
                "reason": f"expression calls through {', '.join(unbound)}, which "
                          f"the harness cannot bind (no type is named for it, so "
                          f"it can be neither declared nor cast)",
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        # Dedup on the *expression*, not the id. 45 of one target's findings map
        # to the same solvency family, so keying on the id would emit 45
        # functions asserting one identical predicate — the same inflation that
        # made the old generator's 28 invariants read as 220. One assertion is
        # one property however many findings motivated it; the rest are recorded
        # as skipped, naming the entry that already covers them. (#3313)
        if expr in by_expression:
            skipped.append({
                "id": inv_id,
                "reason": f"same expression already asserted by "
                          f"{by_expression[expr]}",
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        fn = function_name(inv_id, desc)
        if fn in seen:
            skipped.append({"id": inv_id, "reason": f"duplicate function name {fn}",
                            "evidence": str(e.get("evidence") or "")})
            continue
        seen.add(fn)
        by_expression[expr] = inv_id
        text, kind = normalise_property(expr)
        props.append(Property(
            id=inv_id, fn=fn, expression=text, description=desc,
            evidence=str(e.get("evidence") or ""),
            witness=str(e.get("witness") or ""),
            accessors=tuple(
                a for a in (e.get("handlerAccessors") or []) if isinstance(a, str)),
            kind=kind,
            binders=tuple(binders),
            ghosts=tuple(ghosts),
        ))
    return props, skipped


#: Receivers Solidity itself provides. Not binders, not unbound — just there.
_BUILTIN_RECEIVERS = frozenset({
    "address", "vm", "abi", "msg", "block", "tx", "type", "string", "bytes",
    "super", "this",
})

#: A capitalised name used as a call (``MasterDeployer(md)``) or as a receiver
#: (``TridentMath.sqrt(x)`` — a library). Both need the type in scope, so the
#: harness has to import it before it can compile.
_NAMED_TYPE_RE = re.compile(r"(?<![.\w])([A-Z]\w*)\s*[(.]")


def named_types(props: Sequence[Property], target_type: str = "") -> list[str]:
    """Contract/interface types the properties cast to or are DECLARED with.

    A multi-contract property compiles only if every type it names is in scope,
    so the shell resolves an import for each of these. Without it the expression
    binds correctly and then dies at "Identifier not found". (#3312)

    The binder declarations count too. A cast (``Vault(v).totalAssets()``) names
    its type inside the expression, but an instance resolved from the target's
    own wiring (``founderNFT.balanceOf(a)``) names it only in the declaration
    ``FounderNFT internal founderNFT;`` this generator emits — so scanning the
    expression alone would emit a declaration for a type nothing imports, which
    is the same "Identifier not found" one layer along. (#3705)
    """
    out: list[str] = []
    for p in props:
        for name in sorted(property_type_names(p)):
            if name in _NEVER_A_BINDER or name == target_type or name in out:
                continue
            out.append(name)
    return sorted(out)


def property_type_names(p: Property) -> set[str]:
    """Every Solidity type *p* needs in scope: cast in the expression, or
    declared as one of its binders. (#3705)"""
    names = {m.group(1) for m in _NAMED_TYPE_RE.finditer(p.expression)}
    for b in p.binders:
        head = b.rsplit(" ", 1)[0] if b else ""
        # `IBridge.ReceiveTokensParams` needs `IBridge` imported, not the dotted
        # string -- which resolves to no file, so no import was emitted at all
        # and the declaration died at "Identifier not found". (#3765)
        head = head.split(".", 1)[0]
        if head[:1].isupper():
            names.add(head)
    return names


def _cross_pragma_ids(
    props: Sequence[Property], unimportable: Mapping[str, str], pragma: str,
) -> dict[str, str]:
    """``{property id: reason}`` for properties naming an unimportable type.

    Separated from the compile-isolation search on purpose. That search bisects
    over *properties*, and a cross-pragma import is emitted for the union of
    whatever properties survive -- so every subset fails identically and the
    search converges on "no subset compiles" after spending its whole build
    budget. Deciding it up front, from the pragmas, costs no builds. (#3484)
    """
    out: dict[str, str] = {}
    for p in props:
        named = property_type_names(p) & set(unimportable)
        if named:
            detail = ", ".join(
                f"{n} (pragma {unimportable[n] or 'unstated'})"
                for n in sorted(named)
            )
            out[p.id] = (
                f"references {detail}, and no declaration of it compiles under "
                f"the harness pragma {pragma}. Importing it would fail the whole "
                f"compilation unit with 'Found incompatible versions', taking "
                f"every other property with it"
            )
    return out


def _doc(p: Property) -> str:
    text = " ".join(p.description.split())[:150]
    return f"    // [{p.evidence}] {p.id}: {text}"


def _import_line(path: str, name: str = "") -> str:
    """A NAMED import for the contract under test, or nothing when unresolved.

    Declaring ``{Type} internal target`` without importing ``{Type}`` produces
    ``Identifier not found or not unique`` — and the harness lands in the
    target's own ``test`` tree, so that error breaks every other test in the
    workspace, not just this suite (#3301).

    The import must be *named*. A bare ``import "path"`` re-exports everything
    the imported file itself imported globally, so a harness that imports both
    ``forge-std/Test.sol`` and a target importing ``hardhat/console.sol`` ends
    up with two ``console`` symbols in scope and solc raises ``Error (2333):
    Identifier already declared``. Every Hardhat project that uses
    ``console.log`` for debugging hits it: on one target that cost 19 encoded
    properties, deleted wholesale because no subset of the harness compiled.
    (#3422)
    """
    if not path:
        return ""
    return f'import {{{name}}} from "{path}";\n' if name else f'import "{path}";\n'


def _named_import(path: str, *names: str) -> str:
    """``import {A, B} from "path";`` — see :func:`_import_line` for why. (#3422)"""
    joined = ", ".join(names)
    return f'import {{{joined}}} from "{path}";\n'


#: The base the harness inherits when forge-std has no ``StdInvariant``. Named
#: distinctly so it can never collide with a hand-written shim already in the
#: tree, or with ``StdInvariant`` itself after a forge-std bump.
SHIM_CONTRACT = "AuditCoreStdInvariant"
SHIM_FILE = "AuditCoreStdInvariant.sol"


def render_std_invariant_shim(pragma: str) -> str:
    """A minimal ``StdInvariant`` for a forge-std that predates it.

    Without target registration Foundry's invariant engine has nothing to drive
    and the run dies with *"failed to set up invariant testing environment: No
    contracts to fuzz."* — so simply omitting ``StdInvariant`` produced a
    harness that compiled and could never run, which is the same class of
    failure as the stubs this tool replaced. This reproduces exactly the surface
    the engine staticcalls on a test contract and nothing else. (#3313)
    """
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core.
pragma solidity {pragma};

/// @title Minimal StdInvariant for a forge-std that predates StdInvariant.sol.
/// @notice Bumping forge-std instead would drag in pragmas and cheatcodes an
/// @notice older solc tree cannot compile, so this reproduces only the surface
/// @notice Foundry's invariant engine staticcalls. Delete it the day
/// @notice lib/forge-std ships StdInvariant.
abstract contract {SHIM_CONTRACT} {{
    struct FuzzSelector {{ address addr; bytes4[] selectors; }}
    struct FuzzArtifactSelector {{ string artifact; bytes4[] selectors; }}
    struct FuzzInterface {{ address addr; string[] artifacts; }}

    address[] private _excludedContracts;
    address[] private _excludedSenders;
    address[] private _targetedContracts;
    address[] private _targetedSenders;
    string[] private _excludedArtifacts;
    string[] private _targetedArtifacts;
    FuzzSelector[] private _excludedSelectors;
    FuzzSelector[] private _targetedSelectors;
    FuzzArtifactSelector[] private _targetedArtifactSelectors;
    FuzzInterface[] private _targetedInterfaces;

    function excludeContract(address a) internal {{ _excludedContracts.push(a); }}
    function excludeSender(address a) internal {{ _excludedSenders.push(a); }}
    function excludeArtifact(string memory a) internal {{ _excludedArtifacts.push(a); }}
    function excludeSelector(FuzzSelector memory s) internal {{ _excludedSelectors.push(s); }}
    function targetContract(address a) internal {{ _targetedContracts.push(a); }}
    function targetSender(address a) internal {{ _targetedSenders.push(a); }}
    function targetArtifact(string memory a) internal {{ _targetedArtifacts.push(a); }}
    function targetSelector(FuzzSelector memory s) internal {{ _targetedSelectors.push(s); }}
    function targetArtifactSelector(FuzzArtifactSelector memory s) internal {{
        _targetedArtifactSelectors.push(s);
    }}
    function targetInterface(FuzzInterface memory i) internal {{
        _targetedInterfaces.push(i);
    }}

    function excludeContracts() public view returns (address[] memory) {{
        return _excludedContracts;
    }}
    function excludeSenders() public view returns (address[] memory) {{
        return _excludedSenders;
    }}
    function excludeArtifacts() public view returns (string[] memory) {{
        return _excludedArtifacts;
    }}
    function excludeSelectors() public view returns (FuzzSelector[] memory) {{
        return _excludedSelectors;
    }}
    function targetContracts() public view returns (address[] memory) {{
        return _targetedContracts;
    }}
    function targetSenders() public view returns (address[] memory) {{
        return _targetedSenders;
    }}
    function targetArtifacts() public view returns (string[] memory) {{
        return _targetedArtifacts;
    }}
    function targetSelectors() public view returns (FuzzSelector[] memory) {{
        return _targetedSelectors;
    }}
    function targetArtifactSelectors()
        public view returns (FuzzArtifactSelector[] memory)
    {{
        return _targetedArtifactSelectors;
    }}
    function targetInterfaces() public view returns (FuzzInterface[] memory) {{
        return _targetedInterfaces;
    }}
}}
"""


HANDLER_CONTRACT = "ConsolidatedHandler"
HANDLER_FILE = "ConsolidatedHandler.sol"


def render_handler(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "",
) -> str:
    """The ghost-accessor handler a finding-derived expression asserts against.

    ``regression_properties`` instantiates a structural family against the
    target and hands back the accessor *implementations* it needs
    (``heldTotal()``, ``ledgerTotal()``, …). Emitting the expression without
    them produces "Undeclared identifier" in the target's own test tree, so the
    accessors ship with the property that needs them. (#3304, #3313)

    The accessors have their *own* undeclared identifier: ``_held_total_accessor``
    reads the balance through an ``IERC20Like`` interface that only exists if
    something emits it. ``invariant_harness`` does; this renderer did not, so on
    any target whose ``heldTotal()`` resolves through a token accessor the whole
    suite failed to build with ``Error (7576): Undeclared identifier`` and was
    rolled back — encoding a property and then losing it. Shipping an accessor
    means shipping what the accessor names. (#3312)
    """
    bodies = "\n\n".join(sorted({a.rstrip() for p in props for a in p.accessors}))
    helper = f"{IERC20_LIKE}\n\n" if "IERC20Like" in bodies else ""
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: ghost accessors for the finding-derived properties.
pragma solidity {pragma};

{_import_line(target_import, target_type)}
{helper}/// @notice Ghost accumulators the consolidated invariants assert over.
/// @dev Drive `actors` and `target` from your fixture; the accessors below are
///      generated from the confirmed findings and should not be hand-edited.
abstract contract {HANDLER_CONTRACT} {{
    {target_type} internal target;
    address[] internal actors;

{bodies}
}}
"""


def _handler_parts(props: Sequence[Property]) -> tuple[str, str, str, str]:
    """``(decl, hook, bind, import)`` for a harness whose properties need a handler."""
    if not any("handler." in p.expression for p in props):
        return "", "", "", ""
    return (
        f"    {HANDLER_CONTRACT} internal handler;\n",
        f"\n    function _deployHandler() internal virtual returns "
        f"({HANDLER_CONTRACT});\n",
        "        handler = _deployHandler();\n",
        _named_import(f"./{HANDLER_FILE}", HANDLER_CONTRACT),
    )


def _statements(expr: str) -> list[str]:
    """A statement sequence split for readability; each piece keeps its ``;``."""
    out: list[str] = []
    depth = start = 0
    for i, ch in enumerate(expr):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ";" and depth <= 0:
            piece = expr[start:i + 1].strip()
            if piece:
                out.append(piece)
            start = i + 1
    tail = expr[start:].strip()
    if tail:
        # A tail that already closes a BLOCK (`for (…) { … }`) is a complete
        # statement. Appending `;` to it emitted `} };`, and Solidity has no
        # empty statement, so the whole file failed to parse. (#3764)
        out.append(tail if tail.endswith((";", "}")) else tail + ";")
    return out


def _check_function(p: Property) -> str:
    """One generated check.

    A predicate becomes a stateful ``invariant_`` the fuzzer drives. A scenario
    becomes a ``test_``: it prescribes its own call sequence, so letting the
    fuzzer drive it would assert something other than what the auditor wrote —
    and naming it ``invariant_`` would misreport which engine checked it.
    """
    wiring = (
        f"    /// @dev Needs fixture wiring: {', '.join((*p.binders, *p.ghosts))}\n"
        if p.needs_wiring else ""
    )
    if p.is_scenario:
        body = "\n".join(f"        {s}" for s in _statements(p.expression))
        return (
            f"{_doc(p)}\n{wiring}"
            f"    function {p.foundry_function}() public {{\n{body}\n    }}"
        )
    guard = vacuity_guard(p.expression)
    body = ""
    if guard:
        # Non-triviality guard. Without it this assertion passes on an
        # all-zeros fixture WITHOUT EVALUATING the property, and reports as a
        # green invariant. The honest verdict for that state is "not
        # evaluated", so say so and assert nothing; every state the fuzzer
        # reaches where the guard is false is checked exactly as before. (#3705)
        body += (
            f"        if ({guard}) {{\n"
            f"            emit log_named_string(\n"
            f"                \"audit-core:vacuous\",\n"
            f"                \"{p.id}: NOT EVALUATED in this state. "
            f"`{_sol_string(guard)}` short-circuits the property after `||`\"\n"
            f"            );\n"
            f"            return;\n"
            f"        }}\n"
        )
    return (
        f"{_doc(p)}\n{wiring}"
        f"    function {p.foundry_function}() public {{\n{body}"
        f"        assertTrue({p.expression}, \"{p.id}\");\n"
        f"    }}"
    )


def _sol_string(text: str) -> str:
    """*text* made safe to inline inside a Solidity double-quoted literal."""
    return text.replace("\\", "\\\\").replace('"', "'").replace("\n", " ")


def _all_bindings(props: Sequence[Property]) -> tuple[list[str], list[str]]:
    """Every binder and ghost the given properties need, deduplicated."""
    binders: list[str] = []
    ghosts: list[str] = []
    for p in props:
        for b in p.binders:
            if b not in binders:
                binders.append(b)
        for g in p.ghosts:
            if g not in ghosts:
                ghosts.append(g)
    return sorted(binders), sorted(ghosts)


def _extra_import_lines(paths: Sequence[object]) -> str:
    """Named imports for the non-target types a multi-contract property casts.

    Accepts ``(name, path)`` pairs; a bare path (an older caller) still emits
    an unnamed import rather than failing, but every caller in this module
    supplies the pair. (#3422)

    ``Sequence[object]``, and so is every ``extra_imports`` parameter that feeds
    it: the pair form arrived with #3422 while the signatures still said
    ``Sequence[str]``, so the runtime was right and the annotation was a year
    out of date.
    """
    out: list[str] = []
    for entry in paths:
        if isinstance(entry, (tuple, list)) and len(entry) == 2:
            name, path = entry
            out.append(_import_line(str(path), str(name)))
        else:
            out.append(_import_line(str(entry)))
    return "".join(out)


def render_foundry(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "", std_invariant: bool = True,
    target_interface: bool = True,
    extra_imports: Sequence[object] = (),
) -> str:
    """The stateful Foundry baseline, abstract over the fixture's deployment.

    *target_interface* says whether the ``StdInvariant`` in scope declares
    ``targetInterface``; see :func:`has_target_interface` for why the
    registration needs it.
    """
    body = "\n\n".join(_check_function(p) for p in props)
    bindings = render_bindings(*_all_bindings(props))
    # Two independent reasons the real forge-std may be unusable, and they
    # compose. (1) A vendored copy predating StdInvariant has no such file.
    # (2) forge-std requires >=0.8, so on a pre-0.8 target NOTHING from it can
    # be imported — including Test.sol, which every one of these renderers used
    # to import unconditionally. That second case is why a fully-encoded suite
    # was silently discarded on a 0.6.12 target: 24 properties encoded, then
    # `{"status": "compile-failed", "files": 0}` and the file deleted. The
    # pre-0.8 shim in harness_shim already reproduces the slice of forge-std
    # these harnesses use, and carries StdInvariant itself. (#3278, #3348)
    if needs_shim(pragma):
        inherit = "Test"                       # the shim's Test carries StdInvariant
        std_import = ""
        test_import_line = f'{invariant_base_import(pragma)}\n'
    else:
        inherit = f"{'StdInvariant' if std_invariant else SHIM_CONTRACT}, Test"
        std_import = (
            _named_import("forge-std/StdInvariant.sol", "StdInvariant")
            if std_invariant
            else _named_import(f"./{SHIM_FILE}", SHIM_CONTRACT)
        )
        test_import_line = _named_import("forge-std/Test.sol", "Test")
    register = "        targetContract(address(target));\n"
    if target_interface and not needs_shim(pragma):
        # `targetContract` alone registers an ADDRESS, and Foundry resolves that
        # address to the artifact whose DEPLOYED bytecode is at it. On any
        # upgradeable target the fixture returns a PROXY -- the only correct way
        # to deploy one, since a bare implementation has `_disableInitializers()`
        # in its constructor -- and the bytecode there is the proxy's, whose ABI
        # is a constructor and a fallback and nothing callable. So the campaign
        # died with "failed to set up invariant testing environment: No contracts
        # to fuzz." on EVERY `invariant_*`, which reads as a harness problem
        # rather than as the total coverage loss it is: narrowing to the `test_*`
        # half then gives a green run whose stateful half never made a call.
        # `targetInterface` registers the implementation ABI at that address,
        # which is what StdInvariant provides it for. It is additive -- a
        # directly deployed target keeps the `targetContract` registration and
        # is fuzzed exactly as before. (#3861)
        register += (
            f'        string[] memory _targetAbi = new string[](1);\n'
            f'        _targetAbi[0] = "{_sol_string(target_type)}";\n'
            "        targetInterface(FuzzInterface(address(target), _targetAbi));\n"
        )
    elif needs_shim(pragma):
        # Below 0.8 the shim cannot carry `targetInterface`: returning
        # `FuzzInterface[]` needs a nested dynamic struct array, which solc 0.6
        # rejects even under ABIEncoderV2 (the same limit that costs
        # `targetSelector` its selector list). Say so where the reader is,
        # rather than leaving a proxy fixture to fail as "No contracts to
        # fuzz." with no explanation. (#3861)
        register = (
            "        // If _deployTarget() returns a PROXY, this registration finds no\n"
            "        // callable ABI at that address (Foundry resolves it from the\n"
            "        // deployed bytecode) and the campaign reports \"No contracts to\n"
            "        // fuzz.\" `targetInterface` is the fix and is not expressible\n"
            "        // below 0.8, so target the implementation from your binding.\n"
        ) + register
    proxy_note = (
        "///      Returning a PROXY is fine and expected: setUp registers the\n"
        f"///      {target_type} ABI at the fixture's address as well as the\n"
        "///      address itself, so the campaign has functions to call either way."
        if target_interface and not needs_shim(pragma) else
        "///      NOTE: if your fixture returns a PROXY, see the comment in setUp --\n"
        "///      this pragma cannot express the interface registration that makes a\n"
        "///      proxy fuzzable, so point the campaign at the implementation."
    )
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core from invariants-consolidated.json. Do not hand-edit:
// re-run `audit-core invariant-suite <repo>` after editing the invariants.
pragma solidity {pragma};

{test_import_line}{std_import}{handler_import}{_import_line(target_import, target_type)}\
{_extra_import_lines(extra_imports)}
/// @notice Consolidated invariants, asserted against a fixture you already have.
/// @dev Bind it by implementing the one hook, e.g.
///        contract MyInvariants is ConsolidatedInvariants {{
///            function _deployTarget() internal override returns ({target_type}) {{
///                return _deployProtocol();   // your existing fixture
///            }}
///        }}
///      Deployment is deliberately NOT generated: it is the expensive half and
///      the half a generator cannot guess. Nothing here is stubbed, so a suite
///      that compiles is a suite that asserts.
{proxy_note}
abstract contract ConsolidatedInvariants is {inherit} {{
    {target_type} internal target;
{handler_decl}{bindings}
    function _deployTarget() internal virtual returns ({target_type});
{handler_hook}
    function setUp() public virtual {{
        target = _deployTarget();
{handler_bind}{register}    }}

{body}
}}
"""


#: The abstract suite, and the concrete subclass that makes `forge test`
#: instantiate it. Naming both here so nothing has to spell them twice.
FOUNDRY_CONTRACT = "ConsolidatedInvariants"
FOUNDRY_FILE = "ConsolidatedInvariants.t.sol"
BOUND_CONTRACT = "ConsolidatedInvariantsBound"
BOUND_FILE = "ConsolidatedInvariantsBound.t.sol"

#: What the unimplemented deployment hook reverts with. Deliberately a sentence
#: an auditor reading a `forge test` failure can act on without opening a file.
BIND_REVERT = (
    "audit-core: the generated invariant suite is UNBOUND. Implement "
    "_deployTarget() in ConsolidatedInvariantsBound (and assign the fixture "
    "bindings declared in ConsolidatedInvariants) to run these properties."
)


def render_bound(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "",
) -> str:
    """A CONCRETE subclass, so ``forge test`` has something to instantiate.

    The three properties that were encoded on the reference run landed in an
    abstract contract with a ``_deployTarget()`` hook and no concrete subclass
    anywhere in the tree. ``forge test`` instantiates nothing abstract, so they
    were neither passing nor failing: they were **unrun**, and the artefact
    reported ``buildVerified: true``. A suite that is absent from the run and a
    suite that is green are indistinguishable to every reader downstream.

    Binding it took ten lines, so this writes those ten lines. The hook reverts
    rather than guessing a deployment — the fixture is the expensive half and a
    generator cannot invent it — which makes the suite **red until bound**
    instead of silently absent. Red is the correct state for a property nobody
    has run.
    """
    handler_override = (
        f"\n    function _deployHandler() internal override returns "
        f"({HANDLER_CONTRACT}) {{\n"
        f"        revert(\n            \"{BIND_REVERT}\"\n        );\n    }}\n"
        if any("handler." in p.expression for p in props) else ""
    )
    handler_import = (
        _named_import(f"./{HANDLER_FILE}", HANDLER_CONTRACT)
        if handler_override else ""
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: the concrete binding for {FOUNDRY_CONTRACT}.
//
// This file exists so `forge test` has something to INSTANTIATE. Without it the
// generated suite is abstract, so the properties are neither passing nor
// failing -- they are unrun, which reads exactly like clean.
//
// Replace the body of _deployTarget() with your fixture's deployment (and
// assign the fixture bindings {FOUNDRY_CONTRACT} declares). Until you do, this
// suite FAILS, which is the honest state for a property nobody has checked.
pragma solidity {pragma};

{_named_import(f"./{FOUNDRY_FILE}", FOUNDRY_CONTRACT)}{handler_import}\
{_import_line(target_import, target_type)}
contract {BOUND_CONTRACT} is {FOUNDRY_CONTRACT} {{
    function _deployTarget() internal override returns ({target_type}) {{
        revert(
            "{BIND_REVERT}"
        );
    }}
{handler_override}}}
"""


def render_echidna(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "", extra_imports: Sequence[object] = (),
) -> str:
    """Property fuzzing: each predicate as an ``echidna_`` boolean."""
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    bindings = render_bindings(*_all_bindings(props))
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    function echidna_{p.fn}() public view returns (bool) {{\n"
        f"        return {p.expression};\n"
        f"    }}"
        for p in props
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core from invariants-consolidated.json.
pragma solidity {pragma};

{handler_import}{_import_line(target_import, target_type)}\
{_extra_import_lines(extra_imports)}
/// @notice Echidna property contract over the consolidated invariants.
/// @dev Implement _deployTarget() in a subclass and point echidna at it.
abstract contract EchidnaConsolidated {{
    {target_type} internal target;
{handler_decl}{bindings}
    function _deployTarget() internal virtual returns ({target_type});
{handler_hook}
    constructor() {{
        target = _deployTarget();
{handler_bind}    }}

{body}
}}
"""


def render_halmos(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "", extra_imports: Sequence[object] = (),
) -> str:
    """Symbolic proof of the same predicates — the formal half of the lane."""
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    bindings = render_bindings(*_all_bindings(props))
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    function check_{p.fn}() public view {{\n"
        f"        assert({p.expression});\n"
        f"    }}"
        for p in props
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core from invariants-consolidated.json.
// Run: halmos --contract HalmosConsolidated
pragma solidity {pragma};

{test_import(pragma)}
{handler_import}{_import_line(target_import, target_type)}\
{_extra_import_lines(extra_imports)}
/// @notice Halmos symbolic checks over the consolidated invariants.
abstract contract HalmosConsolidated is Test {{
    {target_type} internal target;
{handler_decl}{bindings}
    function _deployTarget() internal virtual returns ({target_type});
{handler_hook}
    function setUp() public virtual {{
        target = _deployTarget();
{handler_bind}    }}

{body}
}}
"""


def _target_parts(
    props: Sequence[Property], target_type: str,
) -> tuple[str, str, str]:
    """``(decl, hook, bind)`` for a harness whose properties call ``target``.

    Emitted only when something references it: the regression file used to
    declare no ``target`` at all, which was invisible while one handler-only
    property reached it and a build error the moment a ``target.`` property did.
    """
    if not target_type or not any("target." in p.expression for p in props):
        return "", "", ""
    return (
        f"    {target_type} internal target;\n",
        f"\n    function _deployTarget() internal virtual returns "
        f"({target_type});\n",
        "        target = _deployTarget();\n",
    )


def render_regression(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "", extra_imports: Sequence[object] = (),
) -> str:
    """Properties a PoC already proved false: a fix-branch gate, not a hunt."""
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    target_decl, target_hook, target_bind = _target_parts(props, target_type)
    bindings = render_bindings(*_all_bindings(props))
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    /// @dev Demonstrated today by: {p.witness or 'see the finding'}\n"
        + (
            f"    function test_regression_{p.fn}() public {{\n"
            + "\n".join(f"        {s}" for s in _statements(p.expression))
            + "\n    }"
            if p.is_scenario else
            f"    function test_regression_{p.fn}() public {{\n"
            f"        assertTrue({p.expression}, \"{p.id} still violated\");\n"
            f"    }}"
        )
        for p in props
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: invariants a PoC already proved violable.
// These are EXPECTED TO FAIL on the audited commit. They are the gate the fix
// branch has to pass, not a campaign looking for something new.
pragma solidity {pragma};

{test_import(pragma)}
{handler_import}{_import_line(target_import) if target_decl else ""}\
{_extra_import_lines(extra_imports)}
abstract contract RegressionInvariants is Test {{
{target_decl}{handler_decl}{bindings}{target_hook}{handler_hook}
    function setUp() public virtual {{
{target_bind}{handler_bind}    }}

{body}
}}
"""


#: Emitted file name per engine.
ENGINE_FILES: tuple[tuple[str, str], ...] = (
    ("foundry", "ConsolidatedInvariants.t.sol"),
    ("echidna", "EchidnaConsolidated.sol"),
    ("halmos", "HalmosConsolidated.t.sol"),
)


#: A Solidity type name, so an inferred one cannot smuggle in a path or prose.
_TYPE_RE = re.compile(r"^[A-Za-z_]\w*$")


def infer_target_type(entries: Sequence[Mapping], props: Sequence[Property]) -> str:
    """The Solidity type to declare ``target`` as, or ``""`` when unknowable.

    The expressions call members on ``target`` (``target.totalSupply()``), so
    declaring it ``address`` produces a contract that does not compile — and the
    harness lands inside the target's own ``test`` tree, where a build error
    takes down every other test in the workspace, not just this suite (#3301).
    The type is therefore inferred from the locus of the entries that actually
    got encoded, and when it cannot be inferred the caller writes nothing.
    """
    encoded_ids = {p.id for p in props}
    for e in entries:
        if str(e.get("id") or "") not in encoded_ids:
            continue
        locus = str(e.get("locus") or "").strip()
        # A locus may be a bare contract name or a `path.sol:line`; only the
        # former names a type.
        if _TYPE_RE.match(locus):
            return locus
    return ""


#: solc's own diagnostics, as opposed to forge's "Compiler run failed" banner.
_SOLC_ERROR_RE = re.compile(r"^Error \(\d+\)")

#: Where a Solidity type is declared, so the harness can import it.
_DECL_RE_TMPL = r"^\s*(?:abstract\s+contract|contract|interface|library)\s+{}\b"

#: Directories that never hold the contract under test.
_SKIP_DIRS = frozenset({"node_modules", "lib", "out", "artifacts", "cache",
                        "audit-output", ".git", "forge-out"})


def find_type_source(
    repo: Path, type_name: str, *, pragma: str = "",
) -> Path | None:
    """The ``.sol`` file declaring *type_name*, or ``None``.

    When *pragma* is the harness's own pragma, a declaration the harness can
    actually compile against wins over one it cannot. A type is routinely
    declared twice -- the concrete contract and an interface -- and on a tree
    that spans pragmas those two differ in exactly the way that matters: the
    Tempus AMM is ``pragma 0.7.6`` while ``ITempusAMM`` is
    ``pragma >=0.7.6 <0.9.0``, written that way precisely so a 0.8.x consumer
    can import it.

    Taking whichever ``os.walk`` reached first therefore decided, by directory
    order, whether the whole harness compiled. It did not: solc rejected the
    unit with ``Found incompatible versions``, no subset could fix it (the
    import is emitted regardless of which properties are kept), and 19 encoded
    properties were deleted. (#3484)

    A declaration inside the project's own build then wins over one outside it,
    for the same reason at the resolution layer rather than the version layer:
    a ``.sol`` file the build never compiles resolves its own imports under no
    remapping context, so importing that copy fails on the *dependency* — the
    harness never gets far enough to be wrong about anything. A target staged
    from a block explorer as several verified-source trees carries the same
    contract twice, once pristine and once in the buildable harness tree, and
    ``os.walk`` order decided which one the suite imported. (#3737)
    """
    matches = _declaring_files(repo, type_name)
    if not matches:
        return None
    if pragma:
        compatible = [p for p in matches if pragma_compatible(pragma, source_pragma(p))]
        if compatible:
            matches = compatible
    return _prefer_in_build(repo, matches)


def _prefer_in_build(repo: Path, matches: Sequence[Path]) -> Path:
    """The first *matches* entry the project actually compiles, else the first.

    No configured root, or no match under one, leaves the choice exactly where
    it was: the preference can only reorder candidates, never reject them.
    (#3737)
    """
    from audit_core.runner import foundry_source_roots

    roots = foundry_source_roots(repo)
    if not roots:
        return matches[0]
    in_build = [p for p in matches if any(_under(p, root) for root in roots)]
    return in_build[0] if in_build else matches[0]


def _under(path: Path, root: Path) -> bool:
    """Whether *path* lives inside *root*."""
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
    except (OSError, ValueError):
        return False
    return True


#: A type declared INSIDE a contract/interface: `struct X {`, `enum X {`. Indented
#: on purpose -- a FILE-level struct is already in scope wherever the file is
#: imported and must not be qualified.
_NESTED_TYPE_TMPL = r"^[ \t]+(?:struct|enum)\s+{}\b"


def qualify_nested_type(repo: Path, type_name: str) -> str:
    """``ReceiveTokensParams`` → ``IBridge.ReceiveTokensParams``, or ``""``.

    A struct declared inside an interface is in scope *unqualified* for that
    interface and everything inheriting it, so ``Bridge.sol`` writes
    ``function receiveTokens(ReceiveTokensParams calldata …)`` and the signature
    reader copies that spelling out verbatim. The harness does not inherit
    ``IBridge``, so the copied spelling is ``Identifier not found or not
    unique`` and the whole file is rolled back. Qualifying it with the
    declaring container is the spelling that is legal from outside. (#3765)

    Returns ``""`` when the name is already qualified, is a top-level type
    (contract/interface/library, or a file-level struct), or is not found --
    every one of those is already legal as written.
    """
    if not type_name or "." in type_name or not type_name[:1].isupper():
        return ""
    if find_type_source(repo, type_name) is not None:
        return ""
    pattern = re.compile(
        _NESTED_TYPE_TMPL.format(re.escape(type_name)), re.MULTILINE)
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".sol"):
                continue
            try:
                text = (Path(dirpath) / name).read_text(
                    encoding="utf-8", errors="replace")
            except OSError:
                continue
            m = pattern.search(text)
            if m is None:
                continue
            # The enclosing container is the last contract/interface/library
            # declared before the struct.
            owners = [
                d.group(1) for d in _CONTRACT_DECL_RE.finditer(text)
                if d.start() < m.start()
            ]
            if owners:
                return f"{owners[-1]}.{type_name}"
    return ""


def _declaring_files(repo: Path, type_name: str) -> list[Path]:
    """Every ``.sol`` under *repo* declaring *type_name*, in walk order."""
    if not type_name:
        return []
    pattern = re.compile(_DECL_RE_TMPL.format(re.escape(type_name)), re.MULTILINE)
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".sol"):
                continue
            path = Path(dirpath) / name
            try:
                if pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                    out.append(path)
            except OSError:
                continue
    return out


def source_pragma(path: Path) -> str:
    """The ``pragma solidity`` expression of *path*, or ``""``. (#3484)"""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = _PRAGMA_RE.search(text)
    return m.group(1).strip() if m else ""


def pragma_compatible(harness: str, source: str) -> bool:
    """Whether a file pinned to *source* can join a unit pinned to *harness*.

    Approximated as "some concrete version satisfies both", which is what solc
    itself requires of a compilation unit. An unstated *source* constrains
    nothing and is compatible with everything -- the same reading
    ``smtchecker`` applies, and the safe direction: treating an unparsed pragma
    as incompatible would drop properties over a regex miss.
    """
    if not harness or not source:
        return True
    from audit_core.phases.p5_dynamic_analysis.smtchecker import (
        _CLAUSE_RE,
        _allowed_by_all,
    )

    specs = [harness, source]
    candidates = {
        (int(c[1]), int(c[2]), int(c[3] or 0))
        for spec in specs for c in _CLAUSE_RE.findall(spec)
    }
    if not candidates:
        return True
    return any(_allowed_by_all(specs, v) for v in candidates)


#: `pragma solidity <expr>;` — the harness has to agree with every file it
#: imports, so the expression is what decides whether an import is emittable.
_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")


def relative_import(from_dir: Path, source: Path) -> str:
    """A relative import path from the test dir to the target's source file."""
    rel = os.path.relpath(source, from_dir).replace(os.sep, "/")
    return rel if rel.startswith(".") else f"./{rel}"


def has_std_invariant(repo: Path) -> bool:
    """Whether this repo's forge-std actually ships ``StdInvariant.sol``.

    A vendored forge-std that predates it has no such file, and the import fails
    the whole build. The reference target pins one that old on purpose: a modern
    forge-std drags in pragmas its solc-0.8.7 tree cannot compile.
    """
    return any(
        (repo / lib / "forge-std" / "src" / "StdInvariant.sol").is_file()
        for lib in ("lib", "node_modules")
    )


#: How ``StdInvariant`` declares the address-plus-artifact registration. Present
#: in a modern forge-std, absent from the old ones a pre-0.8.13 tree has to pin.
_TARGET_INTERFACE_RE = re.compile(r"function\s+targetInterface\s*\(")


def has_target_interface(repo: Path) -> bool:
    """Whether this repo's ``StdInvariant`` declares ``targetInterface``.

    The generated suite needs it to register the implementation ABI at a proxy
    address (#3861), and it arrived in forge-std later than ``StdInvariant.sol``
    itself, so file presence is not enough — a repo pinning an old forge-std to
    keep a pre-0.8.13 pragma compiling has the file and not the function, and
    emitting the call there costs the whole build rather than one property.

    Mirrors :func:`has_std_invariant` deliberately: same two library roots, same
    "absent means no" direction, so the two cannot disagree about which
    forge-std the harness is compiled against.
    """
    for lib in ("lib", "node_modules"):
        source = repo / lib / "forge-std" / "src" / "StdInvariant.sol"
        if not source.is_file():
            continue
        try:
            text = source.read_text(errors="replace")
        except OSError:
            continue
        if _TARGET_INTERFACE_RE.search(text):
            return True
    return False


#: A member called on ``target``, in an expression or a ghost accessor.
_TARGET_MEMBER_RE = re.compile(r"\btarget\s*\.\s*([A-Za-z_]\w*)\s*\(")

#: How a contract declares something callable as ``target.<member>(…)``.
_MEMBER_DECL = (
    r"function\s+{name}\s*\(",
    r"\b(?:public|external)\s+[\w\[\]()\s]*?\b{name}\s*[;=]",
    r"mapping\s*\([^)]*\)\s*public\s+{name}\b",
)


#: A public/external declaration whose NAME is what an invariant would call.
_PUBLIC_MEMBER_RE = (
    re.compile(r"function\s+(\w+)\s*\([^)]*\)[^{;]*\b(?:public|external)\b"),
    re.compile(r"\bmapping\s*\([^;]*?\)\s*public\s+(?:constant\s+|immutable\s+)?(\w+)"),
    re.compile(
        r"^[ \t]*[A-Za-z_]\w*(?:\s*\[\s*\])?\s+public\s+"
        r"(?:constant\s+|immutable\s+)?(\w+)\s*[;=]",
        re.MULTILINE,
    ),
)


def public_members(repo: Path, contract: str) -> list[str]:
    """Public member names of *contract*, for rebinding protocol notation.

    Returns ``[]`` when the contract cannot be located, which leaves the
    rebinder a no-op and the previous skip behaviour intact. (#3313)
    """
    if not contract:
        return []
    source = find_type_source(repo, contract)
    if source is None:
        return []
    try:
        text = source.read_text(errors="replace")
    except OSError:
        return []
    body = _contract_body(text, contract) or text
    out: list[str] = []
    for rx in _PUBLIC_MEMBER_RE:
        for m in rx.finditer(body):
            name = m.group(1)
            if name not in out:
                out.append(name)
    return out


def find_member_owner(repo: Path, member: str) -> str:
    """The contract declaring *member*, or ``""``.

    The inverse of :func:`find_type_source`. A finding-derived property carries
    no locus — ``regression_properties`` instantiates a family against the
    concatenated repo source, so it never records which contract it bound to —
    and without one the harness has no type to declare ``target`` as. The
    information is recoverable: the accessors name the members, and exactly one
    contract declares them. (#3313)
    """
    if not member:
        return ""
    pattern = re.compile(
        "|".join(p.format(name=re.escape(member)) for p in _MEMBER_DECL))
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".sol"):
                continue
            path = Path(dirpath) / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not pattern.search(text):
                continue
            decl = re.search(
                r"^\s*(?:abstract\s+contract|contract)\s+(\w+)", text, re.MULTILINE)
            if decl:
                return decl.group(1)
    return ""


#: `contract X is A, B {` / `abstract contract X is A {` — the base list, which
#: is what says whether a member declared elsewhere is reachable on X.
_CONTRACT_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+contract|contract|interface|library)\s+(\w+)\b",
    re.MULTILINE)
_BASES_RE_TMPL = (
    r"(?:abstract\s+contract|contract)\s+{}\s+is\s+([^{{]+)\{{")
#: A base name in an inheritance list, dropping any constructor arguments.
_BASE_NAME_RE = re.compile(r"([A-Za-z_]\w*)\s*(?:\([^)]*\))?")


def contract_family(repo: Path, contract: str, depth: int = 4) -> frozenset[str]:
    """*contract* plus every base it inherits, transitively, by NAME. (#3737)

    Names only, and only as far as the repo can resolve them: a base vendored
    under ``lib/`` is not walked, so the closure is a LOWER bound. Every caller
    therefore has to treat "not in the family" as "not proven to be in it".
    """
    seen: set[str] = set()
    frontier = [contract] if contract else []
    for _ in range(max(depth, 0)):
        nxt: list[str] = []
        for name in frontier:
            if not name or name in seen:
                continue
            seen.add(name)
            source = find_type_source(repo, name)
            if source is None:
                continue
            try:
                text = source.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            m = re.search(_BASES_RE_TMPL.format(re.escape(name)), text)
            if m:
                nxt += _BASE_NAME_RE.findall(m.group(1))
        frontier = nxt
        if not frontier:
            break
    return frozenset(seen)


def member_owners(repo: Path, member: str) -> frozenset[str]:
    """Every **contract** declaring *member*, by name. (#3737)

    Interfaces and libraries are deliberately not owners: an interface says
    that somebody implements the member, not who, so it can never carry the
    burden of proving that the target does not.
    """
    if not member:
        return frozenset()
    pattern = re.compile(
        "|".join(p.format(name=re.escape(member)) for p in _MEMBER_DECL))
    out: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".sol"):
                continue
            path = Path(dirpath) / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for hit in pattern.finditer(text):
                decl = None
                for d in _CONTRACT_DECL_RE.finditer(text, 0, hit.start()):
                    decl = d
                if decl and not decl.group(0).lstrip().startswith(
                        ("interface", "library")):
                    out.add(decl.group(1))
    return frozenset(out)


def foreign_accessor_members(
    repo: Path, entries: Sequence[Mapping], target: str,
    members: Sequence[str] = (),
) -> dict[str, str]:
    """Ghost-accessor members that belong to a contract the target is NOT.

    A structural family ships the invariant *and* the handler accessors it
    needs, and those accessors call ``target.<member>(…)`` — so they are a
    claim about the contract under test exactly as much as the expression is.
    Only the expression was ever checked against it. The family instantiates
    against ``"\\n".join(every source in the repo)``
    (:mod:`invariant_consolidation`), which on a target staged as several
    unrelated protocols reads a ledger name out of one contract and a token
    accessor out of another; ``unbound_members`` then validates both against
    that same repo-wide blob and finds them, because they *are* declared —
    somewhere. The suite bound ``target`` to a third contract and emitted a
    handler summing ``target.implementationToUpgradeTime(actor)``, a UUPS
    upgrade-delay timestamp keyed by implementation address, as if it were a
    per-holder ledger. That is not a weaker property than intended, it is a
    different one about nothing, and it is worse than no property at all.

    So the check is here, where the bound contract is finally known, and it
    REFUSES rather than guesses better: a member is reported only when some
    contract in the repo provably declares it and no contract in the target's
    own inheritance closure does. A member nobody declares, or one whose owner
    could be a base this walk cannot resolve, is left alone — the burden is on
    proving absence, and demoting a good property would trade one silent
    wrongness for another. (#3737)
    """
    if not target:
        return {}
    known = set(members)
    wanted: set[str] = set()
    for e in entries:
        if not isinstance(e, Mapping):
            continue
        for acc in e.get("handlerAccessors") or []:
            if isinstance(acc, str):
                wanted |= set(_TARGET_MEMBER_RE.findall(acc))
    wanted -= known
    if not wanted:
        return {}
    family = contract_family(repo, target)
    out: dict[str, str] = {}
    for member in sorted(wanted):
        owners = member_owners(repo, member)
        if owners and not (owners & family):
            out[member] = sorted(owners)[0]
    return out


def infer_target_from_members(repo: Path, props: Sequence[Property]) -> str:
    """Type ``target`` from the members the encoded properties actually call.

    Picks the contract owning the most referenced members, so one stray member
    resolving elsewhere cannot outvote the rest.
    """
    members: list[str] = []
    for p in props:
        probe = p.expression + "\n" + "\n".join(p.accessors)
        members.extend(_TARGET_MEMBER_RE.findall(probe))
    owners: dict[str, int] = {}
    for member in dict.fromkeys(members):
        owner = find_member_owner(repo, member)
        if owner:
            owners[owner] = owners.get(owner, 0) + 1
    return max(owners, key=lambda k: owners[k]) if owners else ""


def target_members_called(props: Sequence[Property]) -> set[str]:
    """Every distinct member the properties call through ``target``. Pure."""
    out: set[str] = set()
    for p in props:
        probe = p.expression + "\n" + "\n".join(p.accessors)
        out |= set(_TARGET_MEMBER_RE.findall(probe))
    return out


def member_support(repo: Path, props: Sequence[Property], contract: str) -> int:
    """How many of the called ``target.<member>`` names *contract* exposes.

    Counts inherited members too (``contract_family``), so a contract that gets
    ``hasRole`` from a base is not scored as if it lacked it. The closure is a
    lower bound, which is fine here: this is only ever used to COMPARE two
    candidates, and both are scored the same way.
    """
    wanted = target_members_called(props)
    if not contract or not wanted:
        return 0
    have: set[str] = set()
    for name in contract_family(repo, contract) or {contract}:
        have |= set(public_members(repo, name))
    return len(wanted & have)


def resolve_target_type(
    repo: Path, entries: Sequence[Mapping], props: Sequence[Property],
) -> str:
    """The type to declare ``target`` as, arbitrating locus against members.

    :func:`infer_target_type` reads the type off the first encoded entry whose
    ``locus`` is a bare contract name, and that is a single vote. On the
    Whitechain bridge exactly ONE of 64 encoded entries carried a type-shaped
    locus -- a generic ERC-20 supply property whose locus was the VENDORED
    ``ERC20Upgradeable`` base -- while the other 63 called ``gasAccumulated()``,
    ``receiveTokens()``, ``usedHashes()`` and ``dailyLimits()``, every one of
    them a ``Bridge`` member. Locus-first won unconditionally, so the harness
    declared ``ERC20Upgradeable internal target`` and could not type-check
    against its own properties no matter what fixture was supplied. The
    member-derived inference already existed and already answered ``Bridge``;
    it was only ever reached when the locus path returned nothing. (#3762)

    So the locus still decides, except when the members disagree AND the
    member-derived candidate actually exposes more of what the properties call.
    A single-contract target, where both paths agree, is unchanged.
    """
    locus = infer_target_type(entries, props)
    from_members = infer_target_from_members(repo, props)
    if not locus or not from_members or locus == from_members:
        return locus or from_members
    if member_support(repo, props, locus) >= member_support(repo, props, from_members):
        return locus
    return from_members


def gate_entries(
    entries: Sequence[Mapping], discharge: Mapping | None,
) -> tuple[list[Mapping], DischargeGate]:
    """Consolidated entries with the discharge-degenerate ones removed. (#3369)

    The 5B suite is the production harness generator, so this is where the
    ``invariant-discharge.json`` verdict has to bite. The gate itself lives in
    ``invariant_harness`` and is shared with the legacy handler generator, so the
    two cannot come to different conclusions about the same verdict.
    """
    gate = gate_on_discharge(
        [(str(e.get("id") or ""), str(e.get("expression") or "")) for e in entries],
        discharge,
    )
    return [entries[i] for i in gate.order()], gate


def build(
    consolidated: Mapping,
    *,
    target_type: str = "",
    pragma: str = "^0.8.0",
    target_import: str = "",
    std_invariant: bool = True,
    target_interface: bool = True,
    members: Sequence[str] = (),
    extra_imports: Sequence[object] = (),
    exclude_ids: frozenset[str] = frozenset(),
    type_hints: Mapping[str, str] | None = None,
    ghost_hints: Mapping[str, str] | None = None,
    discharge: Mapping | None = None,
    declared_types: frozenset[str] | None = None,
    instance_map: Mapping[str, str] | None = None,
    foreign_accessors: Mapping[str, str] | None = None,
    emit_binding: bool = True,
    binding_path: str = "",
) -> tuple[InvariantSuite, dict[str, str]]:
    """Pure core: consolidated invariants in, artefact + ``{filename: source}`` out.

    Returns no sources at all when nothing is encodable — the caller then writes
    no Solidity, which is the whole point.

    *members* are the target contract's public members, used to rebind protocol
    notation onto the harness receiver (see :func:`rebind_expression`).

    *discharge* is an ``invariant-discharge.json`` payload. A property it
    classified degenerate is never encoded, and a contingent one is encoded
    first; without it the pool is unchanged. (#3369)

    *binding_path* is where the caller found an existing runnable binding, and
    is reported rather than acted on: it is what lets the artefact say the
    suite is bound *by this file*, and warn when that file is one the generator
    owns and would overwrite. (#3874)
    """
    # A caller-supplied `target_type` reached the emitter as a Solidity type
    # name with NO validation that it names a declared contract, so
    # `target_type="vault"` emitted `vault internal target;` against a tree
    # whose contract is `MochiVault` — already imported two lines above.
    # (#3592)
    if (target_type and declared_types
            and target_type not in declared_types):
        match = next(
            (n for n in sorted(declared_types)
             if n.lower().endswith(target_type.lower())
             or target_type.lower().endswith(n.lower())),
            "",
        )
        target_type = match or ""

    raw = consolidated.get("invariants") if isinstance(consolidated, Mapping) else None
    entries = [e for e in raw if isinstance(e, Mapping)] if isinstance(raw, list) else []
    gated, gate = gate_entries(entries, discharge)
    props, skipped = encodable(
        gated, members, type_hints, ghost_hints, declared_types, instance_map,
        foreign_accessors)
    # A dropped property is REPORTED, not deleted: `skipped` is what tells a
    # reader that the suite decided not to check something and why, and a
    # degenerate candidate vanishing without trace reads as one that was never
    # derived. (#3369)
    skipped = [
        {"id": d.id, "reason": f"dropped by invariant discharge: {d.reason}",
         "evidence": ""}
        for d in gate.dropped
    ] + skipped
    if exclude_ids:
        # Properties an earlier compile attempt proved uncompilable. They are
        # dropped from the emitted Solidity but stay in `skipped`, with the
        # compiler's own words, so the artefact says which ones and why.
        props = [p for p in props if p.id not in exclude_ids]

    if not props:
        return InvariantSuite(
            status="no-encodable-properties",
            consolidatedTotal=len(entries),
            encoded=0,
            skipped=skipped,
            skippedByKind=_skip_kinds(skipped),
            files=[],
            dischargeGate=gate.to_dict(),
            decided=False,
            undecidedReason=(
                f"no harness was written: none of {len(entries)} consolidated "
                f"invariant(s) carries a machine-checkable expression, so this "
                f"lane asserted nothing and an absence of violations is UNKNOWN"
            ),
            notes=(
                f"none of {len(entries)} consolidated invariant(s) carries a "
                f"machine-checkable expression, so NO harness was written. "
                f"Emitting one function per property with an unimplemented body "
                f"would read as coverage while asserting nothing. Author "
                f"`expression` on the consolidated entries and re-run."
            ),
        ), {}

    target = target_type or infer_target_type(entries, props)
    if not target:
        return InvariantSuite(
            status="unbound-target",
            consolidatedTotal=len(entries),
            encoded=0,
            dischargeGate=gate.to_dict(),
            skipped=skipped + [
                {"id": p.id, "reason": "target type unknown", "evidence": p.evidence}
                for p in props
            ],
            files=[],
            decided=False,
            undecidedReason=(
                f"no harness was written: {len(props)} property/properties are "
                f"encodable but the contract under test could not be typed"
            ),
            notes=(
                f"{len(props)} property/properties are encodable but the Solidity "
                f"type of the contract under test could not be inferred, so NO "
                f"harness was written. Declaring `target` as `address` would not "
                f"compile against `target.<member>()`, and the harness lands in "
                f"the target's own test tree where a build error breaks every "
                f"other test in the workspace. Re-run with --target-type <Name>."
            ),
        ), {}

    # Echidna has no cheatcodes and Halmos checks are `view`, so neither can run
    # a scenario that pranks an actor and drives a call sequence. Emitting one
    # into those files produced a harness that could not compile; emitting it
    # only where it can run is what makes the scenario form usable at all.
    predicates = [p for p in props if not p.is_scenario]
    extra = list(extra_imports)
    sources: dict[str, str] = {
        FOUNDRY_FILE: render_foundry(
            props, target, pragma, target_import=target_import,
            std_invariant=std_invariant, target_interface=target_interface,
            extra_imports=extra),
    }
    # `forge test` instantiates nothing abstract, so without a concrete
    # subclass the whole suite is unrun while the artefact says it built.
    # (#3705)
    if emit_binding:
        sources[BOUND_FILE] = render_bound(
            props, target, pragma, target_import=target_import)
    if predicates:
        sources["EchidnaConsolidated.sol"] = render_echidna(
            predicates, target, pragma, target_import=target_import,
            extra_imports=extra)
        sources["HalmosConsolidated.t.sol"] = render_halmos(
            predicates, target, pragma, target_import=target_import,
            extra_imports=extra)
    if needs_shim(pragma):
        # The pre-0.8 shim supplies Test *and* StdInvariant, so the
        # StdInvariant-only shim would be a duplicate declaration.
        sources[TEST_SHIM_FILE] = shim_source(pragma)
    elif not std_invariant:
        sources[SHIM_FILE] = render_std_invariant_shim(pragma)
    if any("handler." in p.expression for p in props):
        sources[HANDLER_FILE] = render_handler(
            props, target, pragma, target_import=target_import)
    regression = [p for p in props if p.evidence == "proven-violable"]
    if regression:
        sources["RegressionInvariants.t.sol"] = render_regression(
            regression, target, pragma,
            target_import=target_import, extra_imports=extra)

    files = [
        InvariantSuiteFile(
            path=name,
            engine=next((e for e, f in ENGINE_FILES if f == name), "regression"),
            properties=len(regression if name.startswith("Regression") else props),
        )
        for name in sources
    ]
    guards = [
        {"id": p.id, "guard": vacuity_guard(p.expression)}
        for p in props
        if not p.is_scenario and vacuity_guard(p.expression)
    ]
    # The binding is honoured wherever it lives, but living in the generator's
    # own filename is a durability risk worth naming: the moment that file stops
    # binding the suite — reverted, half-edited, restored from the stub — this
    # generator owns the name again and writes over it. Saying so is the half
    # that lets an auditor keep the fixture somewhere audit-core will not
    # reclaim, instead of finding out from a diff. (#3874)
    owned_binding = bool(binding_path) and Path(binding_path).name == BOUND_FILE
    return InvariantSuite(
        status="generated",
        consolidatedTotal=len(entries),
        encoded=len(props),
        skipped=skipped,
        skippedByKind=_skip_kinds(skipped),
        files=files,
        dischargeGate=gate.to_dict(),
        targetType=target,
        properties=[
            {"id": p.id, "function": p.foundry_function,
             "evidence": p.evidence, "witness": p.witness} for p in props
        ],
        regressionProperties=len(regression),
        vacuityGuards=guards,
        pendingBinding=emit_binding,
        boundContract=BOUND_CONTRACT if emit_binding else "",
        bindingPath=binding_path,
        bindingOverwriteRisk=(
            f"the binding lives in {binding_path}, a filename audit-core's "
            f"`invariant-suite` generator OWNS: it is left alone only while it "
            f"binds the suite runnably, and is rewritten to the reverting stub "
            f"on the first run where it does not. Keep a copy under a name the "
            f"generator does not emit"
            if owned_binding else ""
        ),
        # An unbound suite is instantiated by nothing, so `forge test` runs it
        # zero times. It compiled; it decided nothing. Those are different
        # claims and only `buildVerified` was ever reported. (#3705)
        decided=not emit_binding,
        undecidedReason=(
            f"the generated suite is UNBOUND: {len(props)} property/properties "
            f"are encoded but {BOUND_CONTRACT} still reverts in "
            f"`_deployTarget()`, so `forge test` has run none of them. An "
            f"absence of violations from this lane is UNKNOWN, not clean"
            if emit_binding else ""
        ),
        notes=(
            f"{len(props)} of {len(entries)} consolidated invariant(s) encoded "
            f"across fuzz (foundry, echidna) and formal (halmos) engines"
            + (f"; {len(regression)} are already proven violable and are emitted "
               f"as a fix-branch regression gate" if regression else "")
            + (f"; {len(guards)} carry a non-triviality guard and report NOT "
               f"EVALUATED rather than passing vacuously in a state where the "
               f"property short-circuits" if guards else "")
            + (
                f". The suite is NOT RUN yet: {BOUND_CONTRACT} in {BOUND_FILE} "
                f"reverts until its `_deployTarget()` is implemented, so "
                f"`forge test` reports it RED rather than absent. An abstract "
                f"suite with no concrete subclass is instantiated by nothing "
                f"and reads exactly like a clean one"
                if emit_binding else
                ". A concrete binding already exists in the test tree"
                + (f" ({binding_path})" if binding_path else "")
                + ", so the suite runs against your fixture"
                + (f". NOTE: {binding_path} is a filename this generator owns "
                   f"and will rewrite to the reverting stub on the first run "
                   f"where it no longer binds the suite, so keep a copy under "
                   f"a name audit-core does not emit" if owned_binding else "")
            )
        ),
    ), sources


def binding_note(result: InvariantSuite) -> str:
    """The one sentence saying whether the shipped properties actually RUN.

    Read off the result's own binding fields so it cannot drift from
    ``bindingPath`` / ``decided``, and appended by the compile-isolation
    branch, which replaces ``notes`` wholesale and therefore used to discard
    the binding prose ``build`` had put there. On any target holding a
    hand-authored expression that does not compile, isolation runs on EVERY
    run, so that loss was permanent rather than occasional. (#3874)
    """
    if result.bindingPath:
        note = (f" The suite is bound by {result.bindingPath}, so these "
                f"properties run against that fixture.")
        if result.bindingOverwriteRisk:
            note += f" NOTE: {result.bindingOverwriteRisk}."
        return note
    return (f" The suite is NOT RUN: nothing in the test tree binds "
            f"{FOUNDRY_CONTRACT} concretely, so `forge test` instantiates it "
            f"never, and these properties are unrun rather than passing.")


def _skip_kinds(skipped: Sequence[Mapping]) -> dict[str, int]:
    """``{kind: count}`` over the skip list, for the two populations that
    "descriptive only" used to pool. (#3705)"""
    out: dict[str, int] = {}
    for row in skipped:
        kind = str(row.get("kind") or "other")
        out[kind] = out.get(kind, 0) + 1
    return out


def build_check_reason(repo: Path) -> str:
    """Why the compile check cannot run here, or ``""`` when it can.

    Split out of :func:`verify_build` so the two questions stop sharing one
    answer. ``verify_build`` returns "do not roll the harness back", and it
    says that both when the build passed and when no build was possible —
    which is correct for a rollback decision and a lie as a *report*. The
    caller stamped the same ``buildVerified: true`` for both, so on a Hardhat
    monorepo with no ``foundry.toml`` anywhere the artefact claimed a verified
    build for five files nothing had compiled. (#3745)
    """
    from audit_core.runner import which

    if not which("forge"):
        return ("`forge` is not installed, so the generated harness was never "
                "compiled")
    if not (repo / "foundry.toml").is_file():
        return (f"there is no foundry.toml at {repo}, so there is no Foundry "
                f"project to build in and the generated harness was never "
                f"compiled")
    return ""


def verify_build(repo: Path) -> tuple[bool, str]:
    """Whether the target still builds, and the first error when it does not.

    ``("", "")`` skipped is not a thing here: an unavailable ``forge`` returns
    ``(True, "")`` because the alternative — refusing to emit — would make the
    tool useless on a Hardhat-only box. The compile check is a guard against
    *this* generator's output, not a build requirement for the target.

    That ``True`` means "keep the files", **not** "the files compile". Ask
    :func:`build_check_reason` before reporting a verified build.
    """
    from audit_core.runner import run

    # No forge, or no Foundry project to build: the check cannot run, and a
    # `forge build` in a non-Foundry tree fails for reasons that have nothing
    # to do with the emitted harness. Reporting that as "your harness is
    # broken" would delete a perfectly good suite on a Hardhat-only target.
    if build_check_reason(repo):
        return True, ""
    proc = run(["forge", "build"], cwd=repo, timeout=900)
    if proc.returncode == 0:
        return True, ""
    text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    # "Error: Compiler run failed:" is forge's banner and says nothing; solc's
    # "Error (8961): ..." is the one worth recording.
    first = next(
        (ln for ln in lines if _SOLC_ERROR_RE.match(ln)),
        next((ln for ln in lines if "Error" in ln), text[:200]),
    )
    return False, first[:300]


def _write_sources(dest: Path, sources: Mapping[str, str]) -> list[Path]:
    """Write every generated file, returning the paths written.

    Creates *dest* each time: the isolation search removes it between rounds
    (``_remove`` rmdirs it once empty), so the next round has nowhere to write.
    """
    dest.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, text in sources.items():
        path = dest / name
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written


def _remove(written: Sequence[Path], dest: Path) -> None:
    """Take the harness back out of the target's test tree."""
    for path in written:
        path.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        dest.rmdir()  # only succeeds when we created it and it is empty


#: Rebuild budget for the isolation search. Each step is a `forge build`, so an
#: unbounded search on a large suite would cost more than the suite is worth;
#: whatever is proven good when the budget runs out is still shipped.
_MIN_ISOLATION_BUILDS = 40


def _isolate_compiling_subset(
    repo: Path,
    dest: Path,
    make,  # noqa: ANN001 — (frozenset[str]) -> (InvariantSuite, sources)
    ids: Sequence[str],
    log,  # noqa: ANN001
) -> tuple[InvariantSuite, dict[str, str], list[Path], dict[str, str]]:
    """Find the largest set of properties that compiles together.

    Bisects: test a group against everything already proven good, and split it
    on failure until a single offender is named. Grouping matters — testing all
    68 properties one at a time would be 68 builds, while the failures are
    typically a handful.

    Returns ``(result, sources, written, {rejected_id: compiler error})``.
    """
    all_ids = list(dict.fromkeys(ids))
    good: list[str] = []
    rejected: dict[str, str] = {}
    queue: list[list[str]] = [all_ids]
    budget = max(_MIN_ISOLATION_BUILDS, 4 * len(all_ids))
    builds = 0
    last: tuple[InvariantSuite, dict[str, str], list[Path]] | None = None

    while queue and builds < budget:
        group = queue.pop(0)
        candidate = good + group
        exclude = frozenset(set(all_ids) - set(candidate))
        result, sources = make(exclude)
        builds += 1
        if not sources:
            continue
        written = _write_sources(dest, sources)
        ok, error = verify_build(repo)
        if ok:
            good = candidate
            last = (result, sources, written)
            continue
        _remove(written, dest)
        if len(group) == 1:
            rejected[group[0]] = error
            log(PHASE, f"dropping {group[0]}: {error[:120]}")
            continue
        mid = len(group) // 2
        queue.insert(0, group[mid:])
        queue.insert(0, group[:mid])

    if builds >= budget and queue:
        untested = [i for g in queue for i in g]
        log(PHASE, f"isolation budget spent after {builds} builds; "
                   f"{len(untested)} property/properties were not retried")
        for pid in untested:
            rejected.setdefault(
                pid, "not retried: compile-isolation budget exhausted")

    if last is None:
        result, sources = make(frozenset(all_ids))
        return result, {}, [], rejected
    result, sources, _written = last
    # Re-write the winning set: a later round that failed removed the files this
    # one had left on disk (same paths), so the search would otherwise report
    # success over an empty directory.
    return result, sources, _write_sources(dest, sources), rejected


def _compile_failed(
    result: InvariantSuite,
    error: str,
    rejected: Mapping[str, str],
    log,  # noqa: ANN001
    *,
    sources: Mapping[str, str] | None = None,
    output_dir: Path | None = None,
) -> InvariantSuite:
    """The artefact when not one property survived the compile check."""
    result.status = "compile-failed"
    result.buildStatus = "failed"
    result.verifiedProperties = 0
    result.testDir = ""
    result.files = []
    result.buildError = error
    result.decided = False
    result.undecidedReason = (
        "no subset of the generated harness compiled, so nothing was checked. "
        "This is a generator failure, not a verdict about the target"
    )
    # Encoding N properties and then shipping none is a LOSS, not a status. It
    # read as routine for exactly as long as the count lived only in `encoded`,
    # so state it in its own field and say the number out loud. (#3348)
    result.lostProperties = len(rejected) or result.encoded
    # `encoded` reported 0 while the prose said 19 were encoded and lost,
    # because the result object reaching here is the one built with EVERY
    # property excluded. A structured counter that contradicts the note is
    # worse than either alone: a reconciliation reading the fields concludes
    # there was nothing to encode. (#3484)
    result.encoded = result.lostProperties
    result.quarantinePath = str(
        _quarantine(sources or {}, error, output_dir),
    ) if sources and output_dir else ""
    recovery = (
        f" The harness was preserved at {result.quarantinePath} with the build "
        f"error beside it, so the encoded properties can be repaired by hand "
        f"instead of re-derived." if result.quarantinePath else ""
    )
    lost = (
        f"{result.lostProperties} property/properties encoded into real "
        f"assertions and were LOST from the runnable suite. "
        if result.lostProperties else ""
    )
    result.notes = (
        f"{lost}No subset of the generated harness compiled, so it was removed "
        f"rather than left in the target's test tree, where a build error breaks "
        f"every other test in the workspace. This is a generator failure, not a "
        f"verdict about the target: nothing was checked.{recovery} "
        f"Build error: {error}"
    )
    log(PHASE, f"LOST {result.lostProperties} encoded property/properties from "
               f"the runnable suite: no subset compiled: {error}")
    return result


#: Where a harness that encoded real properties but did not compile is kept.
#: Under the audit output rather than the target's test tree: taking it OUT of
#: the tree is right (a build error breaks every other test in the workspace),
#: deleting it is not. 19 encoded properties is the bulk of a phase-5 campaign
#: and they were written nowhere before being unlinked, so they could not be
#: recovered or hand-repaired. (#3484)
QUARANTINE_DIR = "generated/invariant-suite.rejected"


def _quarantine(
    sources: Mapping[str, str], error: str, output_dir: Path,
) -> Path:
    """Preserve a non-compiling harness plus its build error. (#3484)"""
    dest = Path(output_dir) / QUARANTINE_DIR
    dest.mkdir(parents=True, exist_ok=True)
    for name, text in sources.items():
        with contextlib.suppress(OSError):
            (dest / name).write_text(text, encoding="utf-8")
    with contextlib.suppress(OSError):
        (dest / "BUILD-ERROR.txt").write_text(
            "This harness encoded real properties and did not compile, so it "
            "was removed from the target's test tree and kept here.\n"
            "It is NOT a verdict about the target: nothing was checked.\n\n"
            f"{error}\n",
            encoding="utf-8",
        )
    return dest


#: `contract MyInvariants is ConsolidatedInvariants {` — a CONCRETE subclass,
#: which is the only thing `forge test` can instantiate. `abstract` in front
#: disqualifies it, and so does the generated stub, whose whole job is to be
#: replaced.
_CONCRETE_BINDING_RE = re.compile(
    r"(?<!abstract )\bcontract\s+\w+\s+is\s+[^{]*\b" + FOUNDRY_CONTRACT + r"\b")


def binds_suite_concretely(text: str) -> bool:
    """Whether *text* declares a CONCRETE subclass of the generated suite.

    Comments come out first, and that is the whole point. ``render_foundry``
    documents the binding it wants with a NatSpec example — ``contract
    MyInvariants is ConsolidatedInvariants {`` — so a match over the raw text
    read the ABSTRACT harness as its own concrete subclass. Every run after the
    first therefore saw a tree that "already binds the suite by hand", skipped
    emitting the binder, and stamped `pendingBinding: false` / `decided: true`
    over a suite nothing instantiates: #3705's inversion, restored by the
    detector written to prevent it. (#3372)

    One predicate, used by both readers — ``invariant_suite`` deciding whether
    to emit the stub, and ``invariant_kill_rate`` deciding what to run — because
    two copies of "is this binding concrete?" is how the two answers drift.
    """
    return bool(_CONCRETE_BINDING_RE.search(_strip_comments(text)))


def binds_suite_runnably(text: str) -> bool:
    """Whether *text* holds a concrete binding that will actually DEPLOY.

    Two conditions, and the second is the one that used to be asked by
    filename. A binding is runnable when it is concrete (:func:`
    binds_suite_concretely`) **and** it is not still the generated stub, whose
    ``_deployTarget()`` reverts with :data:`BIND_REVERT`. The revert string is
    the stub's own signature: it is emitted by :func:`render_bound` and by
    nothing else, and implementing the hook is exactly the edit that removes it.

    ``has_concrete_binding`` asked the second question as ``name ==
    BOUND_FILE``, i.e. it refused to look inside the generator's own filename at
    all. The intent was right — reading its own reverting stub back as "the
    auditor already bound this" is the #3372 inversion — but a filename cannot
    tell a stub from the fixture that replaced it. So an auditor who did what
    the stub's header tells them to do, and implemented ``_deployTarget()`` in
    place, got the worst of both: the binding was invisible, so the next run
    **overwrote their fixture with the reverting stub again**, and the artefact
    reported ``pendingBinding: true`` / ``decided: false`` over 24 properties
    that compiled and ran. (#3874)

    ``invariant_kill_rate._binder_paths`` already split implemented from
    unimplemented binders this way, on this same sentinel, which is why the
    kill-rate lane could see a binding this one could not. One predicate now,
    for the same reason :func:`binds_suite_concretely` is one.
    """
    return binds_suite_concretely(text) and BIND_REVERT not in text


def find_concrete_binding(repo: Path) -> Path | None:
    """The file that binds the generated suite runnably, or ``None``. (#3705)

    Emitting the reverting stub over a fixture the auditor has already written
    would take a green suite red, which is the exact inversion of the point.

    A binder that is NOT in the generator-owned filename wins, so that a tree
    holding both reports the one audit-core will never overwrite. Returning the
    path rather than a bool is what lets the caller say *which* file bound the
    suite, and warn when that file is one audit-core owns. (#3874)
    """
    owned: Path | None = None
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".sol"):
                continue
            path = Path(dirpath) / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not binds_suite_runnably(text):
                continue
            if name == BOUND_FILE:
                owned = owned or path
                continue
            return path
    return owned


def has_concrete_binding(repo: Path) -> bool:
    """Whether the tree already binds the generated suite by hand. (#3705)"""
    return find_concrete_binding(repo) is not None


def _target_sources(repo: Path) -> list[tuple[str, str]]:
    """The target's in-scope Solidity, for the declared-type sweep. (#3592)"""
    try:
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

        return gather_sources(Path(repo))
    except Exception:  # noqa: BLE001 — a missing sweep must not lose the suite
        return []


def run_invariant_suite(
    repo: Path,
    consolidated: Mapping,
    *,
    target_type: str = "",
    pragma: str = "",
    output_dir: Path | None = None,
    test_dir: Path | None = None,
    verify: bool = True,
    discharge: Mapping | None = None,
) -> InvariantSuite:
    """Shell: build the suite, write it, and roll it back if it does not compile.

    The harness lands inside the target's own ``test`` tree, so emitting
    Solidity that does not build breaks **every** test in the workspace, not
    just this suite (#3301). Trusting the template is what produced exactly that
    twice: a ``target`` declared with no import for its type, and an import of
    ``forge-std/StdInvariant.sol`` against a vendored forge-std that predates
    the file. So the generator compiles what it wrote and removes it on failure
    rather than leaving a broken build behind. (#3313)

    *pragma* empty means "read it off the target", which is what every caller
    wants and none of them used to do. It defaulted to the literal ``^0.8.0``
    here, in the argparse flag and in the MCP signature, so all five generated
    files carried ``pragma ^0.8.0`` and ``import "forge-std/Test.sol"`` no
    matter what the target declared. On a ``^0.6.0`` target that is five files
    that cannot compile, written into the target's own test tree — and the
    ``verify``/roll-back guard below does not catch it, because
    :func:`verify_build` returns success when the target has no ``foundry.toml``
    to build. The renderers were never the problem: they already thread *pragma*
    through :func:`needs_shim` / :func:`test_import` and emit the pre-0.8 shim
    correctly. Nothing resolved the value. (#3728)
    """
    from audit_core.foundry_env import compatible_pragma, target_pragma
    from audit_core.runner import log

    dest = test_dir or audit_core_test_dir(repo)

    # Resolve what the templates cannot guess: where the target type is
    # declared, and whether this repo's forge-std has StdInvariant at all.
    raw = consolidated.get("invariants") if isinstance(consolidated, Mapping) else None
    entries = [e for e in raw if isinstance(e, Mapping)] if isinstance(raw, list) else []
    # Gate here too, not only inside `build`: the target type, the imports and
    # the binder types are all inferred from the properties that will actually be
    # encoded, so inferring them from a pool that still holds the dropped
    # candidates would type the fixture against a property the suite never emits.
    # (#3369)
    entries, _gate = gate_entries(entries, discharge)
    # Every type the target itself declares, so a fixture binding can never
    # shadow one and a caller-supplied `target_type` can be validated against
    # them (#3592), plus the contract-typed state variables a multi-contract
    # invariant names as receivers (#3705). Read once: `gather_sources` walks
    # the tree.
    target_sources = _target_sources(repo)
    declared = declared_type_names(target_sources)
    instances = instance_types(target_sources)
    props, _skipped = encodable(entries, instance_map=instances)
    # Locus first (a p2/p5 entry names its contract), then the members the
    # properties actually call — a finding-derived property has no locus. The
    # two are ARBITRATED rather than ordered: one entry's locus used to outvote
    # 63 expressions calling members that type does not have. (#3762)
    inferred = target_type or resolve_target_type(repo, entries, props)

    # The harness shares a compilation unit with the CONTRACT UNDER TEST, so its
    # pragma comes from that contract's own source — the rule the sibling
    # generators already follow via `_compatible_pragma(source_text)`. Falling
    # back to `target_pragma(repo)`, which adopts whichever source it reads
    # first, is only right for a single-pragma project: on a mixed tree (a 0.8.6
    # pool beside a 0.7.6 AMM) it picks alphabetically, and every type at the
    # other pragma then reads as cross-pragma and loses its properties. Resolved
    # with `pragma=""` so the lookup does not filter on the value being derived.
    # (#3728)
    if not pragma and inferred:
        located = find_type_source(repo, inferred, pragma="")
        if located is not None:
            pragma = compatible_pragma(
                located.read_text(encoding="utf-8", errors="replace"),
            )
    pragma = pragma or target_pragma(Path(repo))

    target_import = ""
    if inferred:
        source = find_type_source(repo, inferred, pragma=pragma)
        if source is not None:
            target_import = relative_import(dest, source)

    members = public_members(repo, inferred)
    # A ghost accessor that reads a member of some OTHER contract is refused
    # here, where the bound contract is finally known. (#3737)
    foreign = foreign_accessor_members(repo, entries, inferred, members)
    if foreign:
        log(PHASE, f"refusing {len(foreign)} ghost-accessor member(s) that "
                   f"{inferred} does not have: "
                   + ", ".join(f"{m} ({owner})" for m, owner in sorted(
                       foreign.items())))
    # Every non-target type a multi-contract property casts to has to be in
    # scope, or the expression binds and then dies at "Identifier not found".
    extra_imports: list[tuple[str, str]] = []
    # A type whose every declaration is pinned outside the harness's own pragma
    # cannot be imported at all: solc rejects the unit with "Found incompatible
    # versions" and the failure is not per-property, so no subset search can
    # recover from it. Dropping the properties that need such a type turns a
    # whole-suite loss into a handful of recorded skips. (#3484)
    unimportable: dict[str, str] = {}
    for name in named_types(props, inferred):
        source = find_type_source(repo, name, pragma=pragma)
        if source is None:
            continue
        found = source_pragma(source)
        if not pragma_compatible(pragma, found):
            unimportable[name] = found
            continue
        path = relative_import(dest, source)
        # The TYPE travels with the path so the emitted import can be named,
        # which is what stops a bare import re-exporting the target's own
        # `console` alongside forge-std's. (#3422)
        if path and path != target_import and not any(
            e[1] == path for e in extra_imports
        ):
            extra_imports.append((name, path))
    cross_pragma = _cross_pragma_ids(props, unimportable, pragma) if unimportable else {}
    if cross_pragma:
        log(PHASE, f"{len(cross_pragma)} property/properties reference a type "
                   f"no declaration of which compiles under pragma {pragma}: "
                   + ", ".join(sorted(unimportable)))

    # Type the free names from the callees' own signatures rather than from
    # their spelling: `MasterDeployer(md).setBarFee(fee)` says what `fee` is.
    # The name heuristic in `free_bindings` is the fallback for whatever no
    # call site constrains. (#3312)
    expressions = [str(e.get("expression") or "") for e in entries]
    type_hints = resolve_binder_types(repo, expressions, target_type=inferred)
    ghost_hints = ghost_types(
        expressions, type_hints,
        resolve_return_types(repo, expressions, target_type=inferred))

    # A binding somebody already wrote wins: emitting a second, reverting one
    # would turn a working suite red. (#3705)
    binder = find_concrete_binding(repo)
    emit_binding = binder is None
    binding_path = ""
    if binder is not None:
        with contextlib.suppress(ValueError):
            binder = binder.relative_to(repo)
        binding_path = str(binder)
        log(PHASE, f"the suite is already bound by {binding_path}, so the "
                   f"reverting stub is not emitted")

    # The generated StdInvariant shim declares `targetInterface` itself, so the
    # only StdInvariant that cannot express it is a REAL forge-std predating it.
    # (#3861)
    std_invariant = has_std_invariant(repo)
    target_interface = has_target_interface(repo) if std_invariant else True

    def _make(exclude: frozenset[str]) -> tuple[InvariantSuite, dict[str, str]]:
        suite, srcs = build(
            consolidated, target_type=inferred, pragma=pragma,
            target_import=target_import, std_invariant=std_invariant,
            target_interface=target_interface,
            members=members, extra_imports=extra_imports,
            exclude_ids=exclude | frozenset(cross_pragma),
            type_hints=type_hints, ghost_hints=ghost_hints, discharge=discharge,
            declared_types=declared, instance_map=instances,
            foreign_accessors=foreign,
            emit_binding=emit_binding, binding_path=binding_path,
        )
        suite.skipped = list(suite.skipped) + [
            {"id": pid, "reason": f"dropped: {why}", "evidence": ""}
            for pid, why in sorted(cross_pragma.items())
        ]
        return suite, srcs

    result, sources = _make(frozenset())
    if not sources:
        log(PHASE, "no encodable properties, so no harness was written")
        log(PHASE, result.notes)
        return result

    # NOTE: no forge-std emission gate here, deliberately. The sibling
    # generators (`scenario_seeds`, `halmos_harness`) refuse to write when
    # forge-std does not resolve, because they have no compile check of their
    # own. This one does: `verify_build` + `_isolate_compiling_subset` below
    # remove the files when the import does not resolve, and the compiler is a
    # better authority than `foundry_env.forge_std_available`, which is a
    # heuristic (it greps for `lib/forge-std` and remappings, and cannot see a
    # `libs` path or a parent workspace). Blocking on the heuristic would
    # silently disable the whole p5 suite wherever it guesses wrong — a worse
    # failure than the one it prevents. Where the compile check cannot run at
    # all (no `foundry.toml`) nothing compiles these files either, so an
    # unresolvable import there is inert rather than build-breaking. The pragma
    # above is different in kind: it is read off the target's own sources and is
    # provable without a compiler. (#3728)
    dest.mkdir(parents=True, exist_ok=True)
    written = _write_sources(dest, sources)
    result.testDir = str(dest)
    log(PHASE, f"wrote {len(sources)} harness file(s) to {dest}")
    # Kept for the quarantine: the isolation search rebuilds `sources` many
    # times and ends holding the LAST attempt, which on total failure is the
    # empty one. The full encoded harness is what a human needs to repair.
    encoded_sources = dict(sources)

    # Three states, not two. `verify_build` answers "do not roll the harness
    # back", and it answers True both when the build passed and when no build
    # was possible; stamping `buildVerified` off that answer reported a
    # verified build for a harness nothing had compiled. A Hardhat monorepo
    # with no `foundry.toml` anywhere is the reproducing case: `forge` exists,
    # the check declines, and the artefact read `buildVerified: true,
    # buildError: ""` over five uncompilable files. (#3745)
    unavailable = build_check_reason(repo) if verify else (
        "the caller disabled the compile check (verify=False), so the "
        "generated harness was never compiled"
    )
    if unavailable:
        result.buildStatus = "not-attempted"
        result.buildNotAttemptedReason = unavailable
        result.notes = result.notes.rstrip().rstrip(".") + (
            f". The harness is UNCOMPILED: {unavailable}. Nothing has checked "
            f"that these files build, so read them as generated source to "
            f"review, not as a verified suite"
        )
        log(PHASE, f"compile check NOT ATTEMPTED: {unavailable}")
        log(PHASE, result.notes)
        return result

    if verify:
        ok, error = verify_build(repo)
        if not ok:
            # One property that does not compile used to take every other
            # property with it: the whole suite was deleted and the run reported
            # `compile-failed`, so a single bad expression among 68 good ones
            # cost all 68. These expressions are hand-authored and have never
            # been compiled before, so some *will* be wrong — which makes
            # all-or-nothing the wrong shape entirely. Isolate the offenders and
            # ship the rest. (#3312)
            log(PHASE, f"harness did not compile ({error}); isolating the "
                       f"property/properties responsible")
            # The ids `build` ACTUALLY EMITTED, not the pre-pass `props`. The
            # pre-pass calls `encodable` without `members`/`type_hints`, so it
            # encodes strictly fewer properties than `build` does -- and an id
            # missing from this list can never be put in `exclude`, so it is in
            # every candidate subset the search tries. One such property that
            # does not compile therefore fails every build, the search finds no
            # good subset at all, and the whole suite is quarantined: exactly
            # the all-or-nothing outcome the isolation pass exists to prevent.
            # On the Whitechain bridge that was 19 of 64 invisible to the search
            # and 0 properties shipped. (#3766)
            result, sources, written, rejected = _isolate_compiling_subset(
                repo, dest, _make,
                [str(p.get("id") or "") for p in result.properties] or
                [p.id for p in props],
                log,
            )
            if not sources:
                _remove(written, dest)
                return _compile_failed(
                    result, error, rejected, log,
                    sources=encoded_sources, output_dir=output_dir,
                )
            result.testDir = str(dest)
            result.buildVerified = True
            result.buildStatus = "verified"
            result.lostProperties = len(rejected)
            result.skipped = list(result.skipped) + [
                {"id": pid, "reason": f"dropped: does not compile: {err}",
                 "evidence": ""}
                for pid, err in rejected.items()
            ]
            result.buildError = error
            result.notes = (
                f"{result.encoded} property/properties compile and are shipped; "
                f"{len(rejected)} were dropped because they do not compile "
                f"(each recorded in `skipped` with the compiler's reason). "
                f"Dropping only the offenders keeps the rest of the suite, "
                f"which an all-or-nothing rollback would have discarded."
            )
            # This branch REPLACES `notes` wholesale, so the binding prose
            # `build` put there is gone by the time anyone reads it -- and on a
            # target where isolation runs every time (any suite with a
            # hand-authored expression that does not compile) that is every
            # run. The machine-readable fields survive because they live on the
            # result, but an auditor reading `notes` alone was told which
            # properties compiled and nothing about whether any of them RUN.
            # Same source as `bindingPath`/`decided`, appended rather than
            # re-derived. (#3874)
            result.notes += binding_note(result)
            log(PHASE, f"shipped {result.encoded} property/properties, "
                       f"dropped {len(rejected)} that do not compile")
            return result
        result.buildVerified = True
        result.buildStatus = "verified"

    log(PHASE, result.notes)
    return result
