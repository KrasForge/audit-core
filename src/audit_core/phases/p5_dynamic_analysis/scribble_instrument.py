"""Phase 5 - Scribble annotation instrumentation.

Fuzzing (see :mod:`invariant_harness`), symbolic execution (see
:mod:`halmos_harness`) and the Certora Prover (see :mod:`certora_spec`) each
express the protocol's invariants in a tool-specific harness or spec that runs
*alongside* the contract. Scribble instead embeds the properties **inside** the
Solidity source as ``///`` NatSpec annotations and rewrites the contract so every
annotation becomes an inline runtime check. The armed contract then breaks the
moment a property is violated under the *existing* Foundry/Echidna harness -- no
separate driver required.

This module derives Scribble annotations from the discovered invariants
(``invariants_from_artefacts`` plus the p2 threat-model invariants, seeded with
protocol-type library invariants): contract-level ``#invariant`` for global
invariants, ``#if_succeeds`` post-conditions on state-changing entry points, and
``#if_updated`` for state-variable-scoped ones, with a plain ``// TODO`` note
where no machine-checkable expression could be inferred. It renders the
annotations into an annotated copy of the source, then wraps ``scribble --arm``
with graceful degradation: the annotated source is always written, but the
instrumentation only runs when the ``scribble`` binary is on ``PATH``.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import tempfile
from pathlib import Path

from audit_core.dyn_dedupe import dedupe_dynamic_results, record_undecided
from audit_core.frontend import IMPORT_SPEC_RE
from audit_core.phases.p5_dynamic_analysis._sol_lower import (
    balanced_group,
    strip_self_casts,
    unwrap_assertions,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    P4Verdicts,
    _augment_with_library,
    invariants_from_artefacts,
    p4_verdicts,
    select_target_contract,
)
from audit_core.runner import run, save_raw

_WORKSPACE_REL_DIR = "scribble"

# A contract-level state variable declaration: a type token (or a mapping /
# array type) followed by optional visibility/mutability keywords, the variable
# name, and a terminating ``;`` (or an initialiser). The pattern alone cannot
# tell a declaration from a statement — ``return totalPooledCro;`` matches with
# ``return`` read as the type, and so does the local ``uint256 totalSupply =
# totalSupply();`` — so every consumer filters its matches through
# :func:`contract_member_spans`. (#3771)
_STATE_VAR_RE = re.compile(
    r"^[ \t]*"
    r"(?:mapping\s*\([^;{}]*\)(?:\s*\[[^\]]*\])*"
    r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\[[^\]]*\])*)"
    r"\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+"
    r"|override\s+|payable\s+)*"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:=[^;]*)?;",
    re.MULTILINE,
)


# -- contract-member level ---------------------------------------------------


#: Comments and string/character literals, which may hold braces of their own.
_NONCODE_RE = re.compile(
    r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'",
    re.DOTALL,
)


def _code_only(text: str) -> str:
    """*text* with comments and string literals blanked, offsets preserved.

    Brace counting is what decides member level, so a ``{`` inside a NatSpec
    block or a revert string would shift every subsequent depth. Blanking to
    spaces (rather than deleting) keeps every offset and line index aligned with
    the original, which the anchor search depends on.
    """
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return _NONCODE_RE.sub(_blank, text or "")


def contract_member_spans(text: str) -> list[tuple[int, int]]:
    """``(start, end)`` offsets of every region at contract-MEMBER level.

    Member level is brace depth 1: directly inside a ``contract`` / ``library``
    / ``interface`` body, and *not* inside a function, modifier, struct or enum
    body nested within it. It is the only place a state variable can be
    declared, and — for Scribble — the only place an ``#if_updated`` annotation
    may be attached.

    Without this filter ``_STATE_VAR_RE`` read ``return totalPooledCro;`` as a
    declaration of ``totalPooledCro`` (``return`` matching the type token) and
    the local ``uint256 totalSupply = totalSupply();`` as a declaration of
    ``totalSupply``. Both then behaved as state variables everywhere: they
    satisfied the bind check, they made ``_classify`` choose ``if_updated``, and
    they gave the renderer an anchor **inside a view function's body**. The
    armed file carried ``/// #if_updated ...`` above a ``return`` statement and
    ``scribble --arm`` refused the whole file with ``UnsupportedByTargetError:
    The "if_updated" annotation is not applicable inside functions`` — so no
    property was instrumented at all. (#3771)
    """
    code = _code_only(text)
    spans: list[tuple[int, int]] = []
    depth = 0
    start = -1
    for i, ch in enumerate(code):
        if ch == "{":
            depth += 1
            if depth == 1:
                start = i + 1
            elif depth == 2 and start >= 0:
                spans.append((start, i))
                start = -1
        elif ch == "}":
            depth -= 1
            if depth == 1:
                start = i + 1
            elif depth <= 0:
                if start >= 0:
                    spans.append((start, i))
                start = -1
                depth = max(depth, 0)
    if start >= 0 and depth >= 1:
        spans.append((start, len(code)))
    return spans


def at_member_level(spans: list[tuple[int, int]], offset: int) -> bool:
    """Whether *offset* falls in one of the contract-member-level *spans*."""
    return any(lo <= offset < hi for lo, hi in spans)


# -- annotation generation ---------------------------------------------------


#: A public state variable declaration, used to tell a real zero-arg getter
#: (``function totalSupply()``) from a public variable of the same name
#: (``uint256 public totalSupply``). (#2273)
_PUBLIC_MEMBER_RE = r"(?:mapping\s*\([^;{{}}]*\)|[\w.]+)(?:\[[^\]]*\])*\s+(?:public\s+)"


def _public_state_var_names(source_text: str) -> frozenset[str]:
    """Names declared as ``... public <name>`` state variables. (#2273)

    Only matches at contract-member level count: a match inside a function body
    is a statement or a local, never a state variable. (#3771)
    """
    if not source_text:
        return frozenset()
    spans = contract_member_spans(source_text)
    return frozenset(
        m.group("name") for m in _STATE_VAR_RE.finditer(source_text)
        if "public" in m.group(0) and at_member_level(spans, m.start())
        and m.group("name") not in ("memory", "storage", "calldata", "returns")
    )


def _uncallable_member(expr: str, public_vars: frozenset[str]) -> str:
    """The first ``name(...)`` in *expr* that names a public state variable.

    ``_scribble_expression`` strips the ``target.`` handle, so
    ``target.balanceOf(x)`` becomes ``balanceOf(x)``. Injected INSIDE the
    contract that is a call — but a public *state variable* is not callable
    (``balanceOf`` is a mapping, ``totalSupply`` a uint256), and the armed source
    never compiles: ``TypeError: This expression is not callable``. Since
    essentially every ERC20 uses the public-variable form, the whole scribble
    lane produced nothing for the most common target shape. (#2273)
    """
    for m in re.finditer(r"\b(\w+)\s*\(", expr):
        if m.group(1) in public_vars:
            return m.group(1)
    return ""


def _scribble_expression(expr: str) -> str:
    """Best-effort rewrite of a Solidity assertion into a Scribble expression.

    Discovered invariant expressions are written against a Solidity harness
    handle (``target.totalAssets()``); a Scribble annotation lives *inside* the
    contract, so members are referenced bare and the contract's own address is
    ``address(this)``. Stripping only the ``target.``/``t.`` handle left
    ``target`` undefined wherever it was not a member-access qualifier -- the
    router invariant ``address(target).balance == 0`` survived, so ``scribble
    --arm`` failed to compile the armed contract (#1138). We therefore resolve
    ``address(target|t)`` to ``address(this)``, strip a leading ``target.`` /
    ``t.`` handle so members land bare, and bind any residual bare ``target`` to
    ``address(this)``. An existing ``address(this)`` is already valid in-contract
    and is left untouched; anything more exotic is left for the reviewer.
    """
    s = re.sub(r"\baddress\(\s*(?:target|t)\s*\)", "address(this)", expr)
    s = re.sub(r"\b(?:target|t)\.", "", s)
    s = re.sub(r"\btarget\b", "address(this)", s)
    return s.strip()


def read_public_vars_directly(expr: str, public_vars: frozenset[str]) -> str:
    """``totalSupply()`` → ``totalSupply``, ``balanceOf(a)`` → ``balanceOf[a]``.

    Solidity synthesises a getter for a public state variable, so protocol
    notation calls it -- but in-contract the variable itself is in scope and the
    getter is not, giving ``TypeError: This expression is not callable``.
    ``_uncallable_member`` already detected this exactly and turned it into a
    TODO whose text told the reader to make this very substitution. Doing it is
    strictly better than describing it, and essentially every ERC20 uses the
    public-variable form. (#2273, #3486)
    """
    if not expr or not public_vars:
        return expr
    out = expr
    for name in sorted(public_vars, key=len, reverse=True):
        pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
        while True:
            m = pattern.search(out)
            if m is None:
                break
            inner, end = balanced_group(out, m.end() - 1)
            if inner is None:
                break
            arg = inner.strip()
            replacement = name if not arg else f"{name}[{arg}]"
            out = out[:m.start()] + replacement + out[end:]
    return out


def lower_to_scribble(
    expr: str, *, members: set[str], public_vars: frozenset[str],
) -> str:
    """The full Solidity-expression → scribble-body lowering. (#3486)

    Four steps, in this order: resolve the harness handle, unwrap the assertion
    statements into one boolean, drop casts back to the armed contract, and read
    public state variables directly rather than through their synthesised
    getter. Each was independently the reason an invariant became prose.
    """
    lowered = _scribble_expression(expr)
    lowered = unwrap_assertions(lowered)
    lowered = strip_self_casts(lowered, members)
    return read_public_vars_directly(lowered, public_vars).strip()


#: Identifiers Solidity provides inside a contract body. Anything else an
#: annotation names must be a member of the contract, or the armed source does
#: not compile — and `scribble --arm` then instruments nothing at all.
_SOL_BUILTINS = frozenset({
    "this", "msg", "block", "tx", "now", "super", "type", "abi",
    "address", "bool", "string", "bytes", "true", "false",
    "keccak256", "sha256", "ripemd160", "ecrecover", "addmod", "mulmod",
    "require", "assert", "revert", "selfdestruct", "gasleft", "blockhash",
    "unchecked", "new", "delete", "forall", "old", "let", "in", "if", "else",
    "uint", "int", "sum", "unchecked_sum",
})
_SOL_TYPE_RE = re.compile(r"^(?:u?int\d*|bytes\d+)$")
_SCRIBBLE_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")


def unbound_in_contract(expr: str, known: set[str]) -> list[str]:
    """Names *expr* uses that are neither contract members nor Solidity builtins.

    The scribble lane derived ONE annotation from 59 invariants, and that one
    named ``token`` and ``spender`` — free identifiers with no binder anywhere.
    ``scribble --arm`` therefore instrumented nothing and reported ``result:
    "skip"``. Scribble is the cheapest of the four formal tools and the only one
    needing no solver, so contributing zero properties there is a large loss for
    a small defect. Degrading the expression to a TODO says why, and keeps the
    other annotations armable. (#3430, shares its root cause with #3428)
    """
    if not expr:
        return []
    out: list[str] = []
    for m in _SCRIBBLE_IDENT_RE.finditer(expr):
        name = m.group(1)
        if name in _SOL_BUILTINS or _SOL_TYPE_RE.match(name) or name in known:
            continue
        if m.start() and expr[m.start() - 1] == ".":
            continue          # a member of something already checked
        if name not in out:
            out.append(name)
    return out


_FUNC_DECL_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


def declared_member_names(source_text: str) -> set[str]:
    """Every function and state-variable name the source declares.

    The bind check needs the contract's own surface, and ``entry_points`` alone
    is not it: a caller may pass none, and a ``view`` getter is filtered out of
    the state-changing set the classifier uses. Reading the source is what makes
    the check reject only genuinely unbound names. (#3430)
    """
    if not source_text:
        return set()
    return ({m.group(1) for m in _FUNC_DECL_RE.finditer(source_text)}
            | set(extract_state_vars(source_text))
            | set(_public_state_var_names(source_text)))


def extract_state_vars(source_text: str) -> list[str]:
    """Extract contract-level state-variable names from Solidity source.

    Best-effort regex scan used to scope ``#if_updated`` annotations; returns the
    declared names in source order, de-duplicated.

    Matches inside a function/modifier/struct body are dropped: those are
    statements and locals, and treating them as state variables anchored an
    ``#if_updated`` inside a function body, which scribble rejects outright.
    (#3771)
    """
    names: list[str] = []
    seen: set[str] = set()
    spans = contract_member_spans(source_text)
    for m in _STATE_VAR_RE.finditer(source_text):
        if not at_member_level(spans, m.start()):
            continue
        name = m.group("name")
        # Solidity keywords that can look like a declaration tail.
        if name in ("memory", "storage", "calldata", "returns"):
            continue
        if name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def _annotation_text(kind: str, ident: str, expr: str) -> str:
    """Render one ``///`` Scribble annotation line for *kind*/*expr*.

    The whole annotation must stay on a single ``///`` line and the ``{:msg
    "..."}`` tag is a double-quoted string literal, so both interpolations are
    sanitized first (#1831). The *ident* has any whitespace runs (incl. ``\\r`` /
    ``\\n``) collapsed to a single space -- a newline would break the annotation
    across two physical lines and ``scribble --arm`` would silently drop the
    property (mirrors the *expr* collapse and the sibling Certora fix) -- and then
    its ``\\`` and ``"`` escaped -- an unescaped quote would close the tag early
    and yield a malformed ``{:msg "foo"bar"}``. The *expr* has any newlines
    collapsed to a single space (a newline would break the annotation across
    lines) and its ``;`` dropped (a stray ``;`` would terminate the annotation
    before the trailing one). Without this, ``scribble --arm`` fails to compile
    the armed contract and the property is silently lost.
    """
    safe_ident = (
        re.sub(r"\s+", " ", str(ident)).strip()
        .replace("\\", "\\\\").replace('"', '\\"')
    )
    safe_expr = re.sub(r"\s+", " ", str(expr).replace(";", " ")).strip()
    tag = '{:msg "' + safe_ident + '"}'
    return f"/// #{kind} {tag} {safe_expr};"


def _classify(
    inv: Invariant,
    state_changing: set[str],
    state_vars: set[str],
) -> tuple[str, str]:
    """Pick the Scribble annotation kind + target for a discovered invariant.

    An invariant whose id/description names a state-changing entry point becomes
    an ``#if_succeeds`` post-condition on that function; one that names a state
    variable becomes an ``#if_updated`` check on that variable; everything else
    is a contract-level ``#invariant``. Returns ``(kind, target)`` where *target*
    is the function/variable name, or ``""`` for the contract scope.

    *state_vars* must hold only variables declared in the target's OWN file, at
    contract-member level: ``#if_updated`` has to be written on the declaration,
    and the renderer can only write into that file. A variable the target
    inherits from a base in another file is real, but unanchorable here, so it
    falls through to a contract-level ``#invariant`` — checked after every
    public function rather than on every write, which is weaker in timing and is
    what scribble can actually instrument. (#3771)
    """
    haystack = f"{inv.id} {inv.description}".lower()
    for name in sorted(state_changing, key=len, reverse=True):
        if re.search(rf"\b{re.escape(name.lower())}\b", haystack):
            return "if_succeeds", name
    for var in sorted(state_vars, key=len, reverse=True):
        if re.search(rf"\b{re.escape(var.lower())}\b", haystack):
            return "if_updated", var
    return "invariant", ""


def generate_annotations(
    invariants: list[Invariant],
    entry_points: list[EntryPoint],
    contract: str,
    state_vars: list[str] | None = None,
    source_text: str = "",
    verdicts: P4Verdicts | None = None,
    inherited_text: str = "",
) -> dict:
    """Derive a manifest of Scribble annotations from the discovered invariants.

    Each invariant carrying a machine-checkable expression becomes a
    contract-level ``#invariant``, an ``#if_succeeds`` post-condition on a
    state-changing entry point, or an ``#if_updated`` state-variable check,
    depending on what its id/description references. Expressionless invariants
    become plain ``// TODO`` notes anchored to the contract, so the reviewer can
    still see what was intended. The returned manifest is consumed by
    :func:`render_annotated_source`.

    *inherited_text* is the concatenated source of the base contracts the target
    inherits, which :func:`inherited_source_text` resolves through the import
    closure. An annotation lives inside the derived contract, where every base
    member is in scope — so reading the vocabulary from the target's own file
    alone reported inherited members as undeclared and degraded correct
    properties to TODOs, and read an inherited *public state variable* as a
    call. On the reported target both names of the single derived annotation
    (``totalSupply`` from ``ERC20Upgradeable``, ``totalPooledCro`` from
    ``LiquidCroStorage``) came from a base. (#3772)
    """
    sc_names = {
        ep.name for ep in entry_points if ep.mutability not in ("view", "pure")
    }
    svars = set(state_vars or [])
    public_vars = (
        _public_state_var_names(source_text)
        | _public_state_var_names(inherited_text)
    )

    declared = declared_member_names(source_text) | declared_member_names(
        inherited_text)
    known = (
        sc_names | svars | public_vars
        | {ep.name for ep in entry_points} | declared
    )

    annotations: list[dict] = []
    armed = 0
    todo = 0
    for inv in invariants:
        # Lower into scribble's own language BEFORE judging bindability. The
        # rejections below are all correct about the *lowered* form; run against
        # the raw Solidity they rejected every invariant that carried a real
        # assertion, which on the reported target was all 111. (#3486)
        expr = lower_to_scribble(
            inv.expression, members=known, public_vars=public_vars,
        )
        # A rewritten member that names a public STATE VARIABLE is not callable
        # in-contract, so the armed source would not compile and the whole
        # scribble lane would produce nothing. Degrade that invariant to a TODO
        # instead of emitting an annotation that breaks the build. (#2273)
        bad_member = _uncallable_member(expr, public_vars) if expr else ""
        if bad_member:
            annotations.append({
                "kind": "todo",
                "target": contract,
                "id": inv.id,
                "expr": "",
                "text": (
                    f"// TODO: Scribble annotation for '{inv.id}' references "
                    f"'{bad_member}', a public state variable. In-contract it is "
                    f"not callable, so rewrite the expression to read it directly "
                    f"(e.g. {bad_member} or {bad_member}[key])."
                ),
            })
            todo += 1
            continue
        if not expr:
            desc = inv.description.replace("\n", " ").strip() or inv.id
            annotations.append({
                "kind": "todo",
                "target": contract,
                "id": inv.id,
                "expr": "",
                "text": f"// TODO: Scribble annotation for '{inv.id}': {desc}",
            })
            todo += 1
            continue
        # An expression naming something the contract does not have does not
        # compile once armed, and one such annotation stops scribble
        # instrumenting the file at all. (#3430)
        unbound = unbound_in_contract(expr, known)
        if unbound:
            annotations.append({
                "kind": "todo",
                "target": contract,
                "id": inv.id,
                "expr": "",
                "text": (
                    f"// TODO: Scribble annotation for '{inv.id}' names "
                    f"{', '.join(unbound)}, which {contract} does not declare "
                    f"and Solidity does not provide. Bind them (or rewrite "
                    f"against members that exist) and re-run."
                ),
            })
            todo += 1
            continue
        refuted = verdicts.refuted_by(inv.id) if verdicts is not None else ""
        if refuted:
            # p4 already checked this property and recorded that it does NOT
            # hold, so arming it instruments a known counterexample. (#3429)
            annotations.append({
                "kind": "todo",
                "target": contract,
                "id": inv.id,
                "expr": "",
                "text": (
                    f"// p4: REFUTED by {refuted} - '{inv.id}' was hand-checked "
                    f"and does not hold, so the assertion below is expected to "
                    f"fire. Not armed; uncomment only to reproduce it."
                ),
            })
            todo += 1
            continue
        kind, target = _classify(inv, sc_names, svars)
        annotations.append({
            "kind": kind,
            "target": target or contract,
            "id": inv.id,
            "expr": expr,
            "text": _annotation_text(kind, inv.id, expr),
        })
        armed += 1

    return {
        "contract": contract,
        "annotations": annotations,
        "count": armed,
        "todoCount": todo,
        "invariants": [inv.id for inv in invariants],
    }


# -- source rendering --------------------------------------------------------


def _contract_span(text: str, contract: str) -> tuple[int, int]:
    """``(start, end)`` offsets of *contract*'s body in *text*, else the whole text.

    Anchors were searched across the WHOLE source, so an ``#if_succeeds`` could
    land on a bodyless ``interface IERC20 { function transfer(...) external; }``
    declared above the target — ``scribble --arm`` then errors or instruments the
    wrong contract, and the property silently never guards the target. Scoping
    the search to the target's own body fixes both that and the sibling
    function-local variable case. (#2272)
    """
    m = re.search(
        rf"^[ \t]*(?:abstract\s+)?contract\s+{re.escape(contract)}\b[^{{]*\{{",
        text, re.MULTILINE,
    )
    if m is None:
        return 0, len(text)
    depth = 0
    for i in range(m.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return m.start(), i + 1
    return m.start(), len(text)


def _insert_above(
    text: str, pattern: str, lines: list[str], span: tuple[int, int] | None = None,
    *, member_level: bool = False,
) -> str:
    """Insert *lines* (with matched indentation) above the first *pattern* hit.

    *span*, when given, restricts the search to ``text[start:end]`` so an anchor
    outside the target contract is never chosen. (#2272)

    *member_level* additionally requires the anchor to sit directly in the
    contract body rather than inside a function/modifier/struct body — the
    condition a state-variable anchor must meet, and the one whose absence put
    an ``#if_updated`` above a ``return`` statement. (#3771)
    """
    rx = re.compile(pattern, re.MULTILINE)
    start, end = span or (0, len(text))
    spans = contract_member_spans(text) if member_level else []
    m = rx.search(text, start, end)
    while m is not None and member_level and not at_member_level(spans, m.start()):
        m = rx.search(text, m.end(), end)
    if m is None:
        return text
    indent = m.groupdict().get("indent") or ""
    block = "".join(f"{indent}{line}\n" for line in lines)
    return text[: m.start()] + block + text[m.start():]


def _statevar_pattern(var: str) -> str:
    return (
        r"^(?P<indent>[ \t]*)"
        r"(?:mapping\s*\([^;{}]*\)(?:\s*\[[^\]]*\])*"
        r"|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\[[^\]]*\])*)"
        r"\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+"
        r"|override\s+|payable\s+)*"
        rf"{re.escape(var)}\s*(?:=[^;]*)?;"
    )


def render_annotated_source(source_text: str, annotations: dict) -> str:
    """Insert the ``///`` Scribble annotations above the relevant declarations.

    Contract-level ``#invariant`` / ``// TODO`` lines go above the ``contract``
    declaration; ``#if_succeeds`` lines above their ``function`` declaration; and
    ``#if_updated`` lines above their state-variable declaration. Insertion is
    best-effort by regex: an annotation whose anchor cannot be located is
    silently skipped rather than corrupting the source.

    The contract-level block is ordered TODOs first, ``///`` annotations last.
    A doc comment binds to a declaration only as an UNBROKEN run of ``///``
    lines immediately above it, and the two kinds were emitted interleaved in
    manifest order — so a plain ``// TODO`` between two ``#invariant`` lines
    split the block and everything above the split was dropped. scribble
    reported ``Found 1 annotations`` where three were written, exited 0, and the
    lost two were never mentioned again. On a target where most invariants
    degrade to TODOs, nearly every ``#invariant`` was lost this way. (#3777)
    """
    contract = annotations.get("contract", "")
    todo_lines: list[str] = []
    invariant_lines: list[str] = []
    func_map: dict[str, list[str]] = {}
    var_map: dict[str, list[str]] = {}
    for ann in annotations.get("annotations", []):
        kind = ann["kind"]
        text = ann["text"]
        if kind == "todo":
            todo_lines.append(text)
        elif kind == "invariant":
            invariant_lines.append(text)
        elif kind == "if_succeeds":
            func_map.setdefault(ann["target"], []).append(text)
        elif kind == "if_updated":
            var_map.setdefault(ann["target"], []).append(text)

    contract_lines = todo_lines + invariant_lines

    out = source_text
    # Every anchor is resolved inside the TARGET contract's body. The span is
    # recomputed after each insertion because the offsets shift. (#2272)
    for name, lines in func_map.items():
        out = _insert_above(
            out, rf"^(?P<indent>[ \t]*)function\s+{re.escape(name)}\b", lines,
            _contract_span(out, contract))
    for name, lines in var_map.items():
        out = _insert_above(
            out, _statevar_pattern(name), lines, _contract_span(out, contract),
            member_level=True)
    if contract_lines:
        out = _insert_above(
            out,
            rf"^(?P<indent>[ \t]*)(?:abstract\s+)?contract\s+"
            rf"{re.escape(contract)}\b",
            contract_lines,
        )
    return out


# -- invoking scribble -------------------------------------------------------


def metadata_rel() -> Path:
    """Where the instrumentation metadata is written, relative to the repo."""
    return Path(_WORKSPACE_REL_DIR) / "instrumentation-metadata.json"


def _arm_argv(repo: Path, entry_rel: str) -> list[str]:
    """The ``scribble --arm`` argv for the staged *entry_rel*.

    ``--arm`` is defined only for ``--output-mode files``: it swaps each
    ``Foo.sol.instrumented`` with its original. scribble's DEFAULT mode is
    ``flat``, which prints one flattened instrumented source to stdout and
    writes nothing — so ``scribble --arm <file>`` exited 0, changed no file, and
    the wrapper recorded ``result: "pass"``. A formal lane reporting a pass
    while nothing on disk was instrumented is the worst of the shapes here,
    because it is the one nobody investigates. ``--utils-output-path`` is
    required alongside it.

    Two more arguments the wrapper never passed, each of which stops scribble
    before it reads a single annotation:

    ``--instrumentation-metadata-file``
        scribble writes a src-to-src map beside the *project root*, and detects
        that root from a ``package.json`` / ``.git`` above the file it is given.
        The staged workspace has neither, so it exits with ``Unable to detect
        project root to place instrumentation metadata file`` — a failure that
        has nothing to do with the target and cannot be avoided by the operator.

    ``--path-remapping``
        scribble does not read ``remappings.txt``; #3603 wrote one into the
        workspace for a reader that does not exist. Without the mapping on the
        command line the staged source stops at ``Couldn't find
        @openzeppelin/…``. The targets point at the STAGED mirror of each
        dependency, so an ``--arm`` (which rewrites in place) can never reach
        the target's own tree — the target is evidence and stays read-only.
    (#3774)
    """
    repo = Path(repo)
    argv = [
        "scribble", "--arm", entry_rel,
        "--output-mode", "files",
        "--utils-output-path", _WORKSPACE_REL_DIR,
        "--instrumentation-metadata-file", str(metadata_rel()),
    ]
    remap = ";".join(
        f"{prefix}={_WORKSPACE_REL_DIR}/{target}/"
        for prefix, target in _remap_pairs(repo)
    )
    if remap:
        argv += ["--path-remapping", remap]
    return argv


def armed_property_count(repo: Path) -> int | None:
    """How many properties the arm actually instrumented, per scribble's metadata.

    scribble's stdout counts annotation *comments*, not properties: three
    ``#invariant`` lines in one doc block above a contract are reported as
    ``Found 1 annotations``. The instrumentation metadata's ``propertyMap`` is
    the per-property record, so it is the number a formal lane can quote.
    ``None`` when there is no readable metadata. (#3777)
    """
    import json

    meta = Path(repo) / metadata_rel()
    try:
        data = json.loads(meta.read_text(errors="replace"))
    except (OSError, ValueError):
        return None
    entries = data.get("propertyMap")
    return len(entries) if isinstance(entries, list) else None


def scribble_env() -> dict[str, str]:
    """The compiler-cache location scribble's bundled solc-typed-ast needs.

    solc-typed-ast caches downloaded solc binaries in ``.compiler_cache`` inside
    its own package directory. For the documented install (``npm install -g
    eth-scribble``) that directory is root-owned, so every arm dies at
    ``EACCES: permission denied, mkdir '/usr/local/lib/node_modules/
    eth-scribble/node_modules/solc-typed-ast/.compiler_cache'`` before parsing
    anything. ``SOL_AST_COMPILER_CACHE`` redirects it — and the operator cannot
    set it themselves, because ``child_env`` builds the child's environment by
    allowlist (#2878) and drops any variable no tool declared. So the wrapper
    both chooses a writable location and declares it, the same shape as
    ``semgrep_env``. An explicit setting in the parent environment still wins.
    (#3775)
    """
    cache = os.environ.get("SOL_AST_COMPILER_CACHE", "").strip()
    if not cache:
        root = os.environ.get("XDG_CACHE_HOME", "").strip() or str(
            Path.home() / ".cache")
        cache = str(Path(root) / "audit-core" / "scribble-compilers")
    try:
        Path(cache).mkdir(parents=True, exist_ok=True)
    except OSError:
        cache = str(Path(tempfile.gettempdir()) / "audit-core-scribble-compilers")
        with contextlib.suppress(OSError):
            Path(cache).mkdir(parents=True, exist_ok=True)
    return {"SOL_AST_COMPILER_CACHE": cache}


# -- run integration ---------------------------------------------------------

_INSTRUMENTED_RE = re.compile(
    r"[Ii]nstrumented\s+(?P<count>\d+)\s+annotation", re.IGNORECASE)
#: What scribble 0.7.x actually prints on a successful arm: ``Found 1
#: annotations in 1 different files.`` It never prints "Instrumented N
#: annotations", so a run that armed every property reported ``armed 0
#: annotation(s)`` — the same sentence as a run that armed none. (#3776)
_FOUND_RE = re.compile(
    r"[Ff]ound\s+(?P<count>\d+)\s+annotation", re.IGNORECASE)
#: A line scribble itself emits as an error, EXCLUDING a Solidity ``error
#: Foo();`` declaration. Under each ``ParserError`` scribble echoes the source
#: region it choked on, and a file-level custom error is declared at column 0 as
#: ``error AccountInAuction();`` — which this pattern matched. On a target whose
#: pragma scribble cannot parse, the harvested "errors" were therefore the
#: TARGET's own declarations, and they outranked the real diagnostic in
#: :func:`arm_failure_diagnostic`: the recorded ``skippedReason`` named two
#: innocent lines of the audited contract as the cause of the failed arm, and
#: gave the operator nothing to act on. (#3883)
_ERROR_RE = re.compile(
    r"^\s*(?:error|Error|ERROR)\b(?!\s+[A-Za-z_]\w*\s*\().*", re.MULTILINE)

#: A COMPILER diagnostic, wherever it starts on the line. scribble prints
#: ``ParserError: …`` under a ``Compile errors encountered:`` header for its
#: bundled 0.8.x solcjs, and ``<file>:<line>:<col>: ParserError: …`` for each
#: older compiler it then falls back to. Neither form begins with "error", so
#: ``_ERROR_RE`` is blind to both — which is why the echoed source outranked
#: them. The list of names is solc's own and deliberately closed: an unknown
#: diagnostic falls through to ``_ERROR_RE`` and then to the output tail, the
#: behaviour that was already there. (#3883)
_COMPILE_ERROR_RE = re.compile(
    r"^.*?(?:Compile errors encountered"
    r"|(?:ParserError|TypeError|DeclarationError|SyntaxError"
    r"|DocstringParsingError|UnimplementedFeatureError|InternalCompilerError"
    r"|CompilerError|CompileFailedError|FatalError)\s*:).*$",
    re.MULTILINE,
)


def compile_error_lines(text: str) -> list[str]:
    """The compiler diagnostics in *text*, de-duplicated, in order. (#3883)

    scribble retries a source it cannot parse against every compiler it bundles
    (0.8.29, 0.7.6, 0.6.12, 0.5.17, 0.4.26) and reprints the same
    ``ParserError`` for each, once per file. De-duplicating keeps the first
    distinct sentences rather than five restatements of one.
    """
    seen: list[str] = []
    for line in _COMPILE_ERROR_RE.findall(text or ""):
        stripped = line.strip()
        if stripped and stripped not in seen:
            seen.append(stripped)
    return seen


def parse_scribble_output(text: str) -> dict:
    """Extract the armed-annotation count and any errors from ``scribble`` output.

    Returns ``{"instrumented": int, "errors": [...lines]}``. The count is taken
    from an ``Instrumented N annotations`` line, else from the ``Found N
    annotations`` line scribble 0.7.x prints (0 when neither is present); error
    lines are captured so a failed arm can be surfaced.
    """
    instrumented = 0
    m = _INSTRUMENTED_RE.search(text) or _FOUND_RE.search(text)
    if m:
        instrumented = int(m.group("count"))
    errors = [line.strip() for line in _ERROR_RE.findall(text) if line.strip()]
    return {"instrumented": instrumented, "errors": errors}


def arm_failure_diagnostic(text: str, returncode: int, parsed: dict) -> str:
    """Why an arm that FAILED failed, in scribble's own words. (#3758)

    A scribble that dies before it parses anything says so on stderr and exits
    non-zero, and the wrapper threw that sentence away: it kept only
    ``instrumented`` (0, because the count line was never printed) and
    ``_ERROR_RE`` matches lines *beginning* with "error", which the two
    failures seen on a real host do not::

        EACCES: permission denied, mkdir '<node_modules>/solc-typed-ast/.compiler_cache'
        Unable to detect project root to place instrumentation metadata file.

    So a tool that never looked at the annotations reported the same 0 as a
    tool that looked and found nothing to arm. Read the errors when the regex
    caught them, else the tail of the tool's output verbatim — this string is
    the only copy of the diagnostic that outlives the process.

    A COMPILER diagnostic outranks anything ``_ERROR_RE`` matched, because the
    two are not peers: ``ParserError: Source file requires different compiler
    version`` is the arm's cause, while ``_ERROR_RE`` harvests loose lines and
    used to harvest the target's own ``error Foo();`` declarations out of the
    source region scribble echoes beneath that ParserError. The rule this
    docstring already stated — scribble's own words, not the target's — needs
    the ordering to hold it. (#3883)
    """
    compile_errors = compile_error_lines(text)
    if compile_errors:
        return "; ".join(compile_errors[:3])[:600]
    if parsed.get("errors"):
        return "; ".join(str(e) for e in parsed["errors"][:3])
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    if lines:
        return "; ".join(lines[-3:])[:600]
    return f"scribble --arm exited {returncode} and printed nothing"


def write_annotated_source(
    repo: Path, contract: str, annotated: str, source_rel: str = "",
) -> str:
    """Write the annotated Solidity under ``scribble/`` and return its rel path.

    The copy MIRRORS the original file's path under the workspace
    (``scribble/src/vault/Vault.sol`` for ``src/vault/Vault.sol``). Flattening it
    to ``scribble/<Contract>.sol`` discarded the source's directory depth, so
    every relative import resolved from the wrong directory —
    ``import "../interfaces/IFoo.sol"`` became ``/interfaces/IFoo.sol``, which
    does not exist, and ``scribble --arm`` failed to parse the file so no
    annotation was ever instrumented. (#2274)
    """
    repo = Path(repo)
    rel_source = (source_rel or f"{contract}.sol").lstrip("/")
    rel = f"{_WORKSPACE_REL_DIR}/{rel_source}"
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_text(annotated)
    return rel


#: Any Solidity import, whatever its form (`import "x";`, `import {A} from "x";`)
#: and however many lines it spans. This used to be a byte-identical COPY of the
#: frontend's pattern, and both copies excluded newlines -- so the staged closure
#: never asked for a dependency imported with a multi-line brace list, and
#: `scribble --arm` failed the whole workspace on the missing file. One
#: definition now, in the structural frontend, so the pair cannot drift. (#3800)
_IMPORT_SPEC_RE = IMPORT_SPEC_RE


def _remap_pairs(repo: Path) -> list[tuple[str, str]]:
    """``(prefix, repo-relative target)`` for every resolvable remapping.

    Longest prefix first, so ``@openzeppelin/contracts-upgradeable/`` wins over
    ``@openzeppelin/``. A target outside the repo cannot be mirrored into the
    workspace and is dropped. (#3603)

    A solc remapping may carry a **context**: ``harness/veno/:@openzeppelin/
    contracts/=lib/oz/contracts/`` applies only to importers under
    ``harness/veno/``. The context was left glued to the prefix, producing a key
    no import specifier can ever start with — so on a target whose every
    dependency mapping is context-scoped (a monorepo with one harness per
    protocol), *nothing* resolved: the staged workspace held the contract's own
    files and no dependency, and scribble stopped at ``Couldn't find
    @openzeppelin/…``. The context is split off and the mapping applied
    unscoped, which is an over-application by design: it is the only mapping the
    repository offers for that prefix, and a global one always wins over it.
    (#3773)

    Read through :func:`project_remappings`, the shared selector, NOT through
    ``_dependency_remappings`` alone. The narrow reader sees only what *this*
    directory declares — its ``foundry.toml`` key, its ``remappings.txt``, its
    top-level ``node_modules`` / ``lib``. A mapping a DEPENDENCY declares, which
    ``forge`` composes against the parent path, is none of those: arcadia's
    ``accounts-v2`` resolves ``@uniswap/v4-core/`` to
    ``lib/v4-periphery/lib/v4-core/`` only because
    ``lib/v4-periphery/remappings.txt`` says ``@uniswap/v4-core/=lib/v4-core/``,
    and no scan of this project's own ``lib/`` can produce it. Handed the short
    list, ``stage_import_closure`` resolved nothing for that prefix, staged no
    dependency, and ``scribble --arm`` stopped at ``Couldn't find @uniswap/
    v4-core/src/types/PoolKey.sol`` — 0 properties armed however many were
    derived. ``project_remappings`` is a strict superset (it unions ``forge
    remappings`` over the same reader), and it is the selector the p3 wrappers
    and ``smtchecker.gather_remappings`` were consolidated onto for this exact
    failure. (#3849)
    """
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        project_remappings,
    )

    root = Path(repo).resolve()
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    # Unscoped mappings first, so a context-scoped one is only ever a fallback
    # for a prefix nothing else defines.
    entries = project_remappings(root)
    entries.sort(key=lambda e: ":" in e.partition("=")[0])
    for entry in entries:
        prefix, _, target = entry.partition("=")
        _, sep, scoped = prefix.partition(":")
        if sep and scoped:
            prefix = scoped
        if not prefix or not target or prefix in seen:
            continue
        path = Path(target)
        try:
            rel = str((path if path.is_absolute() else root / path)
                      .resolve().relative_to(root))
        except ValueError:
            continue
        seen.add(prefix)
        out.append((prefix, rel.rstrip("/")))
    out.sort(key=lambda kv: -len(kv[0]))
    return out


def _resolve_spec(
    repo: Path, importer_rel: str, spec: str, pairs: list[tuple[str, str]],
) -> str:
    """The repo-relative file *spec* names from *importer_rel*, or ``""``."""
    from posixpath import normpath

    if spec.startswith("./") or spec.startswith("../"):
        parent = str(Path(importer_rel).parent).replace("\\", "/")
        cand = normpath(f"{parent}/{spec}")
        return cand if (Path(repo) / cand).is_file() else ""
    for prefix, target in pairs:
        if spec.startswith(prefix):
            cand = normpath(f"{target}/{spec[len(prefix):]}")
            if (Path(repo) / cand).is_file():
                return cand
    cand = normpath(spec)
    return cand if (Path(repo) / cand).is_file() else ""


def stage_import_closure(repo: Path, entry_rel: str) -> tuple[list[str], list[str]]:
    """Mirror everything *entry_rel* transitively imports into the workspace.

    Returns ``(staged repo-relative paths, unresolved import specs)``.

    #2274 made the annotated copy MIRROR its source's path under ``scribble/``
    so relative imports resolve from the right directory. That preserved the
    path's shape but not its siblings: exactly one file was ever written, so
    ``../interfaces/IMochiVault.sol`` resolved to a directory that does not
    exist and the two remapped prefixes had no resolver at all. ``scribble
    --arm`` therefore could not parse the staged file, and 0 annotations could
    arm however many were derived. Staging the closure — plus a workspace-local
    ``remappings.txt`` whose targets are mirrored the same way — makes the
    workspace self-contained. (#3603)
    """
    repo = Path(repo)
    ws = repo / _WORKSPACE_REL_DIR
    pairs = _remap_pairs(repo)
    staged: list[str] = []
    unresolved: list[str] = []
    seen = {entry_rel}
    queue = [entry_rel]
    used_prefixes: set[str] = set()
    while queue:
        current = queue.pop()
        # The entry is the ANNOTATED copy; every dependency is read from the
        # original tree, where the entry itself also still lives.
        try:
            text = (repo / current).read_text(errors="replace")
        except OSError:
            continue
        for m in _IMPORT_SPEC_RE.finditer(text):
            spec = m.group(1)
            target = _resolve_spec(repo, current, spec, pairs)
            if not target:
                if spec not in unresolved:
                    unresolved.append(spec)
                continue
            for prefix, prefix_target in pairs:
                if spec.startswith(prefix) and target.startswith(prefix_target):
                    used_prefixes.add(prefix)
                    break
            if target in seen:
                continue
            seen.add(target)
            queue.append(target)
            dest = ws / target
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                dest.write_text((repo / target).read_text(errors="replace"))
            except OSError:
                continue
            staged.append(f"{_WORKSPACE_REL_DIR}/{target}")
    if used_prefixes:
        ws.mkdir(parents=True, exist_ok=True)
        (ws / "remappings.txt").write_text(
            "".join(
                f"{prefix}={target}/\n" for prefix, target in pairs
                if prefix in used_prefixes),
            encoding="utf-8")
        staged.append(f"{_WORKSPACE_REL_DIR}/remappings.txt")
    return sorted(staged), unresolved


# -- the inherited half of the contract's vocabulary (#3772) ------------------


def _declaration_span(text: str, name: str) -> str:
    """The whole ``contract|interface|library <name> { … }`` text, or ``""``."""
    m = re.search(
        rf"^[ \t]*(?:abstract\s+)?(?:contract|interface|library)\s+"
        rf"{re.escape(name)}\b[^{{]*\{{",
        text, re.MULTILINE,
    )
    if m is None:
        return ""
    depth = 0
    for i in range(m.end() - 1, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1]
    return text[m.start():]


def base_contract_names(decl_text: str, name: str) -> list[str]:
    """The contracts *name* directly inherits from, in declaration order."""
    m = re.search(
        rf"\b(?:abstract\s+)?(?:contract|interface)\s+{re.escape(name)}\b"
        rf"\s*(?:is\b([^{{]*))?\{{",
        decl_text,
    )
    if m is None or not m.group(1):
        return []
    out: list[str] = []
    for part in m.group(1).split(","):
        ident = re.match(r"\s*([A-Za-z_]\w*)", part)
        if ident:
            out.append(ident.group(1))
    return out


def closure_texts(repo: Path, entry_rel: str, limit: int = 500) -> list[str]:
    """*entry_rel*'s source plus every source it transitively imports."""
    repo = Path(repo)
    pairs = _remap_pairs(repo)
    texts: list[str] = []
    seen = {entry_rel}
    queue = [entry_rel]
    while queue and len(texts) < limit:
        current = queue.pop()
        try:
            text = (repo / current).read_text(errors="replace")
        except OSError:
            continue
        texts.append(text)
        for m in _IMPORT_SPEC_RE.finditer(text):
            target = _resolve_spec(repo, current, m.group(1), pairs)
            if target and target not in seen:
                seen.add(target)
                queue.append(target)
    return texts


def inherited_source_text(repo: Path, entry_rel: str, contract: str) -> str:
    """The source of every base *contract* inherits, transitively.

    An annotation is injected into the derived contract, where Solidity has the
    whole inheritance chain in scope — but the vocabulary used to judge it was
    read from the target's own file only. Every inherited member therefore
    looked undeclared: the bind check (#3430) degraded the property to a TODO,
    and an inherited *public state variable* stayed written as a call, which the
    armed source cannot compile. On the reported target that was both names in
    the single derived annotation, and the whole scribble lane's output. (#3772)
    """
    texts = closure_texts(repo, entry_rel)

    def _find(name: str) -> str:
        for text in texts:
            span = _declaration_span(text, name)
            if span:
                return span
        return ""

    queue = base_contract_names(_find(contract), contract)
    seen: set[str] = {contract}
    parts: list[str] = []
    while queue:
        base = queue.pop(0)
        if base in seen:
            continue
        seen.add(base)
        span = _find(base)
        if not span:
            continue
        parts.append(span)
        queue.extend(base_contract_names(span, base))
    return "\n".join(parts)


def _arm_test_run(
    contract: str, ok: bool, ran: bool, parsed: dict, failure: str = "",
) -> dict:
    # `notes` used to be "armed {instrumented} annotation(s)" for EVERY run that
    # reached the subprocess, so an arm that CRASHED reported "armed 0
    # annotation(s)" — the same sentence as an arm that ran fine over a source
    # with nothing armable. On the reported run the annotated copy carried four
    # correctly anchored annotations and scribble died on an EACCES before
    # parsing them, and every summary layer downstream read that as "there was
    # nothing to arm". A tool that could not execute has not measured anything;
    # it says so, and names the failure. (#3758)
    if ran and not ok:
        notes = (
            f"scribble --arm FAILED, so none of the annotations were checked "
            f"(this is not 'nothing to arm'): {failure}"
            if failure else
            "scribble --arm FAILED, so none of the annotations were checked "
            "(this is not 'nothing to arm')"
        )
    elif ran:
        notes = f"armed {parsed.get('instrumented', 0)} annotation(s)"
    else:
        notes = "annotations written; scribble --arm not run"
    return {
        "method": "instrumentation",
        "tool": "scribble",
        "target": contract,
        "property": "",
        "result": "pass" if (ran and ok) else "skip",
        "counterexample": "",
        "duration": "",
        "coverage": "",
        "notes": notes,
    }


def _nothing_armed(invs: list, manifest: dict) -> str:
    """Why 0 annotations armed, naming the dominant reason. (#3348, #3486)

    "None carried a machine-checkable expression" was the only explanation
    offered, and on the reported target it was false: all 111 carried one. The
    expressions were rejected during lowering, and which rejection dominated is
    the difference between "derive better invariants" and "fix the translator".
    """
    reasons: dict[str, int] = {}
    for note in manifest.get("annotations") or []:
        text = str(note.get("text") or "")
        if "does not declare" in text:
            key = "name members the contract does not declare"
        elif "public state variable" in text:
            key = "read a public state variable as a call"
        elif "REFUTED" in text:
            key = "were refuted in p4 and are deliberately left unarmed"
        else:
            key = "carry no machine-checkable expression"
        reasons[key] = reasons.get(key, 0) + 1
    detail = "; ".join(
        f"{n} {why}" for why, n in sorted(reasons.items(), key=lambda kv: -kv[1])
    )
    return (
        f"0 of {len(invs)} invariant(s) armed an annotation, so no instrumented "
        f"source was written: an unmodified copy under scribble/ would imply "
        f"instrumentation that does not exist. This is UNDECIDED, not verified"
        + (f". Breakdown: {detail}" if detail else "")
    )


def run_scribble(
    repo: Path,
    *,
    invariants: list[Invariant] | None = None,
    invariants_data: dict | None = None,
    manual_findings: dict | None = None,
    untested_invariants: dict | None = None,
    target_name: str | None = None,
    seed_library: bool = True,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = 1800,
) -> dict:
    """Derive Scribble annotations, render an annotated source, and arm it.

    *manual_findings* / *untested_invariants* are the p4 artefacts; a property
    p4 already recorded as NOT holding is left unarmed and tagged. (#3429)

    Picks the busiest in-scope contract, derives contract/function/state-var
    Scribble annotations from the supplied invariants (seeded with protocol-type
    library invariants when *seed_library* is set), writes an annotated copy of
    the source under ``scribble/``, then runs ``scribble --arm`` to produce the
    instrumented contract the existing Foundry/Echidna harness can run against.
    The annotated source is always written; the arm degrades gracefully
    (``available: false``) when *skip_tools* is set or the ``scribble`` binary is
    absent.

    *output_dir* is the phase-5 artefact directory, and the arm's console output
    is written to ``<output_dir>/raw/scribble.txt``. The parameter was declared
    here from the start, used by nothing and passed by neither call site, so the
    tool's real words never reached disk. (#3883)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    repo = Path(repo)
    result: dict = {
        # `available` is a fact about the BINARY, decided here and not moved
        # again. It used to be initialised False and set True on the last
        # statement before the subprocess, so it actually meant "we reached the
        # point of invoking scribble" — False for four unrelated causes
        # (skip_tools, no binary, no target, nothing armed). An operator reading
        # `available: false` on a formal tool installs the tool; on the reported
        # run scribble was installed and the real problem was 97 invariants that
        # armed nothing. The boolean pointed somewhere the fix was not, and it
        # also kept scribble out of the phase's `available:` list. (#3603)
        "tool": "scribble", "available": shutil.which("scribble") is not None,
        "ran": False, "ok": False,
        "skippedReason": "", "skipReasonKind": "", "contract": "",
        "annotationCount": 0,
        "todoCount": 0, "generatedFiles": [], "instrumentedFiles": [],
        "annotations": [], "testRuns": [],
    }

    selected = select_target_contract(gather_sources(repo), target_name)
    if selected is None:
        result["skippedReason"] = (
            f"requested contract '{target_name}' exposes no state-changing "
            f"entry point, or is not declared anywhere in scope"
            if target_name else "no suitable target contract found")
        result["skipReasonKind"] = "no-target"
        return result

    path, text, contract, eps = selected
    result["contractSelection"] = (
        f"requested target {target_name}" if target_name else
        "busiest in-scope contract (no target requested)")
    invs = list(invariants) if invariants is not None else invariants_from_artefacts(
        invariants_data or {})
    if seed_library:
        invs = _augment_with_library(invs, text)

    state_vars = extract_state_vars(text)
    verdicts = p4_verdicts(manual_findings, untested_invariants)
    # The base contracts are half the vocabulary an in-contract annotation may
    # name, and they live in other files. (#3772)
    inherited = inherited_source_text(repo, path, contract)
    manifest = generate_annotations(
        invs, eps, contract, state_vars, text, verdicts, inherited)

    result["contract"] = contract
    result["annotationCount"] = manifest["count"]
    # Unambiguous name for the number a phase reconciliation asserts on:
    # `annotationCount` reads like "how many entries are in the manifest",
    # which includes the TODO notes that arm nothing. (#3486)
    result["annotationsArmed"] = manifest["count"]
    result["todoCount"] = manifest["todoCount"]
    # The ratio, not just the numerator. "armed 1" reads as a small run; "1 of
    # 59" reads as the gap it is, and the gap was the finding. (#3430)
    result["invariantsConsidered"] = len(manifest["invariants"])
    result["derivedRatio"] = (
        f"{manifest['count']} of {len(manifest['invariants'])}")
    result["annotations"] = manifest["annotations"]

    # An annotated copy is written only when something was actually armed. The
    # tree was written unconditionally, so a run that armed 0 left
    # `scribble/contracts/<Target>.sol` looking like an instrumented artifact
    # while being byte-identical to the input once the TODO comments are
    # stripped -- `diff <(grep -v TODO armed.sol) original.sol` was empty. A
    # directory named `scribble/` implies instrumentation; producing one that
    # asserts nothing is a claim, not an artifact. (#3486)
    placed = manifest["count"]
    if manifest["count"]:
        annotated = render_annotated_source(text, manifest)
        # The renderer SKIPS an annotation whose anchor it cannot locate, and
        # said so only in its docstring: the manifest still counted it, so
        # `annotationsArmed: 1` could describe a file carrying none, and the arm
        # that followed reported a clean `pass` having instrumented nothing.
        # Count what is in the file, not what was derived. (#3771)
        unplaced = [
            str(a.get("id") or "") for a in manifest["annotations"]
            if a["kind"] not in ("todo",) and a["text"] not in annotated
        ]
        placed = manifest["count"] - len(unplaced)
        if unplaced:
            result["unplacedAnnotations"] = unplaced
            result["annotationCount"] = placed
            result["annotationsArmed"] = placed
            result["derivedRatio"] = (
                f"{placed} of {len(manifest['invariants'])}")
    if placed:
        result["generatedFiles"] = [
            write_annotated_source(repo, contract, annotated, path),
        ]
        # A one-file workspace cannot be parsed: the staged file's own imports
        # have no siblings and no resolver. (#3603)
        staged, unresolved = stage_import_closure(repo, path)
        result["stagedFiles"] = staged
        if unresolved:
            result["coverageLimitation"] = (
                f"{len(unresolved)} import(s) of the staged source could not be "
                f"resolved to a file in the repository, so the workspace is not "
                f"self-contained and scribble may fail to parse it: "
                f"{', '.join(unresolved[:6])}")

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        result["skipReasonKind"] = "skipped-by-flag"
        result["testRuns"] = [_arm_test_run(contract, False, False, {})]
        return result
    if not result["available"]:
        # Ordered before the nothing-armed check so an absent binary keeps
        # naming itself: it is the one an operator can act on, and the two are
        # independent failures.
        result["skippedReason"] = "scribble not found on PATH"
        result["skipReasonKind"] = "not-installed"
        result["testRuns"] = [_arm_test_run(contract, False, False, {})]
        return result
    if placed == 0:
        result["skippedReason"] = (
            _nothing_armed(invs, manifest) if manifest["count"] == 0 else
            f"{manifest['count']} annotation(s) were derived but none could be "
            f"anchored in {contract}'s own source, so no instrumented source "
            f"was written: this is UNDECIDED, not verified"
        )
        result["skipReasonKind"] = "nothing-to-check"
        result["testRuns"] = [_arm_test_run(contract, False, False, {})]
        return result

    # scribble REFUSES to arm when its metadata file already exists
    # ("Consider disarming or providing other path"), so the second run of p5
    # against the same repo failed for a reason that is entirely audit-core's:
    # it chose the path, and it re-runs tools by design. The annotated source
    # was just rewritten, so any metadata beside it describes a previous arm.
    # (#3774)
    with contextlib.suppress(OSError):
        (repo / metadata_rel()).unlink(missing_ok=True)
    proc = run(
        _arm_argv(repo, result["generatedFiles"][0]),
        cwd=repo, timeout=timeout, env=scribble_env(),
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # The console output is the ONLY copy of scribble's own words, and every
    # field below is a paraphrase of it. Without the raw file the paraphrase
    # cannot be checked — and when `skippedReason` named the target's own
    # `error Foo();` declarations as the cause of a failed arm, nothing on disk
    # contradicted it, so it read as a finding about the target. `run_certora`
    # has persisted its output for this reason since #2340. (#3883)
    save_raw(output_dir, "scribble", out)
    parsed = parse_scribble_output(out)
    armed = armed_property_count(repo)
    if armed is not None:
        parsed["instrumented"] = armed
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not parsed["errors"]
    result["instrumentedFiles"] = _instrumented_manifest(repo)
    failure = ""
    if not result["ok"]:
        # An execution failure is a skipReason, not a zero count: `skippedReason`
        # is the field p5's summary layers and the phase reconciliation read,
        # and leaving it empty here made a crashed arm indistinguishable from a
        # clean one. (#3758)
        failure = arm_failure_diagnostic(out, proc.returncode, parsed)
        result["armFailure"] = failure
        result["skippedReason"] = (
            f"scribble --arm exited {proc.returncode} without arming "
            f"{result['annotationCount']} derived annotation(s), so NO property "
            f"was checked: this is UNDECIDED, not verified. {failure}"
        )
        result["skipReasonKind"] = "arm-failed"
    elif parsed["instrumented"] < placed:
        # An arm that exits 0 having read FEWER annotations than were written
        # has silently dropped properties, and nothing downstream compares the
        # two numbers. It is how #3777 stayed invisible: `ok: true`, a smaller
        # count, no complaint. (#3777)
        result["coverageLimitation"] = (
            f"scribble read {parsed['instrumented']} of the {placed} "
            f"annotation(s) written into {contract}, so "
            f"{placed - parsed['instrumented']} derived propert(ies) are NOT "
            f"instrumented and are undecided"
        )
    result["testRuns"] = [
        _arm_test_run(contract, result["ok"], True, parsed, failure)]
    return result


def _instrumented_manifest(repo: Path) -> list[str]:
    """List the Solidity files scribble armed under ``scribble/`` (rel paths)."""
    ws = Path(repo) / _WORKSPACE_REL_DIR
    if not ws.is_dir():
        return []
    # Recursive: the annotated copy now MIRRORS the source's path under the
    # workspace so its relative imports still resolve, so a flat `*.sol` glob
    # missed `scribble/src/vault/Vault.sol` entirely. (#2274)
    return sorted(
        str(p.relative_to(repo)) for p in ws.rglob("*.sol")
    )


# -- folding -----------------------------------------------------------------


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append a Scribble arm's testRun and record the instrumentation in notes."""
    from audit_core.models import DynamicAnalysisResults

    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    runs.extend(result.get("testRuns") or [])
    data["testRuns"] = runs

    contract = result.get("contract") or ""
    files = result.get("instrumentedFiles") or result.get("generatedFiles") or []
    note = (
        f"scribble: {result.get('annotationCount', 0)} annotation(s) on "
        f"{contract} -> {', '.join(files)}"
    ) if contract else ""
    if note:
        existing_note = (data.get("notes") or "").strip()
        data["notes"] = f"{existing_note}\n{note}".strip() if existing_note else note
    # A tool that decided nothing must leave a NAMED trace, and `degraded`
    # must follow: zero runs is by definition a degraded result, and
    # `testRuns: 0` beside `degraded: false` is the one shape the p5 skill says
    # must never read as clean. (#3528, #3529)
    # An arm that CRASHED emits a testRun row (it has a contract to name), so
    # the "no row at all" test below never fired for it and the merged document
    # kept `degraded: false` with no undecided lane — a formal lane that died
    # before parsing, reported as clean. A failed arm decided no property, which
    # is the condition this branch exists to record. (#3758)
    if result.get("skipReasonKind") == "arm-failed" or not (
            result.get("testRuns") or result.get("violations")
            or result.get("provenProperties") or result.get("strategies")):
        return record_undecided(
            data, "scribble",
            str(result.get("skippedReason") or result.get("notes")
                or "no property was checked"),
            lane="formal")
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
