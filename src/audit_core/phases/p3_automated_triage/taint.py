"""Phase 3 - Shared def-use / taint-tracking layer for p3 detectors (#548).

A small, dependency-light library the p3 passes can consume to answer a single
question with more precision than regex proximity:

    Does a *tainted source* (a function parameter, an oracle / call return value,
    or an environment value like ``msg.value``) actually *reach* a *sink* (an
    external call, a state write, or an arithmetic op) — following data flow
    through assignments and, crucially, **across internal function-call
    boundaries**?

The layer is intentionally heuristic: it uses the same regex + brace-matched
function-body model the rest of p3 already relies on (see
``reentrancy_pass.py`` / ``oracle_scan.py``), so it never needs a real compiler
or an external tool. It trades soundness for zero-dependency, best-effort
inter-procedural reasoning that reduces false positives (require a real path
instead of "these two tokens appear near each other") and enables new
inter-procedural findings (a tainted argument threaded through two helpers into
a sink).

Public API
----------
Data model (all frozen dataclasses):

* :class:`Param`, :class:`Function`   - parsed source model.
* :class:`TaintSource`, :class:`Sink` - what to taint / what to look for.
* :class:`TaintStep`, :class:`TaintPath` - a resolved source-to-sink path.

Convenience source/sink constructors:

* :func:`param`, :func:`any_param`, :func:`call_return`, :func:`env`
* :func:`external_call_sink`, :func:`state_write_sink`, :func:`arithmetic_sink`,
  :func:`call_arg_sink`

Engine and helpers:

* :class:`TaintEngine`     - build once from ``sources``, query many times.
* :func:`parse_functions`  - the raw source model.
* :func:`external_calls`   - the call sites that hand control to another contract.
* :func:`reaches`          - one-shot ``reaches(sources, src, sink) -> list[TaintPath]``.

Detectors that want a boolean can use ``bool(reaches(...))``; detectors that
want to report the path can inspect the returned :class:`TaintPath` list.

Design note for adopters
-------------------------
Detectors keep their own *shape* logic (what is interesting) and delegate only
the *reachability* question to this layer. Nothing here is wired into any pass
yet — see ``docs/detectors.md`` for adoption guidance and the intended
consumers (V4 hook settlement, EIP-7702 storage collisions, ERC-7540 lifecycle).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ._solparse import strip_noncode

# ── source model ────────────────────────────────────────────────────────────

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(", re.MULTILINE)

# Identifiers that look like calls but are language constructs, not callees.
_CALL_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "require", "assert", "revert",
    "emit", "return", "new", "delete", "assembly", "unchecked", "type",
    "address", "payable", "keccak256", "sha256", "ecrecover", "abi",
    "uint", "int", "bool", "bytes", "string", "mapping",
})

# An external call that can hand control to another contract. Kept in sync in
# spirit with reentrancy_pass._EXTERNAL_CALL_RE but standalone.
_EXTERNAL_CALL_RE = re.compile(
    r"\.call\s*[({]|\.delegatecall|\.staticcall|\.transfer\s*\(|\.send\s*\(|"
    r"safeTransfer(?:From)?\s*\(|\.transferFrom\s*\(|"
    # interface-cast external call: IManager(x).settle( — the ")" before the
    # dot hides it from the low-level forms, yet it is the flagship taint sink
    # (Uniswap V4 hook settle/take, pool.swap). (#1015)
    # The cast argument admits one level of nesting: it is very often itself a
    # call, and a flat ``[^()]*`` cannot cross the parens of ``asset()`` /
    # ``factory.getPool(a,b)``, so ``IERC20(asset()).balanceOf(x)`` and
    # ``IPool(factory.getPool(a,b)).swap(...)`` matched neither this alt nor
    # the plain-receiver one and the call was invisible. (#3701)
    r"\b[A-Za-z_]\w*\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*\w+\s*(?:\{[^}]*\})?\s*\(|"
    # high-level member call on a variable receiver: manager.settle( / pool.swap(
    r"\b(?!(?:msg|abi|block|tx|this|super|type|address|payable|bytes|string)\b)"
    r"[a-z_]\w*\s*\.\s*[a-z_]\w*\s*(?:\{[^}]*\})?\s*\(")

# Arithmetic operators applied between operands (not ``==`` / ``=>`` / ``!=``).
_ARITH_RE = re.compile(r"[+\-*/%]|<<|>>")

# Assignment operators (``=`` but not ``==``/``>=``/``<=``/``!=``, plus ``+=`` etc.)
_ASSIGN_OP_RE = re.compile(r"(?:\+|-|\*|/|%|\||&|\^|<<|>>)?=(?!=)")

# Method names that are (almost) always internal ``using for`` library helpers
# (SafeCast casts, fixed-point / math libs), not external calls. The high-level
# member-call alt of _EXTERNAL_CALL_RE would otherwise flag ``x.add(y)`` /
# ``amount.toUint128()`` as external-call sinks — a false positive. (#1856)
_LIB_MEMBER_METHODS = frozenset({
    "add", "sub", "mul", "div", "mod", "min", "max", "abs", "sqrt", "pow",
    "average", "ceilDiv", "mulDiv", "mulWad", "divWad", "clamp",
    "wadMul", "wadDiv", "rayMul", "rayDiv", "wadToRay", "rayToWad",
    "toUint", "toInt", "toUint256", "toUint128", "toUint120", "toUint112",
    "toUint96", "toUint64", "toUint48", "toUint32", "toUint24", "toUint16",
    "toUint8", "toInt256", "toInt128", "toInt64", "toInt32", "toInt16",
    "toInt8", "toBytes32", "toBytes", "toString",
})

# Recognises (and extracts the method name of) the high-level member-call alt of
# _EXTERNAL_CALL_RE (``recv.method{opts}(``) from a raw match — used to filter
# out internal library calls. Low-level (``.call``), free (``safeTransfer``) and
# interface-cast (``IPool(x).swap``) matches do not fullmatch this shape.
_MEMBER_CALL_ALT_RE = re.compile(
    r"[a-z_]\w*\s*\.\s*([a-z_]\w*)\s*(?:\{[^}]*\})?\s*\(")


def external_calls(text: str) -> tuple[str, ...]:
    """The external-call sites in *text*, deduplicated and in source order.

    The list form of :func:`_is_external_call`, for a caller that has to *name*
    the calls rather than only know they exist — the ICE loop reports a function
    out of its closed fragment and has to say which call opened it (#3357).
    Sharing the filter is the point: a caller that re-ran the raw regex would
    count ``amount.toUint128()`` as an external call and quietly shrink the
    fragment on a contract that never calls out.
    """
    out: dict[str, None] = {}
    for m in _EXTERNAL_CALL_RE.finditer(text):
        mc = _MEMBER_CALL_ALT_RE.fullmatch(m.group(0))
        if mc is not None and mc.group(1) in _LIB_MEMBER_METHODS:
            continue  # internal library call, not a sink
        out.setdefault(" ".join(m.group(0).split()).rstrip("({").strip(), None)
    return tuple(out)


def _is_external_call(stmt: str) -> bool:
    """Whether *stmt* makes an external call.

    A low-level (``.call`` / ``.transfer``), free (``safeTransfer``) or
    interface-cast (``IPool(x).swap``) form is always external. A high-level
    member call is external *unless* its method is a known internal ``using for``
    library helper (``x.add(y)`` / ``amount.toUint128()``). (#1856)
    """
    return bool(external_calls(stmt))


@dataclass(frozen=True)
class Param:
    """A function parameter (its declared name; type kept for reference).

    ``name`` is ``""`` for an *unnamed* parameter (``function f(address, uint256
    x)``). The slot is still recorded so positional call-argument mapping
    (:meth:`TaintEngine._seed_params`) stays aligned — it simply introduces no
    taint. (#2745)
    """

    name: str
    type: str = ""


@dataclass(frozen=True)
class Function:
    """A parsed Solidity function: its def-use surface for taint tracking."""

    name: str
    file: str
    line: int
    params: tuple[Param, ...]
    return_names: tuple[str, ...]
    mods: str          # tokens between the ) and the { (visibility/mutability)
    body: str          # including the surrounding braces
    body_line: int = 0  # 1-based line of the opening `{` (for sink line math)

    @property
    def param_names(self) -> tuple[str, ...]:
        return tuple(p.name for p in self.params)

    @property
    def is_view(self) -> bool:
        return "view" in self.mods or "pure" in self.mods

    @property
    def is_external(self) -> bool:
        return "external" in self.mods or "public" in self.mods


@dataclass(frozen=True)
class Call:
    """An internal call-site: ``callee(arg0, arg1, ...)`` and its raw args."""

    callee: str
    args: tuple[str, ...]


def _match_paren(text: str, open_pos: int) -> int:
    """Index of the ``)`` matching the ``(`` at *open_pos* (or len on failure)."""
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text)


def _match_brace(text: str, open_pos: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_pos* (or len on failure)."""
    depth, k = 0, open_pos
    while k < len(text):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return len(text)


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on *sep* commas that are not nested in () [] {}."""
    parts: list[str] = []
    depth, start = 0, 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _last_identifier(decl: str) -> str:
    """Last ``\\w+`` token of a declaration — its variable name (best effort)."""
    ids = re.findall(r"\w+", decl)
    return ids[-1] if ids else ""


# Type / data-location / mutability keywords that can legally be the *last*
# token of a declaration without being a variable name. Sized elementary types
# (`uint256`, `bytes32`, `ufixed128x18`) are matched by _SIZED_TYPE_RE instead.
# (#2745/#2750)
_TYPE_KEYWORDS = frozenset({
    "address", "bool", "string", "mapping", "function", "var",
    "memory", "calldata", "storage", "payable", "indexed",
})
_SIZED_TYPE_RE = re.compile(r"u?int\d*|bytes\d*|byte|u?fixed(?:\d+x\d+)?")
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


def _is_type_token(tok: str) -> bool:
    """Whether *tok* is a type / data-location keyword rather than a name."""
    return tok in _TYPE_KEYWORDS or _SIZED_TYPE_RE.fullmatch(tok) is not None


def _declared_name(decl: str) -> str:
    """The variable name *decl* declares, or ``""`` when the declaration is unnamed.

    Parameter and return declarations may legally omit the name (``address``,
    ``bytes memory``, ``address payable``, ``uint256[] memory``). Taking the last
    token as the name recorded the *type* as a variable instead: ``any_param()``
    then seeded ``address`` / ``uint256`` / ``memory`` as tainted identifiers, so
    any statement containing an ``address(...)`` cast reported a bogus taint path
    (#2745), and ``returns (bytes memory)`` reported a return named ``memory``
    (#2750). A name is the last *whitespace-separated* word, and only when it is
    a plain identifier that is not a type/location keyword — so a qualified type
    (``MyLib.Data``) or a function type (``... returns (uint256)``) reads as
    unnamed rather than contributing its tail token.
    """
    # Drop bracket spans first (they also insert the separating space) so an
    # array/sized type contributes no dimension token: `uint256[3] memory` ->
    # `uint256  memory`, `bytes32[]x` -> `bytes32 x`. Mirrors _lhs_names. (#2745)
    debr = decl
    while True:
        stripped = re.sub(r"\[[^\[\]]*\]", " ", debr)
        if stripped == debr:
            break
        debr = stripped
    words = debr.split()
    if len(words) < 2:
        return ""  # a bare type — `address`, `IERC20`, `MyLib.Data`
    last = words[-1]
    if _is_type_token(last) or _IDENT_RE.fullmatch(last) is None:
        return ""
    return last


def _param_list(params_str: str) -> tuple[Param, ...]:
    """Positional parameter slots; an unnamed parameter keeps its slot. (#2745)"""
    out: list[Param] = []
    for decl in _split_top_level(params_str):
        name = _declared_name(decl)
        typ = decl[: decl.rfind(name)].strip() if name else decl.strip()
        out.append(Param(name=name, type=typ))
    return tuple(out)


def _return_names(mods: str) -> tuple[str, ...]:
    m = re.search(r"\breturns\s*\(", mods)
    if not m:
        return ()
    close = _match_paren(mods, m.end() - 1)
    inner = mods[m.end():close]
    names: list[str] = []
    for decl in _split_top_level(inner):
        # Only *named* returns contribute. The old "2+ tokens means type + name"
        # rule recorded the data location of an unnamed return — `returns (bytes
        # memory)` -> `memory`, `returns (address payable)` -> `payable`. (#2750)
        name = _declared_name(decl)
        if name:
            names.append(name)
    return tuple(names)


def parse_functions(text: str, file: str = "") -> list[Function]:
    """Parse a Solidity source string into :class:`Function` records.

    Comment/string-stripped, brace-matched bodies — the same model the other p3
    passes use. ``strip_noncode`` blanks comments *and* string literals to
    same-length spaces (offsets/line numbers preserved), so a ``{`` / ``(`` or a
    call-like token inside a string cannot desync brace matching or masquerade as
    a sink. Function declarations without a body (interfaces, ``;``-terminated)
    are skipped.
    """
    text = strip_noncode(text, strings=True)
    funcs: list[Function] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        if paren == -1:
            continue
        close = _match_paren(text, paren)
        params_str = text[paren + 1:close]
        brace = text.find("{", close)
        semi = text.find(";", close)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # abstract / interface declaration
        mods = text[close + 1:brace]
        end = _match_brace(text, brace)
        funcs.append(Function(
            name=m.group(1),
            file=file,
            line=text.count("\n", 0, m.start()) + 1,
            params=_param_list(params_str),
            return_names=_return_names(mods),
            mods=mods,
            body=text[brace:end + 1],
            body_line=text.count("\n", 0, brace) + 1,
        ))
    return funcs


# ── statement / def-use extraction ──────────────────────────────────────────


def _statements(body: str) -> list[str]:
    """Flatten a function body into its constituent statements.

    Descends into nested ``{}`` blocks (``if`` / ``for`` / ``while`` /
    ``unchecked`` / bare blocks) so an assignment or a sink *inside* a block is
    surfaced as its own statement — otherwise ``if (c) { x = t; } y = 2;`` would
    merge into one statement (the ``;`` after ``x = t`` is brace-nested) and the
    block-local ``x = t`` assignment would never propagate taint (#1856). A
    call-option / creation brace (``.call{value: v}(...)`` / ``new C{salt: s}(``)
    is *not* a statement block, so it is kept inline. Inline ``assembly { ... }``
    bodies are Yul, not Solidity statements, so they are stepped over rather than
    recursed into.
    """
    inner = body.strip()
    if inner.startswith("{"):
        close = _match_brace(inner, 0)
        inner = inner[1:close]
    return _split_statements(inner)


# Keywords whose block is a *statement* block even though the keyword ends in a
# word char (so ``unchecked { } (a,b)=..`` is not mistaken for a call-option
# ``name{ }(`` brace).
_BLOCK_KEYWORDS = frozenset({"unchecked", "else", "do", "try", "catch"})


def _split_statements(text: str) -> list[str]:
    """Split *text* into statements, recursing into nested ``{}`` blocks."""
    out: list[str] = []
    depth, start, i, n = 0, 0, 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "{" and depth == 0:
            close = _match_brace(text, i)
            header = text[start:i].strip()
            # A call-option / creation brace (``recv.call{...}(`` / ``new C{..}(``)
            # attaches to a name and is followed by an args ``(``. A statement
            # block's header ends in ``)`` (if/for/while), a block keyword
            # (unchecked/else/…), or nothing (bare block) — those must recurse.
            after = text[close + 1:].lstrip()
            trailing = re.search(r"\w+$", header)
            is_option_brace = (
                after[:1] == "("
                and trailing is not None
                and trailing.group(0) not in _BLOCK_KEYWORDS
            )
            if is_option_brace:
                i = close + 1  # keep inline; stays part of the current statement
                continue
            if header:
                out.append(header)
            if not _is_assembly_header(header):
                out.extend(_split_statements(text[i + 1:close]))
            i = close + 1
            start = i
            continue
        elif ch == ";" and depth == 0:
            stmt = text[start:i].strip()
            if stmt:
                out.append(stmt)
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def _is_assembly_header(header: str) -> bool:
    """Whether a block header opens an inline ``assembly`` block (Yul body)."""
    return re.search(r"(?:^|\W)assembly\s*(?:\([^)]*\))?\s*$", header) is not None


def _lhs_names(lhs: str) -> list[str]:
    """Variable names being assigned in *lhs* (handles tuple destructuring).

    ``x`` -> ``[x]``; ``uint256 y`` -> ``[y]``; ``(a, , c)`` -> ``[a, c]``;
    ``bal[msg.sender]`` -> ``[bal]`` (the base gets tainted).
    """
    lhs = lhs.strip()
    if lhs.startswith("("):
        close = _match_paren(lhs, 0)
        inner = lhs[1:close]
        names: list[str] = []
        for part in _split_top_level(inner):
            n = _last_identifier(part)
            if n:
                names.append(n)
        return names
    # Distinguish a declaration (`<type> [location] name`, with genuine
    # whitespace between its type/location/name) from an indexed / member lvalue
    # (`positions[id].amount`, `bal[i]`, which has none). Gate on the ORIGINAL
    # lhs's whitespace — NOT a debracketed copy: removing `[id]` fabricates a
    # space (`positions .amount`) that would be miscounted as a two-token
    # declaration, dropping the base name `positions` for the member `amount`
    # and breaking taint into struct-in-mapping writes. (#1856 regression)
    if len(lhs.split()) >= 2:
        # A declaration — the name is the last identifier, even for array/bytes
        # types (`uint256[] memory data` -> ``data``, not the ``uint256`` type
        # keyword). Strip bracket spans first so a sized/array type does not
        # contribute a dimension token. (#1856)
        debr = lhs
        while True:
            stripped = re.sub(r"\[[^\[\]]*\]", " ", debr)
            if stripped == debr:
                break
            debr = stripped
        ids = re.findall(r"\w+", debr)
        return [ids[-1]] if ids else []
    # A plain / indexed / member lvalue (`x`, `bal[i]`, `foo.bar`) — taint the
    # base identifier.
    base = re.match(r"\s*([A-Za-z_]\w*)", lhs)
    return [base.group(1)] if base else []


def _assignments(body: str) -> list[tuple[list[str], str]]:
    """Extract ``(lhs_names, rhs_expr)`` for each assignment statement."""
    out: list[tuple[list[str], str]] = []
    for stmt in _statements(body):
        # Skip obvious non-assignments quickly.
        m = _ASSIGN_OP_RE.search(stmt)
        if not m:
            continue
        # Avoid matching an ``=`` inside a call's named args {value: x}: only
        # split on the first top-level assignment operator.
        depth = 0
        split_at = -1
        i = 0
        while i < len(stmt):
            ch = stmt[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and ch == "=" and stmt[i:i + 2] != "==" \
                    and (i == 0 or stmt[i - 1] not in "=!<>"):
                split_at = i
                break
            i += 1
        if split_at <= 0:
            continue
        lhs = stmt[:split_at].rstrip("+-*/%|&^<>")
        rhs = stmt[split_at + 1:]
        names = _lhs_names(lhs)
        if names:
            out.append((names, rhs))
    return out


def _uses(expr: str, name: str) -> bool:
    """Whether *expr* references identifier / dotted-expr *name*."""
    if not name:
        return False
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", expr) is not None


def _uses_any(expr: str, names: set[str]) -> bool:
    return any(_uses(expr, n) for n in names)


def _calls_in(expr: str, known: frozenset[str]) -> list[Call]:
    """Internal call-sites in *expr* whose callee is a *known* function name."""
    out: list[Call] = []
    for m in re.finditer(r"(?<!\.)\b([A-Za-z_]\w*)\s*\(", expr):
        name = m.group(1)
        if name in _CALL_KEYWORDS or name not in known:
            continue
        close = _match_paren(expr, m.end() - 1)
        args = tuple(_split_top_level(expr[m.end():close]))
        out.append(Call(callee=name, args=args))
    return out


# ── taint / sink specifications ─────────────────────────────────────────────


@dataclass(frozen=True)
class TaintSource:
    """What introduces taint.

    kind:
      * ``"parameter"``  - a function parameter. ``pattern`` is the param name;
                           empty means *any* parameter of *any* function.
      * ``"call_return"``- the return value of a call whose text matches the
                           regex ``pattern`` (e.g. ``r"latestRoundData"``).
      * ``"env"``        - an environment value; ``pattern`` is the literal
                           expression, e.g. ``"msg.value"`` or ``"block.timestamp"``.
    """

    kind: str
    pattern: str = ""


@dataclass(frozen=True)
class Sink:
    """What consuming tainted data is dangerous.

    kind:
      * ``"external_call"`` - a statement making an external call.
      * ``"state_write"``   - an assignment to a contract state variable.
      * ``"arithmetic"``    - a statement performing an arithmetic op.
      * ``"call_arg"``      - any call whose text matches ``pattern`` (regex).
    ``pattern`` optionally further constrains ``external_call`` / ``state_write`` /
    ``arithmetic`` (the statement must also match it) and is required for
    ``call_arg``.
    """

    kind: str
    pattern: str = ""


def param(name: str) -> TaintSource:
    """Taint the named function parameter."""
    return TaintSource("parameter", name)


def any_param() -> TaintSource:
    """Taint every function parameter (each function is an entry point)."""
    return TaintSource("parameter", "")


def call_return(pattern: str) -> TaintSource:
    """Taint the value returned by a call matching *pattern* (regex)."""
    return TaintSource("call_return", pattern)


def env(expr: str) -> TaintSource:
    """Taint an environment expression such as ``msg.value``."""
    return TaintSource("env", expr)


def external_call_sink(pattern: str = "") -> Sink:
    return Sink("external_call", pattern)


def state_write_sink(pattern: str = "") -> Sink:
    return Sink("state_write", pattern)


def arithmetic_sink(pattern: str = "") -> Sink:
    return Sink("arithmetic", pattern)


def call_arg_sink(pattern: str) -> Sink:
    return Sink("call_arg", pattern)


# ── resolved paths ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class TaintStep:
    """One function frame on a taint path (from source frame to sink frame)."""

    file: str
    function: str
    line: int
    detail: str


@dataclass(frozen=True)
class TaintPath:
    """A resolved source-to-sink data-flow path."""

    source: TaintSource
    sink: Sink
    steps: tuple[TaintStep, ...]
    file: str
    sink_line: int
    sink_detail: str

    @property
    def functions(self) -> list[str]:
        return [s.function for s in self.steps]

    @property
    def hops(self) -> int:
        """Number of internal call boundaries crossed (0 = intra-procedural)."""
        return max(len(self.steps) - 1, 0)

    def __str__(self) -> str:
        chain = " -> ".join(self.functions)
        return f"{self.file}:{self.sink_line} [{chain}] {self.sink_detail}"


# ── engine ──────────────────────────────────────────────────────────────────

# State-variable declaration at contract level (depth 1), best effort.
_STATEVAR_RE = re.compile(
    r"^(?:mapping\s*\(.*\)|[A-Za-z_][\w.\[\]]*)\s+"
    r"(?:(?:public|private|internal|constant|immutable|override)\s+)*"
    r"(?P<name>\w+)\s*(?:=.*)?;$")
_SKIP_DECL = (
    "using", "event", "error", "modifier", "function", "struct", "enum",
    "import", "pragma", "constructor", "return", "emit", "if", "for", "while",
    "require", "assembly",
)


def _state_vars(text: str) -> set[str]:
    """Best-effort contract-level state variable names (declaration depth 1)."""
    text = strip_noncode(text, strings=True)
    names: set[str] = set()
    depth = 0
    for line in text.splitlines():
        stripped = line.strip()
        if depth == 1 and stripped and not stripped.startswith(_SKIP_DECL):
            m = _STATEVAR_RE.match(stripped)
            if m:
                names.add(m.group("name"))
            mm = re.match(
                r"mapping\s*\(.*\)\s+(?:public\s+|private\s+|internal\s+)*(\w+)\s*;",
                stripped)
            if mm:
                names.add(mm.group(1))
        depth += line.count("{") - line.count("}")
    return names


@dataclass  # mutable builder: memoizes fixpoint results after construction (#2046)
class TaintEngine:
    """Reusable def-use / taint query engine built from p3 ``sources``.

    ``sources`` is the p3 model: ``list[(path, text)]``. Build once, then call
    :meth:`reaches` for each source/sink question a detector has.
    """

    sources: list[tuple[str, str]]
    max_depth: int = 6
    _functions: list[Function] = field(default_factory=list, init=False)
    _by_name: dict[str, list[Function]] = field(default_factory=dict, init=False)
    _state_by_file: dict[str, set[str]] = field(default_factory=dict, init=False)
    _known: frozenset[str] = field(default_factory=frozenset, init=False)
    # Fixpoint memoization: (fn, frozenset(seeds), ret_depth) -> tainted set /
    # (name, frozenset(seeds), ret_depth) -> bool. Results are pure functions of
    # the immutable parsed model, so caching them avoids recomputing the same
    # fixpoint across overlapping inter-procedural queries. (#1856)
    _prop_cache: dict = field(default_factory=dict, init=False)
    _ret_cache: dict = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        for path, text in self.sources:
            self._state_by_file[path] = _state_vars(text)
            for fn in parse_functions(text, path):
                self._functions.append(fn)
                self._by_name.setdefault(fn.name, []).append(fn)
        self._known = frozenset(self._by_name)

    # -- introspection --------------------------------------------------------

    def functions(self) -> list[Function]:
        """All parsed functions across all sources."""
        return list(self._functions)

    def function(self, name: str) -> Function | None:
        """First function with *name* (or ``None``)."""
        fns = self._by_name.get(name)
        return fns[0] if fns else None

    def state_vars(self, file: str) -> set[str]:
        """Contract-level state variables detected in *file*."""
        return set(self._state_by_file.get(file, set()))

    # -- core propagation -----------------------------------------------------

    def _propagate(self, fn: Function, seeds: set[str], ret_depth: int) -> set[str]:
        """Fixpoint set of tainted variable names in *fn* given *seeds*.

        Handles intra-procedural assignment flow, and (bounded by *ret_depth*)
        taint carried by an internal call's *return value*
        (``x = helper(taintedArg)`` taints ``x`` when ``helper`` returns taint).
        """
        key = (fn, frozenset(seeds), ret_depth)
        cached = self._prop_cache.get(key)
        if cached is not None:
            return set(cached)  # copy — callers must not mutate the cached set
        tainted = set(seeds)
        assigns = _assignments(fn.body)
        changed = True
        while changed:
            changed = False
            for names, rhs in assigns:
                if _uses_any(rhs, tainted):
                    for n in names:
                        if n and n not in tainted:
                            tainted.add(n)
                            changed = True
                    continue
                # Return-value taint through an internal helper call.
                if ret_depth > 0:
                    for call in _calls_in(rhs, self._known):
                        seeded = self._seed_params(call, tainted)
                        if seeded and self._returns_taint(
                                call.callee, seeded, ret_depth - 1):
                            for n in names:
                                if n and n not in tainted:
                                    tainted.add(n)
                                    changed = True
        self._prop_cache[key] = frozenset(tainted)
        return tainted

    def _seed_params(self, call: Call, tainted: set[str]) -> set[str]:
        """Callee parameter names tainted by a call whose args reference taint."""
        callees = self._by_name.get(call.callee, [])
        if not callees:
            return set()
        params = callees[0].param_names
        seeded: set[str] = set()
        for i, arg in enumerate(call.args):
            # `params[i]` is "" for an unnamed callee parameter — the slot exists
            # to keep the positional mapping aligned but names nothing to seed,
            # so seeding it would fabricate a non-empty (yet inert) taint set and
            # send `_search` down a callee that cannot carry taint. (#2745)
            if i < len(params) and params[i] and _uses_any(arg, tainted):
                seeded.add(params[i])
        return seeded

    def _returns_taint(self, name: str, seeds: set[str], ret_depth: int) -> bool:
        """Whether calling *name* with *seeds* tainted yields a tainted return."""
        key = (name, frozenset(seeds), ret_depth)
        if key in self._ret_cache:
            return self._ret_cache[key]
        result = False
        for fn in self._by_name.get(name, []):
            tainted = self._propagate(fn, seeds, ret_depth)
            for stmt in _statements(fn.body):
                rm = re.match(r"\s*return\b(.*)", stmt)
                if rm and _uses_any(rm.group(1), tainted):
                    result = True
                    break
            if result or any(rn in tainted for rn in fn.return_names):
                result = True
                break
        self._ret_cache[key] = result
        return result

    # -- sink detection -------------------------------------------------------

    def _sink_hit(
        self, fn: Function, tainted: set[str], sink: Sink,
    ) -> tuple[int, str] | None:
        """First tainted-consuming sink statement in *fn*: ``(line, detail)``."""
        state = self._state_by_file.get(fn.file, set())
        # `_statements` yields statements in source order, so a monotonically
        # advancing cursor locates each one at/after the previous match — this
        # avoids resolving to an *earlier* statement that shares a text prefix.
        cursor = 0
        for stmt in _statements(fn.body):
            needle = stmt.split("\n", 1)[0].strip()[:40]
            off = fn.body.find(needle, cursor) if needle else -1
            if off >= 0:
                cursor = off + max(len(needle), 1)
            if sink.pattern and not re.search(sink.pattern, stmt):
                continue
            detail = None
            if sink.kind == "external_call":
                if _is_external_call(stmt) and _uses_any(stmt, tainted):
                    detail = "tainted value flows to an external call"
            elif sink.kind == "state_write":
                for names, rhs in _assignments(stmt + ";"):
                    if any(n in state for n in names) and _uses_any(rhs, tainted):
                        detail = f"tainted value written to state {names[0]}"
                        break
            elif sink.kind == "arithmetic":
                if _ARITH_RE.search(_rhs_only(stmt)) and _uses_any(stmt, tainted):
                    detail = "tainted value used in arithmetic"
            elif sink.kind == "call_arg":
                # pattern already matched above; require a tainted arg.
                if _uses_any(stmt, tainted):
                    detail = "tainted value passed to matched call"
            if detail is not None:
                # Line = opening-brace line (correct even for multi-line
                # signatures) + newlines from the `{` to this statement.
                line = fn.body_line + (
                    fn.body.count("\n", 0, off) if off >= 0 else 0)
                return line, detail
        return None

    # -- entry seeding --------------------------------------------------------

    def _entries(self, source: TaintSource) -> list[tuple[Function, set[str]]]:
        """(function, initial tainted set) pairs where a source introduces taint."""
        entries: list[tuple[Function, set[str]]] = []
        for fn in self._functions:
            if source.kind == "parameter":
                # Unnamed parameters carry an empty name — they declare no
                # identifier a source can taint. (#2745)
                names = {n for n in fn.param_names if n}
                if source.pattern:
                    names = {n for n in names if n == source.pattern}
                if names:
                    entries.append((fn, names))
            elif source.kind == "env":
                if _uses(fn.body, source.pattern):
                    entries.append((fn, {source.pattern}))
            elif source.kind == "call_return":
                seeds: set[str] = set()
                for asg_names, rhs in _assignments(fn.body):
                    if re.search(source.pattern, rhs):
                        seeds.update(n for n in asg_names if n)
                if seeds:
                    entries.append((fn, seeds))
        return entries

    # -- public query ---------------------------------------------------------

    def reaches(
        self, source: TaintSource, sink: Sink, *, first_only: bool = False,
    ) -> list[TaintPath]:
        """Every source-to-sink taint path in the loaded sources.

        Follows assignment flow within a function and internal-call boundaries
        across functions (up to :attr:`max_depth` hops). Returns one
        :class:`TaintPath` per (entry function, sink statement) reached; empty
        list means *no path* — the detector's negative case.

        Set *first_only* to stop after the first path (cheap boolean check;
        ``bool(engine.reaches(src, sink, first_only=True))``).
        """
        paths: list[TaintPath] = []
        for fn, seeds in self._entries(source):
            tainted = self._propagate(fn, seeds, self.max_depth)
            step0 = TaintStep(fn.file, fn.name, fn.line, "taint introduced")
            self._search(fn, tainted, [step0], source, sink, paths, first_only,
                         {fn.name})
            if first_only and paths:
                break
        return paths

    def _search(
        self,
        fn: Function,
        tainted: set[str],
        chain: list[TaintStep],
        source: TaintSource,
        sink: Sink,
        out: list[TaintPath],
        first_only: bool,
        visited: set[str],
    ) -> None:
        hit = self._sink_hit(fn, tainted, sink)
        if hit is not None:
            line, detail = hit
            out.append(TaintPath(
                source=source, sink=sink, steps=tuple(chain),
                file=fn.file, sink_line=line, sink_detail=detail,
            ))
            if first_only:
                return
        if len(chain) > self.max_depth:
            return
        # Cross internal-call boundaries: forward-taint into callees.
        for call in _calls_in(fn.body, self._known):
            if call.callee in visited:
                continue
            seeded = self._seed_params(call, tainted)
            if not seeded:
                continue
            for callee in self._by_name.get(call.callee, []):
                callee_tainted = self._propagate(callee, seeded, self.max_depth)
                step = TaintStep(
                    callee.file, callee.name, callee.line,
                    f"tainted arg into {callee.name}")
                self._search(callee, callee_tainted, chain + [step],
                             source, sink, out, first_only,
                             visited | {call.callee})
                if first_only and out:
                    return


def _rhs_only(stmt: str) -> str:
    """The right-hand side of an assignment (or the whole statement)."""
    for m in re.finditer(r"=(?!=)", stmt):
        i = m.start()
        if i > 0 and stmt[i - 1] in "=!<>":
            continue
        return stmt[i + 1:]
    return stmt


# ── one-shot convenience ────────────────────────────────────────────────────


def reaches(
    sources: list[tuple[str, str]],
    source: TaintSource,
    sink: Sink,
    *,
    max_depth: int = 6,
    first_only: bool = False,
) -> list[TaintPath]:
    """Build an engine and answer one reachability query.

    Prefer :class:`TaintEngine` when asking many questions of the same sources
    (it parses only once).
    """
    return TaintEngine(sources, max_depth=max_depth).reaches(
        source, sink, first_only=first_only)


def reaches_any(
    sources: list[tuple[str, str]],
    source: TaintSource,
    sink: Sink,
    *,
    max_depth: int = 6,
) -> bool:
    """Boolean form of :func:`reaches` — does *any* path exist?"""
    return bool(reaches(sources, source, sink, max_depth=max_depth, first_only=True))


def state_writes_by_function(
    sources: list[tuple[str, str]],
) -> dict[str, list[str]]:
    """Which contract state cells each function writes — the transition model.

    Houdini (``logic/absint/houdini``) refuses to run without transitions,
    because every candidate is vacuously inductive under an empty transition
    model, and ``invariant_render.transitions_from_writes`` turns exactly this
    mapping into one havoc transition per state-changing function. Nothing in the
    pipeline produced the mapping, so ``derive_invariants`` could never promote a
    mined seed to an assertion however many samples it was given. The def-use
    model this layer already builds answers it: an assignment whose left-hand
    base names a contract-level state variable is a write to that cell. (#3353)

    Heuristic in the same way the rest of this layer is, and deliberately COARSE
    in the safe direction: a cell that is written becomes ⊤ in the abstraction, so
    over-reporting a write weakens a candidate (it must hold however the cell
    moves) while under-reporting one would promote a candidate the code can
    break. What is not seen is what the statement model does not surface —
    ``delete x``, ``x++``, and a write performed inside inline assembly.

    Functions are keyed by NAME, and two contracts in the same tree may each
    declare ``deposit``. Their writes are unioned rather than kept apart: the
    model has no contract dimension, and merging over-approximates (more cells
    havoced) where splitting would silently drop one contract's writes.
    """
    engine = TaintEngine(sources)
    out: dict[str, set[str]] = {}
    for fn in engine.functions():
        state = engine.state_vars(fn.file)
        if not state:
            continue
        written = {
            name
            for names, _rhs in _assignments(fn.body)
            for name in names
            if name in state
        }
        if written:
            out.setdefault(fn.name, set()).update(written)
    return {fn: sorted(cells) for fn, cells in sorted(out.items())}


def scan_repo_functions(repo: Path) -> list[Function]:
    """Convenience: parse every in-scope function of a repo's Solidity sources."""
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    engine = TaintEngine(gather_sources(Path(repo)))
    return engine.functions()
