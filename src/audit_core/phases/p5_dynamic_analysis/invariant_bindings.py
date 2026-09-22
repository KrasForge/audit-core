"""Phase 5B — type the free names an invariant expression leaves undeclared.

An invariant written by a review lane names things the harness has to declare::

    vm.prank(notOwner); MasterDeployer(md).setBarFee(fee);
    assert(MasterDeployer(md).barFee() == ghost_feeBefore);

``notOwner``, ``md``, ``fee`` and ``ghost_feeBefore`` are supplied by the
fixture, so the generated suite declares one state variable each. Getting a type
wrong costs that property: the compile-isolation pass drops it and keeps the
rest, but a dropped property is an unchecked property.

The first cut guessed every type from the *name* (``fee`` looks numeric,
``notOwner`` looks like an address). That is unnecessary. The expression already
says which contract and which function each value is passed to, and audit-core
already parses Solidity, so the **callee's own signature** answers the question:
``MasterDeployer(md).setBarFee(fee)`` fixes ``fee`` as whatever ``setBarFee``'s
first parameter is. This module does that lookup, and the name heuristic
survives only as the last resort for a value no call site constrains. (#3312)

Three sources, most authoritative first:

1. **The callee's signature** — a parameter type read from the contract's
   source, including the implicit getter a public state variable generates
   (``mapping(bytes32 => address) public configAddress`` answers ``bytes32`` for
   ``configAddress(salt)``).
2. **Solidity's own semantics** — a cast operand (``MasterDeployer(md)``) and a
   cheatcode actor (``vm.prank(x)``) are addresses whatever they are called.
3. **The name** — only when 1 and 2 say nothing.

Ghosts are handled here too: one indexed as ``ghost_wasRegistered[p]`` is a
mapping, not the ``uint256`` every ghost used to be declared as, which was three
of the drops on the reference target.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    _contract_body,
    _parse_types,
    _split_top_level,
)

#: ``function name(params)`` — the same balanced-parameter match the harness
#: extractor uses, but unfiltered: a ``view`` getter is exactly what an
#: invariant reads, so restricting to state-changing entry points would miss
#: most of the call sites here.
_FUNC_RE = re.compile(
    r"function\s+(\w+)\s*\((?P<params>(?:[^()]|\([^()]*\))*)\)",
    re.DOTALL,
)

#: ``mapping(K => V) public name`` — the getter takes the key(s). Nested
#: mappings yield one parameter per level.
_PUBLIC_MAPPING_RE = re.compile(
    r"\bmapping\s*\((?P<body>(?:[^()]|\([^()]*\))*)\)\s*"
    r"(?:public|external)\s+(?:immutable\s+|constant\s+)?(?P<name>\w+)",
    re.DOTALL,
)
#: ``uint256 public barFee`` — a no-argument getter, recorded so a call site
#: with arguments is not silently matched against it.
_PUBLIC_VAR_RE = re.compile(
    r"^\s*(?P<type>[A-Za-z_]\w*(?:\s*\[\s*\])?)\s+public\s+"
    r"(?:immutable\s+|constant\s+)?(?P<name>\w+)\s*[;=]",
    re.MULTILINE,
)

#: ``Type(var).fn(`` — a cast receiver. ``target.fn(`` is handled separately.
_CAST_CALL_RE = re.compile(r"\b([A-Z]\w*)\s*\(\s*[A-Za-z_]\w*\s*\)\s*\.\s*(\w+)\s*\(")
_TARGET_CALL_SITE_RE = re.compile(r"\b(target|handler)\s*\.\s*(\w+)\s*\(")
#: ``ghost_x[`` — an indexed ghost is a mapping.
_GHOST_INDEX_RE = re.compile(r"\b(ghost_\w+)\s*\[([^\[\]]*)\]")
_BARE_NAME_RE = re.compile(r"^[A-Za-z_]\w*$")
#: Bare words that are Solidity literals, not free names. They can never need a
#: declaration, so recording a type for them makes the map read as if they did.
_LITERALS = frozenset({"true", "false", "this", "msg", "block", "tx"})


def _mapping_key_types(body: str) -> list[str]:
    """Key types of a (possibly nested) ``mapping(...)`` declaration body."""
    head, _, rest = body.partition("=>")
    keys = [head.strip().split()[0]] if head.strip() else []
    inner = rest.strip()
    if inner.startswith("mapping"):
        m = re.match(r"mapping\s*\((?P<b>(?:[^()]|\([^()]*\))*)\)", inner, re.DOTALL)
        if m:
            keys.extend(_mapping_key_types(m.group("b")))
    return keys


def _mapping_value_type(body: str) -> str:
    """The value type at the bottom of a (possibly nested) mapping."""
    _head, _, rest = body.partition("=>")
    inner = rest.strip()
    if inner.startswith("mapping"):
        m = re.match(r"mapping\s*\((?P<b>(?:[^()]|\([^()]*\))*)\)", inner, re.DOTALL)
        if m:
            return _mapping_value_type(m.group("b"))
    return inner.split()[0] if inner.split() else ""


def signature_index(source_text: str, contract: str = "") -> dict[str, tuple[str, ...]]:
    """``{function name: parameter types}`` for one contract's public surface.

    Covers declared functions and the implicit getters of public state
    variables, because an invariant reads both.
    """
    body = (_contract_body(source_text, contract) or source_text) if contract \
        else source_text
    out: dict[str, tuple[str, ...]] = {}
    for m in _FUNC_RE.finditer(body):
        name = m.group(1)
        if name not in out:
            out[name] = _parse_types(m.group("params"))
    for m in _PUBLIC_MAPPING_RE.finditer(body):
        out.setdefault(m.group("name"), tuple(_mapping_key_types(m.group("body"))))
    for m in _PUBLIC_VAR_RE.finditer(body):
        out.setdefault(m.group("name"), ())
    return out


def return_index(source_text: str, contract: str = "") -> dict[str, str]:
    """``{function name: first return type}`` for one contract's public surface.

    A public state variable's getter returns the variable's own type, and a
    public mapping's returns the value at the bottom. Needed to type a ghost by
    what it is COMPARED AGAINST: ``configAddress(salt) == ghost_x[salt]`` makes
    ``ghost_x`` an address mapping, which no amount of looking at the ghost's
    own name or its bracket could tell you.
    """
    body = (_contract_body(source_text, contract) or source_text) if contract \
        else source_text
    out: dict[str, str] = {}
    for m in _FUNC_RE.finditer(body):
        tail = body[m.end():m.end() + 200]
        rm = re.search(r"\breturns\s*\(([^)]*)\)", tail, re.DOTALL)
        if rm:
            types = _parse_types(rm.group(1))
            if types and m.group(1) not in out:
                out[m.group(1)] = types[0]
    for m in _PUBLIC_MAPPING_RE.finditer(body):
        out.setdefault(m.group("name"), _mapping_value_type(m.group("body")))
    for m in _PUBLIC_VAR_RE.finditer(body):
        out.setdefault(m.group("name"), m.group("type").replace(" ", ""))
    return out


def _args(expr: str, open_paren: int) -> list[str]:
    """Split the argument list whose ``(`` sits at *open_paren*."""
    depth = 0
    for i in range(open_paren, len(expr)):
        ch = expr[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return [a.strip() for a in _split_top_level(expr[open_paren + 1:i])]
    return []


def call_sites(expr: str) -> list[tuple[str, str, list[str]]]:
    """``(receiver type, function, args)`` for every call in *expr*.

    The receiver type is the cast's type name, or ``""`` for a call through the
    harness's own ``target`` / ``handler``.
    """
    out: list[tuple[str, str, list[str]]] = []
    for rx, cast in ((_CAST_CALL_RE, True), (_TARGET_CALL_SITE_RE, False)):
        for m in rx.finditer(expr):
            out.append((
                m.group(1) if cast else "",
                m.group(2),
                _args(expr, m.end() - 1),
            ))
    return out


def _load_signatures(
    repo: Path, type_name: str, cache: dict[str, dict[str, tuple[str, ...]]],
) -> dict[str, tuple[str, ...]]:
    """Signatures for *type_name*, resolved from the repo and memoised."""
    if type_name in cache:
        return cache[type_name]
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import find_type_source

    sigs: dict[str, tuple[str, ...]] = {}
    source = find_type_source(repo, type_name) if type_name else None
    if source is not None:
        try:
            sigs = signature_index(source.read_text(errors="replace"), type_name)
        except OSError:
            sigs = {}
    cache[type_name] = sigs
    return sigs


def resolve_return_types(
    repo: Path, expressions: Iterable[str], *, target_type: str = "",
) -> dict[str, str]:
    """``{function name: return type}`` for every callee the expressions name."""
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import find_type_source

    out: dict[str, str] = {}
    seen: set[str] = set()
    for expr in expressions:
        for recv_type, _fn, _ in call_sites(expr or ""):
            name = recv_type or target_type
            if not name or name in seen:
                continue
            seen.add(name)
            source = find_type_source(repo, name)
            if source is None:
                continue
            try:
                text = source.read_text(errors="replace")
            except OSError:
                continue
            for fn, rtype in return_index(text, name).items():
                out.setdefault(fn, rtype)
    return out


def resolve_binder_types(
    repo: Path, expressions: Iterable[str], *, target_type: str = "",
) -> dict[str, str]:
    """``{free name: solidity type}`` resolved from the callees' own signatures.

    A name passed as the *i*-th argument of a call whose receiver type we can
    locate takes that parameter's declared type. Names the expressions never
    pass to a resolvable call are absent, and the caller falls back to its
    heuristic for those.
    """
    cache: dict[str, dict[str, tuple[str, ...]]] = {}
    resolved: dict[str, str] = {}
    for expr in expressions:
        if not expr:
            continue
        for recv_type, fn, args in call_sites(expr):
            sigs = _load_signatures(repo, recv_type or target_type, cache)
            params = sigs.get(fn)
            if not params:
                continue
            for i, arg in enumerate(args):
                if i >= len(params):
                    break
                # Only a BARE name needs declaring; `address(0)` and
                # `abi.encode(x)` are expressions, not free variables.
                if (_BARE_NAME_RE.match(arg) and arg not in _LITERALS
                        and arg not in resolved):
                    resolved[arg] = params[i]
    return _qualified(repo, resolved)


def _qualified(repo: Path, resolved: Mapping[str, str]) -> dict[str, str]:
    """*resolved* with every nested struct/enum type named as the harness must.

    The signature is read out of the contract that DECLARES the function, where
    a struct inherited from the interface is spelled bare. The harness inherits
    nothing, so the bare spelling does not resolve there. (#3765)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        qualify_nested_type,
    )

    lookup: dict[str, str] = {}
    out: dict[str, str] = {}
    for name, type_name in resolved.items():
        if type_name not in lookup:
            lookup[type_name] = qualify_nested_type(repo, type_name)
        out[name] = lookup[type_name] or type_name
    return out


def ghost_types(
    expressions: Iterable[str],
    known: Mapping[str, str] | None = None,
    returns: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """``{ghost name: solidity type}`` for ghosts the expressions *index*.

    Every ghost used to be declared ``uint256``, so one indexed as
    ``ghost_wasRegistered[p]`` produced "Indexed expression has to be a type,
    mapping or array (is uint256)" — three of the drops on the reference target.
    An indexed ghost is a mapping; its key type comes from the index expression
    and its value type from how the lookup is then used.
    """
    known = dict(known or {})
    out: dict[str, str] = {}
    for expr in expressions:
        if not expr:
            continue
        for m in _GHOST_INDEX_RE.finditer(expr):
            name, index = m.group(1), m.group(2).strip()
            if name in out:
                continue
            key = known.get(index, "") or _index_key_type(index)
            value = _ghost_value_type(expr, m.start(), m.end(), returns or {})
            out[name] = f"mapping({key} => {value})"
    return out


def _index_key_type(index: str) -> str:
    """The key type of a mapping indexed by *index*, defaulting to address."""
    if index.startswith(("keccak256", "bytes32", "sha256")):
        return "bytes32"
    if index.isdigit():
        return "uint256"
    return "address"


#: The call immediately left of a comparison, so `f(x) == ghost_y[k]` can type
#: the ghost from what `f` returns.
_LHS_CALL_RE = re.compile(r"(\w+)\s*\([^()]*\)\s*(?:==|!=)\s*$")


def _ghost_value_type(
    expr: str, start: int, after: int, returns: Mapping[str, str],
) -> str:
    """The value type of an indexed ghost, from how the lookup is used.

    Read from the comparison PARTNER first: in
    ``configAddress(salt) == ghost_firstPoolForSalt[salt]`` the ghost holds
    whatever `configAddress` returns, and neither the ghost's name nor its
    bracket carries that. Only when nothing is being compared does the shape of
    the surrounding expression decide (a negated or short-circuited lookup is a
    flag, anything else is counted).
    """
    head, tail = expr[:start], expr[after:after + 60]
    lhs = _LHS_CALL_RE.search(head.rstrip())
    if lhs and returns.get(lhs.group(1)):
        return returns[lhs.group(1)]
    rhs = re.match(r"\s*(?:==|!=)\s*(\w+)\s*\(", tail)
    if rhs:
        if rhs.group(1) == "address":
            return "address"
        if returns.get(rhs.group(1)):
            return returns[rhs.group(1)]
    stripped = head.rstrip()
    if stripped.endswith("!") or re.search(r"(?:\|\||&&)\s*$", stripped):
        return "bool"
    if re.match(r"\s*(?:\|\||&&|\))", tail):
        return "bool"
    return "uint256"


def declarations(
    names: Sequence[str],
    resolved: Mapping[str, str],
    fallback,  # noqa: ANN001 — (name) -> str, the caller's name heuristic
    forced: Mapping[str, str] | None = None,
) -> list[str]:
    """``["<type> <name>", ...]`` for *names*, most authoritative source first."""
    forced = dict(forced or {})
    out: list[str] = []
    for name in names:
        solidity_type = (
            forced.get(name) or resolved.get(name) or fallback(name)
        )
        out.append(f"{solidity_type} {name}")
    return sorted(out)
