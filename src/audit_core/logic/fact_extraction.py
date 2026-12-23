"""Which variable derives from which, read from the source without a compiler.

The taint analysis takes this from Slither, which needs a target that compiles. This gives
the same facts, with the same names, when Slither is missing or compiles nothing. Assembly,
and values that travel through another contract, are not followed.
"""

from __future__ import annotations

import re

from audit_core.frontend import ContractNode, FunctionNode, parse_sources
from audit_core.kernel import strip_noncode
from audit_core.models import DfgFact

#: A name that is neither a member (``x.name``) nor called (``name(``).
_NAME_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\b(?!\s*\()")
#: ``lhs = rhs`` and ``lhs += rhs``, but no comparison and no ``=>``.
_ASSIGN_RE = re.compile(r"^(.*?[^=!<>])(?:<<|>>)?=(?![=>])(.*)$", re.S)
_PUSH_RE = re.compile(r"^(.*)\.push\s*\((.*)\)\s*$", re.S)
_STORAGE_RE = re.compile(r"\bstorage\s+([A-Za-z_]\w*)\s*$")
_HEAD_RE = re.compile(r"^\s*(?:(?:else|unchecked|do)\b\s*|(?:if|for|while)\s*\()+")
_INDEX_RE = re.compile(r"\[[^\[\]]*\]")


def _without_keys(text: str) -> str:
    """*text* without what is between brackets: ``a[i]`` derives from ``a``, not ``i``."""
    before = None
    while before != text:
        before, text = text, _INDEX_RE.sub("", text)
    return text


def _state(contract: ContractNode, known: dict[str, ContractNode]) -> dict[str, str]:
    """``name -> Contract.name`` for the state of *contract* and its known bases."""
    out: dict[str, str] = {}
    queue, seen = [contract.name], set()
    while queue:
        name = queue.pop(0)
        if name in seen or name not in known:
            continue
        seen.add(name)
        for var in known[name].state_vars:
            out.setdefault(var.name, f"{name}.{var.name}")
        queue += [base.rsplit(".", 1)[-1] for base in known[name].bases]
    return out


def _written(lhs: str) -> list[str]:
    """The variables that ``lhs = ...`` writes: one, or several for a tuple."""
    out = []
    for part in lhs.strip().strip("()").split(","):
        # `uint256 x` declares x, `x.member` writes x.
        words = part.split(".", 1)[0].split()
        if words and re.fullmatch(r"[A-Za-z_]\w*", words[-1]):
            out.append(words[-1])
    return out


def _function(fn: FunctionNode, state: dict[str, str]) -> dict[str, set[str]]:
    """``variable -> what it derives from`` in one function."""
    own = {p.name for p in (*fn.params, *fn.returns) if p.name}
    deps: dict[str, set[str]] = {}
    alias: dict[str, str] = {}

    def name(word: str) -> str:
        return word if word in own else state.get(word, word)

    for raw in re.split(r"[;{}]", strip_noncode(fn.body)):
        statement = _without_keys(_HEAD_RE.sub("", raw))
        match = _ASSIGN_RE.match(statement) or _PUSH_RE.match(statement)
        if not match:
            continue
        lhs, rhs = match.group(1).rstrip("+-*/%&|^ \t\n"), match.group(2)
        read = [name(w) for w in _NAME_RE.findall(rhs) if w in own or w in state]
        for word in _written(lhs):
            if " " in lhs.strip().split(".", 1)[0]:
                own.add(word)
            target = name(word)
            deps.setdefault(target, set()).update(read)
            if _STORAGE_RE.search(lhs) and read:
                alias[word] = read[0]
            elif word in alias:
                deps.setdefault(alias[word], set()).update(read)
            if word not in state:
                own.add(word)
    return deps


def dependency_facts(sources: list[tuple[str, str]]) -> list[DfgFact]:
    """The data dependencies of every function in ``(path, text)`` *sources*."""
    contracts = [c for unit in parse_sources(sources) for c in unit.contracts]
    known = {c.name: c for c in contracts}
    out = []
    for contract in contracts:
        state = _state(contract, known)
        for fn in contract.functions:
            for variable, read in sorted(_function(fn, state).items()):
                if read:
                    out.append(DfgFact(contract=contract.name, function=fn.name,
                                       variable=variable, dependsOn=sorted(read)))
    return out
