"""Lowering authored Solidity assertions into a verifier's own expression language.

p2/p4 author invariant expressions as **Solidity statements**, because the same
string has to drop into a Foundry harness. Every downstream verifier wants an
**expression** in its own surface syntax, and nothing bridged the two -- so on
one target `scribble_arm` armed 0 of 111 annotations and `certora_prep`
generated 0 active rules from 999 lines of spec, both by rejecting expressions
that were correct.

The tell was that the rejections were accurate: scribble's TODOs each carried
an `Expression:` clause holding a concrete checkable predicate, and Certora's
`UNBINDABLE INVARIANT` notes correctly explained that a free `pool` address is
not expressible in CVL. The inputs were not defective, they were untranslated,
and framing an untranslated input as a defective one is what made the gap look
like a data problem instead of a missing pass.

These transforms are shared because the root cause is: the same authored string
has to reach two different annotation languages. What is verifier-specific (how
the contract's own handle is spelled, what counts as a builtin) stays in each
module. (#3485, #3486)
"""

from __future__ import annotations

import re

__all__ = ["unwrap_assertions", "strip_self_casts", "balanced_group"]

#: `assert(<expr>);` — the shape p2/p4 author their expressions in, because the
#: same string has to drop into a Foundry harness.
_ASSERT_RE = re.compile(r"\bassert\s*\(")


def unwrap_assertions(expr: str) -> str:
    """``assert(a); assert(b);`` → ``a && b``. (#3486)

    The authored expressions are Solidity *statements*, and scribble's
    annotation body is an *expression*. Nothing bridged the two, so every
    invariant carrying a real assertion was rejected upstream as unbindable and
    written out as ``// TODO`` prose instead -- 111 of them on the reported
    target, each one holding a concrete checkable predicate in its
    ``Expression:`` clause. The work was done; it was in the wrong language.

    Conjunction is the right join: scribble evaluates one annotation body, and
    a sequence of asserts holds exactly when all of them do.
    """
    text = (expr or "").strip()
    if not text:
        return ""
    parts: list[str] = []
    pos = 0
    while True:
        m = _ASSERT_RE.search(text, pos)
        if m is None:
            break
        inner, end = balanced_group(text, m.end() - 1)
        if inner is None:
            return text
        parts.append(inner.strip())
        pos = end
    if not parts:
        return text
    # A trailing fragment outside any `assert(...)` means the string is not a
    # pure assertion sequence, so leave it alone rather than silently dropping
    # the part that was not wrapped.
    remainder = _ASSERT_RE.sub("", text)
    for part in parts:
        remainder = remainder.replace(part, "", 1)
    if remainder.replace(";", "").replace("(", "").replace(")", "").strip():
        return text
    return " && ".join(f"({p})" for p in parts) if len(parts) > 1 else parts[0]


def balanced_group(text: str, open_idx: int) -> tuple[str | None, int]:
    """The contents of the parenthesis group at *open_idx*, and the index past it."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], i + 1
    return None, len(text)


#: `IFace(anything).member` — protocol notation for reaching a contract through
#: its interface. Inside the contract being armed, the same member is bare.
_CAST_MEMBER_RE = re.compile(r"\b([A-Z]\w*)\s*\(([^()]*)\)\s*\.\s*(\w+)")


def strip_self_casts(expr: str, members: set[str]) -> str:
    """``IPool(pool).totalFees()`` → ``totalFees()`` when the contract has it.

    A scribble annotation lives *inside* the contract, so a cast back to the
    contract's own interface is not merely redundant -- it does not compile,
    because neither the interface name nor the free address variable is bound
    there. Only rewritten when *members* actually declares the member, so a
    genuine external call to a different contract is left alone (it is
    unbindable in-contract, and the caller records it as such). (#3486)
    """
    if not expr or not members:
        return expr

    def _sub(m: re.Match) -> str:
        return m.group(3) if m.group(3) in members else m.group(0)

    prev = ""
    out = expr
    # Repeat: the regex body excludes nested parens, so a chained
    # `A(B(x).y()).z()` needs more than one pass to fully reduce.
    while out != prev:
        prev = out
        out = _CAST_MEMBER_RE.sub(_sub, out)
    return out
