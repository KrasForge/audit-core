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

__all__ = [
    "unwrap_assertions", "strip_self_casts", "balanced_group",
    "is_assertion_call", "lower_assertion_call",
]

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


#: A forge-std assertion, which is what p2/p4 actually author -- `assert(...)`
#: is the *minority* spelling. Anchored: this asks "is the WHOLE string one
#: assertion call", not "does one appear somewhere".
_ASSERT_CALL_RE = re.compile(r"^(assert[A-Za-z]*)\s*\(")

#: How each forge-std assertion reads as a plain boolean predicate. `None` means
#: "recognised, but not expressible as one" -- `assertApproxEqAbs` needs the
#: delta arithmetic and lowering it by hand would change what is asserted.
_ASSERT_LOWERING: dict[str, tuple[int, str | None]] = {
    "assert": (1, ""),
    "assertTrue": (1, ""),
    "assertFalse": (1, "!"),
    "assertEq": (2, "=="),
    "assertNotEq": (2, "!="),
    "assertGt": (2, ">"),
    "assertGe": (2, ">="),
    "assertLt": (2, "<"),
    "assertLe": (2, "<="),
    "assertApproxEqAbs": (3, None),
    "assertApproxEqRel": (3, None),
}


def _split_args(text: str) -> list[str]:
    """*text* split on the commas outside any bracket or string literal."""
    out: list[str] = []
    depth = start = 0
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(text[start:i].strip())
            start = i + 1
        i += 1
    out.append(text[start:].strip())
    return [a for a in out if a]


def is_assertion_call(expr: str) -> bool:
    """Whether *expr* is, in its entirety, one assertion call. Pure."""
    text = (expr or "").strip().rstrip(";").strip()
    m = _ASSERT_CALL_RE.match(text)
    if m is None or m.group(1) not in _ASSERT_LOWERING:
        return False
    inner, end = balanced_group(text, m.end() - 1)
    return inner is not None and text[end:].strip() == ""


def lower_assertion_call(expr: str) -> str:
    """``assertEq(a, b)`` → ``(a) == (b)``, or ``""`` when it does not lower.

    An authored expression very often ALREADY carries its own assertion
    wrapper, because the same string has to drop into a Foundry test where that
    is how you write it. Every emitter then wrapped it a second time, producing
    ``assertTrue(assertTrue(x), "INV-074")`` in the Foundry file,
    ``return assertTrue(x);`` from a ``bool`` function in the Echidna file and
    ``assert(assertTrue(x))`` in the Halmos file. ``assertTrue`` returns void,
    so all three are type errors and the whole suite is rolled back.

    :func:`unwrap_assertions` handled exactly one spelling of this, ``assert(``,
    and that is the spelling auditors use least. Recovering the PREDICATE (as
    opposed to emitting the assertion as a statement) is what keeps the property
    fuzzer-driven and checkable by Echidna and Halmos, which take predicates
    only.

    Returns ``""`` for anything it cannot lower without changing what is
    asserted -- ``assertApproxEqAbs`` most of all. The caller emits those as
    statements instead. (#3763)
    """
    text = (expr or "").strip().rstrip(";").strip()
    m = _ASSERT_CALL_RE.match(text)
    if m is None:
        return ""
    name = m.group(1)
    spec = _ASSERT_LOWERING.get(name)
    if spec is None:
        return ""
    inner, end = balanced_group(text, m.end() - 1)
    if inner is None or text[end:].strip() != "":
        return ""
    arity, op = spec
    if op is None:
        return ""
    args = _split_args(inner)
    # forge-std's optional trailing failure message, which carries no predicate.
    if len(args) == arity + 1 and args[-1][:1] in ('"', "'"):
        args = args[:-1]
    if len(args) != arity:
        return ""
    if arity == 1:
        return f"{op}({args[0]})" if op else args[0]
    return f"({args[0]}) {op} ({args[1]})"
