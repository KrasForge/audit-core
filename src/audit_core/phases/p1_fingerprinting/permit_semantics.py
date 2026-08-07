"""Phase 1 - one predicate for "does this permit enforce its deadline". (#3502)

`erc_compliance` and `value_flow_scan` each carried their own answer to that
question, and on the Swivel target both were wrong the same way and said so at
two different severities:

    erc_compliance   ERC2612-DEADLINE-01  fail / high    "does not check deadline"
    value_flow_scan  permitSites                medium   "permit without deadline
                                                          enforcement"

The very first statement of the function is the check::

    require(d >= block.timestamp, 'erc2612 expired deadline');

Both patterns required the literal word ``deadline`` and the comparison written
``block.timestamp > deadline``. Here the parameter is named ``d`` and the
comparison is reversed, so neither matched.

What makes that expensive is not the wasted five minutes. It is a HIGH on the
right function for the wrong reason: `Erc2612.permit` on that target really is
defective (`PERMIT_TYPEHASH` is the keccak of a malformed trailing-comma
preimage, so it rejects every conformant EIP-2612 signature), and the natural
move after disproving a fabricated HIGH in one line of reading is to discount
that function as detector noise. Which is where the real bug was.

So the predicate matches on the *shape of the check* — a comparison against
``block.timestamp`` whose other operand is one of the function's own parameters
or is named for expiry — rather than on an identifier's spelling or the order of
its operands. And there is exactly one implementation, because two producers can
only disagree about one fact when there are two of them.
"""

from __future__ import annotations

import re

__all__ = [
    "enforces_deadline", "permit_functions", "timestamp_comparisons",
]

_TS = r"block\s*\.\s*timestamp"

#: An lvalue-ish operand: an identifier, plus any member / index suffixes, so
#: ``o.deadline`` and ``orders[i].expiry`` are recovered whole.
_OPERAND = r"[A-Za-z_]\w*(?:\s*\.\s*\w+|\s*\[[^\]\n]*\])*"

#: A comparison between ``block.timestamp`` and something else, in either order.
#: One capture group per side; exactly one of them is set per match.
_TIMESTAMP_COMPARISON = re.compile(
    rf"{_TS}\s*(?:<=|>=|<|>|!=|==)\s*({_OPERAND})"
    rf"|({_OPERAND})\s*(?:<=|>=|<|>|!=|==)\s*{_TS}"
)

#: Names that mean "expiry" without being spelled ``deadline``. Used only as a
#: fallback when the function's parameter list could not be recovered.
_EXPIRY_NAME = re.compile(
    r"deadline|expir|valid(?:until|before|after|to)|timeout|maturity|"
    r"endtime|notafter",
    re.IGNORECASE,
)


def timestamp_comparisons(body: str) -> list[str]:
    """The non-``block.timestamp`` operand of every timestamp comparison."""
    out: list[str] = []
    for m in _TIMESTAMP_COMPARISON.finditer(body or ""):
        operand = m.group(1) or m.group(2) or ""
        collapsed = re.sub(r"\s+", "", operand)
        if not collapsed or collapsed.startswith("block.timestamp"):
            continue
        out.append(collapsed)
    return out


def permit_functions(source: str, *names: str) -> list[tuple[list[str], str]]:
    """``(parameter names, body)`` for each ``function <name>`` with a body.

    Brace-balanced, so a nested block does not truncate the body. A
    ``;``-terminated interface declaration yields nothing: it has no body to
    look inside, and asserting a replay risk against one is #2787.
    """
    out: list[tuple[list[str], str]] = []
    src = source or ""
    n = len(src)
    for name in names or ("permit",):
        for m in re.finditer(rf"\bfunction\s+{re.escape(name)}\s*\(", src):
            params_end = _match_paren(src, m.end() - 1)
            if params_end == -1:
                continue
            params = _param_names(src[m.end():params_end])
            i = params_end
            while i < n and src[i] not in "{;":
                i += 1
            if i >= n or src[i] == ";":
                continue
            depth, start = 0, i
            while i < n:
                if src[i] == "{":
                    depth += 1
                elif src[i] == "}":
                    depth -= 1
                    if depth == 0:
                        out.append((params, src[start:i + 1]))
                        break
                i += 1
    return out


def enforces_deadline(source: str, *names: str) -> bool:
    """Whether *source*'s ``permit`` rejects an expired signature. (#3502)

    A comparison against ``block.timestamp`` counts when its other operand is one
    of the function's own parameters — the value that flows into the signed
    digest — regardless of what that parameter is called or which side of the
    operator it sits on. Falls back to an expiry-shaped NAME when the parameter
    list could not be recovered, and to the whole of *source* when no ``permit``
    body is present (the caller is looking at a forwarding call site, where the
    token owns the check).
    """
    functions = permit_functions(source, *(names or ("permit", "_permit")))
    if not functions:
        return _mentions_expiry_check(source or "", ())
    for params, body in functions:
        if _mentions_expiry_check(body, params):
            return True
    return False


def _mentions_expiry_check(body: str, params: tuple[str, ...] | list[str]) -> bool:
    known = {p.lower() for p in params}
    for operand in timestamp_comparisons(body):
        root = re.split(r"[.\[]", operand, maxsplit=1)[0].lower()
        if root in known:
            return True
        if _EXPIRY_NAME.search(operand):
            return True
    return False


def _match_paren(text: str, open_index: int) -> int:
    """Index just past the ``)`` matching the ``(`` at *open_index*, or -1."""
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def _param_names(params: str) -> list[str]:
    """The declared NAME of each parameter in a Solidity parameter list.

    The name is the last word of the declaration, so ``uint256 d`` yields ``d``
    and an unnamed ``uint256`` yields nothing. Splitting on commas is safe here
    because a permit signature carries no tuple/array-literal defaults.
    """
    out: list[str] = []
    for raw in (params or "").split(","):
        words = re.findall(r"[A-Za-z_]\w*", raw)
        if len(words) < 2:      # bare type, or empty: no name to bind
            continue
        out.append(words[-1])
    return out
