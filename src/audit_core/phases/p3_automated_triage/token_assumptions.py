"""Phase 3 - Unsafe token-assumption pass.

Cheap, high-frequency contest bugs: a raw ``transfer`` whose return is ignored
(a missing-return token like USDT silently fails), and fee-on-transfer or
rebasing tokens that break amount accounting when code credits the stated amount
instead of the measured balance delta. This source-level pass flags both.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode
from .account_compat_scan import (
    _has_erc721_signal,
    is_erc721_approve_line,
    is_erc721_transfer_line,
)

# A ``.transferFrom(...)`` (always a 3-arg move) or a ``.transfer(...)`` call.
# The 1-arg ``address.transfer(amount)`` ether send is filtered out later by the
# two-argument test (``_has_top_level_comma``), which -- unlike the old same-line
# ``,`` regex -- still holds when the comma sits on a later line of a multi-line
# call.
_TRANSFER_CALL_RE = re.compile(r"\.transfer(From)?\s*\(")
_SAFE_RE = re.compile(r"safeTransfer")
# The return value is consumed (checked or stored) rather than discarded.
# ``if`` is handled separately (see ``_return_consumed``): it consumes the return
# only when the call is inside the condition (``if (!token.transfer(...))``), not
# when it merely guards a discarding call (``if (x > 0) token.transfer(...)``).
_CONSUMED_RE = re.compile(
    r"\brequire\s*\(|\bassert\s*\(|\breturn\b|\bbool\b|(?<![=<>!])=(?![=])")
_IF_RE = re.compile(r"\bif\s*\(")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_CREDIT_RE = re.compile(r"\+=\s*\w")
# Raw ERC20 approve (not the SafeERC20 wrappers, which contain no ".approve").
_APPROVE_RE = re.compile(r"\.approve\s*\(")
_SAFE_APPROVE_RE = re.compile(
    r"safeApprove|forceApprove|safeIncreaseAllowance|safeDecreaseAllowance")
_ZERO_APPROVE_RE = re.compile(r"\.approve\s*\([^;]*,\s*0\s*\)")
# ERC777 receiver hooks / the ERC1820 registry that powers them.
_ERC777_RE = re.compile(
    r"\btokensReceived\b|\btokensToSend\b|\bIERC777\b|\bERC777\b|ERC1820")
# A hardcoded 18- or 6-decimal scale.
_DECIMALS_SCALE_RE = re.compile(
    r"\b1e18\b|\b1e6\b|10\s*\*\*\s*18\b|10\s*\*\*\s*6\b")
# A token operation for the hardcoded-decimals shape. ``transferFrom`` and
# ``balanceOf`` are unambiguous token ops; a bare ``transfer(`` is arity-checked
# by ``_has_token_op`` before it counts, because ``\btransfer\s*\(`` also matches
# the 1-arg native-ETH send ``payable(x).transfer(amount)`` (#2598).
_TOKEN_OP_RE = re.compile(
    r"\btransferFrom\s*\(|\bbalanceOf\s*\(|(?P<plain>\btransfer\s*\()")
# A ``transferFrom`` move in either the raw or the SafeERC20 form. The
# fee-on-transfer shape used the literal substring ``"transferFrom("``, which
# never matches ``safeTransferFrom(`` (capital T) -- so the idiomatic SafeERC20
# spelling of exactly the bug this module hunts went unreported (#2601).
_TRANSFER_FROM_RE = re.compile(r"\b(?:safeTransferFrom|transferFrom)\s*\(")
# The safe NFT move. ``is_erc721_transfer_line`` only classifies the raw
# ``.transferFrom(`` form, so the widened match above needs its own ERC721
# exclusion for the safe spelling (#2601).
_SAFE_TRANSFER_FROM_CALL_RE = re.compile(r"\.\s*safeTransferFrom\s*\(")


@dataclass(frozen=True)
class TokenIssue:
    """An unsafe token assumption."""

    shape: str      # unchecked-transfer | fee-on-transfer | unsafe-approve
    #                 | erc777-reentrancy | hardcoded-decimals
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    """(name, body, start_line) for each function via brace matching."""
    return [(n, b, ln) for n, b, ln, _sig in _func_bodies_sig(text)]


def _func_bodies_sig(text: str) -> list[tuple[str, str, int, str]]:
    """(name, body, start_line, signature) for each function. (#2601)"""
    out: list[tuple[str, str, int, str]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1, text[m.start():brace]))
    return out


def _match_paren(text: str, open_idx: int) -> int:
    """Index of the ``)`` that matches the ``(`` at *open_idx*, or -1 if the
    parentheses never balance (malformed / truncated source)."""
    depth = 0
    for k in range(open_idx, len(text)):
        c = text[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return k
    return -1


def _has_top_level_comma(args: str) -> bool:
    """True if *args* (a call's parenthesised argument text) holds a comma at the
    outermost nesting level -- i.e. the call passes two or more arguments. Used to
    tell a 2-arg ERC20 ``transfer(to, amount)`` from the 1-arg ether send, and it
    works whether the comma is on the opening line or a continuation line."""
    depth = 0
    for c in args:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            return True
    return False


def _has_token_op(body: str) -> bool:
    """Whether *body* performs an ERC20-style token operation. ``transferFrom``
    and ``balanceOf`` count outright; a plain ``transfer(`` counts only when it
    passes two or more arguments -- the 1-arg ``payable(x).transfer(amount)``
    moves ether, not tokens, so a pure-ETH payout that happens to scale by 1e18
    must not read as a hardcoded-decimals token bug (#2598). Same two-argument
    test the unchecked-transfer shape already applies."""
    for m in _TOKEN_OP_RE.finditer(body):
        if not m.group("plain"):
            return True
        close = _match_paren(body, m.end() - 1)
        if close == -1:
            continue  # unbalanced parens (malformed / truncated source)
        if _has_top_level_comma(body[m.end():close]):
            return True
    return False


#: The receiver expression of a ``(safe)transferFrom`` call — everything from
#: the previous statement boundary up to the dot.
_TF_CALL_RE = re.compile(r"\.\s*(?:safeTransferFrom|transferFrom)\s*\(")
#: A state variable declared ``immutable`` / ``constant`` — fixed at deployment.
_FIXED_ASSET_DECL = (
    r"^[^\n;]*\b(?:immutable|constant)\b[^\n;]*\b{name}\s*(?:=|;)")
#: A constructor or an upgradeable ``initialize*`` — the one-shot setup path.
_SETUP_FN_RE = re.compile(r"\b(?:constructor|function\s+(?:initialize|__\w+_init)\w*)\b")


def _tf_receivers(body: str) -> set[str]:
    """The identifiers whose token is moved by a ``transferFrom`` in *body*.

    ``asset.safeTransferFrom(...)`` yields ``asset``; ``IERC20(token).transferFrom``
    yields ``token`` — the cast is transparent, the argument names the token.
    (#2601)
    """
    out: set[str] = set()
    for m in _TF_CALL_RE.finditer(body):
        head = body[:m.start()]
        cut = max(head.rfind(";"), head.rfind("{"), head.rfind("}"))
        expr = head[cut + 1:].strip()
        cast = re.fullmatch(r"[A-Za-z_]\w*\s*\(\s*([^()]*?)\s*\)", expr)
        if cast:
            expr = cast.group(1)
        tail = re.search(r"(\w+)\s*$", expr)
        if tail:
            out.add(tail.group(1))
    return out


def _assigned_only_at_setup(text: str, name: str) -> bool:
    """Whether *name* is only ever assigned inside a constructor / initializer.

    The upgradeable spelling of ``immutable``: ``assetToken`` is set once in
    ``initialize`` and no setter can repoint it, so the deployer still owns the
    choice of token. (#2601)
    """
    setup_spans = []
    for m in _SETUP_FN_RE.finditer(text):
        brace = text.find("{", m.end())
        if brace == -1:
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        setup_spans.append((brace, j))
    assigns = list(re.finditer(rf"\b{re.escape(name)}\s*=(?!=)", text))
    if not assigns:
        return False
    return all(any(lo <= a.start() <= hi for lo, hi in setup_spans) for a in assigns)


def _fixed_vault_asset(text: str, body: str) -> bool:
    """Whether every token moved here is a deployer-fixed asset.

    A single-asset vault over an ``immutable asset`` — or its upgradeable
    equivalent, a state variable assigned only in ``initialize`` — is the
    documented OZ integration assumption: the deployer picks the token and
    nothing can repoint it, so fee-on-transfer is a deployment-time decision,
    not an exploitable gap. Reporting it would fire on essentially every
    SafeERC20 deposit ever written, and a generated false alarm costs an auditor
    as much as a missed bug. A caller-supplied token, or one an admin setter can
    repoint, stays reportable. (#2601)
    """
    receivers = _tf_receivers(body)
    if not receivers:
        return False
    return all(
        re.search(_FIXED_ASSET_DECL.format(name=re.escape(r)), text, re.M)
        or _assigned_only_at_setup(text, r)
        for r in receivers
    )


def _is_nft_move_line(line: str) -> bool:
    """True when *line* moves an NFT rather than a fungible amount, in either
    spelling: the raw ``transferFrom`` (delegated to the shared classifier) or
    ``safeTransferFrom``, which that classifier does not recognise. Widening the
    fee-on-transfer match to the safe form (#2601) has to widen this exclusion in
    step, or an NFT stake written with ``safeTransferFrom`` would newly read as a
    fee-on-transfer accounting bug."""
    if is_erc721_transfer_line(line):
        return True
    return bool(_SAFE_TRANSFER_FROM_CALL_RE.search(line) and _has_erc721_signal(line))


def _return_consumed(text: str, call_start: int, call_close: int) -> bool:
    """Whether the transfer's boolean return is consumed (checked or stored) on
    its statement. ``require``/``assert``/``return``/``bool``/assignment consume;
    an ``if`` consumes only when the call sits *inside* the condition -- a guard
    such as ``if (x > 0) token.transfer(...)`` still discards the return."""
    stmt_start = max(text.rfind(";", 0, call_start),
                     text.rfind("{", 0, call_start),
                     text.rfind("}", 0, call_start)) + 1
    if _CONSUMED_RE.search(text, stmt_start, call_close + 1):
        return True
    for m in _IF_RE.finditer(text, stmt_start, call_start):
        cond_close = _match_paren(text, m.end() - 1)
        # The call is checked only when it lies before the condition's closing
        # paren; an unbalanced condition (malformed source) is treated as a check.
        if cond_close == -1 or call_start < cond_close:
            return True
    return False


def find_token_issues(sources: list[tuple[str, str]]) -> list[TokenIssue]:
    """Flag unchecked token transfers and fee-on-transfer accounting."""
    issues: list[TokenIssue] = []
    for path, text in sources:
        text = strip_noncode(text)
        # 1. Unchecked / missing-return transfer. Scan the whole (stripped) text
        #    -- not line by line -- so a call whose argument list spans several
        #    lines is still caught; report on the line the call opens, at most one
        #    finding per line.
        lines = text.splitlines()
        seen_lines: set[int] = set()
        for m in _TRANSFER_CALL_RE.finditer(text):
            call_open = m.end() - 1
            call_close = _match_paren(text, call_open)
            if call_close == -1:
                continue  # unbalanced parens (malformed / truncated source)
            is_from = m.group(1) is not None
            if not is_from and not _has_top_level_comma(text[call_open + 1:call_close]):
                continue  # 1-arg address.transfer(amount) is an ether send
            lineno = _line_of(text, m.start())
            line = lines[lineno - 1] if lineno <= len(lines) else ""
            if _SAFE_RE.search(line):
                continue
            if is_erc721_transfer_line(line):
                continue  # ERC721 transferFrom returns void: no boolean to check
            if _return_consumed(text, m.start(), call_close):
                continue
            if lineno in seen_lines:
                continue
            seen_lines.add(lineno)
            issues.append(TokenIssue(
                "unchecked-transfer", path, lineno, line.strip()[:120],
                "raw transfer return ignored; a missing-return token (e.g. USDT) "
                "fails silently, use SafeERC20",
            ))

        # 2. Raw approve (per line): missing-return silent failure, USDT's
        #    non-zero-to-non-zero revert, and the approval front-running race.
        for i, line in enumerate(text.splitlines(), 1):
            if (not _APPROVE_RE.search(line) or _SAFE_APPROVE_RE.search(line)
                    or _ZERO_APPROVE_RE.search(line)):
                continue
            if is_erc721_approve_line(line):
                continue  # ERC721 approve(to, tokenId) returns void, not an allowance
            issues.append(TokenIssue(
                "unsafe-approve", path, i, line.strip()[:120],
                "raw approve to a non-zero amount; missing-return tokens fail "
                "silently, USDT reverts on a non-zero-to-non-zero approve, and the "
                "allowance can be front-run; use forceApprove or safeIncreaseAllowance",
            ))

        # 3. ERC777 receiver hooks: transfers can reenter via tokensReceived.
        hook = _ERC777_RE.search(text)
        if hook:
            issues.append(TokenIssue(
                "erc777-reentrancy", path, _line_of(text, hook.start()),
                hook.group(0), "ERC777 receiver hooks (tokensReceived/tokensToSend) "
                "run during a transfer and can reenter; guard state changes and treat "
                "ERC777-compatible tokens as a reentrancy vector",
            ))

        # 4. Hardcoded decimals: token math that assumes 18 (or 6) decimals.
        for name, body, line_no in _func_bodies(text):
            if _has_token_op(body) and _DECIMALS_SCALE_RE.search(body):
                issues.append(TokenIssue(
                    "hardcoded-decimals", path, line_no, f"function {name}",
                    "moves tokens while hardcoding an 18- or 6-decimal scale; a token "
                    "with different decimals (USDC is 6) skews the math, read decimals()",
                ))

        # 5. Fee-on-transfer / rebasing: credit the stated amount without
        #    measuring the received balance delta.
        for name, body, line_no, _sig in _func_bodies_sig(text):
            if (_TRANSFER_FROM_RE.search(body) and "balanceOf(" not in body
                    and _CREDIT_RE.search(body)):
                # The token must be *caller-supplied*. A single-asset vault over
                # a deployer-chosen `immutable asset` is the documented OZ
                # integration assumption, not a bug — firing on it would flag
                # essentially every SafeERC20 deposit ever written, and a
                # generated false alarm costs an auditor as much as a missed
                # bug. The exploitable shape is a router/factory that accepts
                # the token as a parameter, where an attacker picks a
                # fee-on-transfer token and the credit is provably wrong.
                # (#2601)
                if _fixed_vault_asset(text, body):
                    continue
                # Fee-on-transfer / rebasing is a fungible-token concern; an
                # ERC721 move (transferFrom of a tokenId) has no such semantics,
                # and its `+= 1` credit is a token count, not an amount. Skip when
                # every transferFrom in the body is unambiguously an NFT move.
                tf_lines = [ln for ln in body.splitlines()
                            if _TRANSFER_FROM_RE.search(ln)]
                if tf_lines and all(_is_nft_move_line(ln) for ln in tf_lines):
                    continue
                issues.append(TokenIssue(
                    "fee-on-transfer", path, line_no, f"function {name}",
                    "credits the stated amount after transferFrom without measuring "
                    "balanceOf before/after; fee-on-transfer or rebasing tokens skew it",
                ))
    return issues


