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
from .account_compat_scan import is_erc721_approve_line, is_erc721_transfer_line

# transferFrom (3 args) or transfer with two args (an ERC20 transfer, not the
# 1-arg address.transfer ether send).
_TRANSFER_RE = re.compile(r"\.transferFrom\s*\(|\.transfer\s*\([^;)]*,")
_SAFE_RE = re.compile(r"safeTransfer")
# The return value is consumed (checked or stored) rather than discarded.
_CONSUMED_RE = re.compile(
    r"\brequire\s*\(|\bassert\s*\(|\breturn\b|\bif\s*\(|\bbool\b|=(?![=])")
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
_TOKEN_OP_RE = re.compile(r"\btransferFrom\s*\(|\btransfer\s*\(|\bbalanceOf\s*\(")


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
    out: list[tuple[str, str, int]] = []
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
        out.append((m.group(1), text[brace:j + 1], text.count("\n", 0, m.start()) + 1))
    return out


def find_token_issues(sources: list[tuple[str, str]]) -> list[TokenIssue]:
    """Flag unchecked token transfers and fee-on-transfer accounting."""
    issues: list[TokenIssue] = []
    for path, text in sources:
        text = strip_noncode(text)
        # 1. Unchecked / missing-return transfer (per line).
        for i, line in enumerate(text.splitlines(), 1):
            if _SAFE_RE.search(line) or not _TRANSFER_RE.search(line):
                continue
            if is_erc721_transfer_line(line):
                continue  # ERC721 transferFrom returns void: no boolean to check
            if _CONSUMED_RE.search(line):
                continue
            issues.append(TokenIssue(
                "unchecked-transfer", path, i, line.strip()[:120],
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
            if _TOKEN_OP_RE.search(body) and _DECIMALS_SCALE_RE.search(body):
                issues.append(TokenIssue(
                    "hardcoded-decimals", path, line_no, f"function {name}",
                    "moves tokens while hardcoding an 18- or 6-decimal scale; a token "
                    "with different decimals (USDC is 6) skews the math, read decimals()",
                ))

        # 5. Fee-on-transfer / rebasing: credit the stated amount without
        #    measuring the received balance delta.
        for name, body, line_no in _func_bodies(text):
            if ("transferFrom(" in body and "balanceOf(" not in body
                    and _CREDIT_RE.search(body)):
                # Fee-on-transfer / rebasing is a fungible-token concern; an
                # ERC721 move (transferFrom of a tokenId) has no such semantics,
                # and its `+= 1` credit is a token count, not an amount. Skip when
                # every transferFrom in the body is unambiguously an NFT move.
                tf_lines = [ln for ln in body.splitlines() if "transferFrom(" in ln]
                if tf_lines and all(is_erc721_transfer_line(ln) for ln in tf_lines):
                    continue
                issues.append(TokenIssue(
                    "fee-on-transfer", path, line_no, f"function {name}",
                    "credits the stated amount after transferFrom without measuring "
                    "balanceOf before/after; fee-on-transfer or rebasing tokens skew it",
                ))
    return issues


