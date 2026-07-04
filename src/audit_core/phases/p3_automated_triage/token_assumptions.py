"""Phase 3 - Unsafe token-assumption pass.

Cheap, high-frequency contest bugs: a raw ``transfer`` whose return is ignored
(a missing-return token like USDT silently fails), and fee-on-transfer or
rebasing tokens that break amount accounting when code credits the stated amount
instead of the measured balance delta. This source-level pass flags both.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# transferFrom (3 args) or transfer with two args (an ERC20 transfer, not the
# 1-arg address.transfer ether send).
_TRANSFER_RE = re.compile(r"\.transferFrom\s*\(|\.transfer\s*\([^;)]*,")
_SAFE_RE = re.compile(r"safeTransfer")
# The return value is consumed (checked or stored) rather than discarded.
_CONSUMED_RE = re.compile(
    r"\brequire\s*\(|\bassert\s*\(|\breturn\b|\bif\s*\(|\bbool\b|=(?![=])")
_LINE_COMMENT_RE = re.compile(r"//.*$")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_CREDIT_RE = re.compile(r"\+=\s*\w")


@dataclass(frozen=True)
class TokenIssue:
    """An unsafe token assumption."""

    shape: str      # unchecked-transfer | fee-on-transfer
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


def _strip_comment(line: str) -> str:
    return _LINE_COMMENT_RE.sub("", line)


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
        # 1. Unchecked / missing-return transfer (per line).
        for i, raw in enumerate(text.splitlines(), 1):
            line = _strip_comment(raw)
            if _SAFE_RE.search(line) or not _TRANSFER_RE.search(line):
                continue
            if _CONSUMED_RE.search(line):
                continue
            issues.append(TokenIssue(
                "unchecked-transfer", path, i, line.strip()[:120],
                "raw transfer return ignored; a missing-return token (e.g. USDT) "
                "fails silently, use SafeERC20",
            ))

        # 2. Fee-on-transfer / rebasing: credit the stated amount without
        #    measuring the received balance delta.
        for name, body, line_no in _func_bodies(text):
            if ("transferFrom(" in body and "balanceOf(" not in body
                    and _CREDIT_RE.search(body)):
                issues.append(TokenIssue(
                    "fee-on-transfer", path, line_no, f"function {name}",
                    "credits the stated amount after transferFrom without measuring "
                    "balanceOf before/after; fee-on-transfer or rebasing tokens skew it",
                ))
    return issues
