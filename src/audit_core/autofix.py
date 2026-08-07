"""Structural autofix templates via Comby/ast-grep (p9 remediation) (#2098).

The B-track makes *detection* declarative and cross-language (shape AST #2069,
portable queries #2070). Its dual for the mechanical fixes is to express
remediations as **structural rewrite rules** — match-and-rewrite with
metavariables — not prose suggestions. A rule is data: a ``match`` template with
``:[holes]`` and a ``rewrite`` template that reuses them.

Comby / ast-grep do the precise structural rewrite when installed; this ships the
pure-Python applier (holes → non-greedy captures over the lexed source) so a
mechanical remediation is a runnable patch under graceful degradation. The rules
are the same data both backends consume.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_HOLE_RE = re.compile(r":\[(\w+)\]")


@dataclass(frozen=True, slots=True)
class RewriteRule:
    """A structural match-and-rewrite: ``match`` with ``:[holes]`` → ``rewrite``."""

    id: str
    match: str
    rewrite: str
    description: str = ""

    def _compiled(self) -> re.Pattern[str]:
        parts: list[str] = []
        last = 0
        for m in _HOLE_RE.finditer(self.match):
            parts.append(re.escape(self.match[last:m.start()]))
            parts.append(f"(?P<{m.group(1)}>.+?)")
            last = m.end()
        parts.append(re.escape(self.match[last:]))
        return re.compile("".join(parts))

    def _expand(self, m: re.Match[str]) -> str:
        def sub(hole: re.Match[str]) -> str:
            return m.group(hole.group(1))

        return _HOLE_RE.sub(sub, self.rewrite)


@dataclass(frozen=True, slots=True)
class Rewrite:
    """One applied rewrite: where and what changed."""

    rule_id: str
    before: str
    after: str
    line: int


def apply_rule(rule: RewriteRule, source: str) -> tuple[str, list[Rewrite]]:
    """Apply *rule* to *source*, returning the new source and the rewrites made."""
    pat = rule._compiled()
    rewrites: list[Rewrite] = []
    out: list[str] = []
    pos = 0
    for m in pat.finditer(source):
        after = rule._expand(m)
        line = source.count("\n", 0, m.start()) + 1
        rewrites.append(Rewrite(rule.id, m.group(0), after, line))
        out.append(source[pos:m.start()])
        out.append(after)
        pos = m.end()
    out.append(source[pos:])
    return "".join(out), rewrites


def apply_rules(rules: list[RewriteRule], source: str) -> tuple[str, list[Rewrite]]:
    """Apply several rules in order; the output of one feeds the next."""
    all_rewrites: list[Rewrite] = []
    current = source
    for rule in rules:
        current, made = apply_rule(rule, current)
        all_rewrites.extend(made)
    return current, all_rewrites


# A starter library of mechanical remediations — each a data literal.
STDLIB: tuple[RewriteRule, ...] = (
    RewriteRule(
        id="tx-origin-to-msg-sender",
        match="tx.origin",
        rewrite="msg.sender",
        description="Replace phishable tx.origin authorization with msg.sender.",
    ),
    RewriteRule(
        id="wrap-unchecked-send",
        match=":[recv].send(:[amt]);",
        rewrite='require(:[recv].send(:[amt]), "send failed");',
        description="Check the boolean return of a low-level send.",
    ),
    RewriteRule(
        id="unsafe-to-safe-transfer",
        match=":[tok].transfer(:[to], :[amt]);",
        rewrite=":[tok].safeTransfer(:[to], :[amt]);",
        description="Use SafeERC20.safeTransfer for non-standard tokens.",
    ),
    # `transferFrom` is where allowance-based theft lives, and it was not
    # covered: on one target the patch rewrote 8 `transfer` sites already
    # bounded by the integrating protocol and left untouched the single
    # `transferFrom` whose discarded return value lets an attacker with zero
    # balance and zero allowance take a maker's entire signed order. An
    # unchecked-return finding is normally raised across both. (#3543)
    RewriteRule(
        id="unsafe-to-safe-transfer-from",
        match=":[tok].transferFrom(:[from], :[to], :[amt]);",
        rewrite=":[tok].safeTransferFrom(:[from], :[to], :[amt]);",
        description="Use SafeERC20.safeTransferFrom for non-standard tokens.",
    ),
)
