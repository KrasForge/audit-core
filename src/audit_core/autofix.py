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
from collections.abc import Iterator
from dataclasses import dataclass

_HOLE_RE = re.compile(r":\[(\w+)\]")

#: Bracket pairs a hole's capture must close for the capture to be one whole
#: expression rather than a fragment of a longer argument list.
_BRACKETS = {")": "(", "]": "[", "}": "{"}


def _balanced(text: str) -> bool:
    """Whether *text* opens and closes every bracket it contains. Pure.

    A hole is meant to bind ONE argument. `:[a], :[b]` splits on the rule's own
    comma, and the lexer behind it is a regex that cannot see nesting, so at a
    call site whose arguments themselves contain a comma inside brackets the
    holes bind fragments: `f({ to: to, amount: amount })` binds `{ to: to` and
    `amount: amount }`. Re-emitting those under a different callee is what
    produced an uncompilable patch. (#3907)
    """
    stack: list[str] = []
    for ch in text:
        if ch in "([{":
            stack.append(ch)
        elif ch in _BRACKETS:
            if not stack or stack.pop() != _BRACKETS[ch]:
                return False
    return not stack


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


def _bounded_holes(template: str) -> list[str]:
    """The holes *template* pins with a literal on BOTH sides. Pure. (#3907)

    Only those are a claim about an expression. A hole at either end of the
    template is unanchored on that side, so the regex extends it to wherever the
    line happens to begin or end: `:[recv].send(:[amt]);` binds `recv` to
    `function pay() external { payable(msg.sender)`, brace and all, and
    re-emits it verbatim in the same position. Checking that one would decline
    every rewrite whose match starts mid-statement.
    """
    spans = [(h.start(), h.end(), h.group(1)) for h in _HOLE_RE.finditer(template)]
    out: list[str] = []
    for i, (start, end, name) in enumerate(spans):
        before = template[spans[i - 1][1] if i else 0:start]
        after = template[end:spans[i + 1][0] if i + 1 < len(spans) else len(template)]
        if before and after:
            out.append(name)
    return list(dict.fromkeys(out))


def _scan(rule: RewriteRule, source: str) -> Iterator[tuple[re.Match[str], bool]]:
    """Every match of *rule* in *source*, each with whether its holes bound
    whole expressions. Pure. (#3907)"""
    pat = rule._compiled()
    holes = _bounded_holes(rule.match)
    for m in pat.finditer(source):
        yield m, all(_balanced(m.group(h)) for h in holes)


def apply_rule(rule: RewriteRule, source: str) -> tuple[str, list[Rewrite]]:
    """Apply *rule* to *source*, returning the new source and the rewrites made.

    A match whose holes bound *fragments* rather than whole expressions is left
    alone, not rewritten: see :func:`declined_rewrites`.
    """
    rewrites: list[Rewrite] = []
    out: list[str] = []
    pos = 0
    for m, sound in _scan(rule, source):
        if not sound:
            continue
        after = rule._expand(m)
        line = source.count("\n", 0, m.start()) + 1
        rewrites.append(Rewrite(rule.id, m.group(0), after, line))
        out.append(source[pos:m.start()])
        out.append(after)
        pos = m.end()
    out.append(source[pos:])
    return "".join(out), rewrites


def declined_rewrites(rule: RewriteRule, source: str) -> list[Rewrite]:
    """The matches :func:`apply_rule` REFUSED to rewrite, and what it would
    have emitted. Pure. (#3907)

    The refusal exists because a rewrite that renames the callee cannot also
    rename the argument labels a named-argument call site carries. On one target
    `t.transfer({ to: to, amount: amount });` became
    `t.safeTransfer({ to: to, amount: amount });`, and `safeTransfer` declares
    that parameter `value`, so the emitted diff did not compile. The applier is
    textual and cannot know the callee's parameter names, so where the holes did
    not bind whole arguments the only sound answer is to decline. Reported
    rather than dropped: "the fix applies here and the applier cannot express
    it" is a different fact from "the code did not have the shape".
    """
    return [
        Rewrite(rule.id, m.group(0), rule._expand(m),
                source.count("\n", 0, m.start()) + 1)
        for m, sound in _scan(rule, source) if not sound
    ]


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
