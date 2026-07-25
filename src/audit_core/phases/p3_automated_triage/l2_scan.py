"""Phase 3 - L2 / rollup-semantics pass.

Generic bridge and oracle detectors miss the primitives that are specific to how
an **L2 rollup** differs from L1 at the execution layer. This pass covers four:

* **Address aliasing (Arbitrum).** For an L1->L2 message the Arbitrum bridge
  delivers it with ``msg.sender`` set to the L1 sender **plus** the alias offset
  (``applyL1ToL2Alias``). An L2 contract that authenticates an L1 counterpart by
  comparing raw ``msg.sender`` to the stored L1 address without un-aliasing is
  either permanently broken (the check is always false) or, if it stores the
  *aliased* address, subtly wrong. Flagged when a ``msg.sender`` comparison
  targets an ``l1*`` / ``*counterpart*`` address and the file never references
  ``applyL1ToL2Alias`` / ``AddressAliasHelper``.

* **Cross-domain messenger trust (OP Stack).** An Optimism/Base contract that
  reads ``xDomainMessageSender()`` to identify its L1 caller must **first**
  require ``msg.sender == <the L2 CrossDomainMessenger>``; otherwise any account
  can call the function directly and the cross-domain sender check is
  meaningless. Flagged when ``xDomainMessageSender`` is *called* but no
  ``msg.sender == <messenger>`` guard appears in the file — a ``function`` header
  declaring it is not a call (see ``_DECL_PREFIX``).

* **Unsafe retryable tickets (Arbitrum).** ``unsafeCreateRetryableTicket`` skips
  the check that the supplied value covers the ticket's submission + redemption
  cost, so an underfunded ticket can be silently lost. Flagged on use.

* **Block-number timing on L2.** ``block.number`` does not mean what it does on
  L1: on Arbitrum it returns the *L1* block number, and block times differ per
  rollup, so a duration or deadline measured in blocks is unreliable. Flagged
  only inside a file that already carries an L2 marker (so ordinary L1 contracts
  are untouched).

Every detector is gated on an L2-specific token, so the pass stays silent on
ordinary L1 Solidity (see ``tests/test_evm_precision.py``). Folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# A raw msg.sender identity comparison and the identifier it is compared to.
_MSGSENDER_CMP = re.compile(
    r"msg\.sender\s*[=!]=\s*(\w+)|(\w+)\s*[=!]=\s*msg\.sender")
# An identifier naming an L1 counterpart address (l1*, *counterpart*). The word
# boundary keeps ``pool1`` / ``model1`` out (their "l1" is mid-word).
_L1_COUNTERPART = re.compile(r"(?i)^(?:l1\w*|\w*counterpart\w*)$")
# The un-aliasing helper whose presence means the contract handles aliasing.
_ALIAS_HELPER = re.compile(
    r"applyL1ToL2Alias|undoL1ToL2Alias|AddressAliasHelper")

# A ``function`` keyword directly in front of the matched name — i.e. the match is
# a function *declaration* / definition header, not a call of it. The two
# call-shaped detectors below carry this as an optional leading group and drop the
# matches that hold it: a vendored ``ICrossDomainMessenger`` / ``IInbox``
# interface (which by construction has no bodies, and so can never carry a
# msg.sender guard) previously self-reported on its own header — the snippet in the
# finding was literally the declaration (#2604). Written as a group rather than a
# look-behind so any amount of whitespace (or a newline) after ``function`` counts.
_DECL_PREFIX = r"(?P<decl>\bfunction\s+)?"

# OP-Stack cross-domain sender read, and the caller guard that must precede it.
_XDOMAIN_READ = re.compile(_DECL_PREFIX + r"\bxDomainMessageSender\s*\(")
# ``msg.sender == <a messenger>`` or the equivalent ``msg.sender != <messenger>``
# revert-guard. Both comparison forms are accepted (matching the sibling
# ``_MSGSENDER_CMP`` above): the ``if (msg.sender != messenger) revert`` custom-
# error idiom is as standard as ``require(msg.sender == messenger)``, and
# crediting only ``==`` false-flagged the ``!=`` form. The messenger operand is
# matched case-insensitively (``MESSENGER`` is the common all-caps immutable/
# constant convention) and through a dotted qualifier
# (``Predeploys.L2_CROSS_DOMAIN_MESSENGER``), so a correctly-guarded OP-Stack
# contract is not false-flagged.
_MESSENGER_GUARD = re.compile(
    r"msg\.sender\s*[=!]=\s*(?:address\s*\(\s*)?[\w.]*(?i:messenger)")

# The explicitly-unsafe Arbitrum retryable-ticket creator. Declaration-gated the
# same way: declaring the function in an ``IInbox`` interface is not a *use* of it
# (#2604).
_UNSAFE_RETRYABLE = re.compile(
    _DECL_PREFIX + r"\bunsafeCreateRetryableTicket\s*\(")

# block.number used as a duration / deadline (arithmetic or comparison), not a
# bare read.
_BLOCKNUM_TIMING = re.compile(
    r"block\.number\s*[+\-<>]|[+\-<>]=?\s*block\.number")
# Any token that marks a file as L2 / cross-domain aware — the gate for the
# block-number-timing heuristic (which would otherwise fire on ordinary L1 code).
_L2_CONTEXT = re.compile(
    r"applyL1ToL2Alias|undoL1ToL2Alias|AddressAliasHelper|xDomainMessageSender|"
    r"CrossDomainMessenger|createRetryableTicket|ArbSys|ArbRetryableTx|"
    r"\bIInbox\b|\bIOutbox\b|L2StandardBridge|OptimismPortal|L1Block|"
    r"SequencerUptime|arbBlockNumber|l2ToL1")


@dataclass(frozen=True)
class L2Issue:
    """An L2 / rollup-semantics exposure."""

    shape: str      # l2-alias-check-missing | l2-xdomain-sender-unvalidated |
    #                 l2-retryable-unsafe | l2-block-number-timing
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


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:120]


def find_l2_issues(sources: list[tuple[str, str]]) -> list[L2Issue]:
    """Flag L2-native execution-semantics pitfalls in each source file."""
    issues: list[L2Issue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        has_alias_helper = bool(_ALIAS_HELPER.search(text))
        has_messenger_guard = bool(_MESSENGER_GUARD.search(text))
        has_l2_context = bool(_L2_CONTEXT.search(text))

        # 1. Arbitrum L1->L2 address aliasing not handled.
        if not has_alias_helper:
            for m in _MSGSENDER_CMP.finditer(text):
                ident = m.group(1) or m.group(2)
                if ident and _L1_COUNTERPART.match(ident):
                    line = _line_of(text, m.start())
                    issues.append(L2Issue(
                        "l2-alias-check-missing", path, line, _snippet(text, m.start()),
                        f"authenticates an L1 counterpart by comparing raw msg.sender "
                        f"to `{ident}` with no L1->L2 un-aliasing; on Arbitrum an "
                        "L1->L2 message arrives with msg.sender = L1 address + alias "
                        "offset, so compare against applyL1ToL2Alias(l1Address) (or "
                        "AddressAliasHelper.undoL1ToL2Alias(msg.sender))"))

        # 2. OP-Stack cross-domain sender read without a messenger caller guard.
        if not has_messenger_guard:
            for m in _XDOMAIN_READ.finditer(text):
                if m.group("decl"):
                    continue  # a `function xDomainMessageSender(` header, not a call
                line = _line_of(text, m.start())
                issues.append(L2Issue(
                    "l2-xdomain-sender-unvalidated", path, line, _snippet(text, m.start()),
                    "reads xDomainMessageSender() to identify the L1 caller but the "
                    "file never requires msg.sender == the L2 CrossDomainMessenger; "
                    "without that guard any account can call the function directly "
                    "and spoof the cross-domain sender — check the caller is the "
                    "messenger first"))

        # 3. Arbitrum unsafe retryable-ticket creation.
        for m in _UNSAFE_RETRYABLE.finditer(text):
            if m.group("decl"):
                continue  # an interface declaration of the creator, not a call
            line = _line_of(text, m.start())
            issues.append(L2Issue(
                "l2-retryable-unsafe", path, line, _snippet(text, m.start()),
                "unsafeCreateRetryableTicket does not check that the supplied value "
                "covers the ticket's submission + redemption cost; an underfunded "
                "ticket can be silently lost — use createRetryableTicket, or verify "
                "the funding and handle redemption failure"))

        # 4. block.number used for timing inside an L2-aware file.
        if has_l2_context:
            for m in _BLOCKNUM_TIMING.finditer(text):
                line = _line_of(text, m.start())
                issues.append(L2Issue(
                    "l2-block-number-timing", path, line, _snippet(text, m.start()),
                    "block.number measures a duration/deadline here, but its meaning "
                    "is rollup-specific — on Arbitrum it returns the L1 block number "
                    "and block times differ per L2 — so block-count timing is "
                    "unreliable; use block.timestamp or an L2-aware block source"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "l2-semantics"
_META = {
    "l2-alias-check-missing": ("high", "medium"),
    "l2-xdomain-sender-unvalidated": ("high", "medium"),
    "l2-retryable-unsafe": ("medium", "medium"),
    "l2-block-number-timing": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_l2_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="l2-scan", command="audit-core l2-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
