"""Phase 3 - ETH value-accounting pass.

Two value-handling bugs: `msg.value` read inside a loop (a payable batch or
multicall reuses the same value on every iteration, so one deposit is credited
many times) and locked ether (a contract that accepts ETH but exposes no way to
send it out). Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_LOOP_RE = re.compile(r"\b(for|while)\b\s*\(")
_MSG_VALUE_RE = re.compile(r"\bmsg\.value\b")
# Accepts ETH: a payable function/receive/fallback — but only a *defined* one.
# Each pattern therefore ends at the body's opening `{`. The old patterns stopped
# at `payable`, and the `[^;{}]*` run before it happily crossed ` external ` to
# reach the `payable` of a bodiless `function deposit() external payable;`, so
# every interface and abstract contract declaring a payable function read as
# "accepts ETH". An interface has no withdraw path by construction, so each one
# was reported as `locked-ether` — a false alarm on a file that deploys no code
# and holds no ether. `[^;{}]*\{` cannot cross the `;` that terminates a
# declaration, so declarations drop out while a definition with any modifier /
# `virtual` / `override` / `returns (...)` tail before its brace still matches.
# (#2624)
_PAYABLE_FN_RE = re.compile(
    r"\bfunction\s+\w+\s*\([^;{}]*\)[^;{}]*\bpayable\b[^;{}]*\{")
_RECEIVE_RE = re.compile(r"\breceive\s*\(\s*\)\s*external\s+payable[^;{}]*\{")
_FALLBACK_PAYABLE_RE = re.compile(
    r"\bfallback\s*\([^)]*\)[^;{}]*\bpayable\b[^;{}]*\{")
# Sends ETH out. Beyond the high-level `.transfer` / `.send` / `.call{value:…}`
# and `selfdestruct`, a contract can also pay ETH out via the inline-assembly
# `call` / `callcode` opcode or a library helper (SafeTransferLib.safeTransferETH
# & friends, OpenZeppelin Address.sendValue / functionCallWithValue). Missing
# these egress paths would falsely report the contract as locking ether.
#
# The opcode alternation is *value-aware*: `call`/`callcode` forwards ether only
# when its 3rd (value) argument is non-zero, so we require the two preceding
# comma-separated args (gas, addr) and reject a literal `0` value. This keeps a
# zero-value `call(gas(), to, 0, …)` (no ether moves) and a plain function
# *named* `call(x)` (a single, non-value arg) from masquerading as egress, while
# `(?<![.\w])` still skips a member `.call` and the `staticcall`/`delegatecall`
# opcodes, none of which are a bare value-forwarding `call`.
# `.transfer(` / `.send(` are ambiguous between `address payable` and `IERC20`,
# and the bare textual match resolved the ambiguity in the direction that
# SUPPRESSES findings. Every DeFi contract that holds tokens has an ERC-20
# `.transfer(` somewhere, so `locked-ether` could only ever fire on a contract
# that touches no tokens at all — and `ethvalue_scan` is the only net for this
# class, since no detector models the contract's raw ETH balance as a value node.
#
# Arity is the discriminator, and it is exact: `payable(x).transfer(amount)` and
# `x.send(amount)` take ONE argument; `token.transfer(to, amount)` takes TWO.
# The argument body admits one level of nesting (`address(this).balance`) while
# refusing a comma at the TOP level, so `token.transfer(to, amt)` never reads as
# an ETH send. (#3581)
_ETH_OUT_RE = re.compile(
    r"\.\s*transfer\s*\(\s*(?:[^,()]|\([^()]*\))*\)"
    r"|\.\s*send\s*\(\s*(?:[^,()]|\([^()]*\))*\)"
    r"|\.\s*call\s*\{[^}]*value"
    r"|selfdestruct\s*\("
    r"|(?<![.\w])call(?:code)?\s*\(\s*[^,]+,\s*[^,]+,(?!\s*0[\s,)])"
    r"|(?:safeTransferETH|forceSafeTransferETH|safeTransferAllETH"
    r"|sendValue|functionCallWithValue)\s*\(")


@dataclass(frozen=True)
class EthValueIssue:
    """An ETH value-accounting exposure."""

    shape: str      # msgvalue-in-loop | locked-ether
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


def _match_block(text: str, open_pos: int, opener: str, closer: str) -> int:
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _loop_body_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _LOOP_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        close = _match_block(text, paren, "(", ")")
        k = close + 1
        while k < len(text) and text[k] in " \t\r\n":
            k += 1
        if k < len(text) and text[k] == "{":
            end = _match_block(text, k, "{", "}")
        else:
            semi = text.find(";", k)
            end = semi if semi != -1 else len(text) - 1
        spans.append((k, end))
    return spans


def _accepts_eth(text: str) -> bool:
    return bool(_PAYABLE_FN_RE.search(text) or _RECEIVE_RE.search(text)
                or _FALLBACK_PAYABLE_RE.search(text))


def find_ethvalue_issues(sources: list[tuple[str, str]]) -> list[EthValueIssue]:
    """Flag msg.value used in loops and contracts that lock ether."""
    issues: list[EthValueIssue] = []
    for path, raw in sources:
        # Match on comment/string-stripped source so a `for` / `{` / `msg.value`
        # / `.transfer(` that lives only inside a comment or string literal can
        # neither fabricate nor suppress a finding, and a string brace cannot
        # desync the loop-body brace matcher. strip_noncode preserves length and
        # newlines, so every offset and `_line_of` result is unchanged.
        text = strip_noncode(raw)
        spans = _loop_body_spans(text)
        for m in _MSG_VALUE_RE.finditer(text):
            if any(a <= m.start() <= b for a, b in spans):
                issues.append(EthValueIssue(
                    "msgvalue-in-loop", path, _line_of(text, m.start()),
                    "msg.value", "msg.value is read inside a loop; a payable batch "
                    "or multicall sees the same value on every iteration, so one "
                    "deposit can be credited many times, track a running total"))
                break  # one finding per file is enough signal

        if _accepts_eth(text) and not _ETH_OUT_RE.search(text):
            pos = (_PAYABLE_FN_RE.search(text) or _RECEIVE_RE.search(text)
                   or _FALLBACK_PAYABLE_RE.search(text))
            issues.append(EthValueIssue(
                "locked-ether", path, _line_of(text, pos.start()) if pos else 1,
                "payable", "the contract accepts ETH but exposes no path to send "
                "it out; deposited ether is stranded, add a withdraw path or do "
                "not accept ETH"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "eth-accounting"
_META = {
    "msgvalue-in-loop": ("high", "medium"),
    "locked-ether": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_ethvalue_issues(sources):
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
        tool="ethvalue-scan", command="audit-core ethvalue-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
