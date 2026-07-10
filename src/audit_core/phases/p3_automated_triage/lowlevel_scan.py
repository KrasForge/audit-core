"""Phase 3 - Low-level call safety pass.

Raw address calls carry two high-frequency bugs: a `.call` / `.delegatecall` /
`.staticcall` / `.send` whose boolean success is discarded (a failed call is
silently ignored), and a `.call` / `.staticcall` to a caller-controlled target
(the contract can be made to call any address as itself).

On top of that generic surface, the pass carries the two statically-detectable
shapes of the aggregator / swap-router class (bug class 31): a router that makes
an **arbitrary external call while holding standing approvals** — crafted
calldata then moves a *third party's* approved balance (the recurring
approval-drainer incident) — and a **permissionless balance sweep** that lets
anyone drain funds another user left on the router. Source-level pass, folds into
triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_LOWLEVEL_RE = re.compile(r"\.(?:call|delegatecall|staticcall|send)\s*[({]")
_TARGET_CALL_RE = re.compile(r"\.(?:call|staticcall)\s*[({]")
# The success return is captured or checked on this line.
_CONSUMED_RE = re.compile(
    r"\brequire\s*\(|\bassert\s*\(|\bif\b|\bbool\b|\breturn\b|=(?![=])")
_LINE_COMMENT_RE = re.compile(r"//.*$")
_IDENT_TAIL_RE = re.compile(r"(\w+)\s*$")

# -- router / approval-exposure (class 31) -----------------------------------
# The contract pulls funds it was approved for — it custodies third-party
# allowances. Combined with an arbitrary external call, crafted calldata can move
# a *different* user's approved balance (31.1 / 31.2).
_APPROVAL_CUSTODY_RE = re.compile(
    r"\.(?:safeTransferFrom|transferFrom)\s*\(|\bpermitTransferFrom\b"
    r"|\bpermitWitnessTransferFrom\b|\bsetApprovalForAll\b")
# A target / selector allow-list guard in the same function neutralises the drain.
_ALLOWLIST_RE = re.compile(
    r"allow(?:ed|list|List)|whitelist|whiteList|approvedTarget|isWhitelisted"
    r"|onlyAllowed|_checkTarget|allowedSelector")
# A sweep / rescue-style function name.
_SWEEP_FN_RE = re.compile(
    r"sweep|rescue|skim|salvage|reclaim|recoverERC20|recoverToken|recoverFunds"
    r"|withdrawToken|withdrawStuck|withdrawERC20|collectDust", re.I)
# The function is externally reachable.
_EXTERNAL_RE = re.compile(r"\b(?:external|public)\b")
# It moves value out (an ERC20 transfer or a native-value call).
_TRANSFER_OUT_RE = re.compile(
    r"\.(?:safeTransfer|transfer)\s*\(|\.call\s*\{\s*value\s*:|\.send\s*\(")
# It reads the contract's *own* balance — the mark of a sweep, not a user payout.
_SELF_BAL_RE = re.compile(
    r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)"
    r"|address\s*\(\s*this\s*\)\s*\.\s*balance")
# An access-control gate on the sweep (modifier or in-body owner/role check).
_ACCESS_CTRL_SIG_RE = re.compile(
    r"\b(?:onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGov|onlyManager"
    r"|onlyOperator|onlyKeeper|requiresAuth|restricted|authorized)\b")
_ACCESS_CTRL_BODY_RE = re.compile(
    r"require\s*\(\s*msg\.sender\s*==|_checkOwner\s*\(|_checkRole\s*\("
    r"|hasRole\s*\(|owner\s*\(\s*\)\s*==\s*msg\.sender"
    r"|msg\.sender\s*==\s*owner")


@dataclass(frozen=True)
class LowLevelIssue:
    """A low-level call-safety exposure."""

    shape: str      # unchecked-call | arbitrary-call
    #                 | router-approval-arbitrary-call | router-permissionless-sweep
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


@dataclass(frozen=True)
class _Func:
    name: str
    params: frozenset[str]
    sig: str        # the signature text, `function name(...) external ...` up to `{`
    body: str
    start: int      # char offset of the function keyword


def _strip_comment(line: str) -> str:
    return _LINE_COMMENT_RE.sub("", line)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _match(text: str, open_pos: int, opener: str, closer: str) -> int:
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


def _param_names(params: str) -> frozenset[str]:
    names: set[str] = set()
    for part in params.split(","):
        m = _IDENT_TAIL_RE.search(part.strip())
        if m:
            names.add(m.group(1))
    return frozenset(names)


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        close = _match(text, paren, "(", ")")
        brace = text.find("{", close)
        semi = text.find(";", close)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        end = _match(text, brace, "{", "}")
        funcs.append(_Func(
            m.group(1), _param_names(text[paren + 1:close]),
            text[m.start():brace], text[brace:end + 1], m.start()))
    return funcs


def _receiver(body: str, dot_pos: int) -> str:
    """Resolve the receiver identifier of a `<recv>.call(...)`."""
    j = dot_pos - 1
    while j >= 0 and body[j] in " \t\r\n":
        j -= 1
    if j >= 0 and body[j] == ")":
        depth, k = 0, j
        while k >= 0:
            if body[k] == ")":
                depth += 1
            elif body[k] == "(":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        inner = body[k + 1:j].strip()          # e.g. `to` in address(to)
        m = _IDENT_TAIL_RE.search(inner)
        return m.group(1) if m else ""
    m = _IDENT_TAIL_RE.search(body[:j + 1])
    return m.group(1) if m else ""


def find_lowlevel_issues(sources: list[tuple[str, str]]) -> list[LowLevelIssue]:
    """Flag unchecked low-level calls, calls to caller-controlled targets, and the
    two statically-detectable router / approval-exposure shapes (class 31)."""
    issues: list[LowLevelIssue] = []
    for path, text in sources:
        # A contract that pulls approved funds custodies third-party allowances;
        # combined with an arbitrary call, crafted calldata drains them (31.1/31.2).
        holds_approvals = bool(_APPROVAL_CUSTODY_RE.search(text))

        # 1. Unchecked return (per line).
        for i, raw in enumerate(text.splitlines(), 1):
            line = _strip_comment(raw)
            if _LOWLEVEL_RE.search(line) and not _CONSUMED_RE.search(line):
                issues.append(LowLevelIssue(
                    "unchecked-call", path, i, line.strip()[:120],
                    "low-level call success value is discarded; a failed call is "
                    "silently ignored, capture and check the returned bool"))

        # 2 & 3. Per-function: caller-controlled target, and permissionless sweep.
        for f in _functions(text):
            # 2. Call to a caller-controlled target.
            if f.params:
                for m in _TARGET_CALL_RE.finditer(f.body):
                    recv = _receiver(f.body, m.start())
                    if not (recv and recv in f.params):
                        continue
                    ln = _line_of(text, f.start) + f.body.count("\n", 0, m.start())
                    issues.append(LowLevelIssue(
                        "arbitrary-call", path, ln, m.group(0).strip(),
                        f"low-level call to a caller-controlled target ({recv}); the "
                        "contract can be made to call any address as itself, "
                        "allow-list the target or use a typed interface"))
                    # 2b. Router escalation: the contract also holds standing
                    #     approvals and the call has no target allow-list → crafted
                    #     calldata can move a third party's approved balance.
                    if holds_approvals and not _ALLOWLIST_RE.search(f.body):
                        issues.append(LowLevelIssue(
                            "router-approval-arbitrary-call", path, ln,
                            m.group(0).strip(),
                            f"router makes a call to a caller-controlled target "
                            f"({recv}) while holding standing token approvals "
                            "(transferFrom / Permit2) with no target allow-list; "
                            "crafted calldata can move a *different* user's approved "
                            "balance (the aggregator-drainer). Allow-list the target "
                            "and selector, and never hold an approval you don't "
                            "consume in the same call"))

            # 3. Permissionless balance sweep: a sweep/rescue-named external
            #    function that moves the contract's own balance out with no access
            #    control → anyone drains funds left on the router (31.3).
            if _SWEEP_FN_RE.search(f.name) and _EXTERNAL_RE.search(f.sig) \
                    and _TRANSFER_OUT_RE.search(f.body) \
                    and _SELF_BAL_RE.search(f.body) \
                    and not _ACCESS_CTRL_SIG_RE.search(f.sig) \
                    and not _ACCESS_CTRL_BODY_RE.search(f.body):
                issues.append(LowLevelIssue(
                    "router-permissionless-sweep", path, _line_of(text, f.start),
                    f"function {f.name}",
                    f"{f.name} sweeps the contract's own balance out with no access "
                    "control; anyone can drain funds left on the router (a "
                    "fee-on-transfer remainder, an over-pull, a failed refund). "
                    "Owner-gate the sweep, or design every call to end zero-balance"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_META = {
    "unchecked-call": ("medium", "high", "DASP-4 Unchecked return values"),
    "arbitrary-call": ("high", "medium", "low-level-call"),
    "router-approval-arbitrary-call": ("high", "medium", "router-safety"),
    "router-permissionless-sweep": ("medium", "medium", "router-safety"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_lowlevel_issues(sources):
        sev, conf, tag = _META.get(issue.shape, ("medium", "medium", "low-level-call"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{tag}] {issue.rationale}", confidence=conf))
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
        tool="lowlevel-scan", command="audit-core lowlevel-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
