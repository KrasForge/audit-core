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
anyone drain funds another user left on the router.

It also carries the **payable-multicall `msg.value` reuse** shape (taxonomy
13.7): a `payable` `multicall` / `batch` that `delegatecall`s `address(this)`
in a loop. `msg.value` is a transaction-level constant — it does not decrease
between iterations — so every sub-call observes the *full* deposit and any
per-call `msg.value` accounting credits a single deposit N times. Source-level
pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_LOWLEVEL_RE = re.compile(r"\.(?:call|delegatecall|staticcall|send)\s*[({]")
_TARGET_CALL_RE = re.compile(r"\.(?:call|staticcall)\s*[({]")
# The call's boolean result is consumed directly on this line (no assignment):
# used inside a require / assert / if / return / while.
_DIRECT_CHECK_RE = re.compile(
    r"\brequire\s*\(|\bassert\s*\(|\bif\b|\breturn\b|\bwhile\b")
# A plain assignment `=` (not ==, !=, <=, >=, +=, ...). The call's success bool is
# captured into a variable that must then actually be read downstream. (#1066)
_ASSIGN_EQ_RE = re.compile(r"(?<![=!<>+\-*/%&|^])=(?![=])")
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
# Any in-body caller gate, however spelled. Enumerating only
# ``require(msg.sender ==`` and ``msg.sender == owner`` missed the two most
# common modern forms — the custom-error guard
# ``if (msg.sender != owner) revert NotOwner();`` and the reversed-operand
# ``require(owner == msg.sender, …)`` — and reported both as an unguarded
# ``router-permissionless-sweep``. Match the comparison in either direction and
# with either operator, as ``callback_auth_scan._CALLER_GUARD_RE`` does. (#2627)
_ACCESS_CTRL_BODY_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)|(?:==|!=)\s*msg\.sender"
    r"|_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(")

# -- payable-multicall value reuse (class 13.7) ------------------------------
# The function accepts native value.
_PAYABLE_RE = re.compile(r"\bpayable\b")
# A loop — the multicall / batch iterates over the caller-supplied call array.
_LOOP_RE = re.compile(r"\b(?:for|while)\b")
# A delegatecall (optionally value-bearing) whose receiver we then resolve.
_DELEGATECALL_RE = re.compile(r"\.delegatecall\s*[({]")


@dataclass(frozen=True)
class LowLevelIssue:
    """A low-level call-safety exposure."""

    shape: str      # unchecked-call | arbitrary-call
    #                 | router-approval-arbitrary-call | router-permissionless-sweep
    #                 | payable-multicall-value-reuse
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


def _tail_identifier(expr: str) -> str:
    """The identifier a receiver expression names, or ``""`` for a member access.

    ``msg.sender`` / ``tx.origin`` / ``a.b`` end in an identifier that does *not*
    name the receiver, so returning that tail let ``msg.sender.call`` and
    ``payable(msg.sender).call`` both resolve to ``sender`` — and any function
    that happened to declare a parameter called ``sender`` (an escrow's
    ``refundTo(address sender)``) then matched the caller-controlled-target test
    and drew a spurious high-severity ``arbitrary-call``. Reject the tail when
    the text immediately preceding it is a ``.``, exactly as
    ``slippage_scan._calls_spot_helper`` does. (#2623)
    """
    expr = expr.rstrip()
    m = _IDENT_TAIL_RE.search(expr)
    if not m:
        return ""
    if expr[:m.start(1)].rstrip().endswith("."):
        return ""
    return m.group(1)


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
        return _tail_identifier(body[k + 1:j])  # e.g. `to` in address(to)
    return _tail_identifier(body[:j + 1])


def _success_var(lhs: str) -> str:
    """The success-bool variable named by an assignment LHS, or "" when the
    success slot is discarded (an empty first tuple element)."""
    lhs = lhs.strip()
    if lhs.startswith("("):
        rp = lhs.rfind(")")
        first = (lhs[1:rp] if rp != -1 else lhs[1:]).split(",")[0].strip()
        if not first:
            return ""      # `(, bytes memory data) = …` — success ignored
        m = _IDENT_TAIL_RE.search(first)
        return m.group(1) if m else ""
    m = _IDENT_TAIL_RE.search(lhs)
    return m.group(1) if m else ""


_STMT_BOUNDARY = ";{}"


def _statement_start(text: str, call_off: int) -> int:
    """Offset just past the statement boundary preceding *call_off*.

    Scans back to the nearest ``;`` / ``{`` / ``}``, so a tuple assignment
    wrapped onto an earlier line is still part of the call's statement. (#2630)
    """
    i = call_off - 1
    while i >= 0 and text[i] not in _STMT_BOUNDARY:
        i -= 1
    return i + 1


def _captured_success_var(line: str, call_pos: int) -> str | None:
    """The success variable an assignment on this line captures the call into, ""
    if the success slot is discarded, or None when the call is not assigned."""
    eq = -1
    for m in _ASSIGN_EQ_RE.finditer(line[:call_pos]):
        eq = m.start()
    if eq == -1:
        return None
    return _success_var(line[:eq])


def _enclosing_block_end(text: str, pos: int) -> int:
    """Index of the closing brace of the innermost block enclosing *pos* — the
    scope in which a variable declared just before *pos* is still visible."""
    depth, i = 0, pos - 1
    while i >= 0:
        c = text[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                return _match(text, i, "{", "}")
            depth -= 1
        i -= 1
    return len(text) - 1


def _checked_downstream(text: str, call_pos: int, var: str) -> bool:
    """Whether *var* (the captured success bool) is read in a branch / boolean /
    return anywhere in its declaring block after the call."""
    after = text[call_pos:_enclosing_block_end(text, call_pos) + 1]
    v = re.escape(var)
    return re.search(
        rf"\b(?:require|assert|revert|return|if|while)\b[^;{{}}]*\b{v}\b"
        rf"|\b{v}\b\s*(?:&&|\|\||==|!=|\?)"
        rf"|(?:&&|\|\||==|!=|!)\s*{v}\b",
        after) is not None


#: Calldata arguments that encode no function call at all.
_EMPTY_CALLDATA_RE = re.compile(
    r"""\s*(?:""|''|hex""|hex''|new\s+bytes\s*\(\s*0\s*\)"""
    r"""|bytes\s*\(\s*(?:""|'')\s*\))\s*""")


def _empty_calldata(raw: str, text: str, open_pos: int) -> bool:
    """Whether the `.call` whose `(` or `{` sits at *open_pos* is a value send
    with no calldata.

    *text* is the comment/string-stripped copy of *raw* (same offsets) and is
    used for bracket matching; the argument itself is read from *raw*.
    """
    if open_pos >= len(text):
        return False
    pos = open_pos
    if text[pos] != "{":
        return False     # no call options, so no value: not a value send
    opts_end = _match(text, pos, "{", "}")
    # Only a *value* send is exempt. A bare `t.call("")` or a gas-only
    # `t.call{gas: g}("")` moves nothing, and the seed benchmark labels both as
    # arbitrary-call; the payout idiom this exemption exists for always names
    # a value.
    if not re.search(r"\bvalue\s*:", text[pos:opts_end]):
        return False
    pos = opts_end + 1
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if pos >= len(text) or text[pos] != "(":
        return False
    close = _match(text, pos, "(", ")")
    return _EMPTY_CALLDATA_RE.fullmatch(raw[pos + 1:close]) is not None


def find_lowlevel_issues(sources: list[tuple[str, str]]) -> list[LowLevelIssue]:
    """Flag unchecked low-level calls, calls to caller-controlled targets, and the
    two statically-detectable router / approval-exposure shapes (class 31)."""
    issues: list[LowLevelIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        # A contract that pulls approved funds custodies third-party allowances;
        # combined with an arbitrary call, crafted calldata drains them (31.1/31.2).
        holds_approvals = bool(_APPROVAL_CUSTODY_RE.search(text))

        # 1. Unchecked return: a discarded success bool, OR one captured into a
        #    variable that is never read downstream (the classic (bool ok,) = …
        #    call with no require(ok) — #1066).
        for lm in _LOWLEVEL_RE.finditer(text):
            call_off = lm.start()
            ls = text.rfind("\n", 0, call_off) + 1
            le = text.find("\n", call_off)
            line = text[ls:(le if le != -1 else len(text))]
            # Resolve the capturing assignment over the enclosing *statement*,
            # not the call's physical line: `forge fmt` routinely wraps a tuple
            # assignment onto the previous line, and searching only the call's
            # line found no `=`, so a call with `require(ok)` right after it was
            # reported as unchecked. (#2630)
            ss = _statement_start(text, call_off)
            stmt = text[ss:(le if le != -1 else len(text))]
            var = _captured_success_var(stmt, call_off - ss)
            if var is None:
                consumed = bool(_DIRECT_CHECK_RE.search(stmt))
            else:
                consumed = var != "" and _checked_downstream(text, call_off, var)
            if not consumed:
                issues.append(LowLevelIssue(
                    "unchecked-call", path, _line_of(text, call_off),
                    line.strip()[:120],
                    "low-level call success value is discarded (assigned but never "
                    "checked, or ignored); a failed call is silently ignored, "
                    "capture and check the returned bool"))

        # 2 & 3. Per-function: caller-controlled target, and permissionless sweep.
        for f in _functions(text):
            # 2. Call to a caller-controlled target.
            if f.params:
                for m in _TARGET_CALL_RE.finditer(f.body):
                    recv = _receiver(f.body, m.start())
                    if not (recv and recv in f.params):
                        continue
                    # A value send with empty calldata runs no code on the
                    # target's behalf except its receive/fallback, so "the contract
                    # can be made to call any address as itself" does not hold.
                    # Without this every `withdrawTo(address payable recipient)`
                    # payout -- `recipient.call{value: amt}("")` -- was a high
                    # arbitrary-call. Read from *raw*: the stripped text blanks
                    # every string literal, so `""` and `"0x…"` look the same there.
                    body_off = f.start + len(f.sig)
                    if _empty_calldata(raw, text, body_off + m.end() - 1):
                        continue
                    # Absolute offset of the match: the body starts at the `{`,
                    # which sits at f.start + len(f.sig) (f.sig spans the keyword
                    # up to `{`), so counting from f.start alone would drop the
                    # newlines of a multi-line signature and under-count the line.
                    ln = _line_of(text, f.start + len(f.sig) + m.start())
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

            # 2c. Payable multicall value reuse (13.7): a payable function that
            #     delegatecalls address(this) inside a loop. msg.value is a
            #     tx-level constant, so every iteration sees the full deposit and
            #     any per-call value accounting double-counts one deposit N times.
            if _PAYABLE_RE.search(f.sig):
                for dm in _DELEGATECALL_RE.finditer(f.body):
                    if _receiver(f.body, dm.start()) != "this":
                        continue  # must delegatecall *self* (the multicall shape)
                    if not _LOOP_RE.search(f.body[:dm.start()]):
                        continue  # the delegatecall must sit inside a loop
                    # Absolute offset (brace + dm.start()); f.start + len(f.sig)
                    # lands on the `{`, so a multi-line signature's newlines are
                    # kept rather than dropped (they would otherwise be lost by
                    # counting body newlines from a base line of f.start).
                    ln = _line_of(text, f.start + len(f.sig) + dm.start())
                    issues.append(LowLevelIssue(
                        "payable-multicall-value-reuse", path, ln,
                        "address(this).delegatecall(...)",
                        f"payable {f.name} delegatecalls address(this) inside a loop "
                        "(multicall/batch shape); msg.value is a transaction-level "
                        "constant that does not decrease across iterations, so every "
                        "sub-call observes the full deposit and any per-call "
                        "msg.value accounting credits one deposit N times (and a "
                        "signed permit/action can be replayed within the batch). "
                        "Make multicall non-payable, or track a running "
                        "consumed-value total against msg.value"))
                    break  # one finding per function is enough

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
    "payable-multicall-value-reuse": ("high", "medium", "payable-multicall"),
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
