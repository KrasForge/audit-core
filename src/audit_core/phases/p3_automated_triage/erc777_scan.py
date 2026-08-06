"""Phase 3 - ERC-777 hook-reentrancy awareness pass.

ERC-777 keeps the ERC-20 signatures but adds two callbacks that fire *inside*
``transfer`` / ``transferFrom`` / ``send``: the recipient's ``tokensReceived``
and the sender's ``tokensToSend``, dispatched through the ERC-1820 registry. So
a line that reads like a benign ERC-20 transfer hands control to an attacker
mid-call. That is the imBTC / Lendf.me / Uniswap-V1 vector.

Before this pass the standard only appeared as an unconditional awareness note:
``token_assumptions`` raises one ``erc777-reentrancy`` per file that so much as
mentions ``ERC777``. That tells a reviewer the surface exists but not which
function is exposed, and the generic ``reentrancy`` pass already catches the
plain state-after-external-call shape. The residual gap this pass closes is the
part neither covers: *which* function is exploitable, and the specifically
ERC-777 entry point that has no ERC-20 analogue at all, the hook itself. (#3374)

Three shapes:

* **``erc777-hook-unauthenticated``** (the definite case). A contract that
  implements ``tokensReceived`` / ``tokensToSend`` and acts on the arguments
  without ever checking who called it. The token is supposed to be the only
  caller, but the hook is a plain external function: anyone can call it directly
  with forged ``from`` / ``amount`` arguments and take the credit the contract
  books for a deposit that never happened. This is the ERC-777 twin of the
  flash-loan / pool callbacks in ``callback_auth_scan``, which does not carry the
  ERC-777 hook names.
* **``erc777-transfer-then-state``**. Inside a file that already shows an ERC-777
  surface, a token transfer followed by a state write with no reentrancy guard.
  The point of raising it here rather than leaving it to ``reentrancy`` is the
  rationale: the "external call" is a line that looks like an ERC-20 transfer,
  so a reviewer reading the CEI order can talk themselves out of it.
* **``erc777-untrusted-token-lead``** (a lead, not a finding). A **caller-supplied**
  token address transferred before a state update with no guard. A static pass
  cannot know an arbitrary token is ERC-777, so this is emitted low/low and
  worded as a suspicion to confirm against ``token_compatibility_matrix``, never
  as a confirmed bug.

Gating, which is what keeps the pass quiet:

* the two definite shapes need the ERC-777 surface **in the same file**: an
  ERC-1820 registry interaction (``setInterfaceImplementer`` /
  ``getInterfaceImplementer`` / the canonical ``0x1820...`` address), an
  ``ERC777`` / ``ERC1820`` reference, or a ``tokensReceived`` / ``tokensToSend``
  definition;
* the lead needs that surface **somewhere in the analysed sources**. Without any
  ERC-777 signal in the codebase, "caller-supplied token transferred before a
  state write" is just the generic CEI shape that ``reentrancy`` and
  ``effect_scan`` already own, and emitting it from here would be duplicate noise
  rather than a lead. ``gather_sources`` already drops vendored libraries and
  tests, so a vendored ERC-777 implementation cannot arm the gate for a protocol
  that does not use one; and
* every shape is silent when the function carries a reentrancy guard, and the
  hook shape is silent when the hook authenticates its caller or does nothing.

Compiler-free source-level pass. Folds into ``static-analysis.json``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# The contract-level state-variable set and the write-shape regex are imported
# rather than re-derived: a second copy of "what counts as a state write" is
# exactly the drift that made `delete bal[x]`, `count++` and nested-mapping
# writes invisible to the reentrancy detectors (#1854, #2603), and a detector
# that silently disagrees with `reentrancy` about the same source is worse than
# one that shares its blind spots.
from .reentrancy_pass import _state_vars, _write_re

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

#: The ERC-777 hooks. Their whole security model is "only the token calls me".
_HOOKS = ("tokensReceived", "tokensToSend")

#: Fingerprint gate. Any of these means the source is on the ERC-777 path: the
#: hooks themselves, the standard's name, or an ERC-1820 registry interaction
#: (the canonical registry lives at the same address on every chain).
_SURFACE_RE = re.compile(
    r"\btokensReceived\b|\btokensToSend\b"
    r"|ERC777|ERC1820"
    r"|\bsetInterfaceImplementer\b|\bgetInterfaceImplementer\b"
    r"|0x1820a4b7618bde71dce8cdc73aab6c95905fad24",
    re.IGNORECASE)

#: A token-moving external call. `safeTransfer*` is included because SafeERC20
#: wraps the same ERC-777-hooked call, and `operatorSend`/`send` are ERC-777's
#: own transfer entry points.
_TRANSFER_CALL_RE = re.compile(
    r"\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer|send"
    r"|operatorSend|operatorBurn)\s*\(")

#: `payable(x).transfer(v)` / `payable(x).send(v)` is an ETH send with a 2300 gas
#: stipend, not a token transfer, so it is not an ERC-777 hook site. The cast form
#: is matched here; the declared form (`address payable to`) is matched below.
_ETH_SEND_PREFIX_RE = re.compile(r"payable\s*\([^()]*\)\s*$")
_PAYABLE_DECL_RE = re.compile(
    r"\baddress\s+payable\s+(?:memory\s+|calldata\s+|storage\s+)?([A-Za-z_]\w*)")

_RECV_CAST_RE = re.compile(r"\(\s*([A-Za-z_]\w*)\s*\)\s*$")
_RECV_IDENT_RE = re.compile(r"([A-Za-z_]\w*)\s*$")

#: A reentrancy guard on the function or in its body: an OpenZeppelin-style
#: `nonReentrant` modifier, or a hand-rolled mutex. Deliberately broad, because a
#: guard this pass fails to see becomes a false positive.
_REENTRANCY_GUARD_RE = re.compile(
    r"\bnonreentran\w*\b|\bnoreentran\w*\b|\breentrancyguard\b"
    r"|\block(?:ed|s)?\b|\bmutex\b|\bunlocked\b|\bentered\b",
    re.IGNORECASE)

#: A caller check inside the hook: a `msg.sender` test, a caller-authority
#: modifier, or a delegated `_checkCaller()`-style helper.
_ONLY_MODIFIER_RE = re.compile(r"\bonly[A-Z]\w*")
_CHECK_HELPER_RE = re.compile(
    r"\b_?(?:check|validate|assert|require|enforce)\w*"
    r"(?:Caller|Sender|Token|Registry|Operator)\w*\s*\(")
_CONDITION_HEAD_RE = re.compile(r"\b(?:require|assert|if)\s*\(")

#: The hook does something worth forging. A hook that only emits an event, or
#: that is an empty acknowledgement, cannot be abused by a direct caller.
#: The compound forms are listed explicitly because the plain-`=` branch has to
#: reject `==`/`!=`/`<=`/`>=` to avoid reading a `require` as an effect, and that
#: same lookbehind swallows `+=` - which is how a credit-booking hook
#: (`credit[from] += amount`) is almost always written.
_ACTS_RE = re.compile(
    r"(?<![=!<>+\-*/%&|^])=(?!=)"
    r"|[-+*/%&|^]=|<<=|>>="
    r"|\+\+|--"
    r"|\.\s*push\s*\("
    r"|\bdelete\s+"
    r"|\.\s*(?:transfer|transferFrom|send|call|approve|mint|burn)\s*\(")

_VIEW_PURE_RE = re.compile(r"\bview\b|\bpure\b")

#: Parameter types that can carry a token address: `address` or a
#: contract/interface type (a capitalised identifier).
_PARAM_TYPE_RE = re.compile(r"^(address|[A-Z]\w*)\b")


@dataclass(frozen=True, slots=True)
class Erc777Issue:
    """A single ERC-777 hook-reentrancy exposure."""

    shape: str      # erc777-hook-unauthenticated | erc777-transfer-then-state
    #                 | erc777-untrusted-token-lead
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


@dataclass(frozen=True, slots=True)
class _Func:
    """One parsed function: name, parameter text, modifier text, body, and the
    absolute offset of the body's opening brace (which is what makes a finding
    line exact when the signature wraps across lines)."""

    name: str
    params: str
    mods: str
    body: str
    decl: int
    brace: int


def _match(text: str, start: int, opener: str, closer: str) -> int:
    """Offset of the delimiter closing the one at *start*."""
    depth, j = 0, start
    while j < len(text):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _functions(text: str) -> list[_Func]:
    out: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        if paren == -1:
            continue
        close = _match(text, paren, "(", ")")
        brace = text.find("{", close)
        semi = text.find(";", close)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # a declaration with no body (interface / abstract)
        end = _match(text, brace, "{", "}")
        out.append(_Func(
            name=m.group(1), params=text[paren + 1:close],
            mods=text[close + 1:brace], body=text[brace:end + 1],
            decl=m.start(), brace=brace))
    return out


def _conditions(body: str) -> str:
    """The text of every ``require`` / ``assert`` / ``if`` condition in *body*.

    Concatenated so a caller check written as an allow-list lookup
    (``require(isToken[msg.sender])``) counts as a guard just like an equality
    test does. Matching ``msg.sender`` anywhere in the body instead would credit
    ``emit Received(msg.sender)`` as authentication, which is not one.
    """
    parts: list[str] = []
    for m in _CONDITION_HEAD_RE.finditer(body):
        paren = body.find("(", m.end() - 1)
        if paren == -1:
            continue
        parts.append(body[paren:_match(body, paren, "(", ")") + 1])
    return "\n".join(parts)


def _authenticates_caller(func: _Func) -> bool:
    if _ONLY_MODIFIER_RE.search(func.mods) or _CHECK_HELPER_RE.search(func.body):
        return True
    return "msg.sender" in _conditions(func.body)


def _is_guarded(func: _Func) -> bool:
    return bool(_REENTRANCY_GUARD_RE.search(func.mods)
                or _REENTRANCY_GUARD_RE.search(func.body))


def _param_names(params: str) -> set[str]:
    """Names of the parameters whose type can carry a *token* address.

    An ``address payable`` parameter is excluded: it is an ETH recipient, and
    ``to.transfer(amount)`` on one is a 2300-gas stipend send, not a token
    transfer that could run an ERC-777 hook.
    """
    names: set[str] = set()
    for raw in params.split(","):
        part = raw.strip()
        if not part or "payable" in part or not _PARAM_TYPE_RE.match(part):
            continue
        idents = re.findall(r"[A-Za-z_]\w*", part)
        if len(idents) >= 2:
            names.add(idents[-1])
    return names


def _payable_names(func: _Func) -> set[str]:
    """Identifiers declared ``address payable`` in the signature or the body."""
    return set(_PAYABLE_DECL_RE.findall(func.params)
               + _PAYABLE_DECL_RE.findall(func.body))


def _locals(body: str) -> set[str]:
    """Locally declared variable names, which are never contract state.

    ``_state_vars`` reads the whole file, so without this a local in contract A
    that happens to share a name with contract B's state variable would read as
    a state write and produce a false positive.
    """
    return set(re.findall(
        r"\b(?:uint\w*|int\w*|bytes\w*|address|bool|string|[A-Z]\w*)\s+"
        r"(?:memory\s+|storage\s+|calldata\s+)?([a-z_]\w*)\s*(?:=|;)", body))


def _receiver(body: str, dot: int) -> str | None:
    """The identifier a call at offset *dot* is made on.

    ``IERC20(token).safeTransfer(...)`` and ``token.transfer(...)`` both yield
    ``token``; the cast form is tried first because its trailing ``)`` would
    otherwise hide the name.
    """
    prefix = body[:dot]
    for pattern in (_RECV_CAST_RE, _RECV_IDENT_RE):
        m = pattern.search(prefix)
        if m:
            return m.group(1)
    return None


def _transfer_sites(func: _Func) -> list[tuple[int, str | None]]:
    """``(offset, receiver)`` of every token transfer in *func*, ETH sends aside."""
    payable = _payable_names(func)
    sites: list[tuple[int, str | None]] = []
    for m in _TRANSFER_CALL_RE.finditer(func.body):
        prefix = func.body[max(0, m.start() - 80):m.start()]
        if _ETH_SEND_PREFIX_RE.search(prefix):
            continue
        recv = _receiver(func.body, m.start())
        if recv in payable:
            continue
        sites.append((m.start(), recv))
    return sites


def _writes_after(
    body: str, offset: int, state_vars: set[str], local_vars: set[str],
) -> str | None:
    """The first state variable written after *offset*, if any."""
    tail = body[offset:]
    for var in sorted(state_vars - local_vars):
        if re.search(_write_re(var), tail):
            return var
    return None


def _line_at(text: str, func: _Func, offset: int) -> int:
    """File line of a body-relative *offset* inside *func*."""
    return _line_of(text, func.brace + offset)


def _file_issues(
    path: str, text: str, *, file_surface: bool, batch_surface: bool,
) -> list[Erc777Issue]:
    issues: list[Erc777Issue] = []
    if not (file_surface or batch_surface):
        return issues
    funcs = _functions(text)
    if not funcs:
        return issues
    state_vars = _state_vars(text)

    for func in funcs:
        # Shape 1: the hook itself, callable by anyone.
        if file_surface and func.name in _HOOKS:
            if _ACTS_RE.search(func.body) and not _authenticates_caller(func):
                role = "recipient" if func.name == "tokensReceived" else "sender"
                issues.append(Erc777Issue(
                    "erc777-hook-unauthenticated", path,
                    _line_of(text, func.decl), f"function {func.name}(...)",
                    f"{func.name} is the ERC-777 {role} hook and it acts on its "
                    f"arguments without checking who called it. The registry "
                    f"dispatches it from inside the token's transfer, but "
                    f"nothing stops a direct call: an attacker invokes it with "
                    f"a forged from/amount and books the credit for a deposit "
                    f"that never arrived. Require msg.sender to be the expected "
                    f"token (and the operator to be trusted) at the top of the "
                    f"hook"))
            continue  # the hook's own transfers are covered by the shape above

        if _VIEW_PURE_RE.search(func.mods) or _is_guarded(func):
            continue
        sites = _transfer_sites(func)
        if not sites:
            continue
        offset, receiver = sites[0]
        var = _writes_after(func.body, offset, state_vars, _locals(func.body))
        if var is None:
            continue

        # Shape 2: the file talks ERC-777, so this transfer is a callback.
        if file_surface:
            issues.append(Erc777Issue(
                "erc777-transfer-then-state", path,
                _line_at(text, func, offset), f"transfer in {func.name}",
                f"{func.name} moves tokens and only then writes {var}, with no "
                f"reentrancy guard, in a file that already talks to ERC-777. An "
                f"ERC-777 transfer calls the counterparty's tokensReceived or "
                f"tokensToSend hook before it returns, so the attacker runs "
                f"while {var} still holds its pre-transfer value and can "
                f"re-enter to spend it twice. Write the state before the "
                f"transfer, or add a reentrancy guard"))
            continue

        # Shape 3: a lead, only where the codebase shows an ERC-777 surface at
        # all and the token address is the caller's to choose.
        if receiver is not None and receiver in _param_names(func.params):
            issues.append(Erc777Issue(
                "erc777-untrusted-token-lead", path,
                _line_at(text, func, offset),
                f"transfer of caller-supplied {receiver} in {func.name}",
                f"Lead, not a confirmed finding: {func.name} transfers a "
                f"caller-supplied token ({receiver}) and only then writes "
                f"{var}, with no reentrancy guard, and this codebase does use "
                f"ERC-777. If the caller picks an ERC-777 token, the transfer "
                f"calls their tokensReceived or tokensToSend hook before {var} "
                f"settles. Confirm against the token compatibility matrix "
                f"whether an ERC-777 token can reach this path"))
    return issues


def find_erc777_issues(sources: list[tuple[str, str]]) -> list[Erc777Issue]:
    """Return every ERC-777 hook-reentrancy issue across ``(path, text)`` sources.

    Graceful degradation: a ``None`` source list, a malformed row, or a non-text
    body is skipped rather than raised, so bad upstream input never takes the
    phase down.
    """
    cleaned: list[tuple[str, str]] = []
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        path, raw = entry
        if not isinstance(raw, str):
            continue
        # Blank comments and string literals first (offset-preserving), so an
        # "ERC777" mention in a comment cannot arm the gate and a commented-out
        # `require(msg.sender == token)` cannot suppress a real finding.
        cleaned.append((str(path), strip_noncode(raw)))

    surfaces = {path: bool(_SURFACE_RE.search(text)) for path, text in cleaned}
    batch_surface = any(surfaces.values())

    issues: list[Erc777Issue] = []
    for path, text in cleaned:
        issues.extend(_file_issues(
            path, text,
            file_surface=surfaces[path], batch_surface=batch_surface))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc777-hook-reentrancy"
_META: dict[str, tuple[str, str]] = {
    "erc777-hook-unauthenticated": ("high", "medium"),
    "erc777-transfer-then-state": ("medium", "medium"),
    "erc777-untrusted-token-lead": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_erc777_issues(sources):
        sev, conf = _META.get(issue.shape, ("low", "low"))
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
    data = dict(existing) if isinstance(existing, dict) else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="erc777-scan", command="audit-core erc777-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
