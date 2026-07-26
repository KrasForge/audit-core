"""Phase 3 - EIP-7702 delegated-EOA safety pass.

EIP-7702 lets an externally-owned account install code (a delegation to a
contract) while keeping its address and nonce. That breaks two assumptions
contracts have relied on for years and adds a couple of fresh ones:

* "is this address an EOA?" checks — ``tx.origin == msg.sender``,
  ``extcodesize(a) == 0``, ``a.code.length == 0``, ``isContract(a)`` — no
  longer distinguish humans from contracts, because a 7702 EOA has code and can
  re-enter or make arbitrary calls;
* a delegation target is shared storage: re-delegating an EOA to a new
  implementation reuses the same storage slots, so a target that writes fixed
  (non-namespaced) slots collides with whatever the previous delegate stored;
* the delegated account's initialiser / authorization is front-runnable — if
  ``initialize`` has no caller check, an attacker can claim a freshly-delegated
  account.

Scoped to files that either reference 7702 delegation or contain the classic
EOA-detection idioms. Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Classic "is this an EOA" idioms — all broken by 7702.
_TXORIGIN_RE = re.compile(r"tx\.origin\s*==\s*msg\.sender")
_EXTCODESIZE_RE = re.compile(r"\bextcodesize\s*\(")
_CODELEN_RE = re.compile(r"\.code\.length\s*==\s*0|\.code\.length\s*>\s*0"
                         r"|0\s*==\s*\w+\.code\.length")
_ISCONTRACT_RE = re.compile(r"\bisContract\s*\(")

# 7702 / delegation scope markers. Gate on a *real* 7702 signal only. Bare
# `delegate`/`authorize` are ordinary voting / access-control / upgradeable
# terms (ERC20Votes, AccessControl, `initialize()`), so matching them dragged
# unrelated contracts into 7702 scope and fired a spurious High
# `unprotected-delegation-init` (plus `redelegation-storage-collision`) on their
# standard initialisers and state vars — they are deliberately NOT scope
# markers. `delegateDesignation` is kept: it is a 7702-specific identifier that
# cannot appear in an ordinary contract. (#1883)
_DELEGATION_RE = re.compile(
    r"7702|EIP-?7702|0xef0100|SET_CODE_TX|setCode|delegateDesignation",
    re.IGNORECASE)

_INIT_NAMES = ("initialize", "init", "setup", "__init", "reinitialize")
# Access control on an initialiser. OZ `initializer` / `reinitializer` only block
# a *second* init — they do not stop the first attacker call, so an
# `initialize()` guarded solely by them is still front-runnable after a 7702
# delegation. Require a real caller/signature check (msg.sender == / onlyOwner /
# onlyRole). (#1025)
_INIT_GUARD_RE = re.compile(
    r"onlyOwner|onlyAdmin|require\s*\(\s*msg\.sender"
    r"|_checkOwner|onlyRole|_disableInitializers|msg\.sender\s*==")
# Namespaced-storage markers that make a delegate re-delegation-safe. A bare
# keccak256( is NOT one — role hashes and mapping keys compute keccaks without
# namespacing storage — so require an ERC-7201-shaped marker. (#1069)
_NAMESPACED_RE = re.compile(
    r"erc7201|ERC-?7201|\.slot\s*:?=\s*[A-Za-z_]"
    r"|StorageSlot|namespace|DiamondStorage|struct\s+\w*Storage\b"
    r"|custom:storage-location")
# Plain state-variable declarations (fixed low slots). Only meaningful at
# contract-body top level — see `_blank_nested_blocks`.
#
# The leading indent run is `[ \t]*`, not `\s*`: `\s` spans newlines, so once
# the nested blocks are blanked the run walks back across the blank lines they
# leave behind and anchors the match — and the reported line and snippet — to a
# blanked line above the real declaration. Same one-token fix as the sibling
# `modular_account_scan`. (#2613)
_STATE_VAR_RE = re.compile(
    r"^[ \t]*(?:mapping\s*\([^)]*\)|uint\d*|int\d*|address|bool|bytes\d*)\s+"
    r"(?:public|private|internal|external\s+)?\s*\w+\s*(?:=|;)",
    re.MULTILINE)

# Blocks whose contents are *not* storage: function / constructor / modifier /
# receive / fallback bodies declare locals, and `struct` / `enum` blocks declare
# members. `_STATE_VAR_RE` is `^\s*`-anchored under re.MULTILINE over the whole
# file, so it matched those too and `redelegation-storage-collision` fired on
# delegates holding no storage at all — e.g. a stateless 7702 batch executor
# whose only `address to;` / `uint256 value;` are members of a `struct Call` and
# whose `uint256 i` is a loop local. Blank these spans before searching. (#2613)
_NESTED_BLOCK_RE = re.compile(
    r"\b(?:function\s+\w*|constructor|receive|fallback)\s*\("
    r"|\bmodifier\s+\w+"
    r"|\b(?:struct|enum)\s+\w+")


def _blank_nested_blocks(text: str) -> str:
    """Blank every non-storage brace block, preserving offsets.

    Each `{ ... }` body of a function/constructor/modifier/struct/enum is
    replaced character-for-character with spaces (newlines kept), so the result
    has the same length as *text* and every `line_of` result stays correct —
    what survives is the contract-body top level, where storage actually
    lives. (#2613)
    """
    chars = list(text)
    for m in _NESTED_BLOCK_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # bodyless declaration (`function f() external;`)
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        for k in range(brace, min(j + 1, len(text))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)

# ERC-7914 native-ETH allowance surface (pull native ETH from a 7702 EOA).
_ERC7914_RE = re.compile(r"transferFromNative|approveNative|ERC-?7914"
                         r"|nativeAllowance")
# A per-spender native allowance actually being consumed / decremented.
_NATIVE_SPEND_RE = re.compile(
    r"nativeAllowance\s*\[[^\]]*\]\s*-=|_spendNativeAllowance"
    r"|_useNativeAllowance|allowance\s*\[[^\]]*\]\s*-=|-=\s*amount"
    r"|allowance\s*-\s*amount")


@dataclass(frozen=True)
class Eip7702Issue:
    """An EIP-7702 delegated-EOA safety exposure."""

    shape: str  # broken-eoa-check | unprotected-delegation-init
    #             | redelegation-storage-collision
    #             | erc7914-standing-native-allowance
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


def find_eip7702_issues(sources: list[tuple[str, str]]) -> list[Eip7702Issue]:
    """Flag EIP-7702 delegated-EOA hazards."""
    issues: list[Eip7702Issue] = []
    for path, raw in sources:
        # Strip comments + string literals before matching so an EOA idiom or a
        # 7702 marker parked in a comment/string is not mistaken for live code
        # (e.g. a `// don't use tx.origin == msg.sender` note wrongly firing
        # `broken-eoa-check`, or `"...7702..."` faking delegation scope). Offsets
        # are preserved, so every reported line stays correct. (#1883)
        text = strip_noncode(raw)
        is_delegation = bool(_DELEGATION_RE.search(text))

        # 1. Broken is-EOA checks (all four idioms).
        for rx, label in (
            (_TXORIGIN_RE, "tx.origin == msg.sender"),
            (_EXTCODESIZE_RE, "extcodesize(a)"),
            (_CODELEN_RE, "a.code.length == 0"),
            (_ISCONTRACT_RE, "isContract(a)"),
        ):
            m = rx.search(text)
            if m:
                issues.append(Eip7702Issue(
                    "broken-eoa-check", path, _line_of(text, m.start()),
                    m.group(0).strip()[:80],
                    f"`{label}` used to distinguish an EOA from a contract; an "
                    "EIP-7702 account has code and still reports as a direct "
                    "caller, so this check no longer proves the caller is a "
                    "plain EOA (and such accounts can re-enter or make calls)"))

        # 4. ERC-7914 standing native-ETH allowance on a 7702-delegated EOA.
        if _ERC7914_RE.search(text):
            for name, body, line in _func_bodies(text):
                if name == "transferFromNative" \
                        and not _NATIVE_SPEND_RE.search(body):
                    issues.append(Eip7702Issue(
                        "erc7914-standing-native-allowance", path, line,
                        f"function {name}",
                        f"{name} (ERC-7914) pulls native ETH from a 7702-delegated "
                        "EOA without decrementing a per-spender native allowance; a "
                        "standing / unbounded allowance lets the spender drain the "
                        "account's entire ETH balance across calls — decrement and "
                        "bound the native allowance"))

        if not is_delegation:
            continue

        # 2. Unprotected delegation initialiser (front-runnable).
        for name, body, line in _func_bodies(text):
            if any(name.lower().startswith(n) for n in _INIT_NAMES) \
                    and not _INIT_GUARD_RE.search(body):
                issues.append(Eip7702Issue(
                    "unprotected-delegation-init", path, line,
                    f"function {name}",
                    f"{name} initialises a delegated account with no caller "
                    "check; after an EOA delegates, an attacker can front-run "
                    "the owner and call the initialiser to seize the account"))

        # 3. Re-delegation storage collision (non-namespaced fixed slots).
        # Search only the contract-body top level: struct members and function
        # locals are not storage slots and can never collide across a
        # re-delegation. Offsets are preserved, so the reported line is
        # unchanged for a genuine state variable. (#2613)
        toplevel = _blank_nested_blocks(text)
        m = _STATE_VAR_RE.search(toplevel)
        if m and not _NAMESPACED_RE.search(text):
            issues.append(Eip7702Issue(
                "redelegation-storage-collision", path,
                _line_of(toplevel, m.start()), m.group(0).strip()[:80],
                "delegation target writes fixed (non-namespaced) storage "
                "slots; re-delegating the EOA to a different implementation "
                "reuses the same slots, so leftover state from a prior delegate "
                "collides — use ERC-7201 namespaced storage"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "eip7702"
_META = {
    "broken-eoa-check": ("medium", "medium"),
    "unprotected-delegation-init": ("high", "medium"),
    "redelegation-storage-collision": ("medium", "low"),
    "erc7914-standing-native-allowance": ("high", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_eip7702_issues(sources):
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
        tool="eip7702-scan", command="audit-core eip7702-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
