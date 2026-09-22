"""Phase 3 - EIP-7702 delegated-EOA safety pass.

EIP-7702 lets an externally-owned account install code (a delegation to a
contract) while keeping its address and nonce. That breaks two assumptions
contracts have relied on for years and adds a couple of fresh ones:

* "is this address an EOA?" checks — ``tx.origin == msg.sender``,
  ``extcodesize(a) == 0``, ``a.code.length == 0``, ``!isContract(a)`` — no
  longer distinguish humans from contracts, because a 7702 EOA has code and can
  re-enter or make arbitrary calls. Only that *no-code* polarity is a 7702
  hazard: ``require(isContract(impl))`` and friends are code-existence sanity
  checks, which 7702 leaves intact (#3712);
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

from ._solparse import brace_end as _brace_end
from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Classic "is this an EOA" idioms — all broken by 7702.
_TXORIGIN_RE = re.compile(r"tx\.origin\s*==\s*msg\.sender")
_EXTCODESIZE_RE = re.compile(r"\bextcodesize\s*\(")
_CODELEN_RE = re.compile(r"\.code\.length\b")
_ISCONTRACT_RE = re.compile(r"\bisContract\s*\(")

# -- polarity ---------------------------------------------------------------
# Only the *no-code* sense of a code test is the 7702 hazard. A 7702 account has
# code, so it defeats a check concluding "this address has no code, therefore it
# is a plain EOA". The opposite direction — `require(isContract(impl))`,
# `require(size > 0)`, `if (!isContract(x)) revert` — is a code-*existence*
# sanity check on a config/implementation address. 7702 does not break it, and
# these matched it: bare `\bisContract\s*\(` and `\bextcodesize\s*\(` token
# regexes with no polarity test, and a `_CODELEN_RE` that spelled out `> 0`
# alongside `== 0`. Every stock `Address.isContract` existence check — OZ
# ERC1967 `_setImplementation`, the EIP-2535 `enforceHasContractCode`, any
# `require(Address.isContract(pool))` — drew a medium `broken-eoa-check` whose
# rationale asserted two things that were false of it: that the check proves the
# address is a plain EOA, and that the address is the caller. The same polarity
# rule is already enforced in the two sibling detectors that read these idioms —
# `encoding_scan._codesize_blocks` (#2628) and p1 `EVM_EXTCODESIZE_CHECK`
# (#3136); this module was the third copy and was missed. (#3712)
_QUAL = r"[\w.]*"  # `Address.` / `AddressUpgradeable.` before `isContract`
# The code test concludes "no code" (the EOA idiom).
_NO_CODE_RE = re.compile(
    r"(?:\bextcodesize\s*\([^)]*\)|\.\s*code\s*\.\s*length)\s*(?:==|<=)\s*0"
    r"|(?:\bextcodesize\s*\([^)]*\)|\.\s*code\s*\.\s*length)\s*<\s*1"
    r"|0\s*(?:==|>=)\s*(?:\bextcodesize\s*\(|\w+\s*\.\s*code\s*\.\s*length)"
    rf"|!\s*{_QUAL}\bisContract\s*\("
    rf"|\b{_QUAL}isContract\s*\([^)]*\)\s*==\s*false")
# The code test concludes "has code" (an existence check, not a 7702 hazard).
_HAS_CODE_RE = re.compile(
    r"(?:\bextcodesize\s*\([^)]*\)|\.\s*code\s*\.\s*length)\s*(?:>|!=|>=)\s*\d"
    r"|0\s*(?:<|!=)\s*(?:\bextcodesize\s*\(|\w+\s*\.\s*code\s*\.\s*length)"
    rf"|(?<![!\w.]){_QUAL}\bisContract\s*\(")
# The size is routinely captured first and compared later — the canonical
# assembly gate is `size := extcodesize(x)` on one line and `require(size == 0)`
# (or `> 0`) on the next, which is exactly `DiamondStorageLib.enforceHasContractCode`.
_CAPTURE_RE = re.compile(r"(\w+)\s*(?::=|=)(?!=)\s*[^;]*$")
_STMT_BOUNDARY = ";{}"
# `if (<code test>) revert` / `require(false)` asserts the *negation* of the
# test, so `if (!isContract(x)) revert NotAContract(x)` is an existence check
# spelled in custom-error style — the same conclusion as
# `require(isContract(x))`, and the form DeltaPrime's Pool.sol uses.
_IF_RE = re.compile(r"\bif\s*\(")
_REVERTS_RE = re.compile(r"\brevert\b|\brequire\s*\(\s*false\b")


def _downstream(text: str, var: str, rx: re.Pattern[str]) -> bool:
    """Whether *var* is later compared in the sense *rx* describes."""
    body = rf"\b{re.escape(var)}\b"
    if rx is _NO_CODE_RE:
        pat = (rf"{body}\s*(?:==|<=)\s*0|{body}\s*<\s*1"
               rf"|0\s*(?:==|>=)\s*{body}|!\s*{body}\b")
    else:
        pat = (rf"{body}\s*(?:>|!=|>=)\s*\d|0\s*(?:<|!=)\s*{body}")
    return re.search(pat, text) is not None


def _if_inverts(text: str, start: int, pos: int) -> bool:
    """Whether the code test at *pos* sits in an `if (...) revert` consequent.

    Such an `if` asserts the *opposite* of its condition, so it flips the
    polarity of the test inside it. (#3712)
    """
    m = _IF_RE.search(text, start, pos)
    if m is None:
        return False
    depth, j = 0, m.end() - 1
    while j < len(text):  # walk to the `)` closing the if-condition
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    else:
        return False
    tail = text[j + 1:]
    brace = tail.find("{")
    semi = tail.find(";")
    if brace != -1 and (semi == -1 or brace < semi) and not tail[:brace].strip():
        end = _brace_end(tail, brace)
        consequent = tail[brace:end if end != -1 else len(tail)]
    else:
        consequent = tail[:semi + 1] if semi != -1 else tail[:120]
    return _REVERTS_RE.search(consequent) is not None


def _asserts_no_code(text: str, pos: int) -> bool:
    """Whether the code test at *pos* concludes the address has NO code.

    That is the only sense EIP-7702 breaks. Requires positive evidence: a test
    whose polarity cannot be established is not reported, because the finding's
    rationale makes a claim about the code that we would not have evidence
    for. (#3712)
    """
    start = max((text.rfind(c, 0, pos) for c in _STMT_BOUNDARY), default=-1) + 1
    end = min((e for e in (text.find(c, pos) for c in _STMT_BOUNDARY) if e != -1),
              default=len(text))
    stmt = text[start:end + 1]
    if _NO_CODE_RE.search(stmt):
        polarity = True
    elif _HAS_CODE_RE.search(stmt):
        polarity = False
    else:
        cap = _CAPTURE_RE.search(text[start:pos])
        if cap is None:
            return False
        rest = text[end:]
        if _downstream(rest, cap.group(1), _NO_CODE_RE):
            polarity = True
        elif _downstream(rest, cap.group(1), _HAS_CODE_RE):
            polarity = False
        else:
            return False
    return polarity != _if_inverts(text, start, pos)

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
        #
        # Take the first match whose polarity is the no-code sense, not simply
        # the first match. Under the old `rx.search`, one affirmative existence
        # check early in a file both produced a false positive *and* hid every
        # genuine EOA gate below it — DeltaPrime's Pool.sol reported the
        # `require(isContract(ratesCalculator_))` on its init args and masked
        # the `!isContract` sites 40 lines further down. One finding per idiom
        # per file is kept; only which match wins changes. (#3712)
        for rx, label, polar in (
            (_TXORIGIN_RE, "tx.origin == msg.sender", False),
            (_EXTCODESIZE_RE, "extcodesize(a) == 0", True),
            (_CODELEN_RE, "a.code.length == 0", True),
            (_ISCONTRACT_RE, "!isContract(a)", True),
        ):
            m = next((h for h in rx.finditer(text)
                      if not polar or _asserts_no_code(text, h.start())), None)
            if m:
                issues.append(Eip7702Issue(
                    "broken-eoa-check", path, _line_of(text, m.start()),
                    m.group(0).strip()[:80],
                    f"`{label}` used to prove an address is a plain EOA; an "
                    "EIP-7702 account has code, so this check no longer holds "
                    "for a delegated EOA (and such an account can re-enter or "
                    "make arbitrary calls)"))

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
                        "account's entire ETH balance across calls. Decrement and "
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
                "collides. Use ERC-7201 namespaced storage"))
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
