"""Phase 3 - Access control and privilege pass.

Three high-frequency privilege bugs: an initializer with no protection (anyone
can call it and seize the contract), `tx.origin` used for authorization
(phishing-vulnerable), and an externally-reachable function that writes
privileged state with no caller check. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import brace_end, strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# `init` on its own is the canonical minimal-proxy / clone initializer name, but
# the old pattern (`__?init`) required at least one leading underscore, so a bare
# `init(...)` was never recognised as an initializer at all. The trailing
# lookahead keeps the widening honest: `init` counts when the name ends there or
# continues with a separator/digit (`init`, `_init`, `__init_unchained`, `init2`),
# never when it merely starts a longer word — an `initiateWithdrawal` anyone may
# call is normal protocol flow, not a seizable initializer. (#2649)
_INIT_NAME_RE = re.compile(
    r"^_{0,2}(?:initiali[sz]e|init(?![A-Za-z]))", re.IGNORECASE)
_INITIALIZER_GUARD_RE = re.compile(
    r"\binitializer\b|\breinitializer\b|onlyInitializing|"
    r"require\s*\([^;]*!?\s*initialized|_disableInitializers")
_TXORIGIN_RE = re.compile(r"tx\.origin")
_TXORIGIN_AUTH_RE = re.compile(
    r"(?:require|if)\s*\([^;{]*tx\.origin|tx\.origin\s*==|==\s*tx\.origin")

# State a caller should not be able to change without authorisation.
_PRIVILEGED = (
    "owner", "admin", "governance", "governor", "treasury", "feerecipient",
    "fee", "paused", "controller", "minter", "pauser", "oracle", "pricefeed",
    "whitelist", "blacklist", "operator", "guardian",
)
# A real caller check: an `onlyX` auth modifier / role-check helper, an equality
# against msg.sender (require the caller to BE a principal), or a `!=` against a
# *privileged* principal. A bare msg.sender mention in a require — a balance check
# (`deposits[msg.sender] >= x`) or a blacklist (`msg.sender != banned`) — is NOT
# authorization, and neither is the mere word `authorized`. (#1023)
_PRIV_PRINCIPAL = (
    r"owner|admin|governance|governor|guardian|operator|controller"
    r"|manager|authoriz|role")
_AUTH_GUARD_RE = re.compile(
    r"onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGovernor|onlyOperator|"
    r"onlyGuardian|onlyManager|onlyEntryPoint|onlyPoolManager|onlyAuthorized|"
    r"onlySelf|_checkOwner|_checkRole|hasRole|_authorizeUpgrade|"
    r"msg\.sender\s*==|==\s*msg\.sender|"
    rf"msg\.sender\s*!=\s*[\w.]*(?:{_PRIV_PRINCIPAL})|"
    rf"(?:{_PRIV_PRINCIPAL})[\w.]*\s*!=\s*msg\.sender",
    re.IGNORECASE)
# A modifier-position auth guard. `_AUTH_GUARD_RE` is a closed whitelist of
# `only*` names, so it missed OpenZeppelin v5 `AccessManaged`'s `restricted`,
# solmate/solady `Auth`'s `requiresAuth`, and any project-local `onlyGov` /
# `onlyDAO` — a fully guarded setter read as unprotected. In the modifier section
# a bare identifier can only be a modifier, so the generic shape (the one
# pause_coverage_scan already uses) is sound there. It is deliberately
# case-sensitive and is never applied to a body, where `restricted[msg.sender]`
# is a blacklist lookup and not authorization. (#2563)
_AUTH_MOD_RE = re.compile(r"\bonly[A-Z]\w*|\brestricted\b|\brequiresAuth\b")


@dataclass(frozen=True)
class AccessIssue:
    """An access-control / privilege exposure."""

    shape: str      # unprotected-initializer | tx-origin-auth | unprotected-setter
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
    mods: str
    body: str
    line: int
    body_start: int = 0   # offset of the body's opening brace in the file text
    body_end: int = 0     # offset just past the body's closing brace


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        depth, j = 0, paren
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        brace = text.find("{", j)
        semi = text.find(";", j)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        mods = text[j + 1:brace]
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(m.group(1), mods, text[brace:k + 1],
                           text.count("\n", 0, m.start()) + 1, brace, k + 1))
    return funcs


def _reachable(f: _Func) -> bool:
    return "external" in f.mods or "public" in f.mods


def _mods_guarded(mods: str, local_guards: frozenset[str] = frozenset()) -> bool:
    """True when the modifier section carries an access-control modifier.

    *local_guards* are modifiers defined in the function's own contract whose
    body gates the caller (:func:`_local_guard_modifiers`).
    """
    if _AUTH_MOD_RE.search(mods) or _AUTH_GUARD_RE.search(mods):
        return True
    return any(tok in local_guards for tok in re.findall(r"\b[A-Za-z_]\w*\b", mods))


_MODIFIER_DEF_RE = re.compile(r"\bmodifier\s+([A-Za-z_]\w*)")
_CONTRACT_START_RE = re.compile(r"\b(?:contract|library|interface)\s+[A-Za-z_]\w*")
# A modifier body that *admits* only a particular caller: the generic auth guard,
# or a positive membership test of msg.sender in a mapping -- DSS's
# `require(wards[msg.sender] == 1)`, `require(isMinter[msg.sender])`. A negated
# lookup (`!blacklist[msg.sender]`) excludes callers rather than admitting one
# and is NOT authorization (#1023), and a modifier that never compares the caller
# (`updateReward(msg.sender)`-style bookkeeping) never matches.
_CALLER_ALLOW_RE = re.compile(
    r"(?<![!\w])\w+\s*\[\s*msg\.sender\s*\]\s*(?:==\s*(?:1|true)\b|[,)&|])")


def _contract_of(starts: list[int], pos: int) -> int:
    owner = -1
    for st in starts:
        if st > pos:
            break
        owner = st
    return owner


def _local_guard_modifiers(text: str) -> dict[int, frozenset[str]]:
    """Caller-gating modifiers defined in each contract, keyed by contract start.

    The modifier-name whitelist cannot know a project-local name, so a DSS
    `auth` (`require(wards[msg.sender] == 1)`) guarded `file()` read as an
    unprotected setter. Resolving the modifier's own body, in the same contract,
    is what tells `auth` apart from a same-named modifier that checks nothing.
    """
    starts = [m.start() for m in _CONTRACT_START_RE.finditer(text)]
    out: dict[int, set[str]] = {}
    for m in _MODIFIER_DEF_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        body = text[brace:brace_end(text, brace) + 1]
        if _AUTH_GUARD_RE.search(body) or _CALLER_ALLOW_RE.search(body):
            out.setdefault(_contract_of(starts, m.start()), set()).add(m.group(1))
    return {k: frozenset(v) for k, v in out.items()}


# A contract-scope (state) variable declaration: `<type> [vis/mut]* NAME [= …];`.
_STATE_DECL_RE = re.compile(
    r"(?:^|[;{}])\s*"
    r"(?:mapping\s*\([^;{}]*?\)|address|bool|string|bytes\d*|u?int\d*|[A-Z]\w*)"
    r"(?:\s*\[[^\]]*\])*"
    r"\s+(?:(?:public|private|internal|external|constant|immutable"
    r"|override(?:\s*\([^)]*\))?)\s+)*"
    r"([A-Za-z_]\w*)\s*(?:=[^;{}]*)?;",
    re.MULTILINE)
# An assignment to a bare (non-member) identifier: `NAME [subscript] = / += / -=`.
_ASSIGN_RE = re.compile(
    r"(?<![.\w])([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(=(?!=)|[-+]=)")
# A type token right before an identifier — marks a LOCAL declaration, not a
# state write, even when it shadows a state variable name.
_DECL_PREFIX_RE = re.compile(
    r"(?:mapping\s*\([^)]*\)|address|bool|string|bytes\d*|u?int\d*|[A-Z]\w*)"
    r"(?:\s*\[[^\]]*\])*\s+(?:memory\s+|storage\s+|calldata\s+)?$")


def _strip_bodies(text: str, funcs: list[_Func]) -> str:
    """``text`` with every function body removed, so only contract-scope
    declarations remain and state variables can be told apart from locals."""
    out: list[str] = []
    prev = 0
    for f in sorted(funcs, key=lambda x: x.body_start):
        if f.body_start < prev:      # nested / overlapping — already stripped
            continue
        out.append(text[prev:f.body_start])
        prev = f.body_end
    out.append(text[prev:])
    return "".join(out)


def _state_vars(text: str, funcs: list[_Func]) -> set[str]:
    return {m.group(1)
            for m in _STATE_DECL_RE.finditer(_strip_bodies(text, funcs))}


def _is_privileged(name: str) -> bool:
    low = name.lower()
    return any(kw in low for kw in _PRIVILEGED)


def _writes_privileged(body: str, state_vars: set[str]) -> str:
    """Return the privileged STATE variable this body assigns to, or ''.

    Only assignments to a known state variable count: a local named ``fee`` in a
    permissionless ``swap`` (``uint fee = amountIn * 3 / 1000``) is not a
    privileged write. Local declarations are skipped even when they shadow a
    state name. (#1023)
    """
    for m in _ASSIGN_RE.finditer(body):
        name = m.group(1)
        if name not in state_vars or not _is_privileged(name):
            continue
        if m.group(2) != "=":
            # `accruedFees += fee` inside a permissionless `swap()` is the
            # protocol accruing its cut, not a caller choosing the fee: the
            # substring match on `fee` made every fee accumulator a high
            # unprotected-setter. Only a plain assignment *sets* the value.
            continue
        if _DECL_PREFIX_RE.search(body[max(0, m.start(1) - 60):m.start(1)]):
            continue  # a local declaration, not a state write
        return name
    return ""


def find_access_issues(sources: list[tuple[str, str]]) -> list[AccessIssue]:
    """Flag unprotected initializers, tx.origin auth, and unguarded setters."""
    issues: list[AccessIssue] = []
    for path, text in sources:
        # Blank comments/strings before parsing so a `function NAME(` header, a
        # `tx.origin ==` token, or a privileged-state write that lives only in a
        # comment (or a string literal) is not mistaken for live code. strip_noncode
        # replaces each span with same-length spaces and keeps newlines, so every
        # offset -- and hence the line numbers _functions reports -- is unchanged.
        text = strip_noncode(text)
        funcs = _functions(text)
        state_vars = _state_vars(text, funcs)
        contract_starts = [m.start() for m in _CONTRACT_START_RE.finditer(text)]
        guards_by_contract = _local_guard_modifiers(text)
        for f in funcs:
            local = guards_by_contract.get(
                _contract_of(contract_starts, f.body_start), frozenset())
            # 1. unprotected initializer
            if (_INIT_NAME_RE.match(f.name) and _reachable(f)
                    and not _INITIALIZER_GUARD_RE.search(f.mods + f.body)
                    and not _mods_guarded(f.mods, local)):
                issues.append(AccessIssue(
                    "unprotected-initializer", path, f.line, f"function {f.name}",
                    "initializer has no initializer modifier or already-initialized "
                    "guard; anyone can call it and seize the contract"))

            # 2. tx.origin authorization
            if _TXORIGIN_RE.search(f.body) and _TXORIGIN_AUTH_RE.search(f.body):
                issues.append(AccessIssue(
                    "tx-origin-auth", path, f.line, f"function {f.name}",
                    "tx.origin used for authorization; a phished user's call passes "
                    "the check, use msg.sender"))

            # 3. unguarded privileged setter
            if (_reachable(f) and "view" not in f.mods and "pure" not in f.mods
                    and not _INIT_NAME_RE.match(f.name)
                    and not _mods_guarded(f.mods, local)
                    and not _AUTH_GUARD_RE.search(f.body)):
                var = _writes_privileged(f.body, state_vars)
                if var:
                    issues.append(AccessIssue(
                        "unprotected-setter", path, f.line, f"function {f.name}",
                        f"writes privileged state ({var}) with no caller check"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "DASP-2 Access Control"
_META = {
    "unprotected-initializer": ("high", "medium"),
    "tx-origin-auth": ("medium", "high"),
    "unprotected-setter": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_access_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_DASP}] {issue.rationale}", confidence=conf))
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
        tool="access-scan", command="audit-core access-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
