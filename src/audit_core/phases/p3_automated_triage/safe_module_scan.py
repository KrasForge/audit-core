"""Phase 3 - Safe module / transaction-guard reachability pass (taxonomy 2.12-2.13).

A Gnosis-Safe / Safe{Core} module is a contract the Safe has *enabled* so it can
move value through `execTransactionFromModule` / `execTransactionFromModuleReturnData`
*without* collecting owner signatures — it bypasses the multisig threshold by
design. A transaction *guard* is the mirror image: a contract the Safe calls
(`checkTransaction` / `checkAfterExecution`) on every `execTransaction` so it can
veto a transaction. Both sit on the Safe's authority boundary, and both have a
concrete, matchable failure shape:

* **2.12 — module over-privilege / unguarded install.** A module that routes a
  value-moving `execTransactionFromModule(...)` for *whoever* calls it, with no
  owner / self / role gate, is a universal spend key: since the module bypasses
  the threshold, an unguarded caller path drains the Safe. Likewise
  `enableModule` (installing a new module — an unbounded grant of that power)
  must only be reachable from the Safe itself (`authorized` / `msg.sender ==
  address(this)`) or an owner; an `enableModule` reachable from a
  non-owner / non-self path lets anyone install their own spend module.

* **2.13 — guard bypass / brick.** A `checkTransaction` guard that inspects only
  the *outer* `execTransaction` and never looks at the `operation` — i.e. never
  distinguishes a `DelegateCall` — is bypassed by a MultiSend `delegatecall`
  batch: the guard waves through the outer call while the inner batch does
  whatever it likes. And a guard whose `checkTransaction` can revert
  *unconditionally* bricks the Safe: because removing / replacing a guard also
  routes through `execTransaction` (which calls `checkTransaction` first), an
  always-reverting guard leaves no removal path and freezes the Safe forever.

Scoped to files that touch the Safe module / guard surface. Fires only on that
surface; a correctly-gated module or an operation-aware, conditionally-reverting
guard stays quiet. Heuristic, folds into triage. Maps under
`access-control-bypass`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Only scan files that touch the Safe module / guard surface.
_SCOPE_RE = re.compile(
    r"execTransactionFromModule|enableModule|disableModule|checkTransaction"
    r"|checkAfterExecution|BaseGuard|ITransactionGuard|IGuard\b|GuardManager"
    r"|ModuleManager|Enum\.Operation")

# A value-moving module call: `safe.execTransactionFromModule[ReturnData](...)`
# (a method call — note the leading dot — not the Safe's own definition).
_EXEC_FROM_MODULE_RE = re.compile(
    r"\.\s*execTransactionFromModule(?:ReturnData)?\s*\(")
# A module being installed: a call `safe.enableModule(...)`.
_ENABLE_MODULE_CALL_RE = re.compile(r"\.\s*enableModule\s*\(")

# A real caller gate: an `onlyX` / role modifier, the Safe's `authorized`
# self-gate, an equality against msg.sender, or an owner check. A bare
# msg.sender mention that is merely *passed on* (e.g. the `to`/data of the call)
# is not a gate, but an `==` / `!=` against it is.
_AUTH_GUARD_RE = re.compile(
    r"onlyOwner|onlyOwners|onlyGovernance|onlyGovernor|onlyAdmin|onlyRole"
    r"|onlySafe|onlyModule|onlyManager|onlyGuardian|onlyEntryPoint|onlySelf"
    r"|hasRole|_checkOwner|_checkRole|isOwner\s*\(|requireOwner|checkOwner"
    r"|\bauthorized\b|onlyWallet|msg\.sender\s*==|==\s*msg\.sender"
    r"|msg\.sender\s*!=|!=\s*msg\.sender|require\s*\(\s*owners\s*\[",
    re.IGNORECASE)

# A guard that looks at the operation kind (so it can tell a DelegateCall batch
# apart from a plain Call).
_OPERATION_CHECK_RE = re.compile(
    r"\boperation\b|Enum\.Operation|DelegateCall|delegatecall", re.IGNORECASE)

# A `require(<literal false>)` argument — an unconditional revert in disguise.
_FALSE_ARG_RE = re.compile(r"^\s*(?:false|0|1\s*==\s*2|2\s*==\s*1)\s*[,)]")

# A `return` statement — a guard's non-reverting exit. Word-bounded and not
# preceded by an identifier char or a `.`, so `returns`, `returnData` and
# `x.returnValue` never register as an exit.
_RETURN_RE = re.compile(r"(?<![\w$.])return\b")

_GUARD_FN = ("checkTransaction", "checkAfterExecution")


@dataclass(frozen=True)
class SafeModuleIssue:
    """A Safe module / transaction-guard reachability exposure."""

    shape: str  # safe-module-unguarded | safe-enablemodule-unguarded
    #             | safe-guard-delegatecall-bypass | safe-guard-brick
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
    mods: str   # text between the parameter list and the body's opening brace
    body: str   # the body, braces included
    line: int   # 1-based line of the `function` keyword
    brace: int  # absolute char offset of the body's opening `{`


def _functions(text: str) -> list[_Func]:
    """Return (name, modifier-text, body-including-braces, 1-based line) per
    function definition. Declarations without a body are skipped."""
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
                           text.count("\n", 0, m.start()) + 1, brace))
    return funcs


def _reachable(f: _Func) -> bool:
    return "external" in f.mods or "public" in f.mods


def _has_passing_exit(body: str, upto: int) -> bool:
    """True when a `return` precedes offset *upto* in ``body`` — i.e. the guard
    has a reachable non-reverting exit before the revert."""
    return _RETURN_RE.search(body, 0, upto) is not None


def _unconditional_revert(body: str) -> int:
    """Offset of the first top-level (statement-initial) `revert(...)` or
    `require(<false>)` in ``body`` that *every* path reaches — an unconditional
    revert — or -1.

    Only statements at the body's own brace depth count; a `revert` nested in an
    `if`/`for` block, or an inline `if (cond) revert()` (whose statement does not
    *start* with `revert`), is conditional and is not matched.

    A statement-initial revert preceded by a `return` is likewise conditional:
    the allowlist idiom `if (allowed[to]) return; revert("denied");` (inline or
    with the early exit inside an `if`/`for`/`while` block) has a passing path,
    so it does not brick the Safe. The old walk only looked at the text since the
    last `;` or `}` — both of which reset `stmt_start` — so every such guard read
    as an unconditional revert and raised a `safe-guard-brick` false alarm
    (#2610). A `return` anywhere earlier in the body rules out *any* later
    top-level revert being unconditional, so the search stops there rather than
    hunting for a further match.
    """
    depth = 0
    stmt_start = -1  # index just after the last statement delimiter at depth 1
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "{":
            depth += 1
            if depth == 1:
                stmt_start = i + 1
            i += 1
            continue
        if c == "}":
            depth -= 1
            i += 1
            if depth == 1:
                stmt_start = i
            continue
        if depth == 1 and c == ";":
            stmt_start = i + 1
            i += 1
            continue
        if depth == 1 and body.startswith("revert", i) \
                and not (body[i + 6:i + 7].isalnum() or body[i + 6:i + 7] == "_"):
            if body[stmt_start:i].strip() == "":
                return -1 if _has_passing_exit(body, i) else i
        if depth == 1 and body.startswith("require", i) \
                and body[stmt_start:i].strip() == "":
            after = body[i + 7:]
            paren = re.match(r"\s*\(", after)
            if paren and _FALSE_ARG_RE.match(after[paren.end():]):
                return -1 if _has_passing_exit(body, i) else i
        i += 1
    return -1


def find_safe_module_issues(
    sources: list[tuple[str, str]],
) -> list[SafeModuleIssue]:
    """Flag over-privileged Safe modules, unguarded module installs, and guards
    that a delegatecall batch bypasses or that can brick the Safe."""
    issues: list[SafeModuleIssue] = []
    for path, text in sources:
        # Strip comments / string literals first so a comment or string that
        # merely mentions `onlyOwner` / `authorized` / `msg.sender ==` cannot
        # register a phantom caller gate (a false negative that suppresses a real
        # `safe-module-unguarded` / `safe-enablemodule-unguarded`), and a `}`
        # inside a string cannot desync the brace-matched `_functions` walk.
        # strip_noncode preserves every offset, so the line math stays exact.
        text = strip_noncode(text)
        if not _SCOPE_RE.search(text):
            continue

        for f in _functions(text):
            gated = bool(_AUTH_GUARD_RE.search(f.mods + f.body))

            # 2.12a — an externally reachable function routes a value-moving
            #         execTransactionFromModule with no caller gate.
            if _reachable(f) and not gated:
                em = _EXEC_FROM_MODULE_RE.search(f.body)
                if em is not None:
                    issues.append(SafeModuleIssue(
                        "safe-module-unguarded", path,
                        _line_of(text, f.brace + em.start()),
                        f"function {f.name}",
                        f"{f.name} routes a value-moving "
                        "`execTransactionFromModule` with no owner / self / role "
                        "gate; a Safe module bypasses the owner threshold by "
                        "design, so an unguarded caller path is a universal spend "
                        "key that drains the Safe — gate the entry point to the "
                        "module's intended principal"))

            # 2.12b — enableModule reachable from a non-owner / non-self path,
            #         either as the Safe's own definition or a wrapper that
            #         installs a module, with no gate.
            if _reachable(f) and not gated:
                is_def = f.name == "enableModule"
                cm = _ENABLE_MODULE_CALL_RE.search(f.body)
                if is_def or cm is not None:
                    ln = f.line if is_def else \
                        _line_of(text, f.brace + cm.start())  # type: ignore[union-attr]
                    issues.append(SafeModuleIssue(
                        "safe-enablemodule-unguarded", path, ln,
                        f"function {f.name}",
                        f"{f.name} reaches `enableModule` from a "
                        "non-owner / non-self path (no `authorized` self-gate, "
                        "owner check, or role modifier); installing a module is an "
                        "unbounded grant of Safe authority, so anyone can enable "
                        "their own spend module — restrict it to `msg.sender == "
                        "address(this)` (the Safe itself) or an owner"))

            # 2.13a — a checkTransaction guard that never inspects the operation
            #         kind is bypassed by a delegatecall (MultiSend) batch.
            if f.name == "checkTransaction" \
                    and not _OPERATION_CHECK_RE.search(f.body):
                issues.append(SafeModuleIssue(
                    "safe-guard-delegatecall-bypass", path, f.line,
                    f"function {f.name}",
                    f"{f.name} inspects only the outer `execTransaction` and never "
                    "looks at the `operation` (no DelegateCall check); a MultiSend "
                    "`delegatecall` batch passes the guard on the outer call while "
                    "the inner calls do anything — reject or recurse into "
                    "`Enum.Operation.DelegateCall` inside the guard"))

            # 2.13b — a guard whose checkTransaction can revert unconditionally
            #         bricks the Safe (removing the guard also routes through it).
            if f.name in _GUARD_FN:
                rv = _unconditional_revert(f.body)
                if rv != -1:
                    issues.append(SafeModuleIssue(
                        "safe-guard-brick", path,
                        _line_of(text, f.brace + rv),
                        f"function {f.name}",
                        f"{f.name} can revert unconditionally; because removing or "
                        "replacing a guard also routes through `execTransaction` "
                        "(which calls the guard first), an always-reverting guard "
                        "leaves no removal path and bricks the Safe permanently — "
                        "keep every guard revert conditional and reachable-past"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "access-control-bypass"
_META = {
    "safe-module-unguarded": ("high", "medium"),
    "safe-enablemodule-unguarded": ("high", "medium"),
    "safe-guard-delegatecall-bypass": ("medium", "medium"),
    "safe-guard-brick": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_safe_module_issues(sources):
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
        tool="safe-module-scan", command="audit-core safe-module-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
