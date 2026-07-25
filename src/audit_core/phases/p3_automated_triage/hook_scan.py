"""Phase 3 - Uniswap V4 / singleton-AMM hook-safety pass.

Uniswap V4 replaces per-pair contracts with one ``PoolManager`` singleton and
lets pools attach *hooks*: callbacks the manager invokes around swap/liquidity
operations, plus flash accounting where every touched currency delta must net
to zero before ``unlock`` returns. That design opens a distinct bug class that
is cheap to flag from source:

* an ``unlockCallback`` / ``lockAcquired`` that does not check the caller is the
  ``PoolManager`` — anyone can invoke it directly and drive the manager;
* a flash-accounting callback that opens deltas (``swap`` / ``modifyLiquidity``)
  but never ``settle`` / ``take`` / ``sync`` / ``clear`` them, so the unlock
  reverts or leaves value stranded;
* a declared hook permission (``beforeSwap: true`` …) with no matching hook
  function, i.e. the permission bits will not line up with the hook address;
* a hook that re-enters the ``PoolManager`` from within a callback;
* a return-delta hook (``beforeSwapReturnDelta`` / ``BeforeSwapDelta``) with no
  access control, letting a caller steer the accounting delta.

Scoped to V4-hook files (those referencing ``IHooks``/``BaseHook``/
``unlockCallback``/``beforeSwap``). Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_HOOK_RE = re.compile(
    r"\bIHooks\b|\bBaseHook\b|\bunlockCallback\b|\blockAcquired\b|"
    r"\bbeforeSwap\b|\bgetHookPermissions\b")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Caller-is-manager guard inside a callback body or via a modifier.
_MANAGER_GUARD_RE = re.compile(
    r"msg\.sender\s*==\s*(?:address\s*\(\s*)?(?:poolManager|manager|_?poolManager|"
    r"_?manager|POOL_MANAGER)\b"
    r"|require\s*\(\s*msg\.sender"
    r"|onlyPoolManager|onlyByPoolManager|onlyManager|poolManagerOnly")
# Flash-accounting settlement primitives.
_SETTLE_RE = re.compile(
    r"\.settle\s*\(|\.take\s*\(|\.sync\s*\(|\.clear\s*\(|\.mint\s*\(|\.burn\s*\("
    r"|settleDeltas|_settle\b")
# Delta-opening operations inside a callback.
_DELTA_OP_RE = re.compile(
    r"\.swap\s*\(|\.modifyLiquidity\s*\(|\.modifyPosition\s*\(|\.donate\s*\(")
# Re-entry into the manager from a hook callback.
_MANAGER_CALL_RE = re.compile(
    r"\b(?:poolManager|manager|_?poolManager|_?manager|POOL_MANAGER)\s*\.")
# Return-delta hook markers.
_RETURN_DELTA_RE = re.compile(
    r"BeforeSwapDelta|AfterSwapDelta|beforeSwapReturnDelta|afterSwapReturnDelta"
    r"|toBeforeSwapDelta|BeforeSwapDeltaLibrary")
_HOOK_FN_NAMES = (
    "beforeSwap", "afterSwap", "beforeAddLiquidity", "afterAddLiquidity",
    "beforeRemoveLiquidity", "afterRemoveLiquidity", "beforeDonate",
    "afterDonate", "beforeInitialize", "afterInitialize")


@dataclass(frozen=True)
class HookIssue:
    """A Uniswap V4 hook-safety exposure."""

    shape: str  # callback-auth | unsettled-delta | permission-mismatch
    #             | hook-reentrancy | return-delta-unchecked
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


def _is_hook(text: str) -> bool:
    return bool(_HOOK_RE.search(text))


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        # Include the signature text (qualifiers/modifiers) up to the brace.
        sig = text[m.start():brace]
        out.append((m.group(1), sig + text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def find_hook_issues(sources: list[tuple[str, str]]) -> list[HookIssue]:
    """Flag Uniswap V4 hook-safety hazards in singleton-AMM hook files."""
    issues: list[HookIssue] = []
    for path, raw in sources:
        # Strip comments + string literals before matching. hook_scan used to be
        # the last non-lexical detector reading raw source, so a construct parked
        # in a comment was taken as live code both ways: `// poolManager.swap(...)`
        # read as an unsettled delta (a false positive), and a prose `/* require(
        # msg.sender == poolManager) is enforced upstream */` faked the manager
        # guard and suppressed callback-auth (a false negative). Blanking string
        # literals also stops a `}` inside one truncating a brace-matched body.
        # strip_noncode replaces each span with same-length spaces, so every
        # offset — and hence all the line math below — is unchanged. (#2561)
        text = strip_noncode(raw)
        if not _is_hook(text):
            continue

        bodies = _func_bodies(text)
        defined = {name for name, _b, _l in bodies}

        for name, body, line in bodies:
            is_callback = name in ("unlockCallback", "lockAcquired")

            # 1. Unauthorized unlock/lock callback.
            if is_callback and not _MANAGER_GUARD_RE.search(body):
                issues.append(HookIssue(
                    "callback-auth", path, line, f"function {name}",
                    f"{name} does not verify msg.sender == poolManager; the "
                    "PoolManager unlock callback must reject any caller other "
                    "than the manager, or anyone can invoke it and drive pool "
                    "accounting directly"))

            # 2. Flash-accounting deltas opened but never settled.
            if is_callback and _DELTA_OP_RE.search(body) \
                    and not _SETTLE_RE.search(body):
                op = _DELTA_OP_RE.search(body)
                assert op is not None  # guarded by the search() in the if above
                issues.append(HookIssue(
                    "unsettled-delta", path,
                    line + body.count("\n", 0, op.start()),
                    op.group(0).strip(),
                    f"{name} opens a currency delta (swap/modifyLiquidity) but "
                    "never calls settle/take/sync/clear; V4 flash accounting "
                    "requires every delta to net to zero before unlock returns"))

            # 3. Return-delta hook without access control.
            if name in _HOOK_FN_NAMES and _RETURN_DELTA_RE.search(body) \
                    and not _MANAGER_GUARD_RE.search(body):
                issues.append(HookIssue(
                    "return-delta-unchecked", path, line,
                    f"function {name}",
                    f"{name} returns an accounting delta (BeforeSwap/AfterSwap "
                    "delta) without restricting the caller to the PoolManager; "
                    "an attacker calling the hook directly can steer the delta"))

            # 4. Hook re-entering the PoolManager from a callback.
            if name in _HOOK_FN_NAMES and _MANAGER_CALL_RE.search(body) \
                    and _DELTA_OP_RE.search(body):
                mc = _MANAGER_CALL_RE.search(body)
                assert mc is not None  # guarded by the search() in the if above
                issues.append(HookIssue(
                    "hook-reentrancy", path,
                    line + body.count("\n", 0, mc.start()),
                    mc.group(0).strip(),
                    f"{name} re-enters the PoolManager (swap/modifyLiquidity) "
                    "from inside a hook callback; the manager is mid-operation "
                    "and re-entrancy can corrupt pool state or deltas"))

        # 5. Declared permission bit with no matching hook function.
        perm_block = _permission_block(text)
        if perm_block is not None:
            block_text, block_line = perm_block
            for flag, fn in _PERMISSION_FLAGS.items():
                # Modern v4-periphery hooks override the `_`-prefixed internal
                # (BaseHook finalizes the public beforeSwap etc.), so accept it. (#1073)
                if re.search(rf"\b{flag}\s*:\s*true\b", block_text) \
                        and fn not in defined and f"_{fn}" not in defined:
                    issues.append(HookIssue(
                        "permission-mismatch", path, block_line,
                        f"{flag}: true",
                        f"getHookPermissions declares {flag} but the hook does "
                        f"not implement {fn}; the permission bits encoded in the "
                        "hook address will not match the callbacks, so the "
                        "PoolManager call reverts or the address is invalid"))
    return issues


# getHookPermissions flag -> the hook function it requires.
_PERMISSION_FLAGS = {
    "beforeSwap": "beforeSwap",
    "afterSwap": "afterSwap",
    "beforeAddLiquidity": "beforeAddLiquidity",
    "afterAddLiquidity": "afterAddLiquidity",
    "beforeRemoveLiquidity": "beforeRemoveLiquidity",
    "afterRemoveLiquidity": "afterRemoveLiquidity",
    "beforeInitialize": "beforeInitialize",
    "afterInitialize": "afterInitialize",
    "beforeDonate": "beforeDonate",
    "afterDonate": "afterDonate",
}


def _permission_block(text: str) -> tuple[str, int] | None:
    """Return the body of a getHookPermissions function, if present."""
    m = re.search(r"\bfunction\s+getHookPermissions\b", text)
    if not m:
        return None
    brace = text.find("{", m.end())
    if brace == -1:
        return None
    depth, j = 0, brace
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                break
        j += 1
    return text[brace:j + 1], text.count("\n", 0, m.start()) + 1


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "univ4-hook"
_META = {
    "callback-auth": ("high", "medium"),
    "unsettled-delta": ("high", "low"),
    "permission-mismatch": ("medium", "medium"),
    "hook-reentrancy": ("high", "low"),
    "return-delta-unchecked": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_hook_issues(sources):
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
        tool="hook-scan", command="audit-core hook-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
