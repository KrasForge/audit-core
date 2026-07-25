"""Phase 3 - ERC-7281 (xERC20) / ERC-7802 crosschain-token safety pass.

Sovereign bridged tokens standardise who may mint/burn the token across chains:

* **ERC-7281 (xERC20)** grants each bridge a *rate-limited* mint/burn allowance
  (``setLimits`` / ``mintingCurrentLimitOf``). A ``mint`` / ``burn`` that a bridge
  can reach without consuming a per-bridge rate limit lets a single compromised or
  misconfigured bridge mint unbacked supply;
* **ERC-7802** standardises ``crosschainMint`` / ``crosschainBurn`` for Superchain
  interop; those must be callable *only* by the authorised token bridge / crosschain
  messenger, or anyone mints the token.

This pass flags a mint/burn on an xERC20 with no rate-limit consumption, and a
``crosschainMint`` / ``crosschainBurn`` with no caller authorisation. Scoped to
files that reference the xERC20 / ERC-7802 surface. Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import strip_noncode

# xERC20 / ERC-7802 scope markers.
_XERC20_RE = re.compile(
    r"xERC20|ERC-?7281|ERC-?7802|IXERC20|crosschainMint|crosschainBurn"
    r"|mintingLimit|burningLimit|SUPERCHAIN_TOKEN_BRIDGE|IERC7802")

# The xERC20 (7281) rate-limit surface specifically.
_XERC20_LIMIT_SCOPE_RE = re.compile(
    r"xERC20|ERC-?7281|IXERC20|mintingLimit|burningLimit|mintingCurrentLimitOf")

# Per-bridge rate-limit consumption inside a mint/burn. Only the specific
# xERC20 limit-API tokens count: a bare ``\blimit`` alternative would swallow any
# unrelated occurrence of "limit" (``gasLimit``, ``limitOrder``, a revert string,
# a comment) and silently disable the mint-rate-limit check.
_LIMIT_USE_RE = re.compile(
    r"_useMinterLimits|_useLimits|_useMinterLimit|_useBurnerLimit"
    r"|mintingCurrentLimitOf|burningCurrentLimitOf|currentLimit|usedLimit"
    r"|mintingMaxLimitOf|_changeMinterLimit", re.IGNORECASE)

# A caller-authorisation gate.
_AUTH_RE = re.compile(
    r"require\s*\([^;{]*msg\.sender|onlyBridge|onlyTokenBridge|_onlyBridge"
    r"|SUPERCHAIN_TOKEN_BRIDGE|_checkTokenBridge|_checkCaller|Predeploys"
    r"|messenger|hasRole|_checkRole|onlyRole|revert\s+Unauthorized"
    r"|msg\.sender\s*!=")

# An intra-file call to a bare (non-method) identifier, e.g. an internal helper
# `_mintWithCaller(...)`. The lookbehind drops method calls (`limits.use()`) so
# only functions defined in this source resolve. (mirrors permit_scan)
_CALL_RE = re.compile(r"(?<!\.)\b(\w+)\s*\(")

_MINT_BURN_FN = ("mint", "burn")
_CROSSCHAIN_FN = ("crosschainMint", "crosschainBurn")


def _call_closure(inner: str, name: str, bodies: dict[str, list[str]]) -> str:
    """*inner* plus the body of every same-file function it transitively calls.

    xERC20 implementations delegate the rate-limit step out of the entry point:
    the canonical defi-wonderland `XERC20.mint` / `XERC20.burn` are one-line
    delegations to `_mintWithCaller` / `_burnWithCaller`, which is where
    `mintingCurrentLimitOf` / `_useMinterLimits` live. Searching only the entry
    point's own body therefore read the reference implementation as unsafe — two
    HIGH `xerc20-mint-no-rate-limit` false positives on `XERC20.sol` (#2569).
    Walking the intra-file call graph lets the limit-token check see through the
    delegation, while a file with no limit machinery on the path from `mint` at
    all still fires. Cycles (self / mutual recursion) terminate via *seen*, keyed
    by function name.
    """
    seen: set[str] = {name}
    parts: list[str] = [inner]
    stack: list[str] = [inner]
    while stack:
        for callee in _CALL_RE.findall(stack.pop()):
            if callee in seen or callee not in bodies:
                continue
            seen.add(callee)
            for callee_body in bodies[callee]:
                parts.append(callee_body)
                stack.append(callee_body)
    return "\n".join(parts)


@dataclass(frozen=True)
class XErc20Issue:
    """An xERC20 / ERC-7802 crosschain-token exposure."""

    shape: str  # xerc20-mint-no-rate-limit | erc7802-crosschain-unauthorized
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


def find_xerc20_issues(sources: list[tuple[str, str]]) -> list[XErc20Issue]:
    """Flag xERC20 / ERC-7802 crosschain-token hazards."""
    issues: list[XErc20Issue] = []
    for path, text in sources:
        # Strip comments / string literals first so a limit-API or auth token
        # that appears only in a comment or a revert string cannot suppress the
        # matching finding (a false negative). strip_noncode blanks each span to
        # same-length spaces, so every offset — and the line math below — is
        # unchanged.
        text = strip_noncode(text)
        if not _XERC20_RE.search(text):
            continue
        is_xerc20 = bool(_XERC20_LIMIT_SCOPE_RE.search(text))

        funcs = _func_bodies(text)
        # name -> the brace-delimited body of every same-file definition (a name
        # can carry several overloads), so the rate-limit check can follow
        # delegation into an internal helper instead of stopping at the entry
        # point (#2569).
        bodies: dict[str, list[str]] = {}
        for fname, fbody, _fline in funcs:
            bodies.setdefault(fname, []).append(fbody[fbody.find("{"):])

        for name, body, line in funcs:
            # 1. mint/burn on an xERC20 with no per-bridge rate-limit consumption.
            #    Searched over the same-file call closure, not just `body`: the
            #    canonical XERC20 `mint`/`burn` delegate to `_mintWithCaller` /
            #    `_burnWithCaller`, so checking only the entry body flagged the
            #    reference implementation itself (#2569).
            if is_xerc20 and name in _MINT_BURN_FN \
                    and not _LIMIT_USE_RE.search(
                        _call_closure(body, name, bodies)):
                issues.append(XErc20Issue(
                    "xerc20-mint-no-rate-limit", path, line, f"function {name}",
                    f"{name} on an xERC20 does not consume a per-bridge rate limit "
                    "(mintingCurrentLimitOf / _useMinterLimits); a compromised or "
                    "misconfigured bridge can mint/burn unbounded, unbacked supply — "
                    "gate the amount on the caller's remaining limit and decrement "
                    "it"))

            # 2. crosschainMint / crosschainBurn with no caller authorisation.
            if name in _CROSSCHAIN_FN and not _AUTH_RE.search(body):
                issues.append(XErc20Issue(
                    "erc7802-crosschain-unauthorized", path, line,
                    f"function {name}",
                    f"{name} (ERC-7802) is not gated to the authorised token bridge "
                    "/ crosschain messenger; anyone can mint or burn the token — "
                    "require msg.sender == the SuperchainTokenBridge / configured "
                    "messenger"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "xerc20-crosschain"
_META = {
    "xerc20-mint-no-rate-limit": ("high", "medium"),
    "erc7802-crosschain-unauthorized": ("high", "high"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_xerc20_issues(sources):
        sev, conf = _META.get(issue.shape, ("high", "medium"))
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
        tool="xerc20-scan", command="audit-core xerc20-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
