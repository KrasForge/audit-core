"""Phase 3 - ERC-3009 (transferWithAuthorization) safety pass.

ERC-3009 is the signed-transfer standard USDC and other Circle-family tokens use
for gasless transfers: a holder signs an EIP-712 authorization and *anyone* can
submit it. That "anyone can submit" property, plus a random 32-byte nonce and a
`validAfter` / `validBefore` window, gives it a bug surface distinct from EIP-2612
`permit` and from Permit2:

* an integrator that submits a user's `transferWithAuthorization` is front-runnable
  — an attacker relays the same signed authorization first, consuming the nonce, so
  the integrator's own call reverts (a griefing DoS on every auth-gated deposit).
  ERC-3009 provides `receiveWithAuthorization`, which requires `msg.sender == to`
  precisely to close this;
* an ERC-3009 *implementation* that doesn't mark the authorization nonce used lets
  a signed authorization be replayed;
* an implementation that never checks the `validAfter` / `validBefore` window makes
  the authorization valid forever (or before it should be).

Scoped to files that reference the ERC-3009 surface. Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

_SCOPE_RE = re.compile(
    r"transferWithAuthorization|receiveWithAuthorization|EIP-?3009|ERC-?3009"
    r"|IERC3009|authorizationState")

# An integrator *calling* transferWithAuthorization (a method call, not a
# definition — note the leading dot).
_CALL_TWA_RE = re.compile(r"\.\s*transferWithAuthorization\s*\(")

# The nonce / authorization being consumed in an implementation.
_NONCE_CONSUME_RE = re.compile(
    r"_authorizationStates|authorizationState|_markAuthorizationAsUsed"
    r"|usedAuthorizations|_authStates|_useCheckedNonce|nonces\s*\[")

# The validity window being enforced. A check uses block.timestamp, or the
# `now` alias — canonical USDC (FiatTokenV2, solc 0.6) uses `now`, so matching
# only block.timestamp raised a false missing-validity-window on it. (#1076)
_VALIDITY_RE = re.compile(r"block\.timestamp|\bnow\b")

# A real try/catch around the relay. A substring test for "try" also matched
# entryPoint / registry / retry / country, suppressing the detector in AA-adjacent
# files, so require the `try` keyword as a whole word. (#1071)
_TRY_RE = re.compile(r"\btry\b")

_IMPL_FN = ("transferWithAuthorization", "receiveWithAuthorization")


@dataclass(frozen=True)
class Erc3009Issue:
    """An ERC-3009 authorization-transfer exposure."""

    shape: str  # erc3009-transferwithauth-frontrunnable | erc3009-auth-not-consumed
    #             | erc3009-missing-validity-window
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
        sig = text[m.start():brace]
        out.append((m.group(1), sig + text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def find_erc3009_issues(sources: list[tuple[str, str]]) -> list[Erc3009Issue]:
    """Flag ERC-3009 authorization-transfer hazards."""
    issues: list[Erc3009Issue] = []
    for path, raw in sources:
        # Strip comments / string literals before matching so an ERC-3009 token
        # parked in a comment or string cannot flip an absence test — a NatSpec
        # like "the authorization is now valid" satisfying _VALIDITY_RE and
        # suppressing erc3009-missing-validity-window, or a `// authorizationState`
        # / `nonces[` note satisfying _NONCE_CONSUME_RE and suppressing
        # erc3009-auth-not-consumed (both false negatives), while keeping the
        # intended `now` alias / nonce-consume tokens when they are real code.
        # strip_noncode blanks each span to same-length spaces, so every offset —
        # and hence the line math below — stays correct.
        text = strip_noncode(raw)
        if not _SCOPE_RE.search(text):
            continue

        for name, body, line in _func_bodies(text):
            # 1. Integrator submits transferWithAuthorization with no try/catch —
            #    front-runnable griefing. (A method call, not the definition.)
            if name not in _IMPL_FN and _CALL_TWA_RE.search(body) \
                    and not _TRY_RE.search(body):
                mc = _CALL_TWA_RE.search(body)
                assert mc is not None  # guarded by the search() in the if above
                issues.append(Erc3009Issue(
                    "erc3009-transferwithauth-frontrunnable", path,
                    line + body.count("\n", 0, mc.start()),
                    "transferWithAuthorization(...)",
                    f"{name} submits a user's `transferWithAuthorization` — anyone "
                    "can relay that signed authorization, so an attacker front-runs "
                    "it, consumes the nonce, and this call reverts (griefing DoS). "
                    "Use `receiveWithAuthorization` (it requires msg.sender == the "
                    "recipient) or wrap the call in try/catch"))

            # 2. Implementation doesn't consume the authorization nonce → replay.
            if name in _IMPL_FN and not _NONCE_CONSUME_RE.search(body):
                issues.append(Erc3009Issue(
                    "erc3009-auth-not-consumed", path, line, f"function {name}",
                    f"{name} does not mark the authorization nonce used "
                    "(no authorizationState / nonce consumption); the signed "
                    "authorization can be replayed — record and reject a used "
                    "(authorizer, nonce) before transferring"))

            # 3. Implementation never enforces the validity window.
            if name in _IMPL_FN and not _VALIDITY_RE.search(body):
                issues.append(Erc3009Issue(
                    "erc3009-missing-validity-window", path, line,
                    f"function {name}",
                    f"{name} never checks the `validAfter` / `validBefore` window "
                    "(no block.timestamp comparison); the authorization is valid "
                    "outside its intended window — require "
                    "validAfter < block.timestamp < validBefore"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc3009"
_META = {
    "erc3009-transferwithauth-frontrunnable": ("medium", "medium"),
    "erc3009-auth-not-consumed": ("high", "medium"),
    "erc3009-missing-validity-window": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_erc3009_issues(sources):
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
        tool="erc3009-scan", command="audit-core erc3009-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
