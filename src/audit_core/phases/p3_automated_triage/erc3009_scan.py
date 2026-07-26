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

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import strip_noncode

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

# A body that is nothing but one forwarding call — `{ _transferWithAuthorization(
# from, to, ...); }`. Canonical ERC-3009 splits the standard over two layers, so
# the public entry point is exactly this shape. (#2570)
_DELEGATE_RE = re.compile(
    r"\{\s*(?:return\s+)?(?:super\s*\.\s*)?(\w+)\s*\([^;{}]*\)\s*;\s*\}")

# An *internal* call. The `(?<!\.)` drops member calls, so an external
# `IERC3009(token).transferWithAuthorization(...)` is never followed. (#2570)
_CALL_RE = re.compile(r"(?<!\.)\b(\w+)\s*\(")

# How many call hops the authorization path is followed for. The canonical
# layering needs two (entry point -> the `_transferWithAuthorization` overloads
# -> `_requireValidAuthorization`); the bound stops the closure from growing
# until some unrelated same-named helper elsewhere in the repo happens to
# satisfy a check and silently buries a real bug. (#2570)
_CLOSURE_HOPS = 3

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


def _bodies_by_name(sources: list[tuple[str, str]]) -> dict[str, list[str]]:
    """``name -> the brace-delimited body of every definition``, repo-wide.

    Repo-wide rather than same-file (the sibling closure in ``permit_scan``):
    the ERC-3009 split is an *inheritance* split, so the entry point and the
    implementation it forwards to normally sit in different files —
    `FiatTokenV2.sol` vs `EIP3009.sol` in Circle's stablecoin-evm. A name can
    carry several overloads (canonical `_transferWithAuthorization` has two, the
    v/r/s one forwarding to the packed-signature one), so every definition is
    kept and the checks see their union. (#2570)
    """
    bodies: dict[str, list[str]] = {}
    for _path, raw in sources:
        for fname, fbody, _fline in _func_bodies(strip_noncode(raw)):
            bodies.setdefault(fname, []).append(fbody[fbody.find("{"):])
    return bodies


def _auth_path(name: str, inner: str, bodies: dict[str, list[str]]) -> str | None:
    """Text the absence checks run against, or ``None`` when they must withhold.

    ``None`` means the entry point is a bare wrapper — its whole body is one
    forwarding call to the same-named implementation (`_transferWithAuthorization`
    / `super.transferWithAuthorization`) — and that implementation is *not* in the
    scanned sources. Nothing about the window or the nonce can be established
    from a wrapper alone, and an unprovable absence must not be minted as a
    finding; empty is not clean. Otherwise the entry point's own body is
    returned joined with the body of every internal function it reaches within
    `_CLOSURE_HOPS` hops, so a check delegated into a base contract counts.
    Cycles (self / mutual recursion) terminate via *seen*, keyed by name. (#2570)
    """
    dele = _DELEGATE_RE.fullmatch(inner.strip())
    if dele and dele.group(1).lstrip("_") == name and dele.group(1) not in bodies:
        return None
    seen: set[str] = {name}
    parts: list[str] = [inner]
    frontier: list[str] = [inner]
    for _hop in range(_CLOSURE_HOPS):
        nxt: list[str] = []
        for text in frontier:
            for callee in _CALL_RE.findall(text):
                if callee in seen or callee not in bodies:
                    continue
                seen.add(callee)
                for callee_body in bodies[callee]:
                    parts.append(callee_body)
                    nxt.append(callee_body)
        if not nxt:
            break
        frontier = nxt
    return "\n".join(parts)


def find_erc3009_issues(sources: list[tuple[str, str]]) -> list[Erc3009Issue]:
    """Flag ERC-3009 authorization-transfer hazards."""
    issues: list[Erc3009Issue] = []
    # Built lazily on the first ERC-3009 entry point, and only once: it parses
    # every source, which is wasted work on the (common) target that has no
    # ERC-3009 surface at all.
    bodies: dict[str, list[str]] | None = None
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

            if name not in _IMPL_FN:
                continue

            # Checks 2 and 3 are *absence* tests, so they have to see the whole
            # authorization path — not just the named entry point's own body.
            # Canonical ERC-3009 puts the window check and the nonce consumption
            # one layer down: Circle's FiatTokenV2 (USDC) only forwards to the
            # `EIP3009` base, whose `_requireValidAuthorization` /
            # `_markAuthorizationAsUsed` do the work. Reading the wrapper alone
            # reported four false findings (one HIGH each on
            # transferWithAuthorization and receiveWithAuthorization) on the most
            # canonical ERC-3009 token there is. (#2570)
            if bodies is None:
                bodies = _bodies_by_name(sources)
            reached = _auth_path(name, body[body.find("{"):], bodies)
            if reached is None:
                continue  # bare wrapper over an implementation outside the scan

            # 2. Implementation doesn't consume the authorization nonce → replay.
            if not _NONCE_CONSUME_RE.search(reached):
                issues.append(Erc3009Issue(
                    "erc3009-auth-not-consumed", path, line, f"function {name}",
                    f"{name} does not mark the authorization nonce used "
                    "(no authorizationState / nonce consumption); the signed "
                    "authorization can be replayed — record and reject a used "
                    "(authorizer, nonce) before transferring"))

            # 3. Implementation never enforces the validity window.
            if not _VALIDITY_RE.search(reached):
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
