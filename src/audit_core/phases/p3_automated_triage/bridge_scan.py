"""Phase 3 - Cross-chain, bridge, and LayerZero OFT pass.

Cross-chain receivers have two cheap, high-impact bugs: a receive handler that
does not verify the message came from a trusted remote / peer (any chain can
deliver a forged message), and a blocking receive with no failure isolation (one
reverting message bricks the channel and strands later messages and funds).

On top of those generic shapes the pass carries per-provider
message-authentication checks for the four dominant messaging stacks
(taxonomy 11.13-11.15, 11.22-11.23): LayerZero v2 peer binding, Chainlink CCIP
source/sender allowlisting, Wormhole VAA emitter + replay verification, and
Hyperlane origin/sender validation. Each fires only when the provider surface is
present and the corresponding authentication check is absent, so a
correctly-gated integration stays quiet. Scoped to cross-chain files, folds into
triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_XCHAIN_RE = re.compile(
    r"lzReceive|LayerZero|\bOApp\b|\bOFT\b|sgReceive|ccipReceive|srcEid|"
    r"srcChainId|trustedRemote|parseAndVerifyVM|parseVM|IWormhole|"
    r"emitterChainId|Any2EVMMessage|IMessageRecipient|"
    r"interchainSecurityModule|Mailbox|Hyperlane")
_RECEIVE_NAME_RE = re.compile(
    r"^(?:_lzReceive|lzReceive|_nonblockingLzReceive|_blockingLzReceive|"
    r"sgReceive|ccipReceive|_ccipReceive|onOFTReceived|_credit)$")
_BLOCKING_NAME_RE = re.compile(r"^(?:_lzReceive|lzReceive|_blockingLzReceive)$")
_REMOTE_CHECK_RE = re.compile(
    r"trustedRemote|_getPeerOrRevert|onlyPeer|peers\s*\[|peer\s*==|==\s*peer|"
    r"allowlist|sourceChainSelector|"
    r"require\s*\([^;{]*(?:srcAddress|srcEid|srcChainId|origin)",
    re.IGNORECASE)
_ISOLATION_RE = re.compile(
    r"\btry\b|\bcatch\b|excessivelySafeCall|nonblocking|storedPayload|"
    r"failedMessages", re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# -- per-provider message-authentication surfaces ----------------------------

# LayerZero v2: an `_lzReceive` / `lzReceive` that receives the `Origin` struct.
# A v2 peer is the (srcEid, sender) tuple, so checking `origin.srcEid` alone
# (which satisfies the generic remote check) still leaves the sender unbound.
_LZ_V2_NAME_RE = re.compile(r"^(?:_lzReceive|lzReceive)$")
_LZ_V2_ORIGIN_RE = re.compile(r"\bOrigin\b")
_LZ_PEER_OK_RE = re.compile(
    r"_getPeerOrRevert|_assertPeer|isPeer|onlyPeer|\bpeers\s*\[|"
    r"peer\s*==|==\s*peer|(?:origin|_origin)\s*\.\s*sender",
    re.IGNORECASE)

# Chainlink CCIP: a `_ccipReceive` / `ccipReceive` consuming an
# `Any2EVMMessage`. Safe consumers allowlist both the `sourceChainSelector` and
# the decoded sender.
_CCIP_NAME_RE = re.compile(r"^(?:_ccipReceive|ccipReceive)$")
_CCIP_AUTH_RE = re.compile(
    r"allowlistedSourceChains|allowlistedSenders|allowlisted|allowlist|"
    r"sourceChainSelector\s*==|==\s*sourceChainSelector|"
    r"require\s*\([^;{]*(?:sourceChainSelector|sender)",
    re.IGNORECASE)

# Wormhole: a VAA consumer (`parseAndVerifyVM` / `parseVM`). A safe consumer
# allowlists the (emitterChainId, emitterAddress) and consumes the VAA hash.
_WH_VAA_RE = re.compile(r"parseAndVerifyVM|parseVM")
_WH_EMITTER_CHAIN_RE = re.compile(r"emitterChainId", re.IGNORECASE)
_WH_EMITTER_ADDR_RE = re.compile(r"emitterAddress", re.IGNORECASE)
_WH_REPLAY_OK_RE = re.compile(
    r"consumedVAAs|processedVAAs|_completeTransfer|vaaConsumed|isConsumed|"
    r"governanceActionIsConsumed|_replayProtect|"
    r"\[[^\];{]*\.\s*hash\b|\.\s*hash\s*\]",
    re.IGNORECASE)

# Hyperlane: the `handle(uint32 origin, bytes32 sender, bytes body)` recipient.
_HYPERLANE_SIG_RE = re.compile(
    r"uint32\s+\w+\s*,\s*bytes32\s+\w+\s*,\s*bytes\s+(?:calldata|memory)\s+\w+")
_HYPERLANE_AUTH_RE = re.compile(
    r"onlyMailbox|mailbox\s*==|==\s*mailbox|_mustHaveRemoteRouter|"
    r"_isRemoteRouter|routers\s*\[|trustedSender|trustedRemote|allowlist|"
    r"require\s*\([^;{]*(?:origin|sender)",
    re.IGNORECASE)


@dataclass(frozen=True)
class BridgeIssue:
    """A cross-chain / bridge exposure."""

    shape: str      # untrusted-remote | blocking-receive |
    #                 layerzero-unverified-peer | ccip-unverified-source |
    #                 wormhole-unverified-emitter | wormhole-vaa-replay |
    #                 hyperlane-unverified-origin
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
    params: str
    mods: str
    body: str
    line: int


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
        funcs.append(_Func(m.group(1), text[paren + 1:j], mods,
                           text[brace:k + 1],
                           text.count("\n", 0, m.start()) + 1))
    return funcs


def find_bridge_issues(sources: list[tuple[str, str]]) -> list[BridgeIssue]:
    """Flag unverified remotes and blocking receives in cross-chain code."""
    issues: list[BridgeIssue] = []
    for path, raw in sources:
        # Strip comments and string literals before matching (every sibling
        # scanner does this via _solparse). Without it a check token parked in a
        # comment ("// TODO: add trustedRemote check") satisfies the auth regexes
        # and suppresses the High cross-chain findings, and a try/nonblocking
        # token in a comment defeats the file-wide isolation check. strip_noncode
        # blanks noncode while preserving offsets, so f.line stays correct.
        text = strip_noncode(raw)
        if not _XCHAIN_RE.search(text):
            continue
        isolated = bool(_ISOLATION_RE.search(text))

        for f in _functions(text):
            _generic_issues(issues, path, f, isolated)
            _provider_issues(issues, path, f)
    return issues


def _generic_issues(
    issues: list[BridgeIssue], path: str, f: _Func, isolated: bool,
) -> None:
    """Generic cross-chain receive shapes (rows 11.1-11.6)."""
    if not _RECEIVE_NAME_RE.match(f.name):
        return

    if not _REMOTE_CHECK_RE.search(f.mods + f.body):
        issues.append(BridgeIssue(
            "untrusted-remote", path, f.line, f"function {f.name}",
            "cross-chain receive with no trusted-remote / peer check; any "
            "chain can deliver a forged message, verify the source peer "
            "(trustedRemote / _getPeerOrRevert) before acting on it"))

    if _BLOCKING_NAME_RE.match(f.name) and not isolated:
        issues.append(BridgeIssue(
            "blocking-receive", path, f.line, f"function {f.name}",
            "blocking receive with no failure isolation; one reverting "
            "message blocks the channel and strands later messages, use a "
            "nonblocking queue or excessivelySafeCall"))


def _provider_issues(
    issues: list[BridgeIssue], path: str, f: _Func,
) -> None:
    """Per-provider message-authentication shapes (11.13-11.15, 11.22-11.23)."""
    sig_body = f.mods + f.body

    # LayerZero v2 (11.13): an Origin-struct receive that never binds the peer
    # (srcEid, sender). A bare `origin.srcEid` check leaves the sender forgeable.
    if _LZ_V2_NAME_RE.match(f.name) and _LZ_V2_ORIGIN_RE.search(f.params) \
            and not _LZ_PEER_OK_RE.search(sig_body):
        issues.append(BridgeIssue(
            "layerzero-unverified-peer", path, f.line, f"function {f.name}",
            "LayerZero v2 receive does not bind the peer (origin.srcEid AND "
            "origin.sender); checking only the source eid lets a look-alike "
            "sender on the expected chain forge messages, verify the configured "
            "peer via _getPeerOrRevert(origin.srcEid) / peers[srcEid]"))

    # Chainlink CCIP (11.15): a receiver that trusts the message without an
    # allowlisted sourceChainSelector and sender.
    if _CCIP_NAME_RE.match(f.name) and not _CCIP_AUTH_RE.search(sig_body):
        issues.append(BridgeIssue(
            "ccip-unverified-source", path, f.line, f"function {f.name}",
            "CCIP receiver acts on the message without an allowlist; it does "
            "not gate message.sourceChainSelector and the decoded sender, so "
            "any chain or sender can deliver a message, allowlist both the "
            "source chain selector and the sender"))

    # Hyperlane (11.23): a handle(origin, sender, body) that neither gates to
    # the local mailbox nor allowlists origin / sender.
    if f.name == "handle" and _HYPERLANE_SIG_RE.search(f.params) \
            and not _HYPERLANE_AUTH_RE.search(sig_body):
        issues.append(BridgeIssue(
            "hyperlane-unverified-origin", path, f.line, f"function {f.name}",
            "Hyperlane handle() does not validate the origin domain / sender "
            "and is not gated to the local mailbox; an unauthenticated "
            "cross-chain call is trusted, restrict to the mailbox (onlyMailbox) "
            "and allowlist the (origin, sender) remote router"))

    # Wormhole (11.22): a VAA consumer that skips emitter allowlisting or does
    # not consume the VAA hash (replay).
    if _WH_VAA_RE.search(f.body):
        if not (_WH_EMITTER_CHAIN_RE.search(f.body)
                and _WH_EMITTER_ADDR_RE.search(f.body)):
            issues.append(BridgeIssue(
                "wormhole-unverified-emitter", path, f.line,
                f"function {f.name}",
                "Wormhole VAA consumer does not allowlist the emitter "
                "(emitterChainId / emitterAddress); a valid VAA from a wrong or "
                "attacker-controlled emitter is accepted, check both against the "
                "expected source chain and emitter"))
        if not _WH_REPLAY_OK_RE.search(f.body):
            issues.append(BridgeIssue(
                "wormhole-vaa-replay", path, f.line, f"function {f.name}",
                "Wormhole VAA consumer never consumes the VAA hash; a delivered "
                "message can be replayed, record and reject a used vm.hash "
                "before acting on the payload"))


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "cross-chain"
_META = {
    "untrusted-remote": ("high", "medium"),
    "blocking-receive": ("medium", "low"),
    "layerzero-unverified-peer": ("high", "medium"),
    "ccip-unverified-source": ("high", "medium"),
    "wormhole-unverified-emitter": ("high", "medium"),
    "wormhole-vaa-replay": ("high", "medium"),
    "hyperlane-unverified-origin": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_bridge_issues(sources):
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
        tool="bridge-scan", command="audit-core bridge-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
