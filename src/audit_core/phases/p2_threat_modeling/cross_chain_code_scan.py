"""Cross-chain code scanner and bug detector.

Scans Solidity/Rust source for:
  1. Message lifecycle patterns (send, receive, verify, nonce, encode/decode)
  2. Config surfaces and setters
  3. OApp feature flags
  4. Direct bug candidates (missing replay protection, unsafe decode, etc.)

Feeds results into the template-driven generators in 2.6/2.7/2.8 and
produces standalone ``CrossChainBugCandidate`` findings.
"""
from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import (
    ChannelDescriptor,
    ConfigInteractionInput,
    ConfigSurface,
    ConfigSurfaceHit,
    CrossChainBugCandidate,
    CrossChainCodeScanReport,
    MessageLifecycleInput,
    MessagePatternHit,
    OAppFeatureHit,
    OAppIntegrationInput,
)
from audit_core.runner import log

PHASE = "2.x"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ---------------------------------------------------------------------------
#  File helpers
# ---------------------------------------------------------------------------

_EXCLUDED_SOL_SEGMENTS = frozenset({
    "lib", "node_modules", "test", "tests", "mock", "mocks",
    "script", "scripts",
})


def _sol_files(repo: Path) -> list[Path]:
    # Do not scan vendored deps (lib/node_modules), mocks, or tests: cross-chain
    # findings in out-of-scope third-party code are critical/high false
    # positives (vendored LayerZero/OZ, Mock* contracts). (#990)
    # Discovery used to be four hardcoded ROOT-level directory names — `src`,
    # `contracts`, `solidity`, `protocol` — plus top-level `*.sol`. On a
    # three-project Hardhat monorepo whose Solidity lives at
    # `projects/*/contracts/**` none of the four exists at the root, so
    # `totalFilesScanned` was 0 and every pass iterated an empty list. The
    # narrowing those names provided is already done by
    # `_EXCLUDED_SOL_SEGMENTS` below, which is a path-segment test over the
    # whole relative path — so walking the tree and applying it is strictly
    # more correct, not looser. (#3573)
    files: list[Path] = sorted(repo.rglob("*.sol"))

    result: list[Path] = []
    for f in dict.fromkeys(files):
        try:
            rel_parts = {p.lower() for p in f.relative_to(repo).parts}
        except ValueError:
            rel_parts = {p.lower() for p in f.parts}
        if rel_parts & _EXCLUDED_SOL_SEGMENTS:
            continue
        if f.name.endswith(".t.sol") or f.name.startswith(("Mock", "Test")):
            continue
        result.append(f)
    return result


def _rs_files(repo: Path) -> list[Path]:
    return sorted(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )


def _all_source_files(repo: Path, is_soroban: bool) -> list[Path]:
    if is_soroban:
        return _rs_files(repo)
    return _sol_files(repo)


def _rel(path: Path, repo: Path) -> str:
    try:
        return str(path.relative_to(repo))
    except ValueError:
        return path.name


def _lines(text: str) -> list[str]:
    """Split *text* into lines on ``\\n`` only.

    Every line/offset in this module numbers on ``\\n`` (see :func:`_line_of`).
    ``str.splitlines()`` additionally breaks on ``\\r``, ``\\f`` and the Unicode
    line separators, which made splitlines-based scanner hits and
    ``count("\\n")``-based bug lines diverge on files carrying those bytes;
    using ``split("\\n")`` everywhere keeps the two numbering schemes in sync.
    """
    return text.split("\n")


def _line_of(text: str, offset: int) -> int:
    """1-based line number of *offset* within *text* (``\\n``-based)."""
    return text.count("\n", 0, offset) + 1


# ---------------------------------------------------------------------------
#  Regex patterns — Message Lifecycle
# ---------------------------------------------------------------------------

# A trailing `\b` must never close an alternation that contains `…\(`
# alternatives: a word boundary immediately after `(` demands a word character
# next, so a multi-line call (`_send(` at end of line), a spaced call
# (`_send( a, b )`) and a zero-argument call (`bridge.send();`) all failed to
# match — only the declaration `function _send(uint32 a` did. That silently
# dropped whole lifecycle stages (`clear`, `retry`) and, via the missing `send`
# hit, the relay/bridge findings in `_detect_cross_chain_relay_risk`. The
# word-final and `(`-final alternatives are therefore split, and only the
# word-final group carries the trailing `\b`. (#2511)

# Solidity cross-chain message sending
#: Every name below is a VENDOR's: LayerZero, CCIP, Hyperlane, Stargate. A
#: bridge that defines its own message format matches none of them, so the world
#: model reported "no cross-chain message patterns found" for a contract with
#: five outbound events and three signature-gated inbound handlers — the exact
#: target class the model exists to describe. The vendor-neutral alternates
#: below key on the SHAPE instead: an outbound message is an event carrying a
#: sequence number, an inbound one is a handler named for a submission. (#3313)
_MSG_SEND_SOL = re.compile(
    r"\b(?:(?:_lzSend|lzSend|endpoint\.send|"
    r"ILayerZeroEndpoint.*\.send|sendMessage|ccipSend|"
    r"IBridge.*\.send|IMailbox.*\.dispatch|"
    r"bridgeTokens|bridgeTo|sendTokens|lockTokens|relayTokens|"
    r"sendTo[A-Z]\w*|depositFor|lockAndSend|"
    # Arbitrum Nitro: the L2 token burns on the way OUT, and the
    # gateway/precompile entrypoints that carry the message. (#3753)
    r"bridgeBurn|outboundTransfer|finalizeOutboundTransfer|"
    r"sendTxToL1|createRetryableTicket|unsafeCreateRetryableTicket|"
    # LayerZero V2 OFT: `_debit` is the send-side hook exactly as `_credit`
    # (in _MSG_RECV_SOL) is the receive-side one -- OFTCore calls `_debit`
    # on the way out and `_credit` on delivery, and an integration overrides
    # the pair. Only `_credit` was listed, so on an OFT (whose `_lzSend` is
    # inherited from OFTCore under lib/ and never appears in first-party
    # source) every override was seen as a receive and none as a send: the
    # catalogue reported receiveSites>0, sendSites=0, `edges: []` and "no
    # cross-chain message patterns found" for three live OFT lanes, which
    # then starved cross_instance_invariants and the p5 two-instance
    # harness of every edge. (#3762)
    r"_debit)\b)",
    re.IGNORECASE,
)

#: A bare `send(` / `_send(` / `_dispatch(` -- no vendor name, no message shape,
#: just the verb. Kept as a last-resort alternative for a bridge that names its
#: own outbound call, but held apart from the names above because it is also the
#: signature of the ERC-777 token method (`send(address,uint256,bytes)` and its
#: `_send(...)` internal), which is a LOCAL transfer and not a message at all.
#: (#3754)
_MSG_SEND_BARE_SOL = re.compile(
    r"\b(?:send|_send|_dispatch)\s*\(",
    re.IGNORECASE,
)

#: A file that IMPLEMENTS ERC-777, not one that merely calls an ERC-777 token.
#: In it the bare verb above is suppressed -- for that file only, and only for
#: that one alternative, so every vendor-named and shape-based send pattern
#: still applies and an omnichain ERC-777 token stays visible. (#3754)
_ERC777_IMPL_SOL = re.compile(
    r"\bcontract\s+\w+\s+is\s+[^{]*\bERC777\b"
    r"|\binterface\s+IERC777\b"
    r"|\bfunction\s+operatorSend\s*\(",
)

# Solidity cross-chain message receiving
_MSG_RECV_SOL = re.compile(
    r"\b(?:(?:lzReceive|_lzReceive|onReceive|_blockingLzReceive|"
    r"_nonblockingLzReceive|ccipReceive|handleReceiveMessage|handleReceive|"
    r"handle\s*\(\s*uint32|onOFTReceived|sgReceive|_credit|"
    r"receiveTokens|bridgeFrom|unlockTokens|onMessageReceived|"
    r"submitBatch|submitLogicCall|processBatch|executeMessage|"
    r"claimTokens|mintFromRemote|"
    # Arbitrum Nitro inbound: the L2 token mints on delivery, and the
    # gateway finalises the inbound transfer. (#3753)
    r"bridgeMint|finalizeInboundTransfer)\b"
    r"|_execute\s*\()",
)

#: An outbound message with no vendor SDK: an event whose payload carries a
#: monotonic sequence number, which is what the counterparty orders on.
_MSG_SEND_EVENT_SOL = re.compile(
    r"emit\s+\w*(?:Event|Sent|Deposit|Locked|Executed|Updated)\w*\s*\([^;]*"
    r"\b\w*(?:[Nn]once|[Ss]equence|[Ss]eqNum)\w*\b",
    re.DOTALL,
)
# Nonce checking
_NONCE_CHECK_SOL = re.compile(
    r"\b(inboundNonce|nextNonce|lazyInboundNonce|receivedNonce|"
    r"_nonces\b|nonceMapping|usedNonces|nonce\s*>=?\s*|"
    r"require\s*\([^)]*nonce)\b",
    re.IGNORECASE,
)
# GUID / message-ID checking
_GUID_CHECK_SOL = re.compile(
    r"\b(guidHash|messageGuid|_messageId|receivedGuid|"
    r"processedMessages|usedGUIDs|_delivered\[|"
    r"require\s*\([^)]*guid|require\s*\([^)]*messageId)\b",
    re.IGNORECASE,
)
# Payload encode/decode
_ENCODE_SOL = re.compile(
    r"\b(abi\.encode|abi\.encodePacked|abi\.encodeWithSelector|"
    r"abi\.encodeCall|_encodePayload|_buildPayload|"
    r"OFTMsgCodec\.encode|OFTComposeMsgCodec\.encode)\b",
)
_DECODE_SOL = re.compile(
    r"\b(abi\.decode|_decodePayload|OFTMsgCodec\.decode|"
    r"OFTComposeMsgCodec\.decode|abi\.decodePacked)\b",
)
# Verify/commit/clear pattern (LZ-specific + generic bridge)
_VERIFY_SOL = re.compile(
    r"\b(verify|_verify|verifyPayload|verifyAndDeliver|"
    r"commitVerification|DVN.*verify|"
    r"validateSignatures|verifySignatures|checkSignatures|"
    r"ecrecover|isValidSignature)\b",
)
_COMMIT_SOL = re.compile(
    r"\b(commitPacket|_commit|initializable\.verify|"
    r"storedPayload|payloadHash)\b",
    re.IGNORECASE,
)
_CLEAR_SOL = re.compile(
    r"\b(?:(?:_clearPayload|nilify|_nilify|"
    r"burnMessage|skipPayload|retryPayload)\b"
    r"|clear\s*\()",
)
_RETRY_SOL = re.compile(
    r"\b(?:(?:retryMessage|_retry|failedMessages|"
    r"storedPayload.*retry|recoverToken)\b"
    r"|retry\s*\()",
    re.IGNORECASE,
)

# Rust/Soroban cross-chain patterns
_MSG_SEND_RS = re.compile(
    r"\b(invoke_contract|send_message|dispatch|cross_contract_call|"
    r"env\.invoke_contract)\b",
)
_MSG_RECV_RS = re.compile(
    r"\b(on_receive|handle_message|execute_message|receive_message)\b",
)
_NONCE_CHECK_RS = re.compile(
    r"\b(nonce|sequence|msg_sequence|consumed_sequences)\b",
)

# ---------------------------------------------------------------------------
#  Regex patterns — Config Surfaces
# ---------------------------------------------------------------------------

# `set\w+` matched any identifier merely *beginning* with the letters "set", so
# permissionless business functions such as `settle()` and `setup()` became
# config surfaces and — having no owner modifier — were emitted as `critical`
# unguarded-config-setter findings on code that writes no configuration.
# Require a camel-case (or snake_case) boundary after the verb. (#2510)
_CONFIG_SETTER_SOL = re.compile(
    r"\bfunction\s+(set[A-Z_]\w*|update[A-Z_]\w*|configure[A-Z_]\w*)\s*\(",
)
# `setUp`/`setup` clear the camel-case boundary but are test fixtures /
# one-shot initialisers, never a cross-chain config surface. (#2510)
_CONFIG_SETTER_DENY: frozenset[str] = frozenset({"setup"})
# Anchored on a `function` definition so interface declarations, `iface.setPeer(…)`
# calls, and internal `_setPeer` calls don't yield false CRITICALs.
_CONFIG_SURFACE_SOL = re.compile(
    r"\bfunction\s+(setSendLibrary|setReceiveLibrary|setConfig|setDelegate|"
    r"setPeer|setEnforcedOptions|setDVN|setExecutor|"
    r"setTreasury|setFeeLib|setDefaultSendLibrary|"
    r"setDefaultReceiveLibrary|registerLibrary|"
    r"setUlnConfig|setSendConfig|setReceiveConfig|"
    r"setRelayer|setDailyLimit|setMaxDailyVolume|"
    r"setRequiredSignatures|setValidator|setBridge|"
    r"setMinConfirmations|setGasLimit|"
    # Arbitrum Nitro trusted-remote setters: the gateway address IS the
    # authentication, so a setter for it is a config surface. (#3753)
    r"setGateway|setL2Gateway|setCounterpartGateway|setL1Address)\s*\(",
)
_GRACE_PERIOD_SOL = re.compile(
    r"\b(gracePeriod|grace_period|GRACE_PERIOD|timelock|"
    r"delay\s*>=?\s*|block\.timestamp\s*[><=]+\s*\w*[Dd]elay)\b",
)
_OWNER_CHECK_SOL = re.compile(
    r"\b(onlyOwner|Ownable|owner\(\)|msg\.sender\s*==\s*owner|"
    r"AccessControl|hasRole|onlyAdmin|_checkOwner)\b",
)

# ---------------------------------------------------------------------------
#  Regex patterns — OApp Features
# ---------------------------------------------------------------------------

_COMPOSE_HOOK_SOL = re.compile(
    r"\b(lzCompose|composeMsg|_lzCompose|sendCompose|"
    r"OFTComposeMsgCodec|composeSend|composeReceive)\b",
)
# `onMessageReceived` is a generic cross-chain *receive handler* name (it is an
# alternative of _MSG_RECV_SOL too), not a LayerZero message-inspector hook, so
# every bridge carrying one was reported as configuring an inspector — and
# `oapp_integration_misuse_analysis._gen_inspector_reject` then fabricated a
# `high` inspector-unexpected-reject scenario for a protocol with no inspector.
# Matched on the real inspector surface instead. (#2512)
_INSPECTOR_SOL = re.compile(
    r"\b(lzReceiveAlert|MessageInspector|inspectMessage|"
    r"preReceive|setMsgInspector|msgInspector|IOAppMsgInspector)\b",
)
_ORDERED_NONCE_SOL = re.compile(
    r"\b(orderedNonce|nextNonce|enforceOrdering|"
    r"OrderedNonce|_assertNonceOrdering)\b",
    re.IGNORECASE,
)
#: Arbitrum Nitro states its trusted remote as a pair of plain address fields
#: (`l2Gateway`/`l1Address`) plus the modifier that compares msg.sender to one
#: of them, never as a `peers[eid]` mapping — so an L2 custom token reported
#: NO trusted-peer surface at all. (#3753)
_PEER_MAPPING_SOL = re.compile(
    r"\b(setPeer|peers|trustedRemote|trustedRemoteLookup|"
    r"_peers\[|isPeer|_getPeerOrRevert|"
    r"l2Gateway|l1Counterpart|counterpartGateway|"
    r"onlyGateway|onlyCounterpartGateway)\b",
)
_DELEGATE_SOL = re.compile(
    r"\b(setDelegate|delegate\(\)|delegateMapping|"
    r"_delegate\[|isDelegateOf)\b",
)
_REFUND_SOL = re.compile(
    r"\b(refund|_refundAddress|refundTo|nativeFee|"
    r"MessagingFee|quoteSend|lzNativeFee)\b",
    re.IGNORECASE,
)
_DECIMAL_SOL = re.compile(
    r"\b(sharedDecimals|localDecimals|_toLD|_toSD|"
    r"_removeDust|decimalConversionRate|normalizeAmount)\b",
)
_RETRY_FEATURE_SOL = re.compile(
    r"\b(retryMessage|failedMessages|recoverToken|"
    r"clearPayload|forcedResume|forceResumeReceive)\b",
)

# ---------------------------------------------------------------------------
#  Regex patterns — Bug detection
# ---------------------------------------------------------------------------

# Signature of an externally/publicly reachable receive handler. The auth
# check is intentionally NOT an inline negative-lookahead here: under re.DOTALL
# a `(?!.*\bonly…)` lookahead reaches EOF, so an auth token in any *later*
# unrelated function would suppress the finding. Instead the handler's OWN body
# is checked against _RECEIVE_AUTH_RE in _detect_unguarded_receive. (#1812)
_RECEIVE_SIG_RE = re.compile(
    r"function\s+(lzReceive|_lzReceive|onReceive|ccipReceive|"
    r"receiveTokens|bridgeFrom|unlockTokens|onMessageReceived|"
    # Arbitrum Nitro: an unguarded bridgeMint mints from nothing, which is
    # this detector's whole point, and it was not in the vocabulary. (#3753)
    r"bridgeMint|bridgeBurn|finalizeInboundTransfer)\s*\([^)]*\)\s*"
    r"(external|public)\b",
    re.DOTALL,
)
# Authorization was recognised only as one of five `onlyX` modifiers or a
# `require(` whose FIRST token is `msg.sender`, so the modern custom-error idiom
# `if (address(endpoint) != msg.sender) revert OnlyEndpoint(…)` — what
# LayerZero-v2's own `OAppReceiver.lzReceive` uses — and even
# `require(address(endpoint) == msg.sender, …)` (msg.sender on the right-hand
# side) read as unauthenticated, yielding a `critical` unguarded-receive on a
# fully guarded handler. `msg.sender` anywhere in a require/if condition, or in
# a comparison either way round, now counts. (#2489)
_RECEIVE_AUTH_RE = re.compile(
    # `onlyGateway`/`onlyCounterpartGateway` are Arbitrum Nitro's endpoint
    # guard. Added with the bridgeMint/bridgeBurn handlers above, never
    # after: recognising the handler without its guard turns every correctly
    # authenticated L2 custom token into a critical unguarded-receive. (#3753)
    r"\b(onlyEndpoint|onlyRouter|onlyBridge|onlyRelayer|onlyValidator|"
    r"onlyGateway|onlyCounterpartGateway)\b"
    r"|require\s*\([^;{}]*msg\.sender"
    r"|if\s*\([^;{}]*msg\.sender"
    r"|msg\.sender\s*[!=]="
    r"|[!=]=\s*msg\.sender"
    r"|\b(?:_checkOwner|_checkRole|_checkAuthorized)\s*\(",
)
_EID_CHECK_RE = re.compile(
    r"\b(_srcEid|srcEid|_eid|sourceChainId|srcChainId)\b",
)
# A real source-chain check: the eid appears in a require/if/assert condition,
# as a peers[]/trustedRemote[] index, or in an ==/!= comparison — not a bare
# parameter occurrence (e.g. `setPeer(uint32 _eid, …)`).
_EID_COMPARE_RE = re.compile(
    r"(?:require|assert|if)\s*\([^)]*\b(?:_srcEid|srcEid|_eid|sourceChainId|srcChainId)\b"
    r"|\b(?:peers|trustedRemote)\s*\[\s*(?:_srcEid|srcEid|_eid|sourceChainId|srcChainId)"
    r"|\b(?:_srcEid|srcEid|_eid|sourceChainId|srcChainId)\b\s*[!=]=",
)
#: Arbitrum Nitro names its counterpart in a plain address field and compares
#: msg.sender against it (directly on L2, through the L1-to-L2 alias on the
#: L1 side), so the gateway modifier and that comparison ARE the peer check.
#: (#3753)
_PEER_CHECK_IN_RECEIVE_RE = re.compile(
    r"\b(peers\[|trustedRemote\[|_getPeerOrRevert|"
    r"require\s*\([^)]*peer|require\s*\([^)]*trustedRemote|"
    r"onlyGateway|onlyCounterpartGateway|applyL1ToL2Alias|AddressAliasHelper)\b"
    r"|(?:require|if)\s*\([^;{}]*\b(?:l2Gateway|l1Gateway|counterpartGateway|"
    r"l1Counterpart|l2Counterpart)\b",
)
# Balanced-paren: `abi.decode(x, (T, U))` has an inner tuple paren, so a
# `[^)]*` body stops early and a `);`-anchor never lines up. Match the full
# balanced call instead.
_UNSAFE_DECODE_RE = re.compile(
    r"abi\.decode\s*\((?:[^()]|\([^()]*\))*\)",
)
# A delivery-blocking revert reachable from the compose handler. A single
# `[^}]*revert` (even under DOTALL) stops at the first nested `}`, so a revert
# after any earlier `{…}` guard block is missed; _detect_compose_revert_risk
# scopes the search to the lzCompose function body via _function_extent instead
# of relying on this shape. (#1812)
_REVERT_RE = re.compile(r"\brevert\b")
# A require/assert/revert that validates decoded values *after* an abi.decode.
_DECODE_VALIDATION_RE = re.compile(r"\b(?:require|assert|revert)\b")
# A real nonce CONSUME in a receive path — an increment/advance, a mark-used
# mapping write/read, a guard comparison, or a known consume call — NOT a bare
# storage declaration like `uint64 inboundNonce;`. (#989)
_NONCE_CONSUME_RE = re.compile(
    r"(?:\+\+|--)\s*\w*[Nn]once"                             # ++nonce / --nonce
    r"|\w*[Nn]once\w*\s*(?:\+\+|--|\+=|-=|>=?|<=?|==|!=)"   # nonce++ / nonce >= / nonce ==
    r"|\w*[Nn]once\w*\s*\["                                  # usedNonces[..] = / inboundNonce[..]
    r"|\[\s*\w*[Nn]once\w*\s*\]"                             # someMapping[nonce]
    r"|\b(?:_acceptNonce|_consumeNonce|nextNonce|_clearPayload|_assertNonceOrdering)\s*\("
    r"|require\s*\([^;{}]*[Nn]once",                         # require(.. nonce ..)
)
# OApps that delegate replay dedup to the LayerZero Endpoint: EndpointV2 clears
# the nonce (ordered/lazy) before invoking `_lzReceive(Origin …)`, so the OApp
# holds no local nonce store and must NOT be flagged replay-vulnerable. (#989)
_ENDPOINT_DEDUP_RE = re.compile(
    r"\bOrigin\s+(?:calldata|memory)\b"                     # _lzReceive(Origin calldata _origin, …)
    r"|\bILayerZeroEndpointV2\b"
    r"|\bOAppReceiver\b"
    r"|@layerzerolabs/oapp-evm",
)

# Arbitrum Nitro delivers L1->L2 through the Inbox/retryable-ticket layer and
# L2->L1 through the Outbox, both of which dedup and order the message before
# the gateway ever calls the token — so an L2 custom token holds no nonce
# store, and an L1<->L2 pair has exactly one counterpart chain and therefore
# no source-chain id to compare. Flagging either on this family is a false
# positive of the same kind _ENDPOINT_DEDUP_RE exists to prevent. The
# exemption covers ONLY missing-nonce/missing-eid: an unguarded bridgeMint
# and a missing counterpart check are still reported, so it cannot hide the
# bug class that actually bites this family. (#3753)
_ARB_GATEWAY_DEDUP_RE = re.compile(
    r"\bIArbToken\b|\bICustomToken\b|\bArbitrumEnabledToken\b"
    r"|\bIL2GatewayRouter\b|\bIL1GatewayRouter\b"
    r"|\bonlyCounterpartGateway\b"
    r"|\bbridgeMint\s*\([^)]*\)[^;{}]*\bonlyGateway\b",
)

# LayerZero-v2 ULN security stack (bug class 11.13): a message is only as
# trustworthy as its *required-DVN* set. A safe verification stack requires ≥2
# independent required DVNs; a single required DVN (requiredDVNCount 0/1, or a
# one-element requiredDVNs array) means one faulty or compromised DVN can
# unilaterally verify — i.e. forge or censor — a cross-chain message.
_DVN_CONFIG_RE = re.compile(
    r"\b(UlnConfig|requiredDVN|optionalDVN|setUlnConfig|setDVN|DVNConfig)\b",
)
_WEAK_DVN_THRESHOLD_RE = re.compile(
    # requiredDVNCount = 0 / 1  (struct-literal `requiredDVNCount: 1` or assign)
    r"\brequiredDVNCount\s*[:=]\s*(?:uint8\s*\(\s*)?[01]\b"
    # requiredDVNs = new address[](0|1)  — single/empty required-DVN allocation
    r"|\brequiredDVNs\s*[:=]\s*new\s+address\[\]\s*\(\s*[01]\s*\)"
    # requiredDVNs = [singleAddr]  — one-element inline array (no comma)
    r"|\brequiredDVNs\s*[:=]\s*\[\s*[^,\[\]]+\s*\]",
)

# lzCompose ordering/reentrancy (bug class 11.14): LayerZero-v2 delivers compose
# as a SEPARATE message (endpoint.sendCompose → a later lzCompose call), so the
# revert-blocking axis is NOT the relevant risk — lzCompose runs in its own
# transaction against already-mutated state and needs reentrancy protection and
# effects-before-interactions ordering. Full proof is a manual review; here we
# surface the compose handler and whether it carries a reentrancy guard.
_COMPOSE_FN_RE = re.compile(r"function\s+(lzCompose|_lzCompose)\s*\(")
_REENTRANCY_GUARD_RE = re.compile(
    r"\b(nonReentrant|ReentrancyGuard|_reentrancyGuard|_nonReentrantBefore|"
    r"_status\s*==|_locked\b|locked\s*==|noReentrant)\b",
)


# ---------------------------------------------------------------------------
#  Scanner: Message Lifecycle Patterns
# ---------------------------------------------------------------------------

def scan_message_patterns(
    repo: Path,
    *,
    fingerprint: dict | None = None,
) -> list[MessagePatternHit]:
    """Scan source for cross-chain message send/receive/verify/encode patterns."""
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"
    files = _all_source_files(repo, is_soroban)
    hits: list[MessagePatternHit] = []

    patterns_sol: list[tuple[re.Pattern[str], str]] = [
        (_MSG_SEND_SOL, "send"),
        (_MSG_SEND_BARE_SOL, "send"),
        (_MSG_SEND_EVENT_SOL, "send"),
        (_MSG_RECV_SOL, "receive"),
        (_NONCE_CHECK_SOL, "nonce-check"),
        (_GUID_CHECK_SOL, "guid-check"),
        (_ENCODE_SOL, "encode"),
        (_DECODE_SOL, "decode"),
        (_VERIFY_SOL, "verify"),
        (_COMMIT_SOL, "commit"),
        (_CLEAR_SOL, "clear"),
        (_RETRY_SOL, "retry"),
    ]
    patterns_rs: list[tuple[re.Pattern[str], str]] = [
        (_MSG_SEND_RS, "send"),
        (_MSG_RECV_RS, "receive"),
        (_NONCE_CHECK_RS, "nonce-check"),
    ]
    active_patterns = patterns_rs if is_soroban else patterns_sol

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = _rel(fpath, repo)
        contract = fpath.stem
        current_fn = ""
        # Every messagePattern row this scan produced on an ERC-777 token
        # trio was the token's own `send`/`_send`, reported as a cross-chain
        # message: 51 rows, no bridge among them. Drop the bare verb for a
        # file that implements ERC-777. (#3754)
        file_patterns = active_patterns
        if not is_soroban and _ERC777_IMPL_SOL.search(text):
            file_patterns = [(r, n) for r, n in active_patterns
                             if r is not _MSG_SEND_BARE_SOL]

        for i, line in enumerate(_lines(text), 1):
            # Track current function
            fn_m = re.match(r"\s*function\s+(\w+)", line)
            if fn_m:
                current_fn = fn_m.group(1)
            elif is_soroban:
                fn_m = re.match(r"\s*(?:pub\s+)?fn\s+(\w+)", line)
                if fn_m:
                    current_fn = fn_m.group(1)

            for regex, pattern in file_patterns:
                if regex.search(line):
                    hits.append(MessagePatternHit(
                        file=rel,
                        line=i,
                        pattern=pattern,
                        snippet=line.strip()[:200],
                        contract=contract,
                        function=current_fn,
                    ))

    _log(f"scanned {len(files)} files, found {len(hits)} message patterns")
    return hits


# ---------------------------------------------------------------------------
#  Scanner: Config Surfaces
# ---------------------------------------------------------------------------

def _function_has_body(lines: list[str], idx0: int, col0: int = 0) -> bool:
    """Whether the `function …` at 0-based line *idx0* opens a body ({) rather
    than being an interface/abstract declaration (ends in ;).

    Scans forward to the first `{` or `;` rather than a fixed 4-line window, so
    a setter with a long multi-line signature (opening brace on line 5+) is not
    mistaken for a bodyless declaration and silently dropped. (#1812)

    *col0* trims the first scanned line so the scan starts at the `function`
    keyword: a one-line `interface I { function f(…) external; }` otherwise hits
    the interface's own `{` first and the declaration reads as a body. (#2488)
    """
    for j in range(idx0, min(len(lines), idx0 + 40)):
        segment = lines[j][col0:] if j == idx0 else lines[j]
        brace = segment.find("{")
        semi = segment.find(";")
        if brace == -1 and semi == -1:
            continue
        if brace == -1:
            return False          # `;` reached first → declaration
        if semi == -1:
            return True           # `{` reached first → body
        return brace < semi       # both on this line → whichever comes first
    return False


def _enclosing_function_start(lines: list[str], idx0: int) -> int:
    """0-based line of the `function …` header enclosing (or at) line *idx0*.

    Walks backward to the nearest `function <name>` so a receive keyword that
    appears as a *call* inside a handler still resolves to that handler's own
    body. Falls back to *idx0* when no header precedes it.
    """
    for j in range(min(idx0, len(lines) - 1), -1, -1):
        if re.match(r"\s*function\s+\w+", lines[j]):
            return j
    return idx0


_FUNCTION_KW_RE = re.compile(r"\bfunction\s+\w+")


def _hit_in_function_body(lines: list[str], line_1: int) -> bool:
    """Whether the hit at 1-based *line_1* sits in a function that has a body.

    A bodyless `function onMessageReceived(…) external payable;` — an interface
    or abstract header — can carry no peer check, no nonce consume and no auth
    modifier, so running the receive detectors over one yields a guaranteed
    2 criticals + 2 highs for every interface a repo vendors under
    `src/interfaces/` (which `_sol_files` does not exclude). (#2488)
    """
    idx0 = _enclosing_function_start(lines, line_1 - 1)
    if idx0 >= len(lines):
        return False
    kw = _FUNCTION_KW_RE.search(lines[idx0])
    return _function_has_body(lines, idx0, kw.start() if kw else 0)


def _setter_visibility(extent: str) -> str:
    """Visibility of a setter from its signature (text before the body `{`).

    Returns ``external``/``public``/``internal``/``private`` or ``""`` when none
    is stated. ``external``/``public`` win when several keywords appear (e.g. a
    stray keyword in a comment), so only a *positively* internal/private setter
    is treated as non-external — never downgrading a real attack surface.
    """
    sig = extent.split("{", 1)[0]
    found = set(re.findall(r"\b(external|public|internal|private)\b", sig))
    for vis in ("external", "public", "internal", "private"):
        if vis in found:
            return vis
    return ""


def _function_extent(lines: list[str], idx0: int) -> str:
    """Joined text of the function starting at 0-based line *idx0*, from its
    signature through its matching closing brace — so per-setter checks don't
    leak into a neighbouring setter's body."""
    out: list[str] = []
    depth = 0
    started = False
    for j in range(idx0, min(len(lines), idx0 + 80)):
        out.append(lines[j])
        depth += lines[j].count("{") - lines[j].count("}")
        if "{" in lines[j]:
            started = True
        if started and depth <= 0:
            break
    return "\n".join(out)


def scan_config_surfaces(
    repo: Path,
    *,
    fingerprint: dict | None = None,
) -> list[ConfigSurfaceHit]:
    """Scan source for config setters, grace periods, access control."""
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"
    files = _all_source_files(repo, is_soroban)
    hits: list[ConfigSurfaceHit] = []

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = _rel(fpath, repo)
        lines = _lines(text)

        for i, line in enumerate(lines, 1):
            m = _CONFIG_SURFACE_SOL.search(line) or _CONFIG_SETTER_SOL.search(line)
            if not m:
                continue
            if m.group(1).lower() in _CONFIG_SETTER_DENY:
                continue
            # Skip interface/abstract declarations (no body).
            if not _function_has_body(lines, i - 1):
                continue

            # Access control + grace/timelock scoped to the setter's OWN
            # signature+body — per-setter, not per-file (a timelock on one
            # setter must not silence the config-no-grace finding for others).
            extent = _function_extent(lines, i - 1)
            # A positively internal/private setter is not externally reachable,
            # so it is NOT an attack surface — emitting it as one produced
            # false-positive `critical`s (e.g. `setFeeInternal(...) internal`).
            # Undetermined visibility stays a surface to avoid false negatives.
            if _setter_visibility(extent) in ("internal", "private"):
                continue

            name = m.group(1)
            role = "owner" if _OWNER_CHECK_SOL.search(extent) else "anyone"

            hits.append(ConfigSurfaceHit(
                file=rel,
                line=i,
                name=name,
                setter=name,
                setterRole=role,
                hasGracePeriod=bool(_GRACE_PERIOD_SOL.search(extent)),
                snippet=line.strip()[:200],
            ))

    _log(f"scanned {len(files)} files, found {len(hits)} config surfaces")
    return hits


# ---------------------------------------------------------------------------
#  Scanner: OApp Feature Flags
# ---------------------------------------------------------------------------

_FEATURE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (_COMPOSE_HOOK_SOL, "hasComposeHook"),
    (_INSPECTOR_SOL, "hasMessageInspector"),
    (_ORDERED_NONCE_SOL, "hasOrderedNonce"),
    (_PEER_MAPPING_SOL, "hasTrustedPeerMapping"),
    (_DELEGATE_SOL, "hasDelegateConfig"),
    (_REFUND_SOL, "hasRefundHandling"),
    (_DECIMAL_SOL, "hasDecimalConversion"),
    (_RETRY_FEATURE_SOL, "hasRetryMechanism"),
]


def scan_oapp_features(
    repo: Path,
    *,
    fingerprint: dict | None = None,
) -> list[OAppFeatureHit]:
    """Scan source for OApp feature flags (compose, inspector, nonce, etc.)."""
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"
    files = _all_source_files(repo, is_soroban)
    hits: list[OAppFeatureHit] = []

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = _rel(fpath, repo)

        lines = _lines(text)
        for regex, feature in _FEATURE_PATTERNS:
            m = regex.search(text)
            if m:
                # Find the line
                line_num = _line_of(text, m.start())
                line_text = lines[line_num - 1] if line_num <= len(lines) else ""
                hits.append(OAppFeatureHit(
                    feature=feature,
                    file=rel,
                    line=line_num,
                    snippet=line_text.strip()[:200],
                    confidence="high",
                ))

    _log(f"scanned {len(files)} files, found {len(hits)} OApp features")
    return hits


# ---------------------------------------------------------------------------
#  Bug Detection Passes
# ---------------------------------------------------------------------------

def _hit_lines(
    repo: Path,
    hit: MessagePatternHit,
    files: list[Path],
    by_rel: dict[str, Path],
    cache: dict[str, list[str] | None],
) -> list[str] | None:
    """Source lines of the file holding *hit*, cached by relative path."""
    fpath = by_rel.get(hit.file)
    if fpath is None:
        fpath = next((f for f in files if f.stem == hit.contract), None)
    if fpath is None:
        return None
    rel = _rel(fpath, repo)
    if rel not in cache:
        try:
            cache[rel] = _lines(fpath.read_text(errors="replace"))
        except OSError:
            cache[rel] = None
    return cache[rel]


def _receive_hits_by_contract(
    repo: Path,
    msg_hits: list[MessagePatternHit],
    files: list[Path],
) -> dict[str, list[MessagePatternHit]]:
    """Group every body-carrying ``receive`` hit by contract (first-seen order).

    The missing-peer/eid/nonce detectors must consider all receive handlers of
    a contract, not just the first ``_MSG_RECV_SOL`` alternative — anchoring to
    the first hit flags a guarded contract whenever an unguarded *helper*
    happens to be declared earlier (false-positive `critical`) and misses a
    second unguarded handler when the first is guarded. (#1812)

    Bodyless declarations are dropped here: an interface header has nowhere to
    put a guard, so scanning it can only ever produce false positives. A hit
    whose source cannot be re-read keeps its old (unfiltered) behaviour — a file
    we could not open must not read as a clean one. (#2488)
    """
    by_rel = {_rel(f, repo): f for f in files}
    cache: dict[str, list[str] | None] = {}
    grouped: dict[str, list[MessagePatternHit]] = {}
    for h in msg_hits:
        if h.pattern != "receive":
            continue
        lns = _hit_lines(repo, h, files, by_rel, cache)
        if lns is not None and not _hit_in_function_body(lns, h.line):
            continue
        grouped.setdefault(h.contract, []).append(h)
    return grouped


def _receive_handler_bodies(
    repo: Path,
    hits: list[MessagePatternHit],
    files: list[Path],
    by_rel: dict[str, Path],
) -> tuple[list[str], list[str]]:
    """Resolve, for one contract's receive hits, the enclosing-function body of
    each distinct receive handler plus the full text of each source file.

    Returns ``(bodies, file_texts)``:
      * *bodies* — the ``_function_extent`` of every receive handler, deduped by
        ``(file, header-line)`` and re-located to the enclosing ``function …``
        header (a receive keyword may appear as a call inside a handler);
      * *file_texts* — full source of each file holding a receive hit, for
        whole-file heuristics such as the endpoint-dedup exemption.
    """
    bodies: list[str] = []
    file_texts: list[str] = []
    line_cache: dict[str, list[str] | None] = {}
    seen_starts: set[tuple[str, int]] = set()
    for h in hits:
        rel = h.file
        fpath = by_rel.get(rel)
        if fpath is None:
            fpath = next((f for f in files if f.stem == h.contract), None)
            if fpath is None:
                continue
            rel = _rel(fpath, repo)
        if rel not in line_cache:
            try:
                lns: list[str] | None = _lines(fpath.read_text(errors="replace"))
            except OSError:
                lns = None
            line_cache[rel] = lns
            if lns is not None:
                file_texts.append("\n".join(lns))
        lns = line_cache[rel]
        if not lns:
            continue
        start = _enclosing_function_start(lns, h.line - 1)
        key = (rel, start)
        if key in seen_starts:
            continue
        seen_starts.add(key)
        bodies.append(_function_extent(lns, start))
    return bodies, file_texts


def _detect_missing_nonce_check(
    repo: Path,
    msg_hits: list[MessagePatternHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect receive handlers without nonce/replay protection.

    Scoped to the receive handlers' OWN bodies and requires an actual nonce
    *consume* (increment, mark-used mapping write, guard comparison, or a
    known consume call) in *some* receive handler — a bare ``uint64
    inboundNonce;`` storage declaration no longer satisfies it (was a
    contract-global false negative). OApps that delegate replay dedup to the
    LayerZero Endpoint (the v2 ``_lzReceive(Origin …)`` pattern) are exempt,
    since EndpointV2 clears the nonce before delivery (was a high-severity
    false positive). (#989, #1812)
    """
    bugs: list[CrossChainBugCandidate] = []
    by_rel = {_rel(f, repo): f for f in files}

    for contract, hits in _receive_hits_by_contract(repo, msg_hits, files).items():
        bodies, file_texts = _receive_handler_bodies(repo, hits, files, by_rel)
        # Endpoint-dedup OApps (LZ-v2 `_lzReceive(Origin …)`) delegate replay
        # protection to the Endpoint — never flag them.
        if any(_ENDPOINT_DEDUP_RE.search(t) for t in file_texts):
            continue
        # Same reasoning for an Arbitrum Nitro token/gateway: the Inbox and
        # Outbox consume the message before the gateway call. (#3753)
        if any(_ARB_GATEWAY_DEDUP_RE.search(t) for t in file_texts):
            continue
        # Otherwise require a real nonce consume in *some* receive handler body
        # (not a bare declaration elsewhere in the file).
        if any(_NONCE_CONSUME_RE.search(b) for b in bodies):
            continue
        hit = hits[0]
        bugs.append(CrossChainBugCandidate(
            id=f"missing-nonce-{contract}",
            category="missing-nonce-check",
            severity="high",
            file=hit.file,
            line=hit.line,
            contract=contract,
            function=hit.function,
            snippet=hit.snippet,
            description=(
                f"Contract {contract} has a receive handler "
                f"but no nonce/sequence consume found in the receive path"
            ),
            hypothesis=(
                "Without consuming a nonce, messages may be replayed "
                "or delivered out of order"
            ),
        ))

    return bugs


def _detect_missing_peer_check(
    repo: Path,
    msg_hits: list[MessagePatternHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect receive handlers without peer/trusted-remote verification.

    Searches every receive handler's OWN body (not the whole file — the setPeer
    admin function's ``peers[e]=p`` would otherwise suppress this) and flags the
    contract only when *none* of its handlers carries a peer check, so a guarded
    handler declared after an unguarded helper no longer yields a false-positive
    `critical`. (#963, #1812)
    """
    bugs: list[CrossChainBugCandidate] = []
    by_rel = {_rel(f, repo): f for f in files}

    for contract, hits in _receive_hits_by_contract(repo, msg_hits, files).items():
        bodies, _ = _receive_handler_bodies(repo, hits, files, by_rel)
        if any(_PEER_CHECK_IN_RECEIVE_RE.search(b) for b in bodies):
            continue
        hit = hits[0]
        bugs.append(CrossChainBugCandidate(
            id=f"missing-peer-{contract}",
            category="missing-peer-check",
            severity="critical",
            file=hit.file,
            line=hit.line,
            contract=contract,
            function=hit.function,
            snippet=hit.snippet,
            description=(
                f"Contract {contract} has a receive handler "
                f"but no peer/trusted-remote check found"
            ),
            hypothesis=(
                "Without peer validation, any source chain or "
                "sender can deliver messages to this contract"
            ),
        ))

    return bugs


def _detect_unguarded_receive(
    repo: Path,
    msg_hits: list[MessagePatternHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect message-receive handlers callable by anyone (no onlyEndpoint/…)."""
    bugs: list[CrossChainBugCandidate] = []

    for contract in _receive_hits_by_contract(repo, msg_hits, files):
        for fpath in files:
            if fpath.stem != contract:
                continue
            try:
                text = fpath.read_text(errors="replace")
            except OSError:
                continue
            lines = _lines(text)
            flagged = False
            # Check each external/public receive handler's OWN body for auth —
            # an inline EOF-reaching negative-lookahead let an auth token in an
            # unrelated later function mask a genuinely-unguarded handler. (#1812)
            for m in _RECEIVE_SIG_RE.finditer(text):
                start0 = _line_of(text, m.start()) - 1
                col0 = m.start() - (text.rfind("\n", 0, m.start()) + 1)
                # A bodyless interface/abstract header carries no guard and is
                # not callable at all — reporting it is a guaranteed FP. (#2488)
                if not _function_has_body(lines, start0, col0):
                    continue
                if _RECEIVE_AUTH_RE.search(_function_extent(lines, start0)):
                    continue  # this handler is guarded
                line_num = start0 + 1
                bugs.append(CrossChainBugCandidate(
                    id=f"unguarded-receive-{contract}-L{line_num}",
                    category="unguarded-receive",
                    severity="critical",
                    file=_rel(fpath, repo),
                    line=line_num,
                    contract=contract,
                    # The candidate's file/line/snippet come from `m`, so its
                    # function must too: naming the contract's *first* receive
                    # hit pointed report write-ups and p6 PoC scaffolding at a
                    # different (often internal) function. (#2545)
                    function=m.group(1),
                    snippet=m.group(0).split("\n")[0].strip()[:200],
                    description=(
                        f"Contract {contract} has a message-receive handler with "
                        f"no endpoint/router authorization (callable by anyone)"
                    ),
                    hypothesis=(
                        "Without onlyEndpoint/onlyRouter, any address can deliver "
                        "forged cross-chain messages to this handler"
                    ),
                ))
                flagged = True
                break  # one finding per contract
            if flagged:
                break

    return bugs


def _detect_missing_eid_check(
    repo: Path,
    msg_hits: list[MessagePatternHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect receive handlers without source chain (eid) validation.

    Scoped to the receive handlers' OWN bodies (an actual comparison, not a bare
    ``_eid`` parameter occurrence) and flags the contract only when *none* of its
    handlers checks the source eid. (#963, #1812)
    """
    bugs: list[CrossChainBugCandidate] = []
    by_rel = {_rel(f, repo): f for f in files}

    for contract, hits in _receive_hits_by_contract(repo, msg_hits, files).items():
        bodies, file_texts = _receive_handler_bodies(repo, hits, files, by_rel)
        if any(_EID_COMPARE_RE.search(b) for b in bodies):
            continue
        # An Arbitrum L1<->L2 pair has exactly one counterpart chain, so
        # there is no source-chain id for the handler to check. (#3753)
        if any(_ARB_GATEWAY_DEDUP_RE.search(t) for t in file_texts):
            continue
        hit = hits[0]
        bugs.append(CrossChainBugCandidate(
            id=f"missing-eid-{contract}",
            category="missing-eid-check",
            severity="high",
            file=hit.file,
            line=hit.line,
            contract=contract,
            function=hit.function,
            snippet=hit.snippet,
            description=(
                f"Contract {contract} has a receive handler "
                f"but no source endpoint ID / chain ID check found"
            ),
            hypothesis=(
                "Without endpoint-ID validation, messages from "
                "unintended source chains may be accepted"
            ),
        ))

    return bugs


def _detect_unsafe_decode(
    repo: Path,
    msg_hits: list[MessagePatternHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect abi.decode without validation on cross-chain payloads.

    Only flags a decode whose enclosing function performs no
    require/assert/revert *after* it — a clean ``abi.decode(...)`` immediately
    followed by a ``require`` is no longer reported, so the finding no longer
    contradicts its own "without immediate validation" wording. (#1812)
    """
    bugs: list[CrossChainBugCandidate] = []

    # A decode is only a CROSS-CHAIN decode if this contract is on a cross-domain
    # path. Gating on the decode alone flagged six `abi.decode` calls in a
    # Balancer `userData` helper -- local calldata structs on a single-chain AMM
    # with no bridge, no messaging and no LayerZero -- as eight `medium`
    # cross-chain bug candidates. `send`/`receive` are the sink patterns the same
    # scan already classifies, so the evidence was on hand and unused. (#3471)
    cross_domain_contracts: set[str] = {
        h.contract for h in msg_hits if h.pattern in ("send", "receive")
    }
    decode_contracts: set[str] = set()
    for h in msg_hits:
        if h.pattern == "decode" and h.contract in cross_domain_contracts:
            decode_contracts.add(h.contract)
    if not decode_contracts:
        _log(
            "no abi.decode sits in a contract that also sends or receives a "
            "cross-domain message, so no unsafe-decode candidate applies"
        )

    for fpath in files:
        if fpath.stem not in decode_contracts:
            continue
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = _rel(fpath, repo)
        lines = _lines(text)

        for m in _UNSAFE_DECODE_RE.finditer(text):
            line_num = _line_of(text, m.start())
            # Validation of the decoded values must come after the decode within
            # the same function; skip the decode when it does.
            body = _function_extent(lines, _enclosing_function_start(lines, line_num - 1))
            after = body[body.find(m.group(0)):] if m.group(0) in body else body
            if _DECODE_VALIDATION_RE.search(after):
                continue
            line_text = lines[line_num - 1] if line_num <= len(lines) else ""
            bugs.append(CrossChainBugCandidate(
                id=f"unsafe-decode-{fpath.stem}-L{line_num}",
                category="unsafe-decode",
                severity="medium",
                file=rel,
                line=line_num,
                contract=fpath.stem,
                snippet=line_text.strip()[:200],
                description=(
                    "abi.decode on cross-chain payload without immediate "
                    "validation of decoded values"
                ),
                hypothesis=(
                    "Malicious or malformed payloads may decode to unexpected "
                    "values; validate all decoded fields"
                ),
            ))

    return bugs


def _detect_config_no_grace(
    config_hits: list[ConfigSurfaceHit],
) -> list[CrossChainBugCandidate]:
    """Detect config setters with no grace period."""
    bugs: list[CrossChainBugCandidate] = []

    # Critical config surfaces that should have grace periods
    critical_names = {
        "setsendlibrary", "setreceivelibrary", "setconfig",
        "setdvn", "setexecutor", "setulnconfig",
        "setsendconfig", "setreceiveconfig",
        "setdefaultsendlibrary", "setdefaultreceivelibrary",
    }

    for hit in config_hits:
        if hit.name.lower().replace("_", "") in critical_names and not hit.hasGracePeriod:
            bugs.append(CrossChainBugCandidate(
                id=f"config-no-grace-{hit.name}",
                category="config-no-grace",
                severity="high",
                file=hit.file,
                line=hit.line,
                contract="",
                function=hit.name,
                snippet=hit.snippet,
                description=(
                    f"Critical config setter '{hit.name}' has no grace period; "
                    f"in-flight messages may be invalidated immediately"
                ),
                hypothesis=(
                    "Config changes without grace periods can break "
                    "in-flight messages that were validated under old config"
                ),
            ))

    return bugs


def _detect_unguarded_config_setter(
    config_hits: list[ConfigSurfaceHit],
) -> list[CrossChainBugCandidate]:
    """Detect config setters without access control."""
    bugs: list[CrossChainBugCandidate] = []

    for hit in config_hits:
        if hit.setterRole == "anyone":
            bugs.append(CrossChainBugCandidate(
                id=f"unguarded-config-{hit.name}",
                category="unguarded-config-setter",
                severity="critical",
                file=hit.file,
                line=hit.line,
                function=hit.name,
                snippet=hit.snippet,
                description=(
                    f"Config setter '{hit.name}' has no owner/admin guard; "
                    f"any caller may modify critical configuration"
                ),
                hypothesis=(
                    "Unrestricted config mutation allows attackers to "
                    "redirect message routing or disable security"
                ),
            ))

    return bugs


def _detect_compose_revert_risk(
    repo: Path,
    oapp_hits: list[OAppFeatureHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect compose hooks whose ``lzCompose`` body contains a revert path.

    The revert is located inside the ``lzCompose`` function body (via
    ``_function_extent``) rather than with a ``[^}]*revert`` shape that stops at
    the first nested ``}`` and misses a revert after an earlier guard block.
    (#1812)
    """
    bugs: list[CrossChainBugCandidate] = []

    has_compose = any(h.feature == "hasComposeHook" for h in oapp_hits)
    if not has_compose:
        return bugs

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        if not _COMPOSE_HOOK_SOL.search(text):
            continue
        rel = _rel(fpath, repo)
        lines = _lines(text)

        m = _COMPOSE_FN_RE.search(text)
        if not m:
            continue  # compose sender only (no lzCompose handler to inspect)
        start0 = _line_of(text, m.start()) - 1
        body = _function_extent(lines, start0)
        if _REVERT_RE.search(body):
            bugs.append(CrossChainBugCandidate(
                id=f"compose-revert-{fpath.stem}",
                category="compose-revert-risk",
                severity="high",
                file=rel,
                line=start0 + 1,
                contract=fpath.stem,
                description=(
                    "lzCompose hook contains a revert path. On handler-side "
                    "(inline) compose execution a revert can block delivery; "
                    "note LayerZero-v2 delivers compose as a separate message "
                    "(see the compose-ordering-review finding), so also verify "
                    "state-effect ordering rather than treating revert-blocking "
                    "as the sole risk"
                ),
                hypothesis=(
                    "Compose hooks should use try/catch or store-and-retry "
                    "instead of reverting to avoid blocking the delivery channel"
                ),
            ))

    return bugs


def _detect_unbounded_retry(
    repo: Path,
    oapp_hits: list[OAppFeatureHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect retry mechanisms without max-retry bounds."""
    bugs: list[CrossChainBugCandidate] = []

    has_retry = any(h.feature == "hasRetryMechanism" for h in oapp_hits)
    if not has_retry:
        return bugs

    max_retry_re = re.compile(
        r"\b(maxRetries|MAX_RETRIES|retryLimit|maxAttempts|retryCount\s*>=?\s*)\b",
        re.IGNORECASE,
    )

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        if not _RETRY_FEATURE_SOL.search(text):
            continue
        rel = _rel(fpath, repo)

        if not max_retry_re.search(text):
            # Find the retry site
            m = _RETRY_FEATURE_SOL.search(text)
            if m:
                line_num = _line_of(text, m.start())
                bugs.append(CrossChainBugCandidate(
                    id=f"unbounded-retry-{fpath.stem}",
                    category="unbounded-retry",
                    severity="medium",
                    file=rel,
                    line=line_num,
                    contract=fpath.stem,
                    description=(
                        "Retry mechanism found without max-retry bound; "
                        "messages may be retried indefinitely"
                    ),
                    hypothesis=(
                        "Unbounded retries can cause gas-grief or allow "
                        "stale messages to succeed after conditions change"
                    ),
                ))

    return bugs


def _detect_weak_dvn_threshold(
    repo: Path,
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Detect LayerZero-v2 ULN configs with a below-threshold DVN security stack.

    A safe verification stack requires ≥2 independent required DVNs. A single
    required DVN (``requiredDVNCount`` of 0/1, a one-element ``requiredDVNs``
    array, or a ``new address[](0|1)`` allocation) collapses the stack to a
    single point of trust: one faulty or compromised DVN can forge or censor
    cross-chain messages. Scoped to files that actually configure a ULN/DVN
    stack so generic ``setConfig`` surfaces don't false-positive. (bug class
    11.13)
    """
    bugs: list[CrossChainBugCandidate] = []

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        # Only consider files that actually configure a ULN/DVN stack.
        if not _DVN_CONFIG_RE.search(text):
            continue
        m = _WEAK_DVN_THRESHOLD_RE.search(text)
        if not m:
            continue
        line_num = _line_of(text, m.start())
        lines = _lines(text)
        line_text = lines[line_num - 1] if line_num <= len(lines) else ""
        bugs.append(CrossChainBugCandidate(
            id=f"weak-dvn-threshold-{fpath.stem}-L{line_num}",
            category="weak-dvn-threshold",
            severity="high",
            file=_rel(fpath, repo),
            line=line_num,
            contract=fpath.stem,
            snippet=line_text.strip()[:200],
            description=(
                "LayerZero ULN security stack configured below a safe DVN "
                "threshold (single/zero required DVN); one faulty or "
                "compromised DVN can unilaterally verify, forge or censor "
                "a cross-chain message"
            ),
            hypothesis=(
                "Require at least two independent required DVNs so no single "
                "DVN can unilaterally verify a cross-chain message; validate "
                "the required-DVN threshold of the ULN send/receive config"
            ),
        ))

    return bugs


def _detect_compose_ordering_review(
    repo: Path,
    oapp_hits: list[OAppFeatureHit],
    files: list[Path],
) -> list[CrossChainBugCandidate]:
    """Surface lzCompose ordering/reentrancy for review (bug class 11.14).

    LayerZero-v2 delivers compose as a *separate* message (``sendCompose`` →
    a later ``lzCompose`` call), so the compose-revert axis is not the relevant
    risk: ``lzCompose`` executes in its own transaction against already-mutated
    state and must guard against reentrancy and apply state effects before
    external interactions. Full ordering/reentrancy proof is a manual-review
    item; this pass marks each compose *handler* and reports whether it carries
    a reentrancy guard (unguarded → medium, guarded → residual low review).
    """
    bugs: list[CrossChainBugCandidate] = []

    has_compose = any(h.feature == "hasComposeHook" for h in oapp_hits)
    if not has_compose:
        return bugs

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        m = _COMPOSE_FN_RE.search(text)
        if not m:
            # `hasComposeHook` may be set by a compose *sender* (sendCompose /
            # composeMsg) with no lzCompose handler to review — skip those.
            continue
        line_num = _line_of(text, m.start())
        lines = _lines(text)
        body = _function_extent(lines, line_num - 1)
        guarded = bool(_REENTRANCY_GUARD_RE.search(body))
        line_text = lines[line_num - 1] if line_num <= len(lines) else ""
        if guarded:
            severity = "low"
            guard_note = (
                "has a reentrancy guard, but state-update ordering "
                "(effects-before-interactions) across the separate compose "
                "delivery still needs manual review"
            )
        else:
            severity = "medium"
            guard_note = (
                "has no reentrancy guard on the compose path; because "
                "lzCompose is delivered as a separate message against "
                "already-mutated state, verify reentrancy safety and "
                "effects-before-interactions ordering"
            )
        bugs.append(CrossChainBugCandidate(
            id=f"compose-ordering-{fpath.stem}-L{line_num}",
            category="compose-ordering-review",
            severity=severity,
            file=_rel(fpath, repo),
            line=line_num,
            contract=fpath.stem,
            function=m.group(1),
            snippet=line_text.strip()[:200],
            description=(
                f"lzCompose handler {guard_note}. LayerZero-v2 separate-compose "
                f"delivery makes ordering/reentrancy, not revert-blocking, "
                f"the relevant risk axis (manual-review item, bug class 11.14)"
            ),
            hypothesis=(
                "lzCompose runs in its own transaction after lzReceive; guard "
                "it against reentrancy and apply state effects before external "
                "calls or token transfers"
            ),
        ))

    return bugs


# ---------------------------------------------------------------------------
#  Graph-analysis correlation passes
# ---------------------------------------------------------------------------

def _extract_ga_chains(ga: dict) -> list[dict]:
    """Extract cross-contract chains from graph-analysis dict (nested or flat).

    Tolerates a present-but-``null`` ``callGraph``/``crossContractChains`` (a
    JSON ``null`` makes ``dict.get(k, {})`` return ``None``, not the default,
    which then raised ``AttributeError``) and non-dict/non-list shapes. (#1812)
    """
    cg = ga.get("callGraph") if isinstance(ga, dict) else None
    if not isinstance(cg, dict):
        cg = {}
    chains = cg.get("crossContractChains")
    if not chains and isinstance(ga, dict):
        chains = ga.get("crossContractChains")
    return chains if isinstance(chains, list) else []


def _extract_ga_value_cycles(ga: dict) -> list[dict]:
    """Extract value-cycles from graph-analysis cross-references.

    Tolerates a present-but-``null`` ``crossReferences``/``valueCycles``. (#1812)
    """
    xr = ga.get("crossReferences") if isinstance(ga, dict) else None
    if not isinstance(xr, dict):
        xr = {}
    cycles = xr.get("valueCycles")
    return cycles if isinstance(cycles, list) else []


def _detect_unprotected_value_path(
    msg_hits: list[MessagePatternHit],
    existing_bugs: list[CrossChainBugCandidate],
    ga: dict,
) -> list[CrossChainBugCandidate]:
    """Flag receive handlers on call-graph value-cycles without protection.

    When graph analysis shows a value-cycle (a call-graph cycle that
    overlaps with value-flow), and the cross-chain scanner found a
    receive handler in one of those contracts *without* nonce or peer
    protection, escalate to critical.
    """
    bugs: list[CrossChainBugCandidate] = []

    value_cycles = _extract_ga_value_cycles(ga)
    if not value_cycles:
        return bugs

    # Contracts on value-cycles
    vc_contracts: set[str] = set()
    for vc in value_cycles:
        for node in vc.get("cycle", []):
            # node is typically "Contract.function"
            contract = node.split(".")[0] if "." in node else node
            vc_contracts.add(contract)

    if not vc_contracts:
        return bugs

    # Contracts with receive handlers
    receive_contracts = {
        h.contract for h in msg_hits if h.pattern == "receive"
    }
    # Contracts already flagged for missing nonce/peer
    unprotected = {
        b.contract for b in existing_bugs
        if b.category in ("missing-nonce-check", "missing-peer-check")
        and b.contract
    }

    # Critical: receive handler on a value-cycle without protection
    for contract in receive_contracts & vc_contracts & unprotected:
        hit = next(
            (h for h in msg_hits if h.pattern == "receive" and h.contract == contract),
            None,
        )
        if hit:
            bugs.append(CrossChainBugCandidate(
                id=f"value-cycle-unprotected-{contract}",
                category="unprotected-value-path",
                severity="critical",
                file=hit.file,
                line=hit.line,
                contract=contract,
                function=hit.function,
                snippet=hit.snippet,
                description=(
                    f"Contract {contract} has an unprotected cross-chain "
                    f"receive handler AND sits on a call-graph value-cycle"
                ),
                hypothesis=(
                    "An attacker can inject messages into this contract "
                    "and exploit the value-cycle to drain funds"
                ),
            ))

    # High: receive handler on a value-cycle (even if protected)
    for contract in (receive_contracts & vc_contracts) - unprotected:
        hit = next(
            (h for h in msg_hits if h.pattern == "receive" and h.contract == contract),
            None,
        )
        if hit:
            bugs.append(CrossChainBugCandidate(
                id=f"value-cycle-receiver-{contract}",
                category="value-path-receiver",
                severity="high",
                file=hit.file,
                line=hit.line,
                contract=contract,
                function=hit.function,
                snippet=hit.snippet,
                description=(
                    f"Contract {contract} receives cross-chain messages "
                    f"and sits on a call-graph value-cycle"
                ),
                hypothesis=(
                    "Even with authentication, cross-chain receive handlers "
                    "on value-cycles deserve extra scrutiny for accounting bugs"
                ),
            ))

    return bugs


def _detect_cross_chain_relay_risk(
    msg_hits: list[MessagePatternHit],
    ga: dict,
) -> list[CrossChainBugCandidate]:
    """Flag contracts that both send and receive on cross-contract paths.

    Relay / bridge contracts that forward messages across chains AND appear
    on intra-chain cross-contract call paths need careful accounting review.
    """
    bugs: list[CrossChainBugCandidate] = []

    chains = _extract_ga_chains(ga)
    if not chains:
        return bugs

    # Contracts on cross-contract chains
    chain_contracts: set[str] = set()
    for ch in chains:
        for c in ch.get("contractsCrossed", []):
            chain_contracts.add(c)

    if not chain_contracts:
        return bugs

    # Find contracts with both send AND receive
    senders: set[str] = set()
    receivers: dict[str, MessagePatternHit] = {}
    for h in msg_hits:
        if h.pattern == "send":
            senders.add(h.contract)
        elif h.pattern == "receive":
            receivers.setdefault(h.contract, h)

    relay_contracts = senders & set(receivers.keys()) & chain_contracts

    for contract in relay_contracts:
        hit = receivers[contract]
        bugs.append(CrossChainBugCandidate(
            id=f"cross-chain-relay-{contract}",
            category="cross-chain-relay-risk",
            severity="high",
            file=hit.file,
            line=hit.line,
            contract=contract,
            function=hit.function,
            snippet=hit.snippet,
            description=(
                f"Contract {contract} both sends and receives cross-chain "
                f"messages and is on a cross-contract call path: "
                f"relay/bridge pattern requires accounting review"
            ),
            hypothesis=(
                "Relay contracts can forward, amplify, or lose value across "
                "chain boundaries; verify fee handling, amount conservation, "
                "and replay protection at every hop"
            ),
        ))

    return bugs


# ---------------------------------------------------------------------------
#  Main orchestrator
# ---------------------------------------------------------------------------

def scan_cross_chain_code(
    repo: Path,
    *,
    fingerprint: dict | None = None,
    graph_analysis: dict | None = None,
) -> CrossChainCodeScanReport:
    """Full cross-chain code scan: patterns, config surfaces, features, bugs.

    When *graph_analysis* (from ``graph-analysis.json``) is provided, two
    additional detection passes correlate call-graph structure with
    cross-chain message patterns:
      - unprotected value-path: receive handlers on call-graph value-cycles
      - cross-chain relay risk: contracts that both send and receive on
        cross-contract paths

    Returns a ``CrossChainCodeScanReport`` with all findings.
    """
    fp = fingerprint or {}
    is_soroban = (fp.get("framework") or "").lower() == "soroban"
    files = _all_source_files(repo, is_soroban)

    # Phase 1: Pattern scanning
    msg_hits = scan_message_patterns(repo, fingerprint=fp)
    config_hits = scan_config_surfaces(repo, fingerprint=fp)
    oapp_hits = scan_oapp_features(repo, fingerprint=fp)

    # Phase 2: Bug detection passes
    bugs: list[CrossChainBugCandidate] = []
    bugs.extend(_detect_missing_nonce_check(repo, msg_hits, files))
    bugs.extend(_detect_missing_peer_check(repo, msg_hits, files))
    bugs.extend(_detect_unguarded_receive(repo, msg_hits, files))
    bugs.extend(_detect_missing_eid_check(repo, msg_hits, files))
    bugs.extend(_detect_unsafe_decode(repo, msg_hits, files))
    bugs.extend(_detect_config_no_grace(config_hits))
    bugs.extend(_detect_unguarded_config_setter(config_hits))
    bugs.extend(_detect_compose_revert_risk(repo, oapp_hits, files))
    bugs.extend(_detect_compose_ordering_review(repo, oapp_hits, files))
    bugs.extend(_detect_unbounded_retry(repo, oapp_hits, files))
    bugs.extend(_detect_weak_dvn_threshold(repo, files))

    # Phase 3: Graph-analysis correlation (when available)
    ga = graph_analysis or {}
    if ga:
        bugs.extend(_detect_unprotected_value_path(msg_hits, bugs, ga))
        bugs.extend(_detect_cross_chain_relay_risk(msg_hits, ga))

    skipped_reason = "" if files else (
        f"no Solidity source reached the cross-chain scan: {repo} was walked for "
        f"`*.sol` and every hit was excluded as vendored, mock or test code (or "
        f"there were none). An empty bugCandidates here is UNKNOWN, not "
        f"'no cross-chain surface'"
    )
    report = CrossChainCodeScanReport(
        messagePatterns=msg_hits,
        configSurfaces=config_hits,
        oappFeatures=oapp_hits,
        bugCandidates=bugs,
        totalFilesScanned=len(files),
        skippedReason=skipped_reason,
        notes=skipped_reason,
    )

    _log(
        f"cross-chain scan complete: {len(msg_hits)} msg patterns, "
        f"{len(config_hits)} config surfaces, {len(oapp_hits)} features, "
        f"{len(bugs)} bug candidates"
    )
    return report


# ---------------------------------------------------------------------------
#  Input builders — populate *Input dataclasses from scan results
# ---------------------------------------------------------------------------

def build_message_input_from_scan(
    scan: CrossChainCodeScanReport,
    *,
    protocol: str = "",
    source_chain: str = "",
    dest_chain: str = "",
) -> MessageLifecycleInput:
    """Build a ``MessageLifecycleInput`` from code-scan results."""
    has_nonce = any(h.pattern == "nonce-check" for h in scan.messagePatterns)
    has_guid = any(h.pattern == "guid-check" for h in scan.messagePatterns)
    has_encode = any(h.pattern == "encode" for h in scan.messagePatterns)

    return MessageLifecycleInput(
        channel=ChannelDescriptor(
            protocol=protocol,
            sourceChain=source_chain,
            destChain=dest_chain,
        ),
        nonceSemantics="auto-detected: nonce checks present" if has_nonce else "",
        guidSemantics="auto-detected: GUID checks present" if has_guid else "",
        payloadHashSemantics="auto-detected: encoding present" if has_encode else "",
    )


# Setter names (case/underscore-insensitive) whose config *overrides* the
# endpoint/protocol default — an OApp or owner can supersede the baseline
# config through these. Their presence in a scan means the resolved config can
# diverge between the default era and the override era, which is exactly the
# precondition the 2.7 config-era-replay core needs (verify-old/commit-new,
# suspicious-transition, send-default/receive-override).
_OVERRIDE_TIER_SETTERS: frozenset[str] = frozenset({
    "setsendlibrary",
    "setreceivelibrary",
    "setconfig",
    "setsendconfig",
    "setreceiveconfig",
    "setulnconfig",
})


def _config_surface_from_hit(hit: ConfigSurfaceHit) -> tuple[ConfigSurface, bool]:
    """Map a scan hit to a ``ConfigSurface``, deriving default-vs-override evidence.

    A setter that overrides the endpoint default (``setSendLibrary``,
    ``setReceiveLibrary``, ``setConfig``/``setUlnConfig`` …) populates
    ``overrideValue``; every other config surface keeps a baseline
    ``defaultValue``. The markers are placeholders — a static scan proves the
    surface exists and which tier it belongs to, not its literal on-chain value.

    Returns the surface and whether it carries override evidence.
    """
    is_override = hit.name.lower().replace("_", "") in _OVERRIDE_TIER_SETTERS
    surface = ConfigSurface(
        name=hit.name,
        module="auto-detected",
        setter=hit.setter,
        setterRole=hit.setterRole,
        defaultValue="" if is_override else "<detected>",
        overrideValue=f"<override:{hit.name}>" if is_override else "",
        gracePeriod="detected" if hit.hasGracePeriod else "",
    )
    return surface, is_override


def build_config_input_from_scan(
    scan: CrossChainCodeScanReport,
    *,
    protocol: str = "",
    source_chain: str = "",
    dest_chain: str = "",
    eras: list[str] | None = None,
) -> ConfigInteractionInput:
    """Build a ``ConfigInteractionInput`` from code-scan results.

    Default-vs-override evidence and the era list are *derived from the scan*
    so the 2.7 config-era-replay core is no longer dormant on the scan-driven
    path. When the scan finds an override-capable config setter, the resolved
    config can straddle the endpoint-default era and the OApp-override era, so
    two eras are emitted and verify-old/commit-new + suspicious-transition go
    live; with no override evidence the analysis degrades cleanly to a
    single-era no-op. A caller may still pass *eras* explicitly to supply the
    era list manually (e.g. real config versions), which takes precedence.
    """
    surfaces: list[ConfigSurface] = []
    seen: set[str] = set()
    has_override = False

    for hit in scan.configSurfaces:
        if hit.name in seen:
            continue
        seen.add(hit.name)
        surface, is_override = _config_surface_from_hit(hit)
        has_override = has_override or is_override
        surfaces.append(surface)

    if not eras:
        # Derived from scan evidence: an override that can supersede the
        # endpoint default lets an in-flight message be sent under the default
        # era and received under the override era → ≥2 eras. No override
        # evidence → a single immutable era (clean no-op for era scenarios).
        eras = ["default", "override"] if has_override else ["current"]

    return ConfigInteractionInput(
        surfaces=surfaces,
        protocol=protocol,
        sourceChain=source_chain,
        destChain=dest_chain,
        eras=eras,
    )


def build_oapp_input_from_scan(
    scan: CrossChainCodeScanReport,
    *,
    protocol: str = "",
) -> OAppIntegrationInput:
    """Build an ``OAppIntegrationInput`` from code-scan results."""
    detected: set[str] = {h.feature for h in scan.oappFeatures}

    return OAppIntegrationInput(
        protocol=protocol,
        hasComposeHook="hasComposeHook" in detected,
        hasMessageInspector="hasMessageInspector" in detected,
        hasOrderedNonce="hasOrderedNonce" in detected,
        hasTrustedPeerMapping="hasTrustedPeerMapping" in detected,
        hasDelegateConfig="hasDelegateConfig" in detected,
        hasRefundHandling="hasRefundHandling" in detected,
        hasDecimalConversion="hasDecimalConversion" in detected,
        hasRetryMechanism="hasRetryMechanism" in detected,
    )
