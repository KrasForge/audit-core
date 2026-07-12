# Cross-chain, bridge, and LayerZero OFT pass

A cross-chain receiver trusts messages that arrive from another chain, so a
missing source check or an un-isolated failure turns the messaging layer into an
attack surface. A Phase 3 source-level pass, scoped to cross-chain files (those
referencing `lzReceive`, `LayerZero`, `OApp`, `OFT`, `sgReceive`, `ccipReceive`,
`srcEid`, `srcChainId`, or `trustedRemote`), that folds findings into the triage
flow.

## Detectors

- `untrusted-remote`: a cross-chain receive handler (`_lzReceive` / `lzReceive`
  / `_nonblockingLzReceive` / `sgReceive` / `ccipReceive` / `_credit` /
  `onOFTReceived`) whose modifiers and body carry no source verification. The
  pass looks for `trustedRemote`, `_getPeerOrRevert`, `onlyPeer`, `peers[`, a
  `peer ==` comparison, or a `require` over `srcAddress` / `srcEid` /
  `srcChainId` / `origin`. Without one, any chain (or anyone able to reach the
  endpoint) can deliver a forged message and mint, unlock, or move funds.
- `blocking-receive`: a `_lzReceive` / `lzReceive` / `_blockingLzReceive` in a
  file with no failure isolation (`try` / `catch` / `excessivelySafeCall` /
  `nonblocking` / `storedPayload` / `failedMessages`). A blocking receive that
  reverts on a bad message halts the ordered channel, so every later message is
  stuck and any in-flight funds are stranded.

### Per-provider message authentication

On top of the generic shapes, the pass carries a message-authentication check
for each of the four dominant messaging stacks. Each fires only when the
provider surface is present and the corresponding check is absent, so a
correctly-gated integration stays quiet.

- `layerzero-unverified-peer` (LayerZero v2): an `_lzReceive` / `lzReceive` that
  receives the v2 `Origin` struct but never binds the peer — no
  `_getPeerOrRevert`, `_assertPeer`, `peers[`, `onlyPeer`, or `origin.sender`
  comparison. A v2 peer is the `(srcEid, sender)` tuple, so checking
  `origin.srcEid` alone (which satisfies the generic remote check) still lets a
  look-alike sender on the expected chain forge messages.
- `ccip-unverified-source` (Chainlink CCIP): a `_ccipReceive` / `ccipReceive`
  that acts on the message without an allowlist — no `allowlistedSourceChains` /
  `allowlistedSenders`, no `sourceChainSelector` gate, and no `require` over the
  selector or sender. Any chain or sender can then deliver a message.
- `wormhole-unverified-emitter` (Wormhole): a VAA consumer (`parseAndVerifyVM` /
  `parseVM`) that does not allowlist both `emitterChainId` and `emitterAddress`,
  so a signature-valid VAA from a wrong or attacker-controlled emitter is
  accepted.
- `wormhole-vaa-replay` (Wormhole): the same VAA consumer never consumes the VAA
  hash (no `consumedVAAs` / `processedVAAs` / `vm.hash` bookkeeping), so a
  delivered message can be replayed.
- `hyperlane-unverified-origin` (Hyperlane): a `handle(uint32 origin, bytes32
  sender, bytes body)` recipient that neither gates to the local mailbox
  (`onlyMailbox` / `msg.sender == mailbox`) nor allowlists the `(origin, sender)`
  remote router, so an unauthenticated cross-chain call is trusted.

## Why it matters

The source check is the entire trust boundary of a bridge: LayerZero, CCIP, and
Stargate all deliver whatever payload the configured messaging layer hands over,
and it is the application's job to confirm the payload came from its own peer on
the expected source chain. Omit that and an attacker deploys a look-alike on a
cheap chain and messages your contract directly. A blocking receive is a
liveness risk: LayerZero delivers messages in order per pathway, so one message
that always reverts freezes the pathway until it is cleared, which can strand
bridged assets indefinitely.

## Safe patterns

- Verify the peer on every receive: in LayerZero V2 call `_getPeerOrRevert` (or
  compare against the stored `peers[srcEid]`); in V1 check `trustedRemote`. Never
  act on a payload before the source is confirmed.
- Isolate message execution so a single failure cannot brick the channel: use a
  nonblocking receive that stores a failed payload for later retry, or wrap the
  inner call in `excessivelySafeCall` / a `try` block.

## Commands

| Command | Purpose |
|---|---|
| `audit-core bridge-scan <repo>` | Fold cross-chain findings into `static-analysis.json`. |
| MCP `bridge_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `cross-chain`: `untrusted-remote` high severity
with medium confidence, `blocking-receive` medium severity with low confidence,
and the per-provider shapes (`layerzero-unverified-peer`,
`ccip-unverified-source`, `wormhole-unverified-emitter`, `wormhole-vaa-replay`,
`hyperlane-unverified-origin`) high severity with medium confidence, appended as
a `bridge-scan` run so they flow through the triage and severity pipeline.

## Testing

Golden fixtures cover an unverified `_lzReceive`, a peer-checked and
try/catch-isolated receive (quiet), a remote-checked but non-isolated blocking
receive, and a non-cross-chain contract that is ignored. A bad/good pair per
provider (LayerZero v2, CCIP, Wormhole, Hyperlane) exercises the
message-authentication shapes and confirms a correctly-gated integration stays
quiet. The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It recognises the common peer-check and
isolation markers, so a source check hidden behind an unusual helper name may be
missed, and it treats any file-level isolation marker as covering the receive.
Message-replay nonce tracking and source-to-destination decimals mismatches need
cross-contract and cross-chain reasoning and are handled by the dedicated
LayerZero analyses; triage confirms exploitability.
