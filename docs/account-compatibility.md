# Smart-contract-account assumption pass

Two findings with one root cause: code that assumes the party on the other side
is an externally owned account and breaks when it is a contract. A Phase 3
source-level pass that folds findings into the triage flow.

## Detectors

- `unsafe-erc721-transfer`: an NFT moved with `transferFrom` rather than
  `safeTransferFrom`. A call is treated as an NFT move when it is written on an
  `IERC721(...)` / `ERC721(...)` cast, or when its final argument is named like a
  token id (`tokenId`, `_tokenId`, `nftId`, `id`). A `safeTransferFrom` call is
  not flagged, and a two-argument ERC20 transfer is out of scope.
- `missing-erc1271-support`: signature-based authorization that validates only
  through `ecrecover`, with no `isValidSignature` / EIP-1271 / `SignatureChecker`
  reference anywhere in the file.

## Why it matters

`transferFrom` on an ERC721 moves the token without calling the receiver's
`onERC721Received` hook. If the recipient is a contract that was not written to
custody NFTs (many staking, escrow and vault contracts), the token lands in an
address that has no way to move it again and is lost permanently;
`safeTransferFrom` exists precisely to reject that transfer instead. The signature
case is the mirror image on the authorization side: `ecrecover` reconstructs the
externally owned account that signed a hash, so a smart-contract wallet, a
multisig such as a Safe, or an ERC-4337 account, none of which sign with a private
key in the EOA sense, cannot be authorized. As those account types become the norm,
an `ecrecover`-only permit or meta-transaction flow silently excludes a growing
share of users, and in some designs locks funds that only a contract account could
release.

## Safe patterns

- Move NFTs with `safeTransferFrom`, and have any contract that is meant to hold
  them implement `onERC721Received`.
- Accept both signature types: try `ecrecover` for EOAs and fall back to an
  EIP-1271 `isValidSignature` call for contract accounts, or use a helper such as
  OpenZeppelin's `SignatureChecker` that does both.

## Commands

| Command | Purpose |
|---|---|
| `audit-core account-compat-scan <repo>` | Fold account-compatibility findings into `static-analysis.json`. |
| MCP `account_compat_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `account-compatibility`: `unsafe-erc721-transfer`
at medium severity and medium confidence, `missing-erc1271-support` at low
severity and low confidence (not every `ecrecover` is meant to admit contract
signers), appended as an `account-compat-scan` run so they flow through the triage
and severity pipeline.

## Testing

Golden fixtures cover an `IERC721(...)` cast transfer, a token-id-argument
transfer, a `safeTransferFrom` (quiet), an ERC20 `transferFrom` (quiet), an
`ecrecover`-only flow, an `ecrecover` paired with an EIP-1271 fallback (quiet), and
a clean contract. A line matching both NFT hints is reported once. The CLI and MCP
paths are covered end to end.

## Limitations

Both detectors are heuristic. The NFT check is line-oriented, so an NFT transfer
whose call spans lines or whose receiver is neither an explicit cast nor a
token-id-named argument is missed, and a bespoke non-NFT `transferFrom` with an
`id` argument would be reported. The EIP-1271 check is file-scoped: it treats any
mention of `isValidSignature` or `1271` in the file as evidence the path exists,
and it flags every `ecrecover` even where contract-account support is genuinely
not required, hence the low confidence.
