# NFT-safety pass

NFTs add their own footguns: a safe transfer hands control to the recipient
mid-call, and batch operations trust parallel arrays. A Phase 3 source-level pass
that folds findings into the triage flow.

## Detectors

- `erc721-safemint-reentrancy`: a `_safeMint` / `safeMint` / `_safeTransfer` /
  `safeTransferFrom` call followed by a state write (`+=`, `-=`, or a
  mapping/array index assignment) later in the same function, with no
  `nonReentrant` guard. The safe variants call `onERC721Received` on the
  recipient, so a malicious receiver can reenter before the state settles.
- `erc1155-length-mismatch`: a batch function (its name contains `batch`) that
  uses both an `ids` array and an `amounts` / `values` array but has no
  `.length ==` equality check. If the arrays differ in length the loop reads past
  or short of one of them and accounting desyncs.

## Why it matters

`_safeMint` exists to protect the *recipient* (it rejects contracts that cannot
handle NFTs), but it does so by calling into that recipient, which reintroduces
the reentrancy the mint was meant to avoid. A mint function that increments a
per-user counter or a supply total after the safe call can be reentered to mint
more than the cap, one of the most common NFT-drop exploits. In ERC1155, `ids`
and `amounts` are positionally paired; a caller who supplies arrays of different
lengths (or a function that builds them inconsistently) mints or burns the wrong
amounts, and the shorter array silently bounds or overruns the longer one.

## Safe patterns

- Follow checks-effects-interactions: update mint counters, supply totals, and
  ownership before the `_safeMint` / `_safeTransfer`, or wrap the function in a
  `nonReentrant` guard.
- Validate parallel arrays up front: `require(ids.length == amounts.length)` at
  the top of every batch function before iterating.

## Commands

| Command | Purpose |
|---|---|
| `audit-core nft-scan <repo>` | Fold NFT findings into `static-analysis.json`. |
| MCP `nft_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `nft-safety`: `erc721-safemint-reentrancy` high
severity with medium confidence, `erc1155-length-mismatch` medium severity with
medium confidence, appended as an `nft-scan` run so they flow through the triage
and severity pipeline.

## Testing

Golden fixtures cover a safe-mint-before-state mint, a checks-effects-ordered
mint (quiet), a `nonReentrant`-guarded mint (quiet), an unchecked batch, and a
length-checked batch (quiet). The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It flags any state write after a safe
call, so a write to an unrelated local can be reported; triage confirms the write
is exploitable state. The batch check keys on the `batch` name and the `ids` /
`amounts` conventions, so a batch function named or parameterised differently is
not matched.
