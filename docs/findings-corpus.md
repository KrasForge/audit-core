# Historical-findings corpus and checklist

Encodes senior-auditor pattern recognition: what has broken in this kind of
protocol before. Given a run's detected category, ERCs, and patterns, the
analyzer surfaces the most relevant past findings as a targeted checklist mapped
to concrete code sites, so nothing well-known is missed. It is a Phase 2
capability that extends fingerprinting into review planning and is offline-first.

## The corpus

`json/findings-corpus/*.json` ships distilled bug patterns, each keyed by
{category, erc, pattern}:

- `title` and `preconditions`: what the bug is and when it applies.
- `smell`: a regex to grep for the code site.
- `severityPrior`: the prior severity for ranking.
- `example`: a canonical reference.

The patterns are distilled from public sources (weird-erc20, OpenZeppelin
advisories, EIP-712, Chainlink docs, and well-known reports), not copied text.
`load_corpus()` validates every entry and raises `CorpusError` on a missing
field, an invalid severity, an uncompilable smell, or a duplicate id, so a bad
corpus fails loudly rather than silently dropping patterns. The corpus is meant
to grow: it gets more valuable with every distilled finding added.

## Families

The corpus spans the same bug classes as the detector portfolio, so a matched
pattern points at the same code a dedicated pass would flag:

- `oracle`: spot-price manipulation, stale answers, L2 sequencer uptime,
  price-decimals mismatch, single-source feeds.
- `token-integration`: fee-on-transfer, missing-return, rebasing, approve race,
  ERC777 reentrancy, hardcoded decimals.
- `signature`: missing chain id, missing nonce, ECDSA malleability, cached
  domain separator, EIP-1271.
- `defi-vault`: first-depositor inflation, share rounding, donation attack,
  preview rounding direction.
- `access-control`: unprotected initializer, tx.origin auth, reachable
  selfdestruct, missing two-step ownership.
- `proxy`: uninitialized implementation, arbitrary delegatecall, storage-layout
  collision, unsafe upgrade authorisation.
- `arithmetic`: unsafe downcast, unchecked block, divide-before-multiply,
  precision loss, modulo bias.
- `reentrancy`: ETH-send reentrancy, ERC721 hook, ERC777 hook.
- `dos`: unbounded loop, push-payment, array-shift removal.
- `mev`: missing slippage, deadline equal to block.timestamp, liquidation
  ordering.
- `low-level-calls`: unchecked call, unchecked send, arbitrary-target call,
  return bomb.
- `randomness`: block entropy, blockhash, timestamp modulo, block-number clock.
- `governance`: live-balance voting, proposal double-execution, quorum
  manipulation.
- `cross-chain`: untrusted remote, blocking receive, message replay, decimals
  mismatch.

The families cover the full detector portfolio so each surfaces another bug class
in the localised checklist; the set is grown toward the 60-to-100 distilled
pattern range.

## Supported inputs

- The run's `fingerprint.json` (category, ERCs detected, unusual patterns).
- The in-scope Solidity under `src/` and `contracts/`, for smell localisation.

## Commands

| Command | Purpose |
|---|---|
| `audit-core checklist <repo>` (alias `cl`) | Match the corpus and write `checklist.json`. Add `--markdown` for the checklist. |
| MCP `checklist` | Same, returning the artefact payload. |

## How it works

1. Matching. A pattern is selected when it is relevant to the fingerprint (its
   category, ERC, or unusual-pattern axis) or when its smell greps to a concrete
   site. Each match records why it was selected (fingerprint, smell, or both).
2. Localisation. The smell regex is run over the in-scope sources; each hit
   becomes a site (file, line, snippet), capped so a broad smell cannot flood
   the checklist.
3. Checklist. Matches are ordered by severity (high first) into
   `p2_threat_modeling/checklist.json` with per-severity counts, and rendered as
   a Markdown checklist: one checkbox per item with a representative `file:line`
   and the preconditions to verify.

## Artefact

Written to `p2_threat_modeling/checklist.json` and registered with the `validate`
engine (a fresh init passes; a malformed item, invalid severity, or non-object
counts flag):

```
{
  "items": [
    {"id": "first-depositor-inflation", "title": "...", "severity": "high",
     "category": "defi-vault", "erc": "ERC4626", "pattern": "share-math",
     "preconditions": ["..."], "example": "...", "reason": "both",
     "sites": [{"file": "src/Vault.sol", "line": 42, "snippet": "..."}]}
  ],
  "counts": {"high": 1, "medium": 0, "low": 0, "info": 0}
}
```

## Testing

The corpus loader and its validation are tested; matching is proven both ways
(fingerprint relevance and smell greps) with unrelated categories excluded; the
checklist orders high first and localises each item; validate covers the
artefact; and a fixture set asserts every shipped pattern selects and localises
to its own smell, so a pattern added without a fixture fails the coverage test.
