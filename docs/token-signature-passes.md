# Token-assumption and signature-replay passes

Two cheap, high-frequency contest bug classes, flagged by source-level Phase 3
passes that fold into the existing triage flow.

## Token-assumption pass

Unsafe assumptions about ERC20 tokens.

- `unchecked-transfer`: a raw ERC20 `transfer` (two args) or `transferFrom`
  whose return value is discarded, so a missing-return token like USDT fails
  silently. A `require`-wrapped or assigned return, `safeTransfer`, and the
  one-arg `payable(x).transfer(amount)` ether send are left quiet.
- `fee-on-transfer`: a function that credits the stated amount after
  `transferFrom` without measuring `balanceOf` before and after, which
  fee-on-transfer or rebasing tokens skew.
- `unsafe-approve`: a raw `approve(spender, amount)` to a non-zero amount that
  does not go through `safeApprove` / `forceApprove` / `safeIncreaseAllowance` /
  `safeDecreaseAllowance`. A missing-return token fails silently, USDT reverts on
  a non-zero-to-non-zero approve, and a pending non-zero approval can be
  front-run (the approve race). A zero reset `approve(spender, 0)` stays quiet.
  Use `forceApprove` or the allowance-delta helpers.
- `erc777-reentrancy`: a contract that references ERC777 receiver hooks
  (`tokensReceived` / `tokensToSend` / `IERC777` / ERC1820). The hook runs
  during a transfer and can reenter, so treat ERC777-compatible tokens as a
  reentrancy vector and guard state changes.
- `hardcoded-decimals`: a function that moves tokens (`transfer` /
  `transferFrom` / `balanceOf`) while hardcoding an 18- or 6-decimal scale
  (`1e18`, `10 ** 18`, `1e6`, `10 ** 6`). A token with different decimals (USDC
  is 6, some are 0 or 2) skews the math; read `decimals()` instead.

## Signature-replay pass

Replay gaps in EIP-712 / ecrecover authorisation. A signature-verifying function
(one that calls `ecrecover`) is flagged for each missing protection:

- `missing-chainid`: no chain id anywhere in the file (checked file-wide, since
  the chain id usually lives in a DOMAIN_SEPARATOR built elsewhere), so the
  signature is replayable across forks and chains.
- `missing-nonce`: the function consumes no nonce, so the signature is
  replayable.
- `missing-deadline`: the function has no deadline or expiry, so validity is
  unbounded.

## Commands

| Command | Purpose |
|---|---|
| `audit-core token-scan <repo>` | Unsafe token assumptions into `static-analysis.json`. |
| `audit-core signature-scan <repo>` | Signature-replay gaps into `static-analysis.json`. |
| MCP `token_scan` / `signature_scan` | Same, returning the merged artefact. |

## Output

Findings are `StaticAnalysisFinding`s appended to `static-analysis.json` as a
`token-scan` or `signature-scan` run. Token findings are tagged DASP-4 (unchecked
return), DASP-9 (token integration), and DASP-1 (reentrancy, for the ERC777
hook); `unchecked-transfer` uses the promotion-eligible detector name the triage
pipeline already treats as high signal. Signature findings are high severity and
tagged `signature-replay`. Each
description carries a one-line rationale, so they run through the triage and
severity pipeline like any other static-analysis run.

## Testing

Every detector has good/bad tests (the raw approve versus a `forceApprove` and a
zero reset, an ERC777 hook versus a plain ERC20, decimal-scaled token math versus
a pure ratio), the output layer sets DASP tags and confidence, and a golden
corpus (unchecked transfer, SafeERC20, fee-on-transfer, and the three signature
gaps against a complete permit) asserts only the bad contracts flag.
