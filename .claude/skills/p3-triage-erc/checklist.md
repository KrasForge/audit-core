# Phase 3 subphase — Automated triage — ERC & token-standard detectors · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p3-scan:erc")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the subphase by reconciling **run / N/A / skipped**. Lead: `triage-analyst` · command: `/triage`.

> **Subphase of `p3-triage`.** These are the `p3-scan:erc` gated detectors. Every one **except the standalone passes marked below** already runs as part of `scan_all` in the parent `p3-triage` skill — opt into this group with `set_phase("p3-scan:erc")` only for a **targeted re-run** of just these detectors. **Applies when** the target implements token standards — ERC-20 / permit / EIP-2612 / ERC-4626 vaults / NFTs (721/1155) / ERC-3009 / ERC-2771 / xERC20 / token-bound accounts / signature flows.

## MCP tools (13)

- [ ] `async_vault_scan` — Phase 3.1.38: ERC-7540 async-vault safety (double-claim, controller auth, request-vs-claim pricing).
- [ ] `erc20_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.27: ERC20 return-value safety (unchecked transfer / transferFrom / approve).
- [ ] `erc2771_scan` — Phase 3.1.46b: ERC-2771 trusted-forwarder context spoofing (inconsistent _msgSender()/raw msg.sender identity, settable/over-trusted forwarder, _msgSender()/_msgData() override with no minimum-calldata-length guard).
- [ ] `erc3009_scan` — Phase 3.1.46: ERC-3009 transferWithAuthorization safety (front-runnable integrator submit, authorization nonce not consumed, validity window not enforced).
- [ ] `erc777_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.64: ERC-777 hook reentrancy (the imBTC / Lendf.me vector), where a line that reads like a benign ERC-20 transfer runs the counterparty tokensReceived / tokensToSend hook before it returns.
- [ ] `nft_scan` — Phase 3.1.20: NFT safety (safe-mint reentrancy, ERC1155 batch length mismatch).
- [ ] `permit_scan` — Phase 3.1.48: Permit2 + EIP-2612 permit safety (SignatureTransfer nonce not consumed, witness unbound, AllowanceTransfer expiration ignored, EIP-2612 permit-then-act front-run DoS).
- [ ] `signature_scan` — Phase 3.1.6 — EIP-712 signature replay (missing chainId, nonce, deadline).
- [ ] `tba_scan` — Phase 3.1.42: ERC-6551 token-bound-account safety (unauthorized execute, cached owner not following the NFT, signer validation without an owner check).
- [ ] `token_scan` — Phase 3.1.5 — Unsafe token assumptions (unchecked transfer, fee-on-transfer).
- [ ] `token_standard_scan` — Phase 3.1.48: emerging token-standard safety (ERC-6909 operator/allowance model, ERC-2981 royalty not enforced/unbounded, ERC-4907 rental expiry & setUser gate).
- [ ] `vault_scan` — Phase 3.1.15: ERC4626 vault safety (inflation attack, preview rounding).
- [ ] `xerc20_scan` — Phase 3.1.44: ERC-7281 (xERC20) / ERC-7802 crosschain-token safety (mint/burn with no per-bridge rate limit, crosschainMint/Burn with no caller authorisation).

## External binaries this phase invokes (0)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

_(none — these are pure source-level detectors; no external binary)_
