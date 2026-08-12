# Phase 3 subphase — Automated triage — account-abstraction detectors · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p3-scan:aa")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the subphase by reconciling **run / N/A / skipped**. Lead: `triage-analyst` · command: `/triage`.

> **Subphase of `p3-triage`.** These are the `p3-scan:aa` gated detectors. Every one **except the standalone passes marked below** already runs as part of `scan_all` in the parent `p3-triage` skill — opt into this group with `set_phase("p3-scan:aa")` only for a **targeted re-run** of just these detectors. **Applies when** the target touches account abstraction — ERC-4337 accounts/paymasters, ERC-6900 / ERC-7579 modular accounts, EIP-7702 delegated EOAs, Safe modules, ERC-6492 / ERC-7739 smart-account signatures.

## MCP tools (7)

- [ ] `aa_ext_scan` — Phase 3.1.45: ERC-7710/7715 / ERC-7484 / ERC-7674 smart-account & approval extensions (delegation with no caveat enforcement, module install with no registry attestation, transient approval live across an external call).
- [ ] `aa_scan` — Phase 3.1.37: ERC-4337 account-abstraction depth (paymaster drain, EntryPoint checks, validation rules).
- [ ] `account_compat_scan` — Phase 3.1.32: Smart-account assumptions (unsafe ERC721 transferFrom, ecrecover-only auth).
- [ ] `account_sig_scan` — Phase 3.1.43: ERC-6492 / ERC-7739 smart-account signature validation (cross-account replay from missing account-domain binding, no ERC-6492 support for counterfactual signers).
- [ ] `eip7702_scan` — Phase 3.1.36: EIP-7702 delegated-EOA safety (broken is-EOA checks, storage collisions, unprotected init).
- [ ] `modular_account_scan` — Phase 3.1.41: ERC-6900 / ERC-7579 modular smart-account safety (unguarded module install, missing module-type check, validator selector bypass, unnamespaced module storage).
- [ ] `safe_module_scan` — Phase 3.1.46c: Safe module / transaction-guard reachability (unguarded value-moving execTransactionFromModule, enableModule reachable from a non-owner/non-self path, checkTransaction guard that ignores the delegatecall operation, or a guard that can revert unconditionally and brick the Safe).

## External binaries this phase invokes (0)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

_(none — these are pure source-level detectors; no external binary)_
