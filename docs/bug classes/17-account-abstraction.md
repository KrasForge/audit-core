# 17. Account Abstraction (ERC-4337)

Canonical bug class IDs: `aa-paymaster-drain`, `aa-validation`

Bugs specific to the ERC-4337 account-abstraction stack — smart accounts,
paymasters, the EntryPoint, bundlers, signature aggregators, and the
ERC-6900/7579 modular-account modules installed into them. The pipeline
already ships a dedicated detector (`aa-scan`, see [erc4337-aa.md](../erc4337-aa.md));
this class is its taxonomy home. It also hosts the adjacent smart-account standards:
ERC-6551 token-bound accounts (`tba-scan`) and the ERC-7710/7715 delegation and
ERC-7484 module-registry extensions (`aa-ext-scan`). (EIP-7702 delegated-EOA hazards
are a separate concern — see `eip7702-scan` / `eip7702-safety.md`.)

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 17.1 | Paymaster drain / unbounded sponsorship | A paymaster sponsors UserOps without limiting who or what it pays for, or misprices `postOp`, so an attacker drains its EntryPoint deposit | ✅ | `aa-scan` (`erc4337-aa.md`) — paymaster drain |
| 17.2 | Missing EntryPoint / sender checks | `validateUserOp` / `validatePaymasterUserOp` / `postOp` / `execute` are not gated to the canonical EntryPoint, so anyone can call them directly | ✅ | `aa-scan` — missing EntryPoint checks |
| 17.3 | Validation storage-access violation | `validateUserOp` touches storage/opcodes the bundler forbids (ERC-7562 rules), making the UserOp unbundleable or the account grief-DoS-able | ✅ | `aa-scan` — validation storage-access rules |
| 17.4 | initCode / factory front-running | The counterfactual account address is squatted, or initCode deploys an attacker-controlled account before the user's first UserOp | ✅ | `aa-scan` — initCode front-running |
| 17.5 | Aggregator trust | The account trusts a signature aggregator that is never validated, or aggregated-signature verification is missing/incorrect | ❌ | Manual / LLM — crypto-primitives lane (4.19) |
| 17.6 | Modular install authorization | `installModule` / `installValidation` reachable without an account-owner / `onlyEntryPointOrSelf` gate → an attacker installs a module | ✅ | `modular-account-scan` (`modular-account.md`) |
| 17.7 | Module type-confusion | `moduleTypeId` / interface not checked on install, so an execution module is installed as a validator (or vice-versa) | ✅ | `modular-account-scan` — module-type check |
| 17.8 | Validation bypass via selector routing | Execution-module selector routing lets a call reach execution without passing the validation module | ✅ | `modular-account-scan` — validation/execution routing |
| 17.9 | Unnamespaced module storage collision | ERC-7579 modules share the account's storage without namespacing → one module corrupts another's slots | ✅ | `modular-account-scan` — module storage isolation |
| 17.10 | ERC-6551 token-bound account execute authority | An ERC-6551 account's `execute` / `executeCall` makes an arbitrary call or moves value without checking the caller is the current NFT owner / a valid signer → anyone drains the account | ✅ | `tba-scan` (`erc6551-tba.md`) — `tba-execute-unauthorized` |
| 17.11 | ERC-6551 owner not derived from live NFT | The account's `owner()` reads a cached address instead of the live `IERC721(tokenContract).ownerOf(tokenId)`, so control doesn't follow the NFT on transfer — a former holder keeps control | ✅ | `tba-scan` — `tba-cached-owner` |
| 17.12 | ERC-6551 signer validation without owner check | `isValidSigner` / `isValidSignature` returns its magic value without verifying the signer is the current token owner → a former owner keeps signing for the account | ✅ | `tba-scan` — `tba-signer-no-owner-check` |
| 17.13 | ERC-7710/7715 delegation without caveat enforcement | A `redeemDelegation` executes without running the delegation's caveat enforcers (the scope the delegator granted) → the delegate acts beyond the intended permission | ✅ | `aa-ext-scan` (`aa-extensions.md`) — `erc7710-delegation-no-caveat` |
| 17.14 | ERC-7484 module install without attestation | An `installModule` on an ERC-7579 account that trusts an ERC-7484 registry installs without querying it (`registry.check(module)`) → unvetted module code is installed | ✅ | `aa-ext-scan` — `erc7484-module-no-attestation` |

## Detection Approach for Gaps

**17.1–17.4 — `aa-scan`:** Flags a paymaster that sponsors without a spend/allowlist bound, account/paymaster entrypoints not gated to the EntryPoint, `validateUserOp` that violates the bundler storage-access rules, and factory/initCode paths front-runnable at the counterfactual address.

**17.5 — Aggregator trust:** Confirm the account only accepts an aggregator it validates, and that aggregated-signature verification actually checks every UserOp in the batch. Auditor/LLM-driven in the 4.19 crypto-primitives lane.

**17.6–17.9 — Modular accounts (`modular-account-scan`):** Flags module install paths not gated to the account owner / EntryPoint, missing `moduleTypeId` / interface checks (type-confusion), selector routing that reaches execution without passing validation, and unnamespaced ERC-7579 module storage.

**17.10–17.12 — ERC-6551 token-bound accounts (`tba-scan`):** Flags an `execute` that acts without an owner/signer gate, an `owner()` read from cached state rather than the live `ownerOf(tokenId)`, and a signer-validation path that returns its magic value without checking the current owner. Control of a TBA must equal current NFT ownership on every call.

**17.13–17.14 — ERC-7710/7715 & ERC-7484 (`aa-ext-scan`):** Flags a delegation redemption that skips its caveat enforcers, and a module install that skips the ERC-7484 registry attestation check. See also [aa-extensions.md](../aa-extensions.md).
