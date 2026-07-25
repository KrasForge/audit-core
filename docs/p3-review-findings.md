# Phase 3 (automated triage) — verified review findings

Per-finding detail behind the Phase-3 comprehensive review. Narrative, themes and the
refuted ledger live in [`docs/reviews/phase-3-review.md`](reviews/phase-3-review.md).

**132 confirmed defects.** The first 77 were adjudicated by a dedicated adversarial verify
stage instructed to refute (77 of 78 upheld, 1 refuted as a duplicate, with severity
recalibrated downward across the board). The remainder come from the six areas reviewed
last and carry single-pass agent evidence; the highest-impact of those were re-verified
directly and are marked as such. Verifiers executed code rather than reading it:
detectors were run against real library sources, regexes exercised, and registration
tables reconciled by script.

Ordered by severity, then discovery order.

---

### 1. [P3 standard-static-analyzers] `_RE_FUNC_SIG`'s qualifier group `((?:(?:\w+(?:\s*\([^)]*\))?|returns\s*\([^)]*\))\s*)*)` backtracks

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:1420`

**Claim.** `_RE_FUNC_SIG`'s qualifier group `((?:(?:\w+(?:\s*\([^)]*\))?|returns\s*\([^)]*\))\s*)*)` backtracks catastrophically on any bodyless `function …;` declaration, hanging Phase 3.1 on ordinary `abstract contract` source.

**Failure scenario.** An in-scope `abstract contract` with `function deposit(uint256 a) external payable virtual override returns (uint256);` — the regex must fail at that position and explores exponentially many decompositions of the qualifier run; measured >120 s for that single line, so Phase 3.1 (and p1 composability) never terminates.

**Evidence.**

````
REPRODUCED with timings. `_RE_FUNC_SIG.finditer` on single lines:
  `{ function totalAssets() external view returns (uint256); }` → 0.028 s
  `{ … external view virtual returns (uint256); }` → 1.78 s
  `function deposit(uint256 assets, address receiver) public virtual override returns (uint256 shares);` → 6.77 s
  `function deposit(uint256 a) external payable virtual override returns (uint256);` → did NOT finish in 120 s (`timeout` exit 124).
Exponential in qualifier length, measured on `{ function f() external virtual <n×'a'> returns (uint256); }`: n=2 → 0.44 s, n=4 → 1.77 s, n=6 → 7.07 s, n=8 → 28.36 s (≈4× per +2 chars — the classic `(\w+\s*)*` nested-quantifier blowup: an identifier can be decomposed into many `\w+` pieces because `\s*` matches empty). End-to-end through the public entry point, a 6-line file:
  `abstract contract BaseVault { mapping…; function deposit(…) public virtual override returns (uint256 shares_); function mint(…) public virtual override returns (uint256 assets); }`
  `scan_reentrancy_lock_scope(Path(r4), {})` → `took 14.27` seconds.
`scan_reentrancy_lock_scope` is called unconditionally for every non-Soroban target (line 2207) and from `p1_fingerprinting/composability_detectors.py:373`, with no try/except in either caller — so a normal OZ/ERC-4626-style abstract base with 4+ qualifier words hangs the phase indefinitely.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Make the qualifier tail unambiguous, e.g. `((?:(?:\w+(?:\s*\([^)]*\))?|returns\s*\([^)]*\))(?:\s+|(?=[({])))*)` (require progress between repetitions), or anchor the search to `[^;{}]*` before `\{` so a `;`-terminated declaration fails in linear time.

---

### 2. [P3 fiat-shamir-scan] The absorption check requires the calldata identifier to appear literally inside the challenge-deriver body

**File:** `src/audit_core/phases/p3_automated_triage/fiat_shamir_scan.py:296`

**Claim.** The absorption check requires the calldata identifier to appear literally inside the challenge-deriver body, so the canonical snarkjs-generated PLONK verifier — whose nested Yul `calculateChallenges(pMem, pPublic)` receives the transcript through Yul parameters — yields two HIGH `fiat-shamir-incomplete-transcript` findings despite a complete transcript.

**Failure scenario.** snarkjs emits `function verifyProof(uint256[24] calldata _proof, uint256[] calldata _pubSignals)` whose body is one `assembly` block containing an inner Yul `function calculateChallenges(pMem_, pPublic)` squeezing beta/gamma/alpha/xi from `keccak256`. `_challenge_deriver` selects `calculateChallenges`, but `region = deriver.body` contains only `pMem_`/`pPublic`; both `unabsorbed(_pubSignals)` and `unabsorbed(_proof)` derive and two HIGH findings are reported on a sound verifier.

**Evidence.**

````
Reproduced on a reduced-but-faithful snarkjs PlonkVerifier: output was two findings, `fiat-shamir-incomplete-transcript 30 | function calculateChallenges` — one for 'does not absorb the public inputs (_pubSignals)' and one for 'does not absorb the prover commitment / round message `_proof`'. Control: a Groth16Verifier-shaped file stayed quiet (`groth16: []`), so the proving-system gate at line 255 works as designed and the FP is squarely in the absorption join. Traced the mechanism through the code: `_PUBINPUT_RE` (line 98) picks `_pubSignals`; `_FLAT_PROOF_RE` (line 90) + line 197 picks `_proof` (N=24>2, name contains 'proof'); `_challenge_deriver`'s first loop (line 230-234) matches `calculateChallenges` on name+keccak; lines 298/302 then test `re.search(rf"\b{token}\b", region)` against the deriver body only. This is structurally *guaranteed* for this shape, not an artefact of my reduction: Yul functions cannot read variables from an enclosing scope, so a Solidity calldata identifier can never appear inside a nested Yul function body. Confirmed `fiat-shamir-scan` IS in `scan_all._PASSES` (scan_all.py:81), so this is a HIGH-severity zero-FP-floor break on real-world PLONK verifiers; `tests/evm_clean.py` simply has no ZK fixture. `pytest tests/test_fiat_shamir_scan.py` passes — nothing pins this.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** When the deriver is a nested Yul function, extend `region` to the call sites that pass arguments into it (or to the enclosing function's body), and/or treat a declared token as absorbed when it is passed as an argument to the deriver — e.g. resolve `calculateChallenges(pMemory, _pubSignals)` in the caller and map the actual argument onto the formal parameter before testing absorption.

---

### 3. [P3 hook-scan] hook_scan is the only non-lexical detector in scan_all._PASSES that never calls _solparse.strip_noncode, so

**File:** `src/audit_core/phases/p3_automated_triage/hook_scan.py:111`

**Claim.** hook_scan is the only non-lexical detector in scan_all._PASSES that never calls _solparse.strip_noncode, so comments and string literals are matched as live code — producing both false positives and false negatives.

**Failure scenario.** A V4 hook with a commented-out `// poolManager.swap(key, params, "");` inside `unlockCallback` is reported as `unsettled-delta` (FP). Conversely, a genuinely unguarded `unlockCallback` whose body contains a doc/block comment mentioning `require(msg.sender == poolManager)` is silently cleared, so the `callback-auth` finding — the highest-severity shape this detector owns — is lost (FN).

**Evidence.**

````
$ python -c '...' (scratchpad/t5.py + final.py)
# FALSE POSITIVE — the only delta op is in a comment
contract Router is BaseHook {
    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        // poolManager.swap(key, params, "");  // moved to the periphery router
        return abi.encode(0);
    }
}
FP (raw)   : [('unsettled-delta', 4)]
FP (strip) : []

# FALSE NEGATIVE — a comment inside the body fakes the manager guard
contract Bad is BaseHook {
    function unlockCallback(bytes calldata data) external override returns (bytes memory) {
        /* only the PoolManager reaches this: require(msg.sender == poolManager)
           is enforced by the manager's own unlock() lock. */
        return "";
    }
}
raw   : []
strip : [('callback-auth', 3)]

# hook_scan is the outlier in _PASSES:
$ python -c 'for label, mod, fn in scan_all._PASSES: ... if "strip_noncode" not in inspect.getsource(m)'
in _PASSES but no strip_noncode: ['unicode_scan', 'identifier_scan', 'token_signature_scan', 'token_signature_scan', 'hook_scan']
(unicode_scan / identifier_scan / token_signature_scan legitimately need raw bytes; hook_scan does not.)
````

**Severity:** high · **Verification:** reproduced (verified directly)

**Suggested fix.** Import `strip_noncode` from `._solparse` and do `text = strip_noncode(text)` at the top of the per-source loop in `find_hook_issues` (offsets and hence every `line`/`line + body.count(...)` computation are preserved by design).

---

### 4. [P3 governance-scan] `proposal-double-execution` fires on OpenZeppelin Governor v5's `_executeOperations`, because the

**File:** `src/audit_core/phases/p3_automated_triage/governance_scan.py:105`

**Claim.** `proposal-double-execution` fires on OpenZeppelin Governor v5's `_executeOperations`, because the executed-flag write lives in the public `execute` that calls it, not in the helper's own body.

**Failure scenario.** Any audit target that inherits OZ `Governor` (i.e. essentially every OZ-based DAO) gets a spurious high-severity `proposal-double-execution` finding on canonical, unmodified library code — breaking the zero-false-positive floor for a detector inside `_PASSES`.

**Evidence.**

````
$ python - (verbatim OZ Contracts v5 Governor.sol shape: `execute(...)` sets `_proposals[proposalId].executed = true;` then calls `_executeOperations(...)`, which does the `targets[i].call{value: values[i]}(calldatas[i])` loop)
proposal-double-execution line 36 [governance] runs proposal actions with a low-level call but never marks the proposal executed; the ...

line 36 is `function _executeOperations(` — a purely internal helper that is unreachable except through `execute`, which does write the flag. `_EXEC_NAME_RE = r"^_?execute"` matches `_executeOperations`; `_EXECUTED_WRITE_RE` is searched only against that helper's own body.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Only apply the shape to externally reachable functions (`external`/`public` in the modifier section), or search `_EXECUTED_WRITE_RE` over the caller closure / whole contract for internal helpers rather than the helper body alone.

---

### 5. [P3 access-scan] `_AUTH_GUARD_RE` is a closed whitelist of `only*` names and misses OpenZeppelin v5 `AccessManaged`'s

**File:** `src/audit_core/phases/p3_automated_triage/access_scan.py:39`

**Claim.** `_AUTH_GUARD_RE` is a closed whitelist of `only*` names and misses OpenZeppelin v5 `AccessManaged`'s `restricted` and solmate/solady `Auth`'s `requiresAuth` — both of which the same phase's pause_coverage_scan already recognises as auth modifiers.

**Failure scenario.** `contract Market is AccessManaged { function setTreasury(address t) external restricted { treasury = t; } }` — canonical OZ v5 access control — is reported as `unprotected-setter` (high severity). The identical gap in `emergency_scan.py:43` reports `function pause() external restricted { _pause(); }` as `unprotected-pause`.

**Evidence.**

````
$ python - <<'PY' (OZ v5 AccessManaged + Pausable)
contract Market is AccessManaged, Pausable {
    address public treasury;
    function setTreasury(address t) external restricted { treasury = t; }
    function pause() external restricted { _pause(); }
    function unpause() external restricted { _unpause(); }
}
access   : [('unprotected-setter', 10)]
emergency: [('unprotected-pause', 11)]

# solmate Auth
function setTreasury(address t) public virtual requiresAuth { treasury = t; }
access   : [('unprotected-setter', 5), ('unprotected-setter', 6), ('unprotected-setter', 8)]
emergency: [('unprotected-pause', 6)]

# modifier sweep against access_scan (contract C { ... function setTreasury(address t) external <MOD> { treasury = t; } })
onlyOwner -> clean | onlyRole(ADMIN) -> clean | onlyAdmin -> clean | onlyGovernance -> clean
requiresAuth -> FIRES | restricted -> FIRES | onlyGov -> FIRES | onlyDAO -> FIRES
onlyMinter -> FIRES | onlyPauser -> FIRES | onlyTimelock -> FIRES | onlyKeeper -> FIRES
onlyController -> FIRES | onlyEmergencyAdmin -> FIRES

# the repo already knows these are auth modifiers, one file away:
pause_coverage _AUTH_MOD_RE recognises 'requiresAuth'/'restricted': True True
access_scan   _AUTH_GUARD_RE recognises them:                       False False
````

**Severity:** high · **Verification:** reproduced (verified directly)

**Suggested fix.** Reuse the generic shape pause_coverage_scan already uses — `\bonly[A-Z]\w*|\brestricted\b|\brequiresAuth\b` — in access_scan `_AUTH_GUARD_RE` and emergency_scan `_AUTH_GUARD_RE` (both at least for the modifier section, where a bare identifier can only be a modifier).

---

### 6. [P3 erc2771-scan] `_LENGTH_GUARD_RE` only recognises a numeric-literal calldata bound (`msg.data.length >= 20`), so the

**File:** `src/audit_core/phases/p3_automated_triage/erc2771_scan.py:56`

**Claim.** `_LENGTH_GUARD_RE` only recognises a numeric-literal calldata bound (`msg.data.length >= 20`), so the calldata-length guard in OpenZeppelin v5.x `ERC2771Context` — `calldataLength >= contextSuffixLength` — is invisible and both `_msgSender()` and `_msgData()` are flagged.

**Failure scenario.** Any repo whose in-scope sources contain the canonical OZ 5.x `ERC2771Context` (or a contract that copies its `_contextSuffixLength()` form — the OZ-recommended way to support a suffix other than 20 bytes) gets two `erc2771-msgsender-no-length-guard` findings even though the guard is present two lines above the slice. `_CALLDATA_SLICE_RE` matches `msg.data[`; `_LENGTH_GUARD_RE` requires `msg.data.length` *literally* followed by `>=`/`>` and a digit, but OZ hoists the length into `uint256 calldataLength` and compares it against a *variable*, so neither alternative matches.

**Evidence.**

````
Verbatim OZ v5.1.0 metatx/ERC2771Context.sol (fetched with curl from raw.githubusercontent.com, tag v5.1.0) run through the detector:

  $ python -c "...erc2771_scan.scan_findings([('ERC2771Context.sol', txt)])"
  erc2771-msgsender-no-length-guard L55 medium: function _msgSender() internal view virtual override returns (address) {
  erc2771-msgsender-no-length-guard L70 medium: function _msgData() internal view virtual override returns (bytes calldata) {

The guarded source (upstream lines 55-62):
    function _msgSender() internal view virtual override returns (address) {
        uint256 calldataLength = msg.data.length;
        uint256 contextSuffixLength = _contextSuffixLength();
        if (isTrustedForwarder(msg.sender) && calldataLength >= contextSuffixLength) {
            return address(bytes20(msg.data[calldataLength - contextSuffixLength:]));

A genuinely unguarded override (`assembly { s := shr(96, calldataload(sub(calldatasize(), 20))) }`) still fires, so the detector is not silent — it is simply blind to the OZ 5.x guard form.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Widen `_LENGTH_GUARD_RE` to accept a variable right-hand side and a length hoisted into a local, e.g. `r"msg\.data\.length\s*[><]=?\s*\w+|\b\w*[Ll]ength\s*[><]=?\s*\w*(?:[Ss]uffix|[Ll]ength|20)\w*|calldatasize\s*\(\s*\)\s*[<>]"`, or resolve `uint256 X = msg.data.length;` aliases in the body before testing the guard.

---

### 7. [P3 permit-scan] `permit2-sigtransfer-nonce-not-consumed` searches only the entry point's own body, so the canonical Uniswap

**File:** `src/audit_core/phases/p3_automated_triage/permit_scan.py:148`

**Claim.** `permit2-sigtransfer-nonce-not-consumed` searches only the entry point's own body, so the canonical Uniswap Permit2 `SignatureTransfer.sol` — which consumes the nonce in the shared private `_permitTransferFrom` helper — produces four HIGH false positives.

**Failure scenario.** Any in-scope implementation of `ISignatureTransfer` that follows the reference layout (public `permitTransferFrom` / `permitWitnessTransferFrom` overloads delegating to one private `_permitTransferFrom` that calls `_useUnorderedNonce`) is reported as replayable at HIGH severity. This is the exact shape of Uniswap's own Permit2 and of every project that vendors or re-implements it into `src/`.

**Evidence.**

````
Uniswap/permit2 `src/SignatureTransfer.sol` fetched verbatim from main and fed to the detector:

  == SignatureTransfer.sol audit_core.phases.p3_automated_triage.permit_scan
     permit2-sigtransfer-nonce-not-consumed L22 high: function permitTransferFrom(
     permit2-sigtransfer-nonce-not-consumed L32 high: function permitWitnessTransferFrom(
     permit2-sigtransfer-nonce-not-consumed L71 high: function permitTransferFrom(
     permit2-sigtransfer-nonce-not-consumed L81 high: function permitWitnessTransferFrom(

The file DOES consume the nonce — `_permitTransferFrom(...)` calls `_useUnorderedNonce(owner, permit.nonce);` — and declares `mapping(address => mapping(uint256 => uint256)) public nonceBitmap;` at file scope. `_NONCE_CONSUME_RE.search(inner)` never sees either because `inner` is only the entry point's brace-delimited body. A truly non-consuming variant still fires (verified), so the rule is not silent.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Follow one call-depth: if the entry-point body calls an internal helper defined in the same file, test `_NONCE_CONSUME_RE` against that helper's body too — or, cheaply, fall back to a file-scope check for `nonceBitmap` / `_useUnorderedNonce` when the body is a pure single-statement delegation.

---

### 8. [P3 nft-scan] `_SAFE_HOOK_RE` treats every `safeTransferFrom(` as an ERC-721 receiver-hook call, so SafeERC20's

**File:** `src/audit_core/phases/p3_automated_triage/nft_scan.py:18`

**Claim.** `_SAFE_HOOK_RE` treats every `safeTransferFrom(` as an ERC-721 receiver-hook call, so SafeERC20's `token.safeTransferFrom(...)` in the canonical pull-then-credit ERC-20 deposit raises a HIGH `erc721-safemint-reentrancy`; the module has no ERC-721/NFT scope gate at all.

**Failure scenario.** A plain ERC-20 staking/vault deposit that must pull funds before crediting (mandatory for fee-on-transfer-aware accounting) is reported as an NFT receiver-hook reentrancy at HIGH severity, in files that contain no NFT code whatsoever. `SafeERC20.safeTransferFrom` performs no callback, so the finding is structurally impossible.

**Evidence.**

````
$ python -c "...nft_scan.scan_findings([('Vault.sol', src)])" with

    contract Vault {
        using SafeERC20 for IERC20;
        function deposit(uint256 amount) external {
            uint256 balBefore = token.balanceOf(address(this));
            token.safeTransferFrom(msg.sender, address(this), amount);
            uint256 received = token.balanceOf(address(this)) - balBefore;
            balances[msg.sender] += received;
        }
    }

  erc721-safemint-reentrancy 8 high

The same shape without the fee-on-transfer accounting (`token.safeTransferFrom(...); balances[msg.sender] += amount; totalDeposits += amount;`) also fires. `tests/evm_clean.py` only escapes this because every one of its SafeERC20 deposits happens to be `nonReentrant` AND writes state before the transfer (see lines 104-110, 384-390). A real ERC-721 `_safeMint`-then-write still fires (verified), so tightening this does not silence the detector.
````

**Severity:** high · **Verification:** reproduced (verified directly)

**Suggested fix.** Disambiguate ERC-721 from SafeERC20 the way `erc20_scan` already does — reuse `account_compat_scan.is_erc721_transfer_line` / an arity + `tokenId`-argument test on the matched call, and/or gate the whole `erc721-safemint-reentrancy` shape on a file-level ERC-721 scope marker.

---

### 9. [P3 checkpoint-scan] `_NONSTRICT_CMP_RE` judges the comparator without looking at which branch it drives, so a correct upper-bound

**File:** `src/audit_core/phases/p3_automated_triage/checkpoint_scan.py:48`

**Claim.** `_NONSTRICT_CMP_RE` judges the comparator without looking at which branch it drives, so a correct upper-bound checkpoint search written as `if (ckpts[mid].fromBlock <= blockNumber) low = mid + 1; else high = mid;` — logically identical to the OZ reference — is reported as an off-by-one at HIGH severity.

**Failure scenario.** A correct `getPastVotes` binary search phrased in the standard `upper_bound` form (test `<=`, advance `low`) is reported as `checkpoint-binary-search-offbyone` with the rationale "the boundary comparator … is non-strict (`>=`/`<=`) where OZ `Checkpoints` uses a strict `>`, so a query landing exactly on a checkpoint block picks the wrong side" — which is false: with the branch bodies swapped, `<=`+`low = mid + 1` and `>`+`high = mid` compute exactly the same result.

**Evidence.**

````
Two mirrored formulations of the same search, both returning the index of the last checkpoint with `fromBlock <= blockNumber`:

  OZ form  (if fromBlock >  blockNumber -> high = mid; else low = mid + 1) : []
  swapped  (if fromBlock <= blockNumber -> low = mid + 1; else high = mid) : ['checkpoint-binary-search-offbyone']

(run: python -c "...checkpoint_scan.scan_findings(...)" on the two snippets; both end with `return high == 0 ? 0 : ckpts[high - 1].votes;`). The genuinely buggy variant (`low = mid;`) also fires via `_LOW_EQ_MID_RE`, so the strict-comparator rule adds only false positives for this shape.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Only flag a non-strict comparator when the branch it guards is the *upper* update (`high = mid`) — i.e. pair `_NONSTRICT_CMP_RE` with the assignment inside the matched `if` body, rather than testing the two independently over the whole function.

---

### 10. [P3 checkpoint-scan] Rule 10.8b ("delegation defined but no move-on-transfer hook") fires on OpenZeppelin v5 `Votes.sol`, the

**File:** `src/audit_core/phases/p3_automated_triage/checkpoint_scan.py:218`

**Claim.** Rule 10.8b ("delegation defined but no move-on-transfer hook") fires on OpenZeppelin v5 `Votes.sol`, the canonical ERC-5805 base — it defines `_delegate`/`_moveDelegateVotes` and deliberately exposes `_transferVotingUnits` for the derived token's `_update` hook, which lives in a different file.

**Failure scenario.** Any project that splits votes accounting the way OZ does — a `Votes`-style base holding delegation + checkpoint machinery, and the token's `_update`/`_afterTokenTransfer` hook in the derived contract/file — gets a HIGH `delegation-not-moved-on-transfer` on the base, claiming a plain transfer never moves the delegatee's checkpoint. It does; the hook is simply in the subclass.

**Evidence.**

````
OpenZeppelin v5.1.0 `contracts/governance/utils/Votes.sol` fetched verbatim:

  == Votes.sol audit_core.phases.p3_automated_triage.checkpoint_scan
     delegation-not-moved-on-transfer L134 high: function delegate(address delegatee) public virtual {

`implements_votes` is True (`_moveDelegateVotes`, `_transferVotingUnits`, `_writeCheckpoint`), `_DELEGATE_DEF_RE` matches `function delegate(`, `_HOOK_DEF_RE` finds no `_update`/`_afterTokenTransfer` in the file — so 10.8b fires. `ERC20Votes.sol` (which holds the `_update` override calling `_transferVotingUnits`) is correctly quiet, proving the two halves are just in different files.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Treat a file that *defines* `_transferVotingUnits` / `_moveVotingPower` as an abstract votes base that hands the hook to its consumer: skip 10.8b when the file defines (rather than only calls) the move primitive, or require the file to also define the token balance state it claims to be missing the hook for.

---

### 11. [P3 xerc20-scan] `xerc20-mint-no-rate-limit` checks only the `mint`/`burn` body, so the canonical defi-wonderland xERC20

**File:** `src/audit_core/phases/p3_automated_triage/xerc20_scan.py:94`

**Claim.** `xerc20-mint-no-rate-limit` checks only the `mint`/`burn` body, so the canonical defi-wonderland xERC20 (ERC-7281) reference implementation, which consumes the per-bridge limit in `_mintWithCaller` / `_burnWithCaller`, gets two HIGH false positives.

**Failure scenario.** Any xERC20 built on the reference layout (thin public `mint`/`burn` delegating to `_mintWithCaller`/`_burnWithCaller`, which call `mintingCurrentLimitOf` + `_useMinterLimits`) is reported as letting a compromised bridge mint unbacked supply — the single highest-severity claim this detector makes, on the standard's own reference code.

**Evidence.**

````
defi-wonderland/xERC20 `solidity/contracts/XERC20.sol` fetched verbatim from main:

  == XERC20.sol audit_core.phases.p3_automated_triage.xerc20_scan
     xerc20-mint-no-rate-limit L48 high: function mint(address _user, uint256 _amount) public {
     xerc20-mint-no-rate-limit L58 high: function burn(address _user, uint256 _amount) public {

The file contains `_useMinterLimits`, `_useBurnerLimits`, `mintingCurrentLimitOf`, `burningCurrentLimitOf` — every token in `_LIMIT_USE_RE` — just not inside `mint`/`burn` themselves. A mint with no limit machinery anywhere still fires (verified with a minimal `contract X is IXERC20 { uint256 public mintingLimit; function mint(...) { _mint(to, amt); } }`).
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Follow the delegation one level (test `_LIMIT_USE_RE` against same-file internal callees of `mint`/`burn`), or skip the finding when the file itself defines the limit API (`_useMinterLimits`/`mintingCurrentLimitOf`) — absence of the whole limit surface is the real signal.

---

### 12. [P3 erc3009-scan] `erc3009-auth-not-consumed` and `erc3009-missing-validity-window` scan only the named entry point's body, so

**File:** `src/audit_core/phases/p3_automated_triage/erc3009_scan.py:115`

**Claim.** `erc3009-auth-not-consumed` and `erc3009-missing-validity-window` scan only the named entry point's body, so Circle's `FiatTokenV2` (the canonical ERC-3009 token — USDC) is flagged four times; both checks live in the `EIP3009` base's internal `_transferWithAuthorization`.

**Failure scenario.** An ERC-3009 token that separates the externally-visible, modifier-decorated `transferWithAuthorization` / `receiveWithAuthorization` from the internal implementation — the layout Circle ships and everyone forks — is reported as replayable (HIGH) and as never enforcing validAfter/validBefore (medium), on all four counts falsely.

**Evidence.**

````
circlefin/stablecoin-evm `contracts/v2/FiatTokenV2.sol` fetched verbatim from master:

  == FiatTokenV2.sol
     erc3009-auth-not-consumed       L96 high  : function transferWithAuthorization(
     erc3009-missing-validity-window L96 medium
     erc3009-auth-not-consumed       L134 high : function receiveWithAuthorization(
     erc3009-missing-validity-window L134 medium

The same repo's `contracts/v2/EIP3009.sol` — which inlines `_requireValidAuthorization` (validAfter/validBefore) and `_markAuthorizationAsUsed` — is correctly clean, confirming the detector works and only the wrapper layer trips it. Line 124 (`_VALIDITY_RE`) has the identical shape. A truly inline-but-unguarded implementation still fires (verified).
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Skip both absence checks when the entry point's body is a single delegating call to a same-file/base internal function whose name matches the entry point (e.g. `_transferWithAuthorization`), or evaluate the checks against that callee's body.

---

### 13. [P3 docs] The p3-triage skill (and every doc/command/agent that echoes it) asserts `scan_all` runs every detector on

**File:** `.claude/skills/p3-triage/SKILL.md:21`

**Claim.** The p3-triage skill (and every doc/command/agent that echoes it) asserts `scan_all` runs every detector on the four checklists, but 6 of the 66 gated p3 detectors are deliberately excluded from `scan_all._PASSES`, so they are silently never run in an audit.

**Failure scenario.** An agent follows /triage: `set_phase("p3")` → `scan_all` → "confirm every detector ran; list any that skipped for a missing binary". `scan_all` runs 60 passes. `vyper_scan`, `code_hygiene_scan`, `process_defect_scan` (all on the p3-triage-crypto checklist), `pause_coverage_scan`, `spec_conformance_scan` and `taint_scan` (all on the p3-triage checklist) never execute and emit no `skippedReason` — they simply are not in the aggregate. The reconciliation loop the skill prescribes cannot detect this, because it only looks for missing binaries, and these are pure source-level passes with no binary. Concretely, a Vyper target with the known-bad `@nonreentrant` range 0.2.15-0.3.0 ships a real `vyper-known-bad-version` finding that the full pipeline never surfaces.

**Evidence.**

````
$ python -c "from audit_core.phases.p3_automated_triage import scan_all; t=set(scan_all.registered_tools()); print(len(t)); [print(f'  {x:24s} in scan_all? {x in t}') for x in ['vyper-scan','code-hygiene-scan','process-defect-scan','pause-coverage-scan','spec-conformance-scan','taint-scan']]"
scan_all registered_tools: 60
  vyper-scan               in scan_all? False
  code-hygiene-scan        in scan_all? False
  process-defect-scan      in scan_all? False
  pause-coverage-scan      in scan_all? False
  spec-conformance-scan    in scan_all? False
  taint-scan               in scan_all? False

All six ARE on the generated checklists (p3-triage/checklist.md lines 37, 46, 50; p3-triage-crypto/checklist.md lines 13, 18, 21).

Diff of the live MCP scan groups vs _PASSES:
$ python -c "..."
registered scan-group tools: 66
in group but NOT in _PASSES: ['code_hygiene_scan', 'pause_coverage_scan', 'process_defect_scan', 'spec_conformance_scan', 'taint_scan', 'vyper_scan']

End-to-end demonstration that a real bug is missed:
$ python - <<'EOF'
from audit_core.phases.p3_automated_triage import scan_all, vyper_scan
... (d/'T.vy').write_text("# @version 0.2.16\n@external\n@nonreentrant('lock')\ndef f():\n    pass\n")
EOF
vyper_scan.scan_repo -> ['vyper-known-bad-version']
scan_all passes: 60  contains vyper-scan? False

The exclusion is deliberate and pinned: tests/test_scan_all.py:69-72 `_INTENTIONALLY_UNREGISTERED = {"vyper_scan", "code_hygiene_scan", "process_defect_scan", "pause_coverage_scan", "spec_conformance_scan", "conservation_scan", "effect_scan"}` — only the prose disagrees.

The same false claim is repeated at: .claude/skills/p3-triage/SKILL.md:21, :27-30, :36-37 ("a scanner is absent from the run **only** when its binary is missing"), :41-42; .claude/skills/p3-triage-erc/SKILL.md:11; p3-triage-aa/SKILL.md:11; p3-triage-crypto/SKILL.md:12; .claude/commands/triage.md:10 ("`scan_all` should cover every detector on it"), :11, :15; .claude/commands/audit.md:23, :30; .claude/agents/triage-analyst.md:30.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** State the curated boundary explicitly in p3-triage/SKILL.md and the three subphase SKILL.md files: `scan_all` runs the 60 curated zero-FP passes; the 6 standalone detectors (`vyper_scan`, `code_hygiene_scan`, `process_defect_scan`, `pause_coverage_scan`, `spec_conformance_scan`, `taint_scan`) must be invoked individually after `scan_all` when their precondition applies. Better: have the generator mark those rows in the generated checklists (it already has the data via `scan_all._PASSES`) so the checkbox list itself carries the caveat, and fix the completeness prose so "missing binary" is not the only sanctioned reason a detector is absent.

---

### 14. [P3 vyper-scan] `_gather_vyper_sources` intersects `_SKIP_DIRS` with the **absolute** `p.parts` instead of the repo-relative

**File:** `src/audit_core/phases/p3_automated_triage/vyper_scan.py:145`

**Claim.** `_gather_vyper_sources` intersects `_SKIP_DIRS` with the **absolute** `p.parts` instead of the repo-relative parts, so every `.vy` source is silently dropped when the checkout lives under any directory named `lib`/`test`/`out`/`cache`/`vendor`/`venv`/`node_modules`/`artifacts`/`libs`/`tests`/`.git`/`.venv` — this is exactly the bug `fork_delta.gather_sources` documents having fixed (lines 665-673).

**Failure scenario.** A repo cloned to `~/audits/lib/curve-pool/` (or any path with a `test`/`out`/`vendor` component) is scanned with `audit-core vyper-scan` / `mcp__audit-core__vyper_scan`. `scan_repo` returns `[]` — the Vyper 0.3.0 `@nonreentrant` miscompilation (the July-2023 Curve exploit this whole module exists for) is reported as "no findings" rather than skipped, so the auditor gets a clean bill of health on an advisory-affected pool.

**Evidence.**

````
Two identical trees, differing only in a *parent* directory name:

$ mkdir -p demo/lib/myrepo/contracts demo/clean/myrepo/contracts
$ cat demo/lib/myrepo/contracts/Pool.vy   # (and the identical copy under clean/)
# @version 0.3.0

@external
@nonreentrant("lock")
def withdraw():
    pass

$ python -c "...V.scan_repo(base/'lib'/'myrepo')..."
under lib/ parent : []
under clean/parent: [StaticAnalysisFinding(detector='vyper-known-bad-version', severity='medium', file='contracts/Pool.vy', line=1, ... confidence='high')]

The repo root passed in is `.../demo/lib/myrepo`; `p.parts` therefore contains `'lib'` for every file under it, so `_SKIP_DIRS & set(p.parts)` is truthy for all of them.
````

**Severity:** high · **Verification:** reproduced (verified directly)

**Suggested fix.** Mirror `fork_delta.gather_sources`: compute `rel_parts = set(p.relative_to(repo).parts)` (with a `ValueError` fallback to `p.parts`) and intersect `_SKIP_DIRS` with that.

---

### 15. [P3 stuck-value-scan] The credited-vs-drained decision is evaluated **per source file** (the `for entry in sources` loop builds a

**File:** `src/audit_core/phases/p3_automated_triage/stuck_value_scan.py:180`

**Claim.** The credited-vs-drained decision is evaluated **per source file** (the `for entry in sources` loop builds a fresh `Datalog` engine per file), so an outflow that lives in another file — the ubiquitous base-contract/derived-contract split — is invisible: `value-sink-no-drain` fires on the base. The symmetric error also holds: two unrelated contracts in one file share egress signals, so a real stuck sink is silenced.

**Failure scenario.** `EscrowBase.sol` declares `mapping(address => uint256) internal deposits` and credits it in `_credit()`; `Escrow.sol` (`contract Escrow is EscrowBase`) holds the `withdraw()` that zeroes it and transfers. stuck-value-scan is in `scan_all._PASSES`, so a full `/triage` run emits a `value-sink-no-drain` finding on `EscrowBase.sol:3` claiming "no decrement, reset, delete, or transfer that spends it" — a false positive on a completely standard OZ-style inheritance split, which is what the zero-false-positive floor is supposed to prevent.

**Evidence.**

````
$ python -c "
base = 'abstract contract EscrowBase { mapping(address => uint256) internal deposits; function _credit(address u, uint256 a) internal { deposits[u] += a; } }'
child = 'contract Escrow is EscrowBase { function withdraw() external { uint256 a = deposits[msg.sender]; deposits[msg.sender] = 0; payable(msg.sender).transfer(a); } }'
print(S.find_stuck_value_issues([('EscrowBase.sol',base),('Escrow.sol',child)]))"
[('EscrowBase.sol', 3, 'deposits')]      <-- FALSE POSITIVE, the drain is in Escrow.sol

Symmetric false negative (one file, two unrelated contracts):
$ python -c "...contract A { mapping(address=>uint256) public rewards; function credit(...) { rewards[u] += a; } }
              contract B { mapping(address=>uint256) public rewards; function take(...) { rewards[u] -= 1; } }..."
same-file cross-contract: []                <-- A's genuinely undrained sink is silenced by B

(`scan_all.run_findings` hands the whole `[(path, text), ...]` list to `scan_findings`, so the sources are all available — the module just never looks across them.)
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Build the inflow/outflow fact base over the concatenation of all sources (or at minimum over the file plus every file it inherits from), keying candidates by name; and scope `_has_inflow`/`_has_egress` to the enclosing `contract`/`library` body rather than the whole file so same-file unrelated contracts stop cross-silencing.

---

### 16. [P3 identifier-scan] `find_identifier_issues` runs `_STATE_VAR_RE` and `_FUNC_RE` over the **raw** source — it is the only scanner

**File:** `src/audit_core/phases/p3_automated_triage/identifier_scan.py:194`

**Claim.** `find_identifier_issues` runs `_STATE_VAR_RE` and `_FUNC_RE` over the **raw** source — it is the only scanner in this group that never calls `strip_noncode` — so commented-out declarations, NatSpec prose and string literals produce phantom state variables and phantom function headers and fire `state-variable-shadowing`.

**Failure scenario.** A contract keeps a commented-out legacy field `// uint256 public fee;` above a live `function setRate(uint256 fee)`. identifier-scan is in `scan_all._PASSES`, so a `/triage` run reports a medium-severity `state-variable-shadowing` on a function whose parameter shadows nothing. The string-literal variant is worse: the reported line points *inside a string constant*, at a contract that has no such function at all.

**Evidence.**

````
All three fire on code that is clean:

$ python -c "... # legacy, removed in v2:\n    // uint256 public fee;\n    function setRate(uint256 fee) external { rate = fee; } ..."
comment-declared state var -> [('state-variable-shadowing', 6, 'function setRate(uint256 fee)')]

$ python -c "... uint256 public amount;\n    /// @dev mirrors function pay(uint256 amount) on the router\n    function ping() external {} ..."
comment func header -> [('state-variable-shadowing', 4, 'function pay(uint256 amount)')]   <-- 'function pay' exists only in a doc comment

$ python -c "... string public constant NOTE = \"function seize(uint256 supply) internal supply;\";\n    uint256 public supply; ..."
string literal -> [('state-variable-shadowing', 3, 'function seize(uint256 supply)')]      <-- entirely inside a string literal

The module imports only `line_of` from `._solparse` (line 26); `strip_noncode` is never imported or called.
````

**Severity:** high · **Verification:** reproduced (verified directly)

**Suggested fix.** Compute `code = strip_noncode(text)` and drive `_STATE_VAR_RE` / `_FUNC_RE` / `_matching_paren` off `code` (offsets and `line_of` are unchanged since it is length-preserving). Keep the homoglyph loop on the raw `text` — comments and strings are deliberately its surface.

---

### 17. [P3 frontend] `_parse_state_vars` skips every line starting with `mapping(`, so no mapping state variable is ever parsed

**File:** `src/audit_core/frontend.py:294`

**Claim.** `_parse_state_vars` skips every line starting with `mapping(`, so no mapping state variable is ever parsed into `ContractNode.state_vars` — making the `mapping\s*\(.*?\)` alternative in `_STATEVAR_RE` dead code and blinding `conservation_scan` / `effect_scan` to all mapping-based accounting.

**Failure scenario.** An identical CEI/reentrancy bug is detected when the balance is a `uint256` state var and silently missed when it is a `mapping(address => uint256)` — i.e. the representation every real protocol uses. Same for `conservation_scan`: `balances[msg.sender] += a` with no debit/inflow (textbook inflation) produces zero findings.

**Evidence.**

````
$ python -c "from audit_core.frontend import parse; src='''pragma solidity 0.8.24;\ncontract T {\n uint256 public total;\n mapping(address => uint256) public balances;\n mapping(address => mapping(address=>uint256)) internal allowances;\n address owner;\n}'''; [print(v) for v in parse(src).contracts[0].state_vars]"
StateVarNode(type='uint256', name='total', ...)
StateVarNode(type='address', name='owner', ...)
  -> both mappings dropped.

Both guards reject a mapping independently:
  _STATEVAR_RE.match('mapping(address => uint256) public balances;') -> matches, type='mapping(address => uint256)', name='balances'
  line 294 startswith('mapping(') guard  -> rejected
  line 296 '(' not in type.replace('mapping','',1) -> False -> rejected

Detector impact (effect_scan, same bug, only the balance representation changed):
  scalar-balance  `totalDeposits -= a` after `msg.sender.call{value:a}("")` -> [('effect-ordering-cei', 4)]
  mapping-balance `balances[msg.sender] -= a` after the same call     -> []
  parse(mapping_version).contracts[0].state_vars -> []

Contrast: `reentrancy_pass._state_vars` (src/.../reentrancy_pass.py:121-126) explicitly handles them — "# mapping state vars (handled separately, still at depth 1)" — so the frontend that was written to replace that ad-hoc logic regressed it.
````

**Severity:** high · **Verification:** reproduced (verified directly)

**Suggested fix.** Drop `"mapping("` from the skip tuple at line 294 and relax the paren guard at line 296 so a `mapping(...)` type is accepted (e.g. `if m and (m.group('type').startswith('mapping') or '(' not in m.group('type'))`). Also add a regression test asserting `parse` returns mapping state vars, and re-check `shape_ast._writes_of`, which is blinded the same way.

---

### 18. [P3 custom-pattern-matching] `run_codeql` (and `run_semgrep_category`, `run_slither_custom_detector`, and every `StaticAnalysisRun` built

**File:** `src/audit_core/phases/p3_automated_triage/custom_pattern_matching.py:574`

**Claim.** `run_codeql` (and `run_semgrep_category`, `run_slither_custom_detector`, and every `StaticAnalysisRun` built in `bytecode_evm_analysis.py`) never populate `status`/`returnCode`/`error` — codeql even *detects* the non-zero exit and then returns a run that reports `status="ok", returnCode=None`.

**Failure scenario.** `codeql database create` fails (exit 1, solc missing). The run is recorded as a clean 0-finding `status="ok"` run. `triage_workflow._static_analysis_degraded` (#1027/#1279) therefore returns False, `Triage.degraded` stays False, and p4 reads the empty lead set as "clean target" rather than "nothing analysed". `doctor._check_degraded` is also silent because `runs` is non-empty.

**Evidence.**

````
$ python - <<'EOF'
from unittest.mock import patch; from pathlib import Path; from dataclasses import asdict
import audit_core.phases.p3_automated_triage.custom_pattern_matching as cpm
import audit_core.phases.p3_automated_triage.standard_static_analyzers as ssa
class R: returncode=1; stdout=""; stderr="boom: solc not found"
with patch.object(cpm,'run',lambda *a,**k:R()), patch.object(cpm,'save_raw',lambda *a,**k:None):
    print('codeql        ->', {k:asdict(cpm.run_codeql(Path('/tmp')))[k] for k in ('tool','status','returnCode','error')})
    print('semgrep-custom->', {k:asdict(cpm.run_semgrep_category(Path('/tmp'),'cat',Path('/tmp')))[k] for k in ('status','returnCode')})
    print('slither-custom->', {k:asdict(cpm.run_slither_custom_detector(Path('/tmp'),'det'))[k] for k in ('status','returnCode')})
with patch.object(ssa,'run',lambda *a,**k:R()), patch.object(ssa,'save_raw',lambda *a,**k:None):
    print('slither (ssa) ->', {k:asdict(ssa.run_slither(Path('/tmp'),[]))[k] for k in ('status','returnCode','error')})
EOF
[3.1.2] codeql database create failed (exit 1)
codeql        -> {'tool':'codeql','status':'ok','returnCode':None,'error':''}
semgrep-custom-> {'status':'ok','returnCode':None}
slither-custom-> {'status':'ok','returnCode':None}
slither (ssa) -> {'status':'error','returnCode':1,'error':'boom: solc not found'}   <-- the correct shape, via _run_meta

Downgrade proven end to end:
  _static_analysis_degraded({'runs':[asdict(failed_codeql_run)]}) -> False
  run_triage_workflow(...).degraded -> False   (should be True: nothing was analysed)

AST sweep of every `StaticAnalysisRun(...)` construction shows the 5 in custom_pattern_matching.py (470,539,574,593,605) and all 17 in bytecode_evm_analysis.py (194,278,348,538,659,783,839,940,1054,1257,1424,1556,1773,1914,2132,2254,2392,2667) omit status/returnCode/error, while all 18 in standard_static_analyzers.py pass `**_run_meta(result)`.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Import `_run_meta` (standard_static_analyzers.py:247) and splat it into every `StaticAnalysisRun` built from a subprocess result in `custom_pattern_matching.py` and `bytecode_evm_analysis.py`, using `_worst_result` for the multi-target loops, exactly as the analyzer wrappers already do.

---

### 19. [P3 test-pure-core-shell] `TestShellOwnsIO::test_scan_repo_reads_from_disk` — the repo's ONLY dedicated guard for the imperative-shell

**File:** `tests/test_pure_core_shell.py:70`

**Claim.** `TestShellOwnsIO::test_scan_repo_reads_from_disk` — the repo's ONLY dedicated guard for the imperative-shell half of the functional-core/imperative-shell contract — writes its fixture to a path `gather_sources` never collects, so `scan_repo` genuinely returns `[]`, and the single assertion `isinstance(findings, list)` passes anyway.

**Failure scenario.** Someone breaks `rounding_scan.scan_repo` — deletes the `gather_sources(...)` call, returns `[]`, swallows an exception, or regresses `gather_sources`' directory discovery so no repo layout is walked. `test_scan_repo_reads_from_disk` still passes (`[]` is a list), the whole 13,412-test suite stays green, and `audit-core rounding-scan <repo>` / `mcp__audit-core__rounding_scan` silently produce an empty static-analysis run for every real target.

**Evidence.**

````
$ python -c "...write _BAD to <tmp>/C.sol (exactly what the test does)..."
gather_sources: []
scan_repo findings: 0
scan_findings direct: 1
src layout gather: ['src/C.sol'] findings: 1

So the test's `findings` is ALREADY `[]` today; its assertion is `assert isinstance(findings, list)` (line 70-71).

Proof it is insensitive to the shell being blinded:
$ cat nullshell.py
def pytest_configure(config):
    from audit_core.phases.p1_fingerprinting import fork_delta
    fork_delta.gather_sources = lambda *a, **k: []
$ PYTHONPATH=. python -m pytest tests/test_pure_core_shell.py -q -p nullshell
6 passed in 0.56s
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Mirror the correct pattern already in the repo (`tests/test_rounding_output.py:57 test_scan_repo_reads_sources`): create `tmp_path/"src"`, write the fixture there, and assert `findings` is non-empty with the expected detector — e.g. `assert any(f.detector == "rounding-direction" for f in findings)`.

---

### 20. [P3 stuck-value-scan] Nine registered detector modules have a `scan_repo` shell whose body is never executed by any test in the

**File:** `src/audit_core/phases/p3_automated_triage/stuck_value_scan.py:253`

**Claim.** Nine registered detector modules have a `scan_repo` shell whose body is never executed by any test in the suite — the entire CLI/MCP entry path for those detectors is unguarded.

**Failure scenario.** Any of these nine `scan_repo` functions is broken (bad import path for `gather_sources`, wrong argument, an exception, returning `[]`). Every test still passes, `tests/test_cli_mcp_scan_parity.py` still passes (it only checks the registration rows exist), and `audit-core <name>-scan <repo>` / `mcp__audit-core__<name>_scan` emit an empty run — a silently blind detector shipped green.

**Evidence.**

````
Coverage over the FULL suite (`python -m coverage run -m pytest tests/ -q` → 13412 passed) shows the `scan_repo` body statements as missed in all nine:
  accrual_scan.py          scan_repo L370  body-missed=[371, 373]
  array_length_scan.py     scan_repo L183  body-missed=[184, 186]
  callback_auth_scan.py    scan_repo L506  body-missed=[507, 509]
  codeless_call_scan.py    scan_repo L216  body-missed=[217, 219]
  pause_coverage_scan.py   scan_repo L262  body-missed=[263, 265]
  slippage_scan.py         scan_repo L426  body-missed=[427, 429]
  spec_conformance_scan.py scan_repo L306  body-missed=[307, 309]
  stuck_value_scan.py      scan_repo L253  body-missed=[254, 256]
  vrf_scan.py              scan_repo L243  body-missed=[244, 246]

Direct mutation proof — a pytest plugin replacing `mod.scan_repo` with a function that raises, then running the WHOLE suite:
  accrual_scan          :: 13412 passed, 32 skipped in 81.34s
  array_length_scan     :: 13412 passed, 32 skipped in 84.11s
  callback_auth_scan    :: 13412 passed, 32 skipped in 84.19s
  codeless_call_scan    :: 13412 passed, 32 skipped in 86.23s
  pause_coverage_scan   :: 13412 passed, 32 skipped in 84.46s
  slippage_scan         :: 13412 passed, 32 skipped in 84.45s
  spec_conformance_scan :: 13412 passed, 32 skipped in 82.94s
  stuck_value_scan      :: 13412 passed, 32 skipped in 85.35s
  vrf_scan              :: 13412 passed, 32 skipped in 88.15s
(Only 3 tests in the whole repo call a `scan_repo` at all: tests/test_pure_core_shell.py:70, tests/test_reentrancy_output.py:77, tests/test_rounding_output.py:61.)
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Add the two wiring tests the `add-detector` skill's scaffold ships — `test_cli_writes_static_analysis` (drives `audit-core <name>-scan` over a `tmp_path/src/*.sol` repo and asserts the fold landed in `static-analysis.json`) and `test_mcp_tool_folds` — to each of the nine `tests/test_<name>_scan.py` files; `tests/test_hook_scan.py:118-140` is the in-repo template.

---

### 21. [P3 bytecode-evm-analysis] Six public cross-reference/risk-scoring functions in `bytecode_evm_analysis.py` (L2893-3249) have 142 body

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:2893`

**Claim.** Six public cross-reference/risk-scoring functions in `bytecode_evm_analysis.py` (L2893-3249) have 142 body statements of which 142 are never executed by any test, and none of the six is even named anywhere under tests/.

**Failure scenario.** `find_transient_storage_risks`, `find_upgrade_diff_risks`, `find_dangerous_opcode_in_custody`, `find_metamorphic_custody_risk`, `score_high_entropy_contracts` or `cross_ref_bytecode_with_triage` raises (e.g. a JSON-null `runs` entry) or returns a wrong shape. Nothing fails. Their only caller is `triage_output.run_phase3_synthesis` (itself at 53/54 statements missed), so a defect here can only be discovered on a live audit.

**Evidence.**

````
$ python (coverage.analysis2 over the full-suite .coverage, body statements only, excluding the def line)
cross_ref_bytecode_with_triage     L2893-2961 body= 29 missed= 29
find_metamorphic_custody_risk      L2964-3010 body= 19 missed= 19
find_dangerous_opcode_in_custody   L3013-3061 body= 20 missed= 20
find_upgrade_diff_risks            L3064-3128 body= 28 missed= 28
score_high_entropy_contracts       L3131-3177 body= 19 missed= 19
find_transient_storage_risks       L3180-3249 body= 27 missed= 27
TOTAL 142 142

$ grep -rn 'find_transient_storage_risks\|score_high_entropy_contracts\|cross_ref_bytecode_with_triage' tests/   -> no matches
(name-scan over every file in tests/ reports all six as UNREFERENCED-IN-TESTS)
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Add a `TestBytecodeCrossRef` block to `tests/test_bytecode_evm_analysis.py` driving each of the six with a minimal `static_analysis` / `triage` / `value_flow` dict — one positive case (the risk is reported) and one null/empty-input case (no crash, empty list), matching the graceful-degradation house rule.

---

### 22. [P3 test-evm-precision] The zero-false-positive floor's coverage bookkeeping (`REQUIRED` ∪ `UNEXERCISED`) accounts for only 33 of

**File:** `tests/test_evm_precision.py:36`

**Claim.** The zero-false-positive floor's coverage bookkeeping (`REQUIRED` ∪ `UNEXERCISED`) accounts for only 33 of `scan_all._PASSES`' 60 detectors, and no test asserts that the two sets partition `registered_tools()` — so 26 detectors sit silently outside both the precision and the recall guard.

**Failure scenario.** A detector such as `transient-scan`, `callback-auth-scan` or `encoding-scan` starts firing on clean idiomatic Solidity, or stops firing entirely. `test_evm_precision` stays green because `tests/evm_clean.py` carries none of that detector's trigger surface, and `test_corpus_exercises_required_passes` stays green because the detector is not in `REQUIRED`. A new detector added to `_PASSES` inherits the same blind spot by default — nothing forces it to be classified.

**Evidence.**

````
$ python -c "from tests.test_evm_precision import REQUIRED, UNEXERCISED; from tests.test_evm_corpus_recall import exercised_shapes; from audit_core...scan_all import registered_tools; ..."
registered: 60   REQUIRED(real tools): 31   UNEXERCISED: 2   exercised: 33
passes with NO firing recall case and not declared UNEXERCISED: 26
  aa-ext-scan, account-sig-scan, accrual-scan, array-length-scan, attested-settlement-scan,
  callback-auth-scan, checkpoint-scan, codeless-call-scan, context-hazard-scan, encoding-scan,
  erc20-scan, erc2771-scan, erc3009-scan, fiat-shamir-scan, gasparam-scan, l2-scan, permit-scan,
  precompile-crypto-scan, safe-module-scan, selfdestruct-scan, signature-scan, stuck-value-scan,
  tba-scan, token-standard-scan, transient-scan, xerc20-scan

test_evm_precision.py:194-203 `test_required_passes_are_real_tools` only checks REQUIRED ⊆ tools and REQUIRED ⊆ case shapes; there is no `assert REQUIRED | UNEXERCISED == set(registered_tools())`.

Cross-check with corpus traversal: re-importing every pass module under a fresh coverage session and running `scan_all.run_findings(CLEAN)` gives callback-auth-scan 26%, transient-scan 27%, fiat-shamir-scan 35%, safe-module-scan 36%, erc2771-scan 43%, selfdestruct-scan 43% of statements executed — i.e. the clean corpus barely enters their detection logic.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Add `assert REQUIRED | UNEXERCISED == set(registered_tools()) | {"reentrancy"}` to `test_required_passes_are_real_tools` so a new `_PASSES` row must be classified as REQUIRED (with a recall case + clean-corpus surface) or explicitly UNEXERCISED with a written reason.

---

### 23. [P3 evm-clean] The 25-contract `CLEAN` corpus that drives the zero-false-positive floor is missing most mainstream idiomatic

**File:** `tests/evm_clean.py:58`

**Claim.** The 25-contract `CLEAN` corpus that drives the zero-false-positive floor is missing most mainstream idiomatic Solidity shapes, so whole detector families are never traversed and their false positives cannot be caught by `test_evm_precision`.

**Failure scenario.** A detector fires on canonical OpenZeppelin AccessControl, a UUPS proxy, a Merkle distributor, an ERC-2612 permit, an ERC-2771 forwarder, a `.code.length` EOA check, or an `unchecked {}` block. `test_evm_precision.py::test_no_findings_on_clean_corpus` reports ZERO findings and stays green, because none of those shapes exist in the corpus — exactly the mechanism by which the already-known signature-scan / encoding-scan / transient-scan / randomness-scan / l2-scan / async-vault-scan / rounding-scan false positives shipped.

**Evidence.**

````
$ python -c "import re; from tests.evm_clean import CLEAN; s='\n'.join(CLEAN); ...regex probe per idiom..."
ABSENT (0 hits) — in addition to the already-known OZ EIP-712 / EIP-1153 transient / ERC-2612 `_useNonce`:
  AccessControl:            hasRole|_grantRole|onlyRole|DEFAULT_ADMIN_ROLE|bytes32 public constant *_ROLE
  Proxy / UUPS / ERC-1967:  UUPS|_authorizeUpgrade|ERC1967|delegatecall|BeaconProxy|TransparentUpgradeable
  Merkle distributor:       MerkleProof|merkleRoot
  Flash-loan receiver:      flashLoan|onFlashLoan|IERC3156
  L2 messenger:             CrossDomainMessenger|xDomainMessageSender|L1Block|aliased
  ERC-2612 / Permit2:       permit\s*\(  |  Permit2
  ERC-3009:                 WithAuthorization
  ERC-2771 forwarder:       trustedForwarder|_msgSender|_msgData|ERC2771
  xERC20:                   xERC20|mintingMaxLimit|burningCurrentLimit
  ERC-6551 TBA:             6551|TokenBound
  Safe module:              execTransactionFromModule|enableModule|GuardManager
  ERC-6900 plugin:          6900|installPlugin|IPlugin
  ERC-7739 / ERC-6492:      7739|6492|TypedDataSign|personal_sign
  ZK verifier / transcript: verifyProof|Groth16|PlonK|transcript|challenge
  crypto precompiles:       pairing|ecAdd|ecMul|modexp  (only a bare `ecrecover(` exists)
  selfdestruct:             selfdestruct
  CREATE2 / Clones:         create2|Clones|cloneDeterministic|salt
  multicall / batch delegatecall: multicall|delegatecall
  Uniswap V2/V3 TWAP:       slot0|observe(|consult(
  EOA check:                .code.length|isContract|extcodesize
  unchecked block:          unchecked {
  custom error declaration: ^\s*error \w+(
  NatSpec:                  @notice|@dev|@param
  try/catch:                try |catch 
  CCIP / Wormhole / Axelar: ccipReceive|Wormhole|Axelar
  library / abstract contract declarations
  a real ERC-20 implementation: function transfer|approve|transferFrom(
  staticcall

Cross-check: 17 `_PASSES` detectors have NEITHER a `_benchmark_corpus` seed NOR a clean-corpus recall case — aa-ext-scan, account-sig-scan, accrual-scan, attested-settlement-scan, callback-auth-scan, checkpoint-scan, encoding-scan, erc2771-scan, erc3009-scan, fiat-shamir-scan, precompile-crypto-scan, safe-module-scan, stuck-value-scan, tba-scan, token-standard-scan, transient-scan, xerc20-scan.
````

**Severity:** high · **Verification:** reproduced (single-pass)

**Suggested fix.** Grow `CLEAN` with defensively-written contracts carrying the absent surfaces (an AccessControl-gated config module, a UUPS implementation with `_authorizeUpgrade`, an OZ Merkle distributor, an ERC-3156 flash-loan receiver, an Optimism L2 messenger consumer with `AddressAliasHelper`, an ERC-2612 permit + Permit2 spender, an ERC-2771-aware contract, an xERC20 lockbox, a Safe module, an ERC-6551 account, a Groth16 verifier with a bound transcript, a Clones factory, a `.code.length` EOA guard, an `unchecked {}` gas-safe loop, NatSpec + custom errors), and add matching `RecallCase` rows in `tests/test_evm_corpus_recall.py` so each new shape is proven load-bearing.

---

### 24. [P3 standard-static-analyzers] `_strip_comments` is not string-literal aware, so a `//` inside a Solidity string literal truncates the rest

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:1462`

**Claim.** `_strip_comments` is not string-literal aware, so a `//` inside a Solidity string literal truncates the rest of that line, unbalancing braces and silently dropping whole contracts from the reentrancy-lock analysis.

**Failure scenario.** A contract with a URL/IPFS string literal on the same line as a closing brace (one-line `tokenURI` returning `abi.encodePacked("https://…", id)`) makes `_RE_COMMENT` eat to end-of-line, removing the closing `}`; `_extract_contract_blocks` finds zero contracts and `scan_reentrancy_lock_scope` returns an empty `ReentrancyLockScope`, dropping a critical `unguarded-external-call` on a sibling `withdraw()`.

**Evidence.**

````
REPRODUCED. `_RE_COMMENT = r"//[^\n]*|/\*.*?\*/"` (line 1407) is applied to raw source at 1917 (`src = _strip_comments(raw)`), with no string-literal masking (unlike the repo's own `_solparse.strip_noncode`). Ran the stripper on a one-line tokenURI: `function tokenURI(uint256 id) external view returns (string memory) { return string(abi.encodePacked("https://api.example.com/", id)); }` → stripped output ends `...abi.encodePacked("https:` — the function's `{`/`}` pair and `)` are gone. `_extract_contract_blocks` then returns `[]`. End-to-end on two repos identical except for that line:
  r1 (with "https://…"): `[3.1.1] no contracts found` → unguarded=[] vulns=[]
  r2 (same code, "api.example.com/"): `[3.1.1] done: … unguarded=1 … lock vulns=1` → unguarded=['withdraw()'], vulns=[('unguarded-external-call','critical','withdraw()')]
So a genuine critical unguarded-external-call on the sibling `withdraw()` is silently lost. Not pinned by any test (tests/test_standard_static_analyzers.py: 250 passed). Severity downgraded from high to medium: damage only materialises when the `//`-bearing literal precedes a brace/paren on the same line; a `"https://…"` on its own statement line only loses the tail of that line.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace `_strip_comments` with the module-wide `_solparse.strip_noncode` (length-preserving, string-aware) so comment removal cannot eat string contents and byte offsets stay exact.

---

### 25. [P3 standard-static-analyzers] `_RE_STATE_WRITE` matches any assignment including local-variable declarations, so `state_writes` is

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:1428`

**Claim.** `_RE_STATE_WRITE` matches any assignment including local-variable declarations, so `state_writes` is populated with locals — producing `critical` unguarded-external-call and `high` cross-function-reentrancy findings on stateless code.

**Failure scenario.** A stateless router whose only assignment is the local `uint256 amtOut = quote(amtIn);` is reported as `unguarded-external-call` at risk `critical`; symmetrically, same-named locals in a guarded and an unguarded function yield a `high` SharedStateConflict on a storage slot that does not exist.

**Evidence.**

````
REPRODUCED, both halves.
(a) Stateless router with NO state variables at all:
`contract Router { function swap(address token, uint256 amtIn) external returns (uint256) { uint256 amtOut = quote(amtIn); IERC20(token).transfer(msg.sender, amtOut); return amtOut; } function quote(uint256 x) internal pure returns (uint256) { return x; } }`
→ `unguarded-external-call critical Router swap() | Router.swap() makes external call without reentrancy guard while writing state (amtOut)`.
(b) Two locals both named `amount`, one in a `nonReentrant` function, one not:
→ `CONFLICT amount high | Vault.totalAssets() modifies amount without reentrancy guard — cross-function reentrancy via callback in unguarded path`.
`_RE_STATE_WRITE` (1427-1429) has no declaration/`storage`-scope awareness; the only filters are the 24-name `_NON_STATE_VARS` blocklist and `var[0].isupper()` (1528), neither of which excludes `amtOut`/`amount`. Grepped consumers: `lockVulnerabilities`/`sharedStateConflicts` are read only by `render.py:1501-1543`, i.e. they go straight into the rendered artefact — they are NOT filtered by `fp_classification`/`triage_workflow`, so nothing downstream suppresses this. Not in `scan_all._PASSES` (this is not a `*_scan` module), so the zero-FP floor does not formally apply — hence medium, not high, but a `critical`-labelled finding on a contract with zero storage is a genuine detector-quality defect.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Only record a write when the LHS identifier resolves to a contract-level state variable — collect declared state-variable names from the contract body outside function bodies and intersect `state_writes` with that set, and skip assignments preceded by a type keyword (declaration form).

---

### 26. [P3 standard-static-analyzers] `_RE_FUNC_SIG` fails to match a function whose modifier takes a nested-paren argument

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:1419`

**Claim.** `_RE_FUNC_SIG` fails to match a function whose modifier takes a nested-paren argument (`onlyRole(keccak256("X"))`), contradicting the comment at 1413-1417 that claims parameterized-modifier support for exactly the AccessControl case.

**Failure scenario.** `function payout(address to, uint256 amt) external onlyRole(keccak256("PAY")) { balances[to] -= amt; (bool ok,) = to.call{value: amt}(""); require(ok); }` is invisible to `_parse_functions`, so its unguarded external call with a state write is never reported.

**Evidence.**

````
REPRODUCED. The modifier-argument group is `\([^)]*\)` (line 1420), which cannot span an inner `)`. Same contract body, only the modifier varies:
  external onlyRole(PAYER_ROLE)              → funcs=['payout'] vulns=['payout()']
  external onlyRole(keccak256("PAY"))        → funcs=[] vulns=[]
  external onlyRole(keccak256(bytes("PAY"))) → funcs=[] vulns=[]
The contract block itself is still extracted; only the function is lost, so it appears in neither `guarded` nor `unguarded`, contributes no `state_writes`, and its unguarded external call is never reported. `onlyRole(keccak256("…_ROLE"))` is a standard OpenZeppelin AccessControl idiom, and the code comment at 1413-1417 explicitly names this case as the reason the group exists — so this is a documented-intent failure, not out of scope.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Match the modifier argument with a nesting-tolerant group (one level: `\((?:[^()]|\([^()]*\))*\)`) — or, better, locate the signature's terminating `{` by balanced-paren scanning instead of a single regex (which would also fix the backtracking defect at line 1420).

---

### 27. [P3 fp-classification] 3.2.3 re-applies the blanket (empty-context) static FP rules with no severity gate, dismissing Medium

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:635`

**Claim.** 3.2.3 re-applies the blanket (empty-context) static FP rules with no severity gate, dismissing Medium findings that 3.2.1's `_is_informational` gate deliberately preserved as suspicious.

**Failure scenario.** A Medium `outdated-pragma` (pragma_scan, in `scan_all._PASSES`, severity "medium"/confidence "high", rationale "pre-0.8 compiler allowed; arithmetic has no built-in overflow checks") or a Medium `jumpdest-dead-code` (bytecode_evm_analysis, >3 unreachable JUMPDESTs) survives 3.2.1 as `suspicious`, then 3.2.3 blanket-dismisses it via `_STATIC_FP_RULES` rows `("pragma","")` / `("dead-code","")` as "informational". Severity is unrecoverable at 3.2.3 because `SuspiciousItem` carries no severity field.

**Evidence.**

````
REPRODUCED end-to-end. Ran run_triage_workflow then run_fp_classification on two Medium findings:
  3.2.1 suspicious: [('jumpdest-dead-code','high/medium finding'), ('outdated-pragma','high/medium finding')]; 3.2.1 dismissed: []
  3.2.3 suspicious: []; 3.2.3 dismissed: [('jumpdest-dead-code','Dead code detection — informational'), ('outdated-pragma','Pragma-related finding — informational')]
Read triage_workflow.py:569-577 — `if fp_reason and _is_informational(f)` is the only path that dismisses on `_FP_RULES` for a High/Medium item; the `elif fp_reason` at :624 sits after `elif sev_rank <= 1` so it is unreachable for rank<=1. fp_classification.py:635 calls `classify_static_fp` unconditionally with no severity input. `_STATIC_FP_RULES` (fp_classification.py:59-80) duplicates `_FP_RULES` (triage_workflow.py:323-341) verbatim for the 14 shared rows, so the gate is silently undone.
Producer severities confirmed by reading source: pragma_scan.py:322-326 `_META = {"outdated-pragma": ("medium","high")}`; bytecode_evm_analysis.py:2111 `severity = "Medium" if len(unreachable_jds) > 3 else "Low"`. scan_all.py:46 registers `pragma-scan` in `_PASSES`.
Not pinned by any test: `pytest tests/test_fp_classification.py tests/test_triage_workflow.py tests/test_triage_output.py -q` -> 364 passed; grep of tests/test_fp_classification.py for dead-code/pragma shows only detector-name-level assertions (lines 120,132,478,510), none asserting a Medium item is dismissed.
Derated from claimed 'high' to medium: the concrete lost findings are Medium-severity compiler-safety / dead-code classes, not High/Critical exploitable bugs.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Propagate the finding's severity rank onto `SuspiciousItem` (or a side-table like `susp_severity_rank`) into 3.2.3, and gate the blanket (empty-`ctx_pattern`) rows of `_STATIC_FP_RULES` on informational/optimization severity exactly as triage_workflow.py:570 does. Alternatively make 3.2.3 import `_FP_RULES` from triage_workflow so the two tables cannot diverge, and apply the same `_is_informational` precondition.

---

### 28. [P3 triage-workflow] `_matches_risk_cluster` promotes on a single >3-char token from a risk-cluster description, so ordinary

**File:** `src/audit_core/phases/p3_automated_triage/triage_workflow.py:410`

**Claim.** `_matches_risk_cluster` promotes on a single >3-char token from a risk-cluster description, so ordinary English words turn Informational/Optimization findings into priority-1 confirmed leads that nothing downstream can demote.

**Failure scenario.** Phase-2 `boundary_analysis` emits the cluster `Composability risk` / "External position or strategy can change behaviour or become insolvent" and `Vault accounting` / "Share price manipulation during deposits and withdrawals". Any finding whose detector+description contains one of `behaviour`, `change`, `during`, `position`, `strategy`, … matches, and `run_triage_workflow` takes the `if cluster or …` branch (line 592) before any severity check. The lead is then pinned: fp_classification.py:680 keeps any `matchesRiskCluster` lead confirmed, and `build_review_queue_additions` emits it at `priority: 1`.

**Evidence.**

````
REPRODUCED. With the verbatim boundary_analysis.py:158-163 cluster text:
  _matches_risk_cluster({'detector':'missing-natspec','description':'function `name` has no NatSpec documentation describing behaviour'}) -> 'Composability risk'
  _matches_risk_cluster({'detector':'gas-optimization','severity':'Optimization','description':'cache array length to avoid repeated SLOAD during the loop'}) -> 'Vault accounting'   (matched on the word "during")
  _matches_risk_cluster({'detector':'event-missing','description':'state change not accompanied by an event'}) -> 'Composability risk'
Full chain run_triage_workflow -> run_fp_classification -> run_triage_output -> build_review_queue_additions:
  3.2.1 confirmed: [('event-missing','Composability risk'), ('missing-natspec','Composability risk'), ('gas-optimization','Vault accounting')]
  after 3.2.3 confirmed: unchanged (all three)
  rq additions: [{'priority': 1, 'entryPoint': 'src/Token.sol:9', 'reason': "matches risk cluster 'Composability risk'; … (line 3); matches risk cluster 'Vault accounting' (line 7)", 'source': 'triage-confirmed'}]
Read lines 391-413: `terms` is `description.lower().split()` plus the risks/relatedBoundaries strings; the only filter is `len(term) > 3`. The repo already recognises this failure mode elsewhere and set a much stricter bar: `classify_flow_spec_fp` uses `len(t) > 4` AND `_FLOW_SPEC_MIN_OVERLAP = 3` with an explicit #1850 comment that a 2-token overlap caused a wrong verdict. Not pinned by a passing test (364 passed on the three test files with this behaviour present, but no test asserts a single-common-word promotion is intended).
Severity kept at medium: the consequence is triage noise / a polluted priority-1 review queue, not a missed vulnerability.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Mirror the `classify_flow_spec_fp` bar: drop stop-words, require token length > 4 and >=2-3 distinct token overlaps before returning the cluster name, or match only the cluster `name` and the `risks`/`relatedBoundaries` entries as whole phrases rather than splitting `description` into single words. Also gate the `if cluster or …` promotion on severity so an Informational/Optimization finding cannot become a priority-1 confirmed lead.

---

### 29. [P3 triage-output] `run_phase3_synthesis` writes `raw/phase3-synthesis.txt` (never `phase3-synthesis.json`) and has zero

**File:** `src/audit_core/phases/p3_automated_triage/triage_output.py:625`

**Claim.** `run_phase3_synthesis` writes `raw/phase3-synthesis.txt` (never `phase3-synthesis.json`) and has zero callers, so the artifact Phase 4 declares as an input is never produced.

**Failure scenario.** `phase_inputs.py:124` declares `Artifact("phase3_synthesis", "p3_automated_triage", "phase3-synthesis.json")`; `cli.py:5040` and `mcp_server.py:2505` load that exact path with comments "phase3-synthesis feeds the 4A.6 bridge (else synthesisLeads stay empty)" (#1287) and "…else they take the degraded raw-triage path" (#1081). The only producer is `run_phase3_synthesis`, whose persist step is `save_raw(output_dir, "phase3-synthesis", …)` — runner.py:63-69 writes `<output_dir>/raw/<name>.txt` — while the next line logs "phase3-synthesis.json written". Every run therefore takes the p4 degraded fallback.

**Evidence.**

````
CONFIRMED by grep + execution.
$ grep -rn "run_phase3_synthesis" --include=*.py .  ->  single hit: src/audit_core/phases/p3_automated_triage/triage_output.py:429 (the def). No CLI subcommand, no MCP tool, no test.
$ grep -rn "phase3-synthesis|phase3_synthesis" over py/md/json -> only READERS (cli.py:5038-5040, mcp_server.py:2503-2505, phase_inputs.py:124, p4 semi_automated_review / automated_review_prep params) plus this def. No writer anywhere.
Executed `run_phase3_synthesis({},{},{},{},{},{},{}, output_dir=tmpdir)`:
  log: "[3.2.4] phase3-synthesis.json written"
  files on disk: raw/, raw/phase3-synthesis.txt
  (tmp/phase3-synthesis.json).exists() -> False
Read runner.py save_raw: `(raw_dir / f"{name}.txt").write_text(content)` with `raw_dir = output_dir / RAW_DIR_NAME`.
Read cli.py:5033-5049 — the reader degrades gracefully (`if syn_path.exists()`), so this is a permanent silent degradation, not a crash. Severity medium confirmed: two p4 features (4A.6 synthesisLeads bridge, 4B.4/4B.6 priority queue) are permanently dead, but the pipeline still completes.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Emit the artifact properly — `(output_dir / "phase3-synthesis.json").write_text(json.dumps(result, indent=2))` (keep `save_raw` only for a human summary) — and wire `run_phase3_synthesis` into the p3 CLI subcommand and the MCP `triage_workflow` tool after 3.2.4, or delete the function and the p4 reader if the synthesis step is genuinely obsolete.

---

### 30. [P3 process-defect-scan] The `*/` branch of `_natspec_block_above` never stops at a blank or non-comment line, so it absorbs arbitrary

**File:** `src/audit_core/phases/p3_automated_triage/process_defect_scan.py:201`

**Claim.** The `*/` branch of `_natspec_block_above` never stops at a blank or non-comment line, so it absorbs arbitrary preceding source up to the previous `/*`/`/**` opener, silently suppressing both 36.6 and 36.5.

**Failure scenario.** Any file where a public function with no NatSpec (or an undocumented dangerous construct) is preceded — anywhere above, across blank lines and whole function bodies — by a line ending in `*/` and, further up, by any `@notice`/`@dev`/`/**`. The declaration is treated as documented and 36.5/36.6 are silently dropped.

**Evidence.**

````
CONFIRMED by execution. Read lines 175-210: the docstring promises "Any non-comment or blank line directly above the declaration breaks the block", but the `s.endswith("*/")` branch (198-209) sets `block=[s]` then walks `k=j-1` downward with only `if bs.startswith("/**") or bs.startswith("/*"): break` as a stop condition — no blank-line and no non-comment guard, unlike the `///` branch at 192-197. A one-line `/* … */` satisfies both `endswith("*/")` and would satisfy the break, but the break is only tested for lines *above* line j, so the walk always continues past it.

Run 1 (36.6):
$ python -c "...natspec_findings([('T.sol', src)])..." with src=
  contract C {\n    /// @notice Documented.\n    function documented() external {}\n\n    /* plain note */\n    function undocumented() external {}\n}
Output:
  findings: []
  block above undocumented: 'contract C { /// @notice Documented. function documented() external {}  /* plain note */'
So the returned "NatSpec block" contains the whole preceding contract body; it matches `_NATSPEC_TAG_RE` via the *other* function's `@notice`, and `undocumented()` gets no 36.6.

Run 2 (36.5 + 36.6 together): a contract whose `probe()` carries `/** * @dev deliberate assembly for gas. */` and whose `raw()` carries only `/* plain note */` + `assembly { v := sload(1) }`:
  construct: []
  natspec: []
Run 3 (control — same `raw()` with the earlier documented function deleted):
  construct: [('process-defect-36.5', 3)]
  natspec: [('process-defect-36.6', 3)]
So both findings are suppressed purely by the presence of an earlier, unrelated documented function.

Not pinned: `python -m pytest tests/test_process_defect_scan.py -q` → all pass, so this is a coverage gap.

Severity re-derived down from the claimed "high" to medium: process_defect_scan is one of the seven `_INTENTIONALLY_UNREGISTERED` modules (not in `scan_all._PASSES`), and its findings are informational/low certification rows — so the consequence is missed documentation findings in an opt-in standalone pass, not a missed vulnerability.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** In the `*/` branch, mirror the `///` branch's discipline: stop the upward walk at the first blank line or first line that is not a comment continuation (reuse `_COMMENT_LINE_RE`, already defined at line 303), and short-circuit when `s` itself both starts with `/*` and ends with `*/` (a complete one-line block).

---

### 31. [P3 token-assumptions] `_TOKEN_OP_RE`'s `\btransfer\s*\(` also matches the 1-arg native-ETH send `payable(x).transfer(amount)`, so

**File:** `src/audit_core/phases/p3_automated_triage/token_assumptions.py:45`

**Claim.** `_TOKEN_OP_RE`'s `\btransfer\s*\(` also matches the 1-arg native-ETH send `payable(x).transfer(amount)`, so `hardcoded-decimals` fires on pure-ETH functions — an FP inside the curated zero-false-positive `scan_all` aggregate.

**Failure scenario.** A wei-denominated ETH payout — `require(amount <= 1e18); payable(msg.sender).transfer(amount);` — yields `token-scan | hardcoded-decimals`, a decimals-mismatch warning on a function that touches no token at all.

**Evidence.**

````
CONFIRMED by execution, and the `_PASSES` reachability objection does NOT apply. `scan_all._PASSES` entry 31 (scan_all.py:59) is `("token-scan", "token_signature_scan", "token_findings")`, and `token_signature_scan.py:21` imports `find_token_issues` from `token_assumptions`, calling it at line 48 — so this module IS inside the curated aggregate that tests/test_evm_precision.py holds to zero findings.

$ python (scan_all.run_findings) on:
  // SPDX-License-Identifier: MIT
  pragma solidity ^0.8.20;
  contract Payout {
      function withdrawEther(uint256 amount) external {
          require(amount <= 1e18, "too much");
          payable(msg.sender).transfer(amount);
      }
  }
Output:
  gas-scan | fixed-gas-stipend medium line 7
  pragma-scan | floating-pragma low line 2
  token-scan | hardcoded-decimals low line 5
No ERC-20 is involved; ETH is always 18 decimals, so the emitted rationale ("a token with different decimals (USDC is 6) skews the math, read decimals()") is definitionally inapplicable. The other two findings are legitimate.

The inconsistency is internal to the file: shape 1 (line 157) explicitly excludes the 1-arg ether send via `_has_top_level_comma`, with a comment at lines 18-22 explaining exactly this distinction; shape 4 (lines 202-208) applies no such filter and matches on the raw regex.

Not filtered downstream and not pinned: `python -m pytest tests/test_token_assumptions.py tests/test_evm_precision.py tests/test_scan_all.py -q` → all pass (the clean corpus simply never pairs `payable(...).transfer(...)` with a `1e18`/`1e6` literal in one body).

Severity held at medium: it is a genuine breach of the repo's stated zero-FP floor for a detector inside `_PASSES`, but the emitted finding is `low` severity / `low` confidence and needs the scale literal co-located, so the noise volume is modest.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** In shape 4 (line 203), reuse the existing `_TRANSFER_CALL_RE` + `_match_paren` + `_has_top_level_comma` machinery instead of `_TOKEN_OP_RE`, so a 1-arg `.transfer(amount)` ether send does not count as a token op — the same filter shape 1 already applies at line 157.

---

### 32. [P3 custom-pattern-matching] None of the three tool wrappers here populate `StaticAnalysisRun.returnCode`/`status`/`error`, so a tool that

**File:** `src/audit_core/phases/p3_automated_triage/custom_pattern_matching.py:593`

**Claim.** None of the three tool wrappers here populate `StaticAnalysisRun.returnCode`/`status`/`error`, so a tool that failed is recorded as a clean `status="ok"` 0-finding run and `triage_workflow._static_analysis_degraded` reports the analysis as non-degraded.

**Failure scenario.** CodeQL is on PATH but `codeql database create` exits non-zero (target won't compile). `run_codeql` returns `StaticAnalysisRun(tool="codeql", …, findings=[])` with `returnCode=None, status="ok", error=""`; Phase 3.2 treats the crashed analyzer as a genuinely clean scan and proceeds to triage/severity with zero findings and no degradation flag.

**Evidence.**

````
CONFIRMED by execution.

Read: `StaticAnalysisRun` (models.py:2227-2237) carries `returnCode: int|None = None`, `status: str = "ok"`, `error: str = ""`, documented as #1027. Its sibling `standard_static_analyzers.py` has `_run_meta()` (line 247) and uses it 18 times (`grep -c "_run_meta(" → 18`). `grep -n "_run_meta|returnCode|status=" custom_pattern_matching.py` → **zero hits**: `run_semgrep_category` (470-475), `run_slither_custom_detector` (539-544) and all three `run_codeql` returns (574-576, 593-595, 605-610) construct the run with only tool/command/pathFilters/findings.

$ python (stubbing `C.run` to a result with returncode=1, stderr="codeql: fatal error"):
  [3.1.2] codeql database create failed (exit 1)
  codeql | returnCode= None status= ok error= '' findings= 0
  semgrep-custom/bridge | returnCode= None status= ok error= '' findings= 0
  slither-custom/audit-core-callback-auth | returnCode= None status= ok error= '' findings= 0
  degraded? False
So `run_codeql` *detects* the non-zero exit and logs it (line 573/592) but throws the signal away, and `triage_workflow._static_analysis_degraded` (lines 181-199, which keys on `r.get("status","ok") == "error"`) reports non-degraded. The in-file comment at lines 578-580 names exactly this hazard ("would otherwise be recorded as a clean 0-finding run") — the guard was added but the status field was never wired.

Not pinned: `python -m pytest tests/test_custom_pattern_matching.py -q` → all pass.

Severity medium, not high: in a normal pipeline `standard_static_analyzers` also contributes `status="ok"` runs, so `_static_analysis_degraded`'s `all(...)` would be False regardless; the concrete loss is that the per-run failure reason never reaches static-analysis.json, and a custom-analyzer-only run is mis-read as clean.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Import `_run_meta` from `standard_static_analyzers` (already the source of `_as_dict`/`_as_str`/`_normalize_severity` at lines 22-26) and spread it into all five `StaticAnalysisRun(...)` constructions: `**_run_meta(result, parsed_ok=bool(findings))` for semgrep/slither, and `**_run_meta(result)` on the two codeql early-return paths.

---

### 33. [P3 spec-conformance-scan] The `natspec-access-contradiction` loop matches `function <name>(` against the RAW line instead of the

**File:** `src/audit_core/phases/p3_automated_triage/spec_conformance_scan.py:250`

**Claim.** The `natspec-access-contradiction` loop matches `function <name>(` against the RAW line instead of the comment-stripped line, so a comment that merely mentions a function is treated as a declaration and yields a spurious finding anchored to the comment.

**Failure scenario.** Any NatSpec `@dev` line that references another function by name (`@dev mirrors function configure() on the peer chain`) above a documented, access-controlled function produces an extra `natspec-access-contradiction` anchored to the comment line, whose `snippet` is the *mentioned* function name — which need not exist anywhere in the codebase.

**Evidence.**

````
CONFIRMED by execution, and worse than claimed. Read lines 246-266: `code = strip_noncode(raw)` is computed, but the loop at 249 iterates `raw_lines` and searches `_FUNC_RE` against the raw line; only `_signature_span` (259) uses `code_lines`.

Run A (the claimed duplicate):
  contract C {
      /// @notice Only the owner may configure the vault.
      /// @dev mirrors function configure() on the peer chain
      function configure(uint256 x) external onlyManager { y = x; }
  }
→ natspec-access-contradiction 3 'configure'
  natspec-access-contradiction 4 'configure'
Line 3 is `    /// @dev mirrors function configure() on the peer chain` — a comment, not a declaration. `_signature_span(code_lines, 2)` starts on the blanked comment line and walks forward up to 6 lines (line 207 loop) until it finds `{`, picking up the *real* signature, so `enforced` is non-empty and the finding is emitted.

Run B (strictly worse — a fabricated finding, not just a duplicate): same shape but the comment names a function that does not exist in the file:
      /// @notice Only the owner may pause.
      /// @dev unlike function configure() which the manager owns
      function pause() external onlyManager { p = true; }
→ natspec-access-contradiction 3 'configure'
  natspec-access-contradiction 4 'pause'
The line-3 finding's `snippet` names `configure`, a function declared nowhere in the source, and its rationale asserts a contradiction about it.

The module already applies the raw-vs-stripped discipline on the enforcement side (comment at lines 243-245: "enforcement is read from the signature with comments/strings blanked so a modifier name inside a comment is not mistaken for real enforcement") — the declaration side was missed. The sibling module handles the identical hazard deliberately: `tests/test_process_defect_scan.py:261::test_natspec_ignores_function_keyword_in_comment`. `grep` of tests/test_spec_conformance_scan.py shows no analogous case; `python -m pytest tests/test_spec_conformance_scan.py -q` passes.

Severity medium (kept): spec_conformance_scan is outside `_PASSES` so the zero-FP floor does not bind, but it emits `medium`/`medium` findings into triage, and Run B shows the FP can name a nonexistent function — actively misleading, not merely duplicative.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Iterate `code_lines` for the declaration search (`fm = _FUNC_RE.search(code_lines[i])`) while keeping `_preceding_doc(raw_lines, i)` for the doc side — the same split the file already documents at lines 243-245.

---

### 34. [P3 token-assumptions] The `fee-on-transfer` shape keys on the literal substring `"transferFrom("`, which never matches

**File:** `src/audit_core/phases/p3_automated_triage/token_assumptions.py:213`

**Claim.** The `fee-on-transfer` shape keys on the literal substring `"transferFrom("`, which never matches `safeTransferFrom(` (capital T), so the idiomatic SafeERC20 form of exactly the bug the module docstring promises to catch is missed.

**Failure scenario.** `IERC20(asset).safeTransferFrom(msg.sender, address(this), amount); shares[msg.sender] += amount;` — the canonical fee-on-transfer accounting bug written the recommended way — produces no `fee-on-transfer` finding from any Phase-3 detector.

**Evidence.**

````
CONFIRMED by execution, and no sibling detector covers it.

Line 213: `if ("transferFrom(" in body and "balanceOf(" not in body and _CREDIT_RE.search(body)):`. `"transferFrom("` (lowercase t) is not a substring of `safeTransferFrom(` (capital T).

$ python:
  contract Vault { mapping(address=>uint256) public shares; address asset;
      function deposit(uint256 amount) external {
          IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
          shares[msg.sender] += amount;
      } }
  safe: []
  raw : ['unchecked-transfer', 'fee-on-transfer']
Replacing only `safeTransferFrom` → `transferFrom` makes it fire, isolating the substring test as the sole cause.

In scope per the docstring (lines 3-7): "fee-on-transfer or rebasing tokens that break amount accounting when code credits the stated amount instead of the measured balance delta. This source-level pass flags both." No stated exclusion for the SafeERC20 form — and SafeERC20 does not mitigate fee-on-transfer at all (it only fixes missing-return), so the skip is not defensible on semantics. The module's own `unchecked-transfer` rationale pushes users toward SafeERC20, i.e. toward the form this shape cannot see.

Not covered by a sibling: full `scan_all.run_findings` on the SafeERC20 version yields only `nft-scan erc721-safemint-reentrancy` — no fee-on-transfer/accounting finding. `grep -rn "fee-on-transfer" src/audit_core/phases/p3_automated_triage/*.py` shows the only other producers are the metadata table in token_signature_scan.py:28 and an unrelated lowlevel_scan rationale string.

Not pinned: `python -m pytest tests/test_token_assumptions.py -q` → all pass.

Severity medium (kept): a documented-scope miss on the dominant real-world spelling, but a false negative in an advisory-quality shape rather than a wrong assertion.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace the substring test with a regex, e.g. `re.search(r"\\b(?:safe)?[Tt]ransferFrom\\s*\\(", body)`, and apply the same widening to the `tf_lines` ERC-721 exclusion list at line 219 so NFT `safeTransferFrom` moves stay excluded.

---

### 35. [P3 reentrancy-pass] `_makes_external_call` consults ONLY the call graph when `facts` is supplied, while

**File:** `src/audit_core/phases/p3_automated_triage/reentrancy_pass.py:205`

**Claim.** `_makes_external_call` consults ONLY the call graph when `facts` is supplied, while `_writes_after_external_call` (line 237) checks the source first — so in the graph-backed CLI/MCP path a low-level `.call` cross-function reentrancy is silently dropped while read-only reentrancy on the same code still fires.

**Failure scenario.** A repo whose graph-analysis.json contains at least one externalCall edge (so cli._cmd_reentrancy / mcp_server.reentrancy do NOT fall back to facts=None) but whose `withdraw()` uses a raw `msg.sender.call{value:}("")` — that function is absent from `facts.external_call_functions` (graph_analysis.py:684-693 builds externalCalls only from call-graph edges whose target contract is out of scope, and the source-level fallback's `\b(\w+)\s*\(` never produces an edge for `.call{...}(...)`), so `_makes_external_call` returns False and cross-function reentrancy is suppressed.

**Evidence.**

````
Read lines 202-206 (`if facts is not None: return _short(func.name) in facts.external_call_functions`) vs 237-243 (`call = _EXTERNAL_CALL_RE.search(func.body); if call: ... elif facts is not None and ...`). Reproduced: contract V with `withdraw()` doing `msg.sender.call{value:amt}("")` then `bal[msg.sender] -= amt`, sibling writer `transferTo`, view `balanceOf`, plus `sync()` calling `IOracle(oracle).refresh()`. With artefact `{'callGraph':{'externalCalls':[{'fromFunction':'V.sync()','toFunction':'IOracle.refresh()'}],...}}` -> `graph ext set: frozenset({'sync'})`; `with graph : [(READ_ONLY,'balanceOf','withdraw')]`; `without : [(READ_ONLY,'balanceOf','withdraw'), (CROSS_FUNCTION,'withdraw','transferTo')]`. Also checked the callers: cli.py:3296-3298 and mcp_server.py:2212-2214 both only null out facts when `not facts.external_call_functions`, i.e. only when the graph has ZERO external calls. Checked this is not intended/pinned: I patched `_makes_external_call` to a union (`graph OR source`) and ran `pytest tests/ -k reentran` -> `210 passed, 4 skipped` — no existing test pins the exclusive behaviour, and line 32-34's own comment (#1026) says `_EXTERNAL_CALL_RE` was widened precisely 'so the offline (no call-graph) path matches the graph-backed one'.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Make the graph additive rather than authoritative: `return (facts is not None and _short(func.name) in facts.external_call_functions) or bool(_EXTERNAL_CALL_RE.search(func.body))`, matching `_writes_after_external_call`'s source-first-then-graph fallback.

---

### 36. [P3 reentrancy-pass] `_write_re`'s assignment alternative allows only ONE `[...]` index before the write operator, so a nested

**File:** `src/audit_core/phases/p3_automated_triage/reentrancy_pass.py:224`

**Claim.** `_write_re`'s assignment alternative allows only ONE `[...]` index before the write operator, so a nested (2-D) mapping write — `allowance[o][sp] = v`, `userInfo[pid][user] -= amt` — is never recognised as a state write by either reentrancy detector.

**Failure scenario.** A MasterChef/allowance-shaped contract with `mapping(uint256 => mapping(address => uint256)) public userAmount;` that does `msg.sender.call{value: amount}("")` and then `userAmount[pid][msg.sender] -= amount`, plus a public view getter and a sibling writer, produces ZERO findings; the identical contract with a 1-D mapping produces both the read-only and the cross-function finding.

**Evidence.**

````
Regex level: `python -c "import re; from ...reentrancy_pass import _write_re; ..."` gives `'allowance[o][sp] = v' False`, `'a[i][j] += 1' False`, `'userAmount[pid][msg.sender] -= amount' False`, while `'balances[a] = x' True` and `'positions[id].debt += y' True`. Line 224-225 is `rf"|\b{v}\b\s*(?:\[[^\]]*\])?(?:\s*\.\s*\w+(?:\s*\[[^\]]*\])?)*\s*(?:=(?!=)|...)"` — a single optional index group, then only `.member[idx]` chains, never a second bare `[...]`. Whole-pass A/B on the same contract: `_state_vars` correctly finds `{'userAmount'}` in both, but `run_reentrancy_pass` returns `nested findings: []` vs `flat findings: [(READ_ONLY,'pending','userAmount','withdraw'), (CROSS_FUNCTION,'withdraw','userAmount','emergencyWithdraw')]`. So the blindness is `_write_re`, not the state-var extraction.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Allow repeated index groups: change `(?:\[[^\]]*\])?` to `(?:\s*\[[^\]]*\])*` in both the assignment and the `.push`/`.pop` alternatives.

---

### 37. [P3 l2-scan] `_XDOMAIN_READ` matches a function DECLARATION as well as a call, so a bare `ICrossDomainMessenger` interface

**File:** `src/audit_core/phases/p3_automated_triage/l2_scan.py:138`

**Claim.** `_XDOMAIN_READ` matches a function DECLARATION as well as a call, so a bare `ICrossDomainMessenger` interface file — which by construction cannot contain a `msg.sender` guard — produces a HIGH `l2-xdomain-sender-unvalidated` finding.

**Failure scenario.** Every OP-Stack integration repo vendors `interface ICrossDomainMessenger { function xDomainMessageSender() external view returns (address); ... }` under `src/interfaces/`. `\bxDomainMessageSender\s*\(` matches the declaration, the file has no `msg.sender == <messenger>` guard, so the pass reports 'reads xDomainMessageSender() to identify the L1 caller but the file never requires msg.sender == the L2 CrossDomainMessenger' at HIGH severity on a file with zero executable code. The messenger implementation itself (whose `xDomainMessageSender()` getter legitimately has no such guard) is hit the same way.

**Evidence.**

````
Ran `find_l2_issues([('ICrossDomainMessenger.sol', IFACE)])` on exactly the 3-line vendored interface -> `l2-xdomain-sender-unvalidated 5 | function xDomainMessageSender() external view returns (address);`. The snippet in the finding is literally the declaration line, confirming the match is on the header, not a call. Read lines 137-146: the arm is `if not has_messenger_guard: for m in _XDOMAIN_READ.finditer(text)` with no call/declaration discrimination and no `function` look-behind. Confirmed reachability: `gather_sources` (fork_delta.py:652-679) walks `src/` and `contracts/` with `_SKIP_DIRS = {lib, node_modules, out, .git, test, tests, mocks}` — `interfaces/` is not excluded, so vendored interfaces are in scope. Confirmed `l2-scan` IS in `scan_all._PASSES` (scan_all.py:83), so the zero-FP floor applies. `pytest tests/test_l2_detectors.py` passes — nothing pins this.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Skip declaration sites: require the match not be preceded by `function\s+` (negative look-behind, or drop matches whose enclosing token is a `function ... ;` header), and/or skip the whole `interface`/`abstract`-only file, mirroring how sibling passes gate on executable bodies.

---

### 38. [P3 intent-scan] `_REPLAY_BIND_RE` does not recognise two of the four bindings the docstring and the emitted rationale

**File:** `src/audit_core/phases/p3_automated_triage/intent_scan.py:66`

**Claim.** `_REPLAY_BIND_RE` does not recognise two of the four bindings the docstring and the emitted rationale explicitly name — `orderId`, and a consumed-order map whose variable name is not literally `filled`/`used`/`settled`/… — so a correctly replay-protected ERC-7683 settler is still flagged `unbound-settlement-oracle` at HIGH severity.

**Failure scenario.** A settler doing `if (settledOrders[orderId]) revert AlreadySettled(); settledOrders[orderId] = true; require(oracle.isValidated(orderId), "not attested");` — an orderId binding AND a consumed-order map — is reported as having neither.

**Evidence.**

````
Ran `find_intent_issues` on exactly that settler: `unbound-settlement-oracle 11 | oracle` (HIGH per `_META` line 195). Regex probes: `_REPLAY_BIND_RE.search('orderId')` -> False; `('settledOrders[orderId]')` -> False; `('usedOrders[orderId]')` -> False; while `('used[orderId]')` -> True and `('settled[orderId]')` -> True — the alternatives at lines 66-67 are anchored to the exact map names (`settled\s*\[`, `used\s*\[`, …) and there is no `orderId` alternative at all, even though the docstring (line 15) and the rationale text (lines 147-148) both list 'nonce / orderId / chainId / a consumed-order map'. The `require\s*\(\s*!` escape hatch only rescues the `require(!map[id])` spelling, not the `if (map[id]) revert` custom-error idiom. Confirmed `intent-scan` IS in `scan_all._PASSES` (scan_all.py:66) so the zero-FP floor applies; `pytest tests/test_intent_scan.py` passes — nothing pins this. NOTE: the claim's `category` label 'false-negative' is wrong — the observable defect is a false POSITIVE on correctly-protected code; I have recategorised it.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `\borderId\b` to `_REPLAY_BIND_RE` and relax the consumed-map alternatives to a name-prefix/suffix form, e.g. `\b\w*(?:filled|processed|used|consumed|seen|executed|settled|claimed)\w*\s*\[`, so `settledOrders[...]` / `usedOrders[...]` count.

---

### 39. [P3 correlation-rules] `_files_of` reads only file/files/contract/contracts/location/path — keys the canonical threat-model.json

**File:** `src/audit_core/phases/p3_automated_triage/correlation_rules.py:85`

**Claim.** `_files_of` reads only file/files/contract/contracts/location/path — keys the canonical threat-model.json never carries — so `threat_review_lane` / `risk_cluster_file` facts are never emitted and the `in_threat_scope` half of correlation.dl is dead in production.

**Evidence.**

````
Read models.py:1922-1943: RiskCluster = (name, description, risks, relatedBoundaries); ReviewQueueEntry = (priority, entryPoint, callChain, stateVarsReadWritten, externalCalls, accessControl, crossFunctionDeps). Neither has any of the six keys `_files_of` reads. Grepped ThreatModel (models.py:2120-2126) — it has riskClusters/reviewQueue but no `lanes`/`reviewLanes` field at all, so the other two keys correlation_rules.py:93 tries are also never present. Ran: `ThreatModel(riskClusters=[RiskCluster(name='Vault accounting',...)], reviewQueue=[ReviewQueueEntry(priority=1, entryPoint='src/Vault.sol')]).to_dict()` → reviewQueue[0] keys ['accessControl','callChain','crossFunctionDeps','entryPoint','externalCalls','priority','stateVarsReadWritten']; riskClusters[0] keys ['description','name','relatedBoundaries','risks']; `cr.threat_scope_files(tm)` → `(set(), set())`; `cr.correlate([{'detector':'naming-convention','file':'src/Vault.sol'}], tm)` → promoted=[], needsReview=['needs-review'] even though src/Vault.sol IS the sole reviewQueue entryPoint. Checked the callers: both `run_correlation` call sites (cli.py:3010 `_cmd_correlate`, mcp_server.py:2401 `correlate`) load the p2-produced threat-model.json and pass it straight to `correlate(findings, threat_model)`; nothing anywhere passes `review_lane_files=`/`risk_cluster_files=` explicitly except tests/test_correlation_rules.py:71. Read logic/rules/correlation.dl: `in_threat_scope` is only derivable from `threat_review_lane`/`risk_cluster_file`, so both promote-by-scope rules are unreachable. The sibling imperative path proves the right key: cross_referencing.py:301 `_entry_point_stem` and :370 read `entry.get("entryPoint")`. Severity downgraded from high to medium: correlation.json is an auxiliary pilot artifact; the primary imperative triage path (cross_referencing) is unaffected.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `entryPoint` (run through `_entry_point_stem`-style normalisation) to `_files_of`'s key tuple for the reviewQueue branch, and use the risk-cluster's `name`/`relatedBoundaries` (or drop the riskClusters branch and document it) for the cluster branch. Add a regression test built from `ThreatModel(...).to_dict()` rather than hand-written dicts.

---

### 40. [P3 cross-referencing] `is_zero_coverage` does a raw `in` membership test on zeroCoverage entries, so a dict-shaped entry — the

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:383`

**Claim.** `is_zero_coverage` does a raw `in` membership test on zeroCoverage entries, so a dict-shaped entry — the shape the sibling `triage_workflow._is_zero_coverage` was explicitly hardened for in #1846 — raises TypeError and aborts the whole 3.2.2 pass.

**Evidence.**

````
Ran: `X.run_cross_referencing({'confirmedLeads':[], 'suspicious':[{'detector':'x','file':'src/Vault.sol','line':1,'reason':'r','confidence':0.2}], 'dismissed':[], 'extraReviewTargets':[], 'notes':''}, {}, {'testCoverage':{'zeroCoverage':[{'file':'src/Vault.sol','coverage':0.0}]}}, {}, repo=None, skip_tools=True)` → TypeError: 'in <string>' requires string as left operand, not dict, at cross_referencing.py:383 (via cross_reference_item at :761, run_cross_referencing at :959). Read the sibling triage_workflow.py:418-434: same field, and it carries the explicit comment 'zeroCoverage entries may be plain paths or {"file": ...} dicts … Normalize here too so a dict entry doesn't raise TypeError on the `in` membership test. (#1846)', with tests/test_triage_workflow.py:1205 `test_orchestrator_zero_coverage_dict_entries` pinning it. Confirmed both read the identical source: triage_workflow.py:537-538 and cross_referencing.py:844-847 both do attack_surface['testCoverage']['zeroCoverage'] or fingerprint['testCoverage']['zeroCoverage']. Severity downgraded from high to medium: I checked every in-repo producer (forge_coverage.py:236/451, hardhat_coverage.py:344, test_scan.py:219, environment_setup.py:220/372, coverage_analysis.py:1022) and all emit list[str] — the crash needs an externally-supplied/hand-edited artifact, which is exactly the case the repo already decided to support in 3.2.1. Note the same file has a second unhardened reader at :1423/:1440 (`{_basename_stem(f) for f in zero_cov}`).
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Normalise inside `is_zero_coverage` exactly as `triage_workflow._is_zero_coverage` does: `if isinstance(zc, dict): zc = zc.get('file','')` then `if not isinstance(zc, str) or not zc: continue`. Apply the same to the `zero_cov_stems` comprehension at line 1440.

---

### 41. [P3 cross-referencing] `match_invariant` matches invariant `related[]` entries by raw substring with no minimum length

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:495`

**Claim.** `match_invariant` matches invariant `related[]` entries by raw substring with no minimum length, auto-promoting unrelated findings; the sibling reading the same field uses whole-word matching for exactly this reason (#1048).

**Evidence.**

````
Read cross_referencing.py:492-495: `for rel in related: if rel and str(rel).lower() in combined: return …` — plain substring, no length floor, no word boundary. Read the hardened sibling at :1255-1260: `if _word_in(func, lead_file) or _word_in(func, lead_reason)` with the comment 'Whole-word match so related fn "mint" does not hit "mintable" (or a file like "Minting.sol"). (#1048)'. Ran with inv={'accounting':[{'id':'I1','description':'total shares equal sum of balances','related':['mint','burn']}]}: `match_invariant('naming-convention','src/Minting.sol','low severity, no clear FP match', inv)` → 'total shares equal sum of balances', while `find_invariants_threatened_by_triage(inv, …same file…)` → []. End-to-end through the orchestrator: `run_cross_referencing` with that one suspicious item and `invariants=inv` → confirmedLeads=[('naming-convention','src/Minting.sol','relates to invariant: total shares equal sum of balances')], suspicious=0 — i.e. `should_promote` (:673-686, invariant_match is one of the OR terms) moved a noise finding into confirmedLeads. Checked tests/test_cross_referencing.py:1228-1247 — the only match_invariant tests use related=['balance'] against 'balance supply mismatch', which whole-word matching would also satisfy, so nothing pins the substring behaviour.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Use the existing `_word_in(rel, combined)` helper (cross_referencing.py:292) in `match_invariant`'s related loop, matching the #1048 fix already applied to `find_invariants_threatened_by_triage`.

---

### 42. [P3 safe-module-scan] `_unconditional_revert` treats any statement-initial top-level `revert(...)` as unconditional, so the

**File:** `src/audit_core/phases/p3_automated_triage/safe_module_scan.py:178`

**Claim.** `_unconditional_revert` treats any statement-initial top-level `revert(...)` as unconditional, so the standard `…early return…; revert(...)` guard idiom — which has a passing path — is reported as `safe-guard-brick`.

**Evidence.**

````
Read safe_module_scan.py:149-189. `stmt_start` is reset after every depth-1 `;` (line 174-177) and after every closing `}` back to depth 1 (line 168-173), so a `revert(` following an early `return;` or a closed block sees `body[stmt_start:i].strip() == ""` and is reported. Ran three shapes through `scan_findings`: (1) `if (operation == Enum.Operation.Call) return;` then `revert("delegatecall not allowed");` → safe-guard-brick line 6, medium/medium; (2) block form `if (…) { return; }` then `revert(…)` → safe-guard-brick line 6; (3) the very common allowlist guard `require(operation == Enum.Operation.Call, "no delegatecall"); for (uint256 i = 0; i < allowed.length; i++) { if (allowed[i] == to) return; } revert("target not allowlisted");` → safe-guard-brick line 10. None of the three bricks the Safe — every one has a reachable passing path. The clean control (`require(operation == Enum.Operation.Call, "no delegatecall");` only) is correctly silent. The function's own docstring (:151-155) claims 'Only statements at the body's own brace depth count; a revert nested in an if/for block, or an inline if (cond) revert() … is conditional and is not matched' — the early-return case is precisely a conditional revert it does match. `safe-module-scan` is in `scan_all._PASSES` (scan_all.py:78), so this is a zero-FP-floor violation. tests/test_safe_module_scan.py passes and pins only BAD_GUARD_BRICK (line 10 anchoring), so nothing pins this behaviour as intended.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Before reporting, check whether any depth-1 `return`/`return …;` statement (or an `if`/`for`/`while` block containing one) precedes the revert in the body; if a reachable non-reverting exit exists, treat the revert as conditional. Simplest: bail out of `_unconditional_revert` if `\breturn\b` appears anywhere before offset `i` in the body.

---

### 43. [P3 aa-scan] The `paymaster-drain` check keys on the exact name `validatePaymasterUserOp`, which in the canonical

**File:** `src/audit_core/phases/p3_automated_triage/aa_scan.py:149`

**Claim.** The `paymaster-drain` check keys on the exact name `validatePaymasterUserOp`, which in the canonical eth-infinitism layout is only the EntryPoint-gated wrapper; it fires high-severity on `BasePaymaster` and misses the unbounded sponsorship in `_validatePaymasterUserOp` where the policy actually lives.

**Evidence.**

````
Read aa_scan.py:149-155 — `if name == "validatePaymasterUserOp" and not _SPONSOR_GATE_RE.search(body)`, exact-name match. Ran (a) the canonical eth-infinitism `BasePaymaster.validatePaymasterUserOp` body `{ _requireFromEntryPoint(); return _validatePaymasterUserOp(userOp, userOpHash, maxCost); }` → `paymaster-drain` line 7, high/low (no allowlist/maxCost<=/spendingCap token in a pure-dispatch wrapper, so `_SPONSOR_GATE_RE` can never match). Ran (b) the canonical `VerifyingPaymaster` whose sponsorship decision (`ECDSA.recover` against `verifyingSigner`, no spend cap) lives in `_validatePaymasterUserOp` → NOT FLAGGED. The module docstring (:11-12) promises 'a paymaster that sponsors a user-op with no spend limit / allowlist, letting any user drain its deposit and stake', and the `_SPONSOR_GATE_RE` comment at :57-59 explicitly names 'the canonical unbounded VerifyingPaymaster' as the case this detector targets — so the miss is against a documented promise. `aa-scan` is in `scan_all._PASSES` (scan_all.py:63). tests/test_aa_scan.py passes; nothing pins the exact-name behaviour on the wrapper.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Match `name.lstrip('_') == 'validatePaymasterUserOp'` (covering both the external wrapper and the internal impl), and suppress the wrapper case when the body is a pure dispatch to `_validatePaymasterUserOp` (or when it contains no sponsorship decision at all).

---

### 44. [P3 eip7702-scan] `_STATE_VAR_RE` is anchored with `^\s*` under `re.MULTILINE` over the whole file, so it matches struct

**File:** `src/audit_core/phases/p3_automated_triage/eip7702_scan.py:70`

**Claim.** `_STATE_VAR_RE` is anchored with `^\s*` under `re.MULTILINE` over the whole file, so it matches struct members and function-local declarations, making `redelegation-storage-collision` fire on a 7702 delegate with no state variables at all.

**Evidence.**

````
Read eip7702_scan.py:70-73 and :165-174 — the regex is applied to the whole stripped file text with no contract-body/scope awareness, and `_NAMESPACED_RE` (:65-68) needs an ERC-7201-shaped marker. Ran a stateless 7702 batch-executor delegate (`contract Delegate7702Batch` — the `7702` in the name satisfies `_DELEGATION_RE`) whose only type-prefixed declarations are struct members: `struct Call { address to; uint256 value; bytes data; }` and a self-gated `execute(Call[] calldata calls)` → `redelegation-storage-collision` at line 5, medium/low, anchored to `address to;` (a struct field, not a state variable). Ran the local-variable variant (no struct, body declares `uint256 size;`) → `redelegation-storage-collision` at line 5 on the function local. `eip7702-scan` is in `scan_all._PASSES` (scan_all.py:62), so this is a zero-FP-floor violation on a realistic 7702 delegate shape. tests/test_eip7702_scan.py passes and pins nothing here.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Restrict the state-var search to contract-body top level: skip spans inside `struct`/`enum` blocks and inside function bodies (the module already imports `func_bodies` — blank those spans before searching), or require the declaration to be at contract-member indentation with a visibility/constant/immutable qualifier.

---

### 45. [P3 modular-account-scan] The same `^\s*`-anchored `_STATE_VAR_RE` copy matches struct members and function locals, so

**File:** `src/audit_core/phases/p3_automated_triage/modular_account_scan.py:73`

**Claim.** The same `^\s*`-anchored `_STATE_VAR_RE` copy matches struct members and function locals, so `unnamespaced-module-storage` fires on an ERC-7579 module that declares no storage.

**Evidence.**

````
Read modular_account_scan.py:73-76 and :162-173 — identical regex to eip7702_scan, applied to whole file text, gated only by `_IS_MODULE_RE` and the absence of `_NAMESPACED_RE`. Ran a stateless ERC-7579 validator (`contract StatelessValidator is IValidator` with `onInstall`/`onUninstall`/`isModuleType` and a `struct Signer { address account; uint256 nonce; }`) → `unnamespaced-module-storage` line 5, medium/low, snippet `address account;` — a struct field, not storage. Ran the no-struct variant whose only match is a function local `uint256 result;` inside `validateUserOp` → `unnamespaced-module-storage` line 10, snippet `uint256 result;`. `modular-account-scan` is in `scan_all._PASSES` (scan_all.py:67). tests/test_modular_account_scan.py passes; nothing pins this.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Same fix as eip7702_scan: blank struct/enum blocks and function bodies (via the already-imported `func_bodies`) before running `_STATE_VAR_RE`, or require a member-level visibility/constant/immutable qualifier. Best to factor the corrected helper into `p3_facts` and share it between the two modules.

---

### 46. [P3 viz-arch-extraction] The Soroban/Rust branch of run_viz_arch_extraction is unreachable: routing reads fingerprint["framework"]

**File:** `src/audit_core/phases/p3_automated_triage/viz_arch_extraction.py:335`

**Claim.** The Soroban/Rust branch of run_viz_arch_extraction is unreachable: routing reads fingerprint["framework"], but neither the CLI nor MCP caller passes `fingerprint=` and fingerprint.json has no `framework` key.

**Failure scenario.** Phase 3.1.4 on a Rust/Soroban repo runs sol2uml/surya/slither over a tree with zero .sol files; run_soroban_call_graph / run_soroban_trait_diagram / run_soroban_cargo_tree never execute.

**Evidence.**

````
Read + grep + executed.
(a) `grep -rn run_viz_arch_extraction src/` returns exactly two callers, neither passing fingerprint=:
  cli.py:3048 `run_viz_arch_extraction(repo, scope, existing_viz, output_dir=triage_dir, skip_tools=args.skip_tools,)`
  mcp_server.py:1973 `run_viz_arch_extraction(r, scope, existing_viz, output_dir=p3, skip_tools=skip_tools,)`
(b) The CLI parser for `viz-arch-extraction` (cli.py:7334-7352) has only --scope/--existing-viz/--output-dir/--skip-tools — no --fingerprint escape hatch at all.
(c) `python -c "from audit_core.models import Fingerprint; print('framework' in Fingerprint().to_dict())"` -> False; keys are ['protocol','category','chains','scope','compiler','upgradeModel',...]. fingerprint.json is written from `fp.to_dict()` (cli.py:819), so the key never exists even if it were passed.
(d) Executed on a Rust-only repo (mocked which/run, exactly the caller signature): the only commands invoked were sol2uml/surya/slither — `[('run',['sol2uml','class',...]), ('run',['slither','.','--print']) x4]` and the log shows '[1.7.1] no .sol files for surya graph'. No cargo/cargo-call-stack call.
Severity downgraded from high to medium: run_viz_arch_extraction carries existing_viz forward, so a Soroban target that ran Phase 1.7.1 (source_level_arch_viz.py:811, which correctly routes on environment["framework"]) still has its call/trait graphs in the artifact; the loss is the p3 re-run only, and visualizations are a diagnostic artifact, not a security check.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Mirror the sibling: accept `environment` (and/or `scope['target']['framework']`) as a fallback like coverage_analysis.py:912-915 / standard_static_analyzers.py:2182-2184, and have both callers pass `_upstream(o,'p1_fingerprinting','environment.json')`. Also use the substring test (`'soroban' in framework`) the p1 sibling uses instead of `== 'soroban'`.

---

### 47. [P3 coverage-analysis] The Soroban (and the hardhat-first) branch of run_coverage_analysis is unreachable: framework is read from

**File:** `src/audit_core/phases/p3_automated_triage/coverage_analysis.py:912`

**Claim.** The Soroban (and the hardhat-first) branch of run_coverage_analysis is unreachable: framework is read from fingerprint["framework"] — a key fingerprint.json never carries — with an `environment` fallback neither caller supplies.

**Failure scenario.** Phase 3.3 on a Soroban/Rust target resolves framework to "", so cargo-tarpaulin and cargo-mutants never run and forge/hardhat/forge-snapshot are shelled out on a Rust repo; coverage-analysis.json comes back tool="", contractsScanned=0, notes='No coverage data available'.

**Evidence.**

````
Read + executed.
(a) `grep -rn run_coverage_analysis src/` -> only cli.py:3326 and mcp_server.py:2476; neither passes `environment=`.
(b) `'framework' in Fingerprint().to_dict()` -> False (verified).
(c) Executed `run_coverage_analysis(repo, Fingerprint().to_dict(), {}, output_dir=..., skip_tools=False)` on a Rust-only repo with which/run mocked. Commands actually invoked: [['forge','coverage','--report'], ['forge','coverage','--report'], ['npx','hardhat','coverage'], ['forge','snapshot','--json']]. Result: {'tool': '', 'contractsScanned': 0, 'notes': 'No coverage data available'}. No cargo tarpaulin / cargo mutants.
(d) Same dead-key defect also kills `is_hardhat` (line 913), so the 'try hardhat first' ordering never applies either — a second, unclaimed consequence.
Partial mitigation noted: the CLI has `--fingerprint <path>`, so a hand-written fingerprint.json containing `"framework": "soroban"` would reach the branch; the MCP tool has no such hatch. Severity medium rather than high because the default pipeline artifact simply cannot carry the key.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Have both callers pass `environment=_upstream(o,'p1_fingerprinting','environment.json')` (cli: `_load_json(..., fp_dir/'environment.json', ...)`), or add `scope['target']['framework']` as a third fallback, matching standard_static_analyzers.py:2182-2184.

---

### 48. [P3 bytecode-evm-analysis] dispatcher-payable-branch reports 100% of a contract's functions as payable whenever the contract has NO

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:1641`

**Claim.** dispatcher-payable-branch reports 100% of a contract's functions as payable whenever the contract has NO payable function, because solc hoists the single CALLVALUE/ISZERO/REVERT guard into the global prologue instead of emitting it at each dispatch target.

**Failure scenario.** Any ordinary contract with no payable member (e.g. a plain ERC-20). solc emits one CALLVALUE guard at PC 3, before the dispatch table; each per-selector JUMPDEST starts with the ABI-decode prologue and contains no CALLVALUE, so _has_callvalue_guard returns False for every selector and dispatcher-payable-branch names every function.

**Evidence.**

````
Reproduced with real solc 0.8.26 output (compiled via solc-js, optimizer off). Contract Token{balanceOf mapping, totalSupply, owner, transfer(), mint(), burn()} — no payable member anywhere.
  _extract_dispatcher_selectors -> all six entries payable=True:
    {'selector':'18160ddd','jumpdest':100,'payable':True} ... {'selector':'a9059cbb','jumpdest':264,'payable':True}
  run_dispatcher_topology_analysis emits:
    dispatcher-topology | Dispatcher exposes 6 selector(s): 18160ddd, 40c10f19, 42966c68, 70a08231, 8da5cb5b, a9059cbb
    dispatcher-payable-branch | 6 payable branch(es) detected in dispatcher: 18160ddd, 40c10f19, 42966c68, 70a08231, 8da5cb5b, a9059cbb
Wrong for 100% of the functions. Cause confirmed in the bytecode: the deployed code starts `6080604052348015...` — CALLVALUE (0x34) at PC 5, ISZERO at PC 7, i.e. the single hoisted prologue guard, and none of the six branch targets carries one.
Not pinned by an intended test: tests/test_bytecode_evm_analysis.py:877-895 exercises payability only on hand-assembled synthetic bytecode (_make_dispatcher_bc), never on real solc output. The zero-FP floor does not apply here (this is a bytecode pass, not a scan_all._PASSES source detector), but the finding is still categorically wrong output, so medium stands.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Detect the hoisted prologue guard first (scan the bytes before the first PUSH4/EQ dispatch comparison for CALLVALUE;ISZERO) and, when present, treat every selector as non-payable unless its own target block re-checks — i.e. only report payable selectors when the contract actually has a mixed guard layout.

---

### 49. [P3 bytecode-evm-analysis] _has_callvalue_guard scans a fixed 48-byte raw window from the branch target without stopping at the block

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:1583`

**Claim.** _has_callvalue_guard scans a fixed 48-byte raw window from the branch target without stopping at the block terminator, so a short payable dispatch block absorbs the CALLVALUE guard belonging to the NEXT block and the payable function is classified non-payable.

**Failure scenario.** With the optimizer on, a payable function's dispatch block can be 8 bytes (JUMPDEST PUSH2 ret PUSH2 body JUMP) and the immediately following block starts with CALLVALUE DUP1 ISZERO; seg = bc[target:target+48] spans both, so the payable function is reported non-payable and dispatcher-payable-branch emits nothing at all.

**Evidence.**

````
Reproduced with real solc 0.8.26, optimizer enabled runs=200. Contract Many has exactly one payable function, deposit() (selector d0e30db0), plus 14 non-payable members.
  _extract_dispatcher_selectors -> 15 entries, ALL payable=False, including {'selector':'d0e30db0','jumpdest':618,'payable':False}
  run_dispatcher_topology_analysis emits ONLY 'dispatcher-topology' — no dispatcher-payable-branch finding for a contract that has a payable function.
Disassembled the window spill directly:
  bc[618:618+48].hex() = '5b6101ae610304565b34801561027d575f80fd5b50...'
  618 JUMPDEST | 619 PUSH2 01ae | 622 PUSH2 0304 | 625 JUMP  <- deposit's whole block, 8 bytes
  626 JUMPDEST | 627 CALLVALUE | 628 DUP1 | 629 ISZERO | 630 PUSH2 027d | 633 JUMPI | 634 PUSH0 | 635 DUP1 | 636 REVERT  <- the NEXT function's guard
  seg.find(0x34) == 9 (i.e. PC 627, the neighbour's CALLVALUE); 0x15 present within 6 bytes -> guard 'found' -> payable=False.
Same line-1583 window is the shared root cause of the line-1641 false positive, but this is a distinct, separately-reproduced failure mode.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Walk the target block instruction-by-instruction (skipping PUSH immediates) and stop at the first block terminator — JUMP/JUMPI/STOP/RETURN/REVERT/INVALID/SELFDESTRUCT or the next JUMPDEST — instead of slicing a fixed 48 raw bytes; searching raw bytes also risks matching a 0x34 inside a PUSH immediate.

---

### 50. [P3 lowlevel-scan] `_receiver` collapses a member-access receiver to its last identifier, so `payable(msg.sender).call` /

**File:** `src/audit_core/phases/p3_automated_triage/lowlevel_scan.py:170`

**Claim.** `_receiver` collapses a member-access receiver to its last identifier, so `payable(msg.sender).call` / `msg.sender.call` resolve to `sender`; any function that also declares a parameter named `sender` gets a spurious high-severity `arbitrary-call`.

**Failure scenario.** `function refundTo(address sender) external { ... (bool ok,) = payable(msg.sender).call{value: amt}(""); require(ok); }` — an idiomatic pull-payment refund — is reported as a high-severity arbitrary-call to a caller-controlled target, when the target is `msg.sender`.

**Evidence.**

````
Direct probe: `L._receiver('payable(msg.sender).call{value: 1}("")', idx)` -> 'sender' and `L._receiver('msg.sender.call{value: 1}("")', idx)` -> 'sender'. End-to-end on a realistic escrow:
```
function refundTo(address sender) external {
    uint256 amt = deposits[sender]; deposits[sender] = 0;
    (bool ok, ) = payable(msg.sender).call{value: amt}("");
    require(ok, "refund failed"); }
```
`scan_findings` -> `arbitrary-call high 7` ("low-level call to a caller-controlled target (sender)"). Deleting the `sender` parameter makes it silent (`NO-PARAM: []`), proving the param-name collision is the trigger. The member-access variant also reproduces: `(bool ok,) = q.target.call(q.data)` in a function taking `address target` -> `[('arbitrary-call', 7, '.call(')]` even though the receiver is a storage struct member, not the parameter. lowlevel-scan is in `scan_all._PASSES` (verified by enumerating `_PASSES`), and nothing in `fp_classification.py`/`triage_output.py` mentions `arbitrary-call`, so no downstream filter rescues it. `tests/test_lowlevel_detectors.py` passes (108 tests green across the batch) — the behaviour is unpinned, not intended. Severity downgraded from high to medium: the false positive is real and high-severity when emitted, but requires the receiver's tail identifier to coincide with a parameter name.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Return the full dotted receiver expression from `_receiver` (or reject it when the text immediately preceding the tail identifier is `.`, exactly as `slippage_scan._calls_spot_helper:248` does), and additionally hard-exclude `msg.sender` / `msg.origin` receivers before the `recv in f.params` test.

---

### 51. [P3 ethvalue-scan] `_PAYABLE_FN_RE` matches a bodiless `function … external payable;` declaration, so every interface / abstract

**File:** `src/audit_core/phases/p3_automated_triage/ethvalue_scan.py:20`

**Claim.** `_PAYABLE_FN_RE` matches a bodiless `function … external payable;` declaration, so every interface / abstract contract declaring a payable function is reported as `locked-ether`.

**Evidence.**

````
`E._PAYABLE_FN_RE.search('function deposit() external payable;')` -> `<re.Match span=(0,35) match='function deposit() external payable'>`: the `[^;{}]*` after the parameter list consumes ` external ` and reaches `payable` before ever seeing the `;`. End-to-end through the real shell, not just the pure core — I wrote `src/interfaces/IWETH.sol` into a temp repo and ran `ethvalue_scan.scan_repo(Path(tmp))`:
`[StaticAnalysisFinding(detector='locked-ether', severity='medium', file='src/interfaces/IWETH.sol', line=5, ...)]`. An `abstract contract Base { function deposit() external payable virtual; }` reproduces it too (`ABSTRACT: [('locked-ether', 3)]`). `gather_sources` walks `src/` and `contracts/` recursively and `_SKIP_DIRS` is `{'lib','test','mocks','out','.git','node_modules','tests'}` — `interfaces/` is not skipped, so this fires on essentially every real EVM target. ethvalue-scan is in `_PASSES`; `tests/evm_clean.py` contains no interface file, which is why `test_evm_precision.py` stays green (36 tests pass).
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Require a body before treating a declaration as ETH-accepting — e.g. `\bfunction\s+\w+\s*\([^;{}]*\)[^;{}]*\bpayable\b[^;{}]*\{` — or skip files whose only contract-like construct is an `interface` / a fully-abstract contract.

---

### 52. [P3 lowlevel-scan] `_ACCESS_CTRL_BODY_RE` enumerates only `require(msg.sender ==` and `msg.sender == owner`, so the modern

**File:** `src/audit_core/phases/p3_automated_triage/lowlevel_scan.py:71`

**Claim.** `_ACCESS_CTRL_BODY_RE` enumerates only `require(msg.sender ==` and `msg.sender == owner`, so the modern custom-error guard `if (msg.sender != owner) revert NotOwner();` and the reversed `require(owner == msg.sender, …)` both read as unguarded and produce a false `router-permissionless-sweep`.

**Evidence.**

````
I ran one `rescueTokens` template through six guard spellings; the only variable was the guard:
```
CUSTOM-ERROR -> [('router-permissionless-sweep', 7)]   # if (msg.sender != owner) revert NotOwner();
REQUIRE-FWD  -> []                                      # require(msg.sender == owner, "not owner")
REQUIRE-REV  -> [('router-permissionless-sweep', 7)]   # require(owner == msg.sender, "not owner")
MODIFIER     -> []                                      # external onlyOwner
IF-EQ        -> []                                      # if (msg.sender == owner) {...} else revert
UNGUARDED    -> [('router-permissionless-sweep', 7)]   # control
```
The custom-error and reversed-operand forms are indistinguishable from the fully unguarded control. The claim's own cross-reference checks out: `callback_auth_scan.py:130` `_CALLER_GUARD_RE` is `r"msg\.sender\s*(?:==|!=)" r"|(?:==|!=)\s*msg\.sender" | …` — the sibling detector in the same phase handles both operators and both operand orders, so this is drift, not a deliberate scope decision. The only negative test in `tests/test_lowlevel_detectors.py` uses the `onlyOwner` modifier, so the gap is untested. Note the claim's `category` is mislabelled "false-negative": the observable defect is a false *positive* (a correctly owner-gated rescue reported as a permissionless drain).
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Widen `_ACCESS_CTRL_BODY_RE` to `msg\.sender\s*(?:==|!=)|(?:==|!=)\s*msg\.sender` (plus the existing `_checkOwner`/`_checkRole`/`hasRole` alternatives), matching `callback_auth_scan._CALLER_GUARD_RE`.

---

### 53. [P3 encoding-scan] `extcodesize-eoa-check` fires on any occurrence of `.code.length` / `isContract(` / `extcodesize(` with no

**File:** `src/audit_core/phases/p3_automated_triage/encoding_scan.py:399`

**Claim.** `extcodesize-eoa-check` fires on any occurrence of `.code.length` / `isContract(` / `extcodesize(` with no regard for the comparison's direction, so a code-*existence* check (`require(target.code.length > 0)`) — the exact remediation `codeless_call_scan` prescribes — is reported as a bypassable EOA gate.

**Evidence.**

````
`_CODESIZE_RE` (line 33) is a bare lexical alternation and line 399 searches each physical line with no inspection of the operator, operand, or sense of the guard. Reproduced:
```
contract SafeCaller {
  function setModule(address m) external { require(m.code.length > 0, "module has no code"); module = m; }
  function run(bytes calldata payload) external {
      require(module.code.length > 0, "module gone");
      (bool ok,) = module.call(payload); require(ok); } }
->  [('extcodesize-eoa-check', 5, '.code.length'), ('extcodesize-eoa-check', 9, '.code.length')]
```
The emitted rationale ("code size / isContract used to block contracts; a caller bypasses it from within its constructor") is factually inverted for a `> 0` check. The cross-detector contradiction is confirmed by running both passes on the same source: `encoding_scan.scan_findings` -> `[('extcodesize-eoa-check', 5)]` while `codeless_call_scan.scan_findings` -> `[]`, and `codeless_call_scan.py:188` literally recommends `f"{recv}.code.length > 0 or use Address.functionCall"`. Both detectors are in `_PASSES`, so applying one's prescribed fix trips the other. `tests/test_encoding_detectors.py:60` only pins the genuine `a.code.length == 0` gate; the `> 0` direction is untested.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Only report when the code-size expression is compared against zero in the blocking sense (`== 0`, `<= 0`, `< 1`, or a negated `isContract`), i.e. require a `\s*(?:==|<=?)\s*0` / `!\s*isContract` context, and never on `> 0` / `!= 0` existence checks.

---

### 54. [P3 lowlevel-scan] The `unchecked-call` pass looks for the capturing assignment only on the physical line of the `.call`, so a

**File:** `src/audit_core/phases/p3_automated_triage/lowlevel_scan.py:248`

**Claim.** The `unchecked-call` pass looks for the capturing assignment only on the physical line of the `.call`, so a tuple assignment wrapped onto the previous line (standard `forge fmt` output) is reported as unchecked even when `require(ok)` immediately follows.

**Evidence.**

````
Line 247 slices `line` to the single physical line containing the call and line 248 passes only that to `_captured_success_var`, which searches `line[:call_pos]` for an `=`. With the `=` on the previous line it returns `None`, so control falls into the `var is None` branch and `_DIRECT_CHECK_RE` is applied to that lone line. Reproduced with identical code differing only in line wrapping:
```
MULTI :  [('unchecked-call', 5, 'module.call(payload);'), ('arbitrary-call', 5, '.call(')]
SINGLE:  [('arbitrary-call', 4, '.call(')]
```
where MULTI is
```
(bool ok, bytes memory ret) =
    module.call(payload);
require(ok, "module call failed");
```
Also reproduced inside a realistic escrow contract (`unchecked-call medium 12` for a `to.call{value: amount}("")` wrapped across two lines with `require(ok2, "payout failed")` on the next line). lowlevel-scan is in `_PASSES` and no downstream filter references `unchecked-call`.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Resolve the capturing assignment over the enclosing statement rather than the physical line — scan backwards from the call offset to the previous `;`/`{`/`}` and run `_captured_success_var` over that span (the same whole-body approach `gas_scan._RETURNDATA_RE` uses).

---

### 55. [P3 encoding-scan] `_dynamic_arg` treats any argument containing `[` as dynamic, so array/mapping *indexing* (a fixed-width

**File:** `src/audit_core/phases/p3_automated_triage/encoding_scan.py:177`

**Claim.** `_dynamic_arg` treats any argument containing `[` as dynamic, so array/mapping *indexing* (a fixed-width element) counts toward the packed-encoding collision threshold — while the actual collision-prone case (packing whole arrays) is missed.

**Evidence.**

````
Line 177 is `if (_DYNAMIC_EXPR_RE.search(arg) is not None or "[" in arg or arg in dynamic)`. Confirmed both halves of the claim:
```
keccak256(abi.encodePacked(_accounts[i], _amounts[i]))   # address[] / uint256[] indexing
  -> [('encodepacked-collision', 6)]      FALSE POSITIVE
keccak256(abi.encodePacked(balances[u], nonces[u]))      # two mapping(address=>uint256) reads
  -> [('encodepacked-collision', 6)]      FALSE POSITIVE
keccak256(abi.encodePacked(a, v))                        # plain address+uint256
  -> []                                    (correct)
keccak256(abi.encodePacked(_accounts, _amounts))         # WHOLE arrays — the real bug
  -> []                                    MISSED
```
`_dynamic_arg('balances[u]', frozenset())` -> `True`, `_dynamic_arg('_accounts[i]', frozenset())` -> `True`. Both indexed operands are fixed-width (20 and 32 bytes), so the packed encoding is unambiguous and no collision is possible. Meanwhile a bare state-array name matches neither `_DYNAMIC_EXPR_RE`, nor `"[" in arg`, nor `arg in dynamic` (which only holds function *parameters*), so the genuinely ambiguous whole-array pack is silent. encoding-scan is in `_PASSES`. `tests/test_encoding_detectors.py` pins only non-indexed shapes.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Strip a trailing index expression before the dynamic test (`re.sub(r'\\[[^\\]]*\\]\\s*$', '', arg)`) so `x[i]` is classified by the base name's element type rather than by the bracket, and separately add file-scoped state-variable array/`bytes`/`string` declarations to the `dynamic` set so a bare array name is recognised.

---

### 56. [P3 slippage-scan] `_rhs_is_spot` iterates an unordered `set()` while mutating a shared `seen` set before recursing, so

**File:** `src/audit_core/phases/p3_automated_triage/slippage_scan.py:275`

**Claim.** `_rhs_is_spot` iterates an unordered `set()` while mutating a shared `seen` set before recursing, so resolution is order-dependent and the same source yields a `spoofable-slippage` finding on some processes and not others.

**Evidence.**

````
Reproduced with a fixed input and varying only `PYTHONHASHSEED`:
```
contract R { function doSwap(uint256 amtIn, bytes memory path, address[] memory p, address to) external {
    uint256 quoted = quoter.quoteExactInput(path);
    uint256 mid = quoted;  uint256 bb = mid;  uint256 aa = bb;  uint256 zz = mid;
    uint256 minOut = aa + zz;
    router.swapExactTokensForTokens(amtIn, minOut, p, to, block.timestamp); } }
```
`find_slippage_issues` finding count per seed:
seed=0 1 | seed=1 0 | seed=2 1 | seed=3 1 | seed=4 0 | seed=5 0 | seed=6 1 | seed=7 0 | seed=8 0 | seed=9 0 | seed=10 1 | seed=11 0
and twelve default-seed processes gave `001000010011`. Mechanism, read at 275-283: line 275 iterates `set(_ANY_IDENT_RE.findall(rhs))` (string hash order, randomised per process) and line 278 does `seen.add(ident)` *before* the recursive call, with `seen` shared across sibling branches. If the long alias chain `aa -> bb -> mid` is walked first it marks `mid` seen at depth 3 and then fails the `depth >= _MAX_HOPS` guard at 273; the short chain `zz -> mid` is then skipped at line 277 and the spot read is lost. Walked in the other order, `zz -> mid -> quoted -> quoter.quoteExactInput(path)` reaches `_spot_derived` at line 271 and returns True. slippage-scan is in `_PASSES`, so `static-analysis.json` / SARIF content is not reproducible run-to-run. Severity set to medium rather than high: the trigger requires a diamond of aliases straddling the `_MAX_HOPS` bound, so the practical blast radius is narrow — but non-reproducible detector output is a real defect.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Iterate deterministically (`sorted(set(...))` or dict-ordered dedupe) and make the memo depth-aware — record `(ident, depth)` or store the best depth at which `ident` was explored and re-explore when reached at a shallower depth — so a hop-budget-exhausted branch cannot poison a shorter path.

---

### 57. [P3 oracle-guard-scan] `_BOUND_TOKENS` is case-sensitive and `\b`-anchored, so a contract that *does* implement the min/max

**File:** `src/audit_core/phases/p3_automated_triage/oracle_guard_scan.py:34`

**Claim.** `_BOUND_TOKENS` is case-sensitive and `\b`-anchored, so a contract that *does* implement the min/max circuit-breaker check using idiomatic `MIN_ANSWER` / `_minAnswer` / `maxAnswer_` naming is still reported as `unchecked-chainlink-bounds`.

**Evidence.**

````
`_BOUND_TOKENS = re.compile(r"\b(?:minAnswer|maxAnswer|min_answer|max_answer)\b")` — no `re.IGNORECASE`. Ran one template with only the constant names varied, each declaring the constants and executing `require(answer > LO && answer < HI, "circuit breaker bound hit")`:
```
minAnswer /maxAnswer  -> []
MIN_ANSWER/MAX_ANSWER -> ['unchecked-chainlink-bounds']
_minAnswer/_maxAnswer -> ['unchecked-chainlink-bounds']
minAnswer_/maxAnswer_ -> ['unchecked-chainlink-bounds']
min_answer/max_answer -> []
```
`MIN_ANSWER` fails on case; `_minAnswer` / `maxAnswer_` fail because `_` is a word character so `\b` does not hold at the boundary. UPPER_SNAKE is the Solidity style-guide spelling for a `constant`, so the most idiomatic way to write the check is the one that isn't recognised. The claimed drift is real: `_SEQUENCER_TOKENS` two lines below (line 36-37) passes `re.IGNORECASE` with no `\b`, and `oracle_scan.py:40-51` writes `\w*updatedAt\w*` under `re.IGNORECASE` with the explicit comment "IGNORECASE so casing (basePrice, Answer) never hides a real check". oracle-guard-scan is in `_PASSES`.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Match `\w*(?:min|max)_?answer\w*` under `re.IGNORECASE` (mirroring `oracle_scan._STALE_GUARD_RE`), so prefix/suffix and casing variants of the bound constant all count as a guard.

---

### 58. [P3 oracle-scan] `_PYTH_READ_RE` matches any bare `getPrice(` call, so a function that calls the contract's own already-safe

**File:** `src/audit_core/phases/p3_automated_triage/oracle_scan.py:223`

**Claim.** `_PYTH_READ_RE` matches any bare `getPrice(` call, so a function that calls the contract's own already-safe `getPrice` helper is reported twice as an unguarded Pyth read.

**Evidence.**

````
`_PYTH_READ_RE = re.compile(r"\bget(?:Ema)?Price\s*\(")` has no receiver anchor. Reproduced on a Pyth adapter whose helper is correct:
```
contract PythAdapter { IPyth public pyth;
  function getPrice(bytes32 id) public view returns (uint256) {
      PythStructs.Price memory p = pyth.getPriceNoOlderThan(id, 60);
      require(p.conf * 100 < uint64(p.price), "conf too wide");
      return uint256(uint64(p.price)); }
  function quoteCollateral(bytes32 id, uint256 amount) external view returns (uint256) {
      return getPrice(id) * amount; } }

find_pull_oracle ->
  pull-oracle-confidence-ignored line=9 function quoteCollateral
  pull-oracle-nonatomic-update   line=9 function quoteCollateral
```
The genuinely-safe `getPrice` at line 4 is correctly silent (it has `.conf` and `getPriceNoOlderThan`); only its innocent consumer fires, twice. `_PULL_SCOPE_RE` merely requires the file to name `IPyth`/`pyth`, which is true of every Pyth integration, and `getPrice` is the near-universal name for an oracle adapter's public read. The sibling discrimination already exists in the phase — `slippage_scan._calls_spot_helper:248` skips a match when `expr[m.start()-1] == '.'` to separate member calls from local helpers. oracle-scan is in `_PASSES`; nothing in `fp_classification.py` references `pull-oracle-*`. Note `_PYTH_UNSAFE_RE` is fine because `getPriceUnsafe`/`getEmaPriceUnsafe` are Pyth-exclusive names.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Require a member receiver for the plain read — `(?:\.|\bpyth\w*\s*\.)\s*get(?:Ema)?Price\s*\(` — or skip a match whose preceding non-space character is not `.`, and additionally suppress when the called name is a function defined in the same file.

---

### 59. [P3 oracle-scan] `_TRUST_ASSIGN_RE`'s unanchored `dataFeedId\s*=` / `dapiName\s*=` / `proxy\s*=` alternatives match an

**File:** `src/audit_core/phases/p3_automated_triage/oracle_scan.py:381`

**Claim.** `_TRUST_ASSIGN_RE`'s unanchored `dataFeedId\s*=` / `dapiName\s*=` / `proxy\s*=` alternatives match an ordinary local-variable declaration, so read-only `view` functions are reported as unguarded publisher-trust setters.

**Evidence.**

````
Lines 380-382 add `|dapiName\s*=(?!=)` , `|dataFeedId\s*=(?!=)` and `|\bproxy\s*=(?!=)` with no anchor tying the write to a state variable, and the loop at 401-405 never filters `view`/`pure`. Three reproductions, all pure read paths:
```
# API3 view reader with a local bytes32
function readPrice(bytes32 id) external view returns (int224 value, uint32 ts) {
    bytes32 dataFeedId = id;
    (value, ts) = IApi3ServerV1(api3ServerV1).readDataFeedWithId(dataFeedId); ... }
-> pull-oracle-publisher-trust-unbounded line 4 | function readPrice

# canonical API3 proxy lookup, view
function read(bytes32 dapi) external view returns (int224 v, uint32 t) {
    address proxy = proxies[dapi];
    require(proxy != address(0), "no proxy");
    (v, t) = IProxy(proxy).read(); }
-> pull-oracle-publisher-trust-unbounded line 4 | function read

# RedStone view reader
-> pull-oracle-publisher-trust-unbounded line 3 | function priceOf
```
The emitted rationale claims "anyone can point the feed at an attacker-controlled signer set" for a function that cannot write state at all. `_TRUST_GUARD_RE` cannot rescue these because a view reader legitimately has no access-control modifier. The claimed sibling precedent checks out: `accrual_scan.py:71` defines `_VIEW_RE = re.compile(r"\b(?:view|pure)\b")` and line 311 does `if _VIEW_RE.search(sig): continue` over the same `_func_sig_bodies` iteration shape. oracle-scan is in `_PASSES`.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Skip `view`/`pure` functions via `_VIEW_RE.search(sig)` (as `accrual_scan.py:311` does), and anchor the bare-name alternatives to a state write — require a `this.`/no-type-prefix assignment, i.e. reject a match preceded by a type keyword (`bytes32 `, `address `, `uint… `) or by `memory`/`storage`/`calldata`.

---

### 60. [P3 vault-scan] `preview-rounding` is gated on a literal `"/" in body`, so the two idiomatic ways of writing the exact bug it

**File:** `src/audit_core/phases/p3_automated_triage/vault_scan.py:121`

**Claim.** `preview-rounding` is gated on a literal `"/" in body`, so the two idiomatic ways of writing the exact bug it promises to detect — `mulDivDown(...)` and `Math.mulDiv(…, Math.Rounding.Floor)` — are missed.

**Evidence.**

````
Line 121-122: `if name in ("previewMint", "previewWithdraw") and "/" in body and not _ROUND_UP_RE.search(body)`. Three round-down `previewWithdraw` bodies through `find_vault_issues`:
```
solmate mulDivDown  -> []                                MISSED
OZ Rounding.Floor   -> [('inflation-attack', 5)]         preview-rounding MISSED
raw  a * b / c      -> [('inflation-attack', 5), ('preview-rounding', 4)]
```
Only the hand-written raw division trips the gate, yet `_ROUND_UP_RE` (line 50-51) explicitly enumerates `mulDivUp|ceilDiv|Rounding.Up|Rounding.Ceil|roundUp` — i.e. the author intended to handle exactly the solmate and OZ spellings, and the `"/"` gate silently blocks them, so this is an unintended gap rather than a scope decision. The promise is documented in the module docstring (line 6-7) and `docs/detectors.md:245`: "a `previewMint`/`previewWithdraw` that rounds down where ERC-4626 requires rounding up". `tests/test_vault_scan.py` / `test_vault_detectors.py` contain no `mulDivDown` or `Rounding.Floor` case (grep returned nothing), so the gap is untested; all 108 tests in the batch pass.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace the `"/" in body` gate with a division-or-mulDiv test — `re.search(r"/|mulDiv|\\bdiv\\b", body)` — so `mulDivDown` / `Math.mulDiv(..., Rounding.Floor)` reach the `_ROUND_UP_RE` check; optionally treat an explicit `mulDivDown` / `Rounding.Floor` / `Rounding.Down` in a `previewMint`/`previewWithdraw` body as a positive on its own.

---

### 61. [P3 proxy-scan] `_STATE_VAR_RE` is only line-anchored and never excludes function bodies or struct definitions, so

**File:** `src/audit_core/phases/p3_automated_triage/proxy_scan.py:33`

**Claim.** `_STATE_VAR_RE` is only line-anchored and never excludes function bodies or struct definitions, so `missing-storage-gap` fires on upgradeable contracts that declare no state at all.

**Failure scenario.** A stateless upgradeable logic contract whose only `uint256 x = ...;` is a *local* inside a function is reported as "upgradeable contract with state and no __gap". Same for the OZ v5 ERC-7201 namespaced-storage pattern, where the only `uint256`/`address` declarations are struct *members* — and ERC-7201 is precisely the layout scheme that makes `__gap` unnecessary.

**Evidence.**

````
$ python -c '...'
t = '''
contract V is Initializable {
    struct S { uint256 totalAssets; address asset; }
    function f() external {
        uint256 amount = 1;
        address to = msg.sender;
    }
}
'''
for m in P._STATE_VAR_RE.finditer(t): print(repr(m.group(0)))
'        uint256 amount = 1;'
'        address to = msg.sender;'
scan_findings -> [('missing-disable-initializers', 2), ('missing-storage-gap', 2)]

# ERC-7201 namespaced-storage upgradeable vault (constructor _disableInitializers, onlyOwner _authorizeUpgrade):
erc7201: [('missing-storage-gap', 2, '[proxy-safety] upgradeable contract with state and no __gap;')]
# the struct member `uint256 totalAssets;` is what matched.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Run `_STATE_VAR_RE` over a body-stripped copy of the text (access_scan already has `_strip_bodies`) and skip `struct { ... }` blocks; optionally suppress the shape entirely when an ERC-7201 `@custom:storage-location`/namespaced-slot constant is present.

---

### 62. [P3 validation-scan] `missing-zero-address-check` never checks that the address argument is actually stored, although its

**File:** `src/audit_core/phases/p3_automated_triage/validation_scan.py:156`

**Claim.** `missing-zero-address-check` never checks that the address argument is actually stored, although its rationale text asserts "stores an address argument (<x>)"; any reachable setter-named function with an address parameter and no literal `address(0)` in its body fires.

**Failure scenario.** Uniswap V2 Router's `addLiquidity(address tokenA, address tokenB, ...)` — canonical periphery code that stores nothing and needs no zero-check — is flagged. So is the OpenZeppelin Contracts Wizard constructor `constructor(address initialOwner) ERC20("T","T") Ownable(initialOwner) {}`, whose body is empty and whose base constructor does the check. `_SETTER_NAME_RE` also includes the `add` prefix, which widens this to every `addX(address ...)` entry point.

**Evidence.**

````
$ python - <<'PY'
"uniswapV2-addLiquidity" (verbatim UniswapV2Router02.addLiquidity, `external virtual override ensure(deadline)`)
-> [('missing-zero-address-check', 3, '[input-validation] stores an address argument (tokenA) with no address(0) guard;')]

"subclass-Ownable"  contract MyToken is ERC20, Ownable {
                       constructor(address initialOwner) ERC20("T","T") Ownable(initialOwner) {}
                    }
-> [('missing-zero-address-check', 3, '[input-validation] stores an address argument (initialOwner) with no address(0) ')]

"erc20-transfer"    function updateRewards(address account) external {
                        uint256 owed = earned(account);
                        rewards[account] = owed;      // account is never stored
                    }
-> [('missing-zero-address-check', 3, '[input-validation] stores an address argument (account) with no address(0) guard')]

(Real OZ v5 `Ownable(address initialOwner)` with its `if (initialOwner == address(0)) revert ...` is correctly clean, so the rule *does* honour an inline guard; the defect is the missing store requirement.)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Gate the shape on the parameter actually being stored — reuse the `stored_here` predicate already computed inside `_param_guarded` (assignment / `.push(x)` / index-assign) — and treat a base-constructor initialiser list entry (`Ownable(initialOwner)`) on an empty-bodied constructor as delegation.

---

### 63. [P3 access-scan] `_INIT_NAME_RE = r"^(?:initialize|initialise|__?init)"` requires at least one leading underscore before

**File:** `src/audit_core/phases/p3_automated_triage/access_scan.py:17`

**Claim.** `_INIT_NAME_RE = r"^(?:initialize|initialise|__?init)"` requires at least one leading underscore before `init`, so a bare `init(...)` — the canonical minimal-proxy/clone initializer name — is never recognised as an initializer.

**Failure scenario.** A clone-pattern `function init(address _asset, uint256 _cap) external { asset = _asset; cap = _cap; }` with no `initializer` modifier and no already-initialized guard produces ZERO findings from the entire scan_all surface; renaming it to `initialize` produces `unprotected-initializer` (high). Anyone can front-run the clone's initialisation.

**Evidence.**

````
$ python /tmp/.../t2.py
contract Vault {
    address public asset;
    uint256 public cap;
    function init(address _asset, uint256 _cap) external { asset = _asset; cap = _cap; }
}
access_scan : []
scan_all    : ['oracle-scan', 'arithmetic-scan', 'access-scan', ... 'stuck-value-scan']   # 60 passes, no finding
initialize  : ['unprotected-initializer']

$ python -c "print(access_scan._INIT_NAME_RE.match('init'))"
None
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Change to `^(?:initiali[sz]e|_{0,2}init)\b?` (i.e. make the underscores optional: `_{0,2}init`) so `init`, `_init` and `__init` all match.

---

### 64. [P3 pause-coverage-scan] `_chain_privileged` requires every value-moving function in the call chain to carry its own access check, so

**File:** `src/audit_core/phases/p3_automated_triage/pause_coverage_scan.py:181`

**Claim.** `_chain_privileged` requires every value-moving function in the call chain to carry its own access check, so an `onlyOwner` entrypoint that delegates the transfer to an internal helper is reported as a permissionless value path — the exact case `_call_chain` exists to see through, and the opposite of what the module docstring promises.

**Failure scenario.** `function adminWithdraw(address to, uint256 amt) external onlyOwner { _doWithdraw(to, amt); }` with `function _doWithdraw(...) internal { token.safeTransfer(to, amt); }` is reported as `unpausable-value-path` even though it is an owner-only admin path ("an only* / role / owner-checked function is an admin path that is meant to run while paused ... so access-controlled functions are excluded"). Inlining the same transfer into the onlyOwner function makes the finding disappear.

**Evidence.**

````
$ python /tmp/.../t4.py
contract Vault is Pausable, Ownable {
    function deposit(uint256 amt) external whenNotPaused { token.safeTransferFrom(...); }
    function adminWithdraw(address to, uint256 amt) external onlyOwner { _doWithdraw(to, amt); }
    function _doWithdraw(address to, uint256 amt) internal { token.safeTransfer(to, amt); }
}
delegating admin path : [('unpausable-value-path', 10, '[pause-coverage] function adminWithdraw(...) moves value and')]
inline admin path     : []      # same code, transfer inlined into adminWithdraw
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Privilege is an entrypoint property, not a per-value-mover property: return True if the entrypoint `chain[0]` is auth-guarded, OR if every *externally reachable* value-moving function in the chain is. (The `all(... for value movers)` shape is correct for `_chain_paused_guarded`, which is deliberately path-sensitive, but not for privilege — internal helpers are not independently reachable.)

---

### 65. [P3 permit-scan] `permit2-allowance-expiration-ignored` requires the word `expiration` inside the `permit` body, so canonical

**File:** `src/audit_core/phases/p3_automated_triage/permit_scan.py:170`

**Claim.** `permit2-allowance-expiration-ignored` requires the word `expiration` inside the `permit` body, so canonical Permit2 `AllowanceTransfer.permit` (both the PermitSingle and PermitBatch overloads), which honours `expiration` in `_updateApproval`, is flagged.

**Failure scenario.** Any `IAllowanceTransfer`-shaped `permit(address owner, PermitSingle memory …, bytes calldata signature)` that validates the signature and then delegates the approval write to a helper is reported as turning a time-boxed allowance into a standing one — including Uniswap's own reference implementation.

**Evidence.**

````
Uniswap/permit2 `src/AllowanceTransfer.sol` fetched verbatim from main:

  == AllowanceTransfer.sol audit_core.phases.p3_automated_triage.permit_scan
     permit2-allowance-expiration-ignored L33 medium: function permit(address owner, PermitSingle memory permitSingle, bytes calldata signature)
     permit2-allowance-expiration-ignored L43 medium: function permit(address owner, PermitBatch memory permitBatch, bytes calldata signature)

Both bodies are `if (block.timestamp > …sigDeadline) revert …; signature.verify(…); _updateApproval(…details, owner, …spender);` and `_updateApproval` does `uint48 expiration = details.expiration; allowed.updateAll(amount, expiration, nonce);`. `_ALLOWANCE_PERMIT_SIG_RE.search(body)` matches on the `PermitSingle`/`PermitBatch` parameter type, and `_EXPIRATION_RE.search(inner)` then fails because `expiration` lives one call away.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Test `_EXPIRATION_RE` (and `_NONCE_CONSUME_RE`) against the transitive closure of same-file internal helpers the body calls, or require the body to actually write an allowance slot before demanding the `expiration` token.

---

### 66. [P3 nft-scan] `erc1155-length-mismatch` demands the `ids`/`values` length-equality check inside the same function, so all

**File:** `src/audit_core/phases/p3_automated_triage/nft_scan.py:142`

**Claim.** `erc1155-length-mismatch` demands the `ids`/`values` length-equality check inside the same function, so all four batch entry points of OpenZeppelin v5 `ERC1155.sol` — which centralise the check in `_update` — are flagged.

**Failure scenario.** Any ERC-1155 implementation that follows the OZ v5 layout (`safeBatchTransferFrom` / `_safeBatchTransferFrom` / `_mintBatch` / `_burnBatch` all funnel into `_update`, which holds the single `if (ids.length != values.length) revert ERC1155InvalidArrayLength(...)`) produces four medium findings claiming a missing length check that is in fact present exactly once, correctly.

**Evidence.**

````
OpenZeppelin v5.1.0 `contracts/token/ERC1155/ERC1155.sol` fetched verbatim:

  == ERC1155.sol audit_core.phases.p3_automated_triage.nft_scan
     erc1155-length-mismatch L120 medium: function safeBatchTransferFrom(
     erc1155-length-mismatch L247 medium: function _safeBatchTransferFrom(
     erc1155-length-mismatch L317 medium: function _mintBatch(address to, uint256[] memory ids, uint256[] memory values, b
     erc1155-length-mismatch L353 medium: function _burnBatch(address from, uint256[] memory ids, uint256[] memory values)

`_update` (which carries the guard) is not flagged, confirming `_LENGTH_EQ_RE` works — the problem is that the four callers that merely forward the two arrays are each judged in isolation. A batch function that loops `ids[i]`/`amounts[i]` with no check anywhere still fires (verified).
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Suppress the finding when the function only forwards `ids`/`values` to another same-file function (no `ids[` / `amounts[` indexing in its own body), or check the guard across the same-file callee closure — the real hazard is unchecked *indexing*, not unchecked forwarding.

---

### 67. [P3 docs] All three p3 subphase skills instruct the agent to call `scan_all` after `set_phase("p3-scan:<group>")`, but

**File:** `.claude/skills/p3-triage-erc/SKILL.md:13`

**Claim.** All three p3 subphase skills instruct the agent to call `scan_all` after `set_phase("p3-scan:<group>")`, but `scan_all` is gated to the `p3` group and is not visible under any `p3-scan:*` selector.

**Failure scenario.** An agent re-running the ERC lane follows p3-triage-erc/SKILL.md:13 verbatim: `set_phase("p3-scan:erc")`, then decides it wants the whole surface and calls `scan_all` "for the whole surface" as the skill offers. The tool is not in the visible registry after that gate, so the call fails / the tool is absent from tools/list, and the agent has to discover the p3 group on its own. Same text in p3-triage-aa/SKILL.md:13 and p3-triage-crypto/SKILL.md:14.

**Evidence.**

````
$ python -c "
from audit_core import mcp_server as m, mcp_phases
for sel in ['p3-scan:erc','p3-scan:aa','p3-scan:crypto','p3-scan:core','p3','p3-scan']:
    m._active_groups = mcp_phases.parse_phase_selector(sel); m._apply_gating()
    print(sel, '-> scan_all visible?', 'scan_all' in m.mcp._tool_manager._tools)"
p3-scan:erc -> scan_all visible? False
p3-scan:aa -> scan_all visible? False
p3-scan:crypto -> scan_all visible? False
p3-scan:core -> scan_all visible? False
p3 -> scan_all visible? True
p3-scan -> scan_all visible? False

docs/mcp-reference.md:56-57 states the correct rule ("`scan_all` lives in `p3`, not `p3-scan`, so it stays visible under `set_phase(\"p3\")`") — the three SKILL.md files contradict it.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Change the parenthetical in all three subphase SKILL.md files to "(go back to `set_phase(\"p3\")` if you want `scan_all` for the whole surface)".

---

### 68. [P3 docs] The `p3-scan:*` sub-group labels in docs/cli-reference.md's detector section disagree with the live MCP

**File:** `docs/cli-reference.md:409`

**Claim.** The `p3-scan:*` sub-group labels in docs/cli-reference.md's detector section disagree with the live MCP gating for four detectors: `tba-scan` and `erc2771-scan` are labelled `p3-scan:aa` but live in `p3-scan:erc`; `bridge-scan` and `l2-scan` are labelled `p3-scan:crypto` but live in `p3-scan:core`.

**Failure scenario.** An auditor wants a targeted re-run of the token-bound-account detector, reads the heading "Account abstraction & smart accounts (`p3-scan:aa`)" at line 409, calls `set_phase("p3-scan:aa")` and finds `tba_scan` is not there. Likewise the cross-chain lane: heading 414 promises `bridge-scan`/`l2-scan` under `p3-scan:crypto`; neither is exposed by that gate, so the two detectors that actually cover bridge/rollup messaging are silently unavailable for the re-run.

**Evidence.**

````
$ python - (parses the '## Source-level detectors' section of docs/cli-reference.md and diffs each labelled block against audit_core.mcp_server._GROUP_MAP)
p3-scan:erc doc lists 9
   MISSING from doc block: ['erc2771-scan', 'signature-scan', 'tba-scan']
p3-scan:aa doc lists 9
   WRONG (doc says this group, actually p3-scan:aa): [('erc2771-scan', 'p3-scan:erc'), ('tba-scan', 'p3-scan:erc')]
p3-scan:crypto doc lists 7
   WRONG (doc says this group, actually p3-scan:crypto): [('bridge-scan', 'p3-scan:core'), ('l2-scan', 'p3-scan:core')]
   MISSING from doc block: ['attested-settlement-scan', 'checkpoint-scan', 'code-hygiene-scan', 'process-defect-scan', 'transient-scan', 'vyper-scan']

Confirmed at runtime:
$ python -c "...parse_phase_selector('p3-scan:aa')..."
tba_scan visible under p3-scan:aa? False
erc2771_scan visible under p3-scan:aa? False
bridge_scan visible under p3-scan:crypto? False
l2_scan visible under p3-scan:crypto? False
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Either drop the `p3-scan:*` labels from those three headings (the section already hedges at line 378 that "the exact `p3-scan:*` sub-group membership lives in the detector registry", so a theme grouping without group ids would be honest), or move the four detectors into the correct blocks and add the six missing crypto entries.

---

### 69. [P3 docs] docs/mcp-reference.md lists `taint_scan` in the `p3` orchestration table — the set the same page says stays

**File:** `docs/mcp-reference.md:219`

**Claim.** docs/mcp-reference.md lists `taint_scan` in the `p3` orchestration table — the set the same page says stays visible under `set_phase("p3")` — but `taint_scan`'s live gate is `p3-scan:core`, so it is hidden by that call.

**Failure scenario.** An agent follows the p3 workflow, calls `set_phase("p3")`, and looks for `taint_scan` in the orchestration table it just read (line 219). The tool is not in the visible registry; the inter-procedural taint pass is skipped. It is also not covered by `scan_all` (see the first finding), so nothing runs it at all under the documented flow.

**Evidence.**

````
$ python -c "
from audit_core import mcp_server as m, mcp_phases
print('taint_scan group =', m._GROUP_MAP['taint_scan'])
m._active_groups = mcp_phases.parse_phase_selector('p3'); m._apply_gating()
print('visible under set_phase(p3)?', 'taint_scan' in m.mcp._tool_manager._tools)
print('visible p3 tools:', sorted(n for n in m.mcp._tool_manager._tools if m._GROUP_MAP.get(n,'core')!='core'))"
taint_scan group = p3-scan:core
visible under set_phase(p3)? False
visible p3 tools: ['correlate', 'coverage_analysis', 'detector_benchmark', 'known_exploit_matching', 'reentrancy', 'scan_all', 'standard_static_analyzers', 'triage_workflow']

docs/mcp-reference.md:45 — "| `set_phase(\"p3\")` | Narrow the live registry to Phase 3 orchestration + `core` (the scanners hide) |"
The generated .claude/skills/p3-triage/checklist.md:50 correctly lists `taint_scan` (it is generated from p3 + p3-scan:core), so the reference doc is the one that is wrong.

The surrounding counts on the same page are stale too:
  line 205 "### `p3` — Automated triage (9 + 63 scanners)"  → live: 8 orchestration + 66 scanners
  line 224 "#### The `p3-scan:*` scanner sub-groups (63)"     → live: 66
  line 232 "**`p3-scan:core` (35)**"                          → live: 36
and the page's own sub-counts do not sum: 35+12+7+11 = 65, not the 63 stated at 205/224.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Move `taint_scan` from the `p3` orchestration table into the `p3-scan:core` list (or re-gate it to `p3` in mcp_phases if the doc reflects the intent), and refresh the group counts to 8 / 66 / 36.

---

### 70. [P3 docs] The "Standalone (not in `scan_all`)" row in the Phase-3 table lists only 4 of the 6 detectors that `scan_all`

**File:** `docs/phases.md:264`

**Claim.** The "Standalone (not in `scan_all`)" row in the Phase-3 table lists only 4 of the 6 detectors that `scan_all` actually excludes — `spec_conformance_scan` and `taint_scan` are missing.

**Failure scenario.** docs/phases.md is the doc that CLAUDE.md points at for "the full tool set for a phase", and the p3 skill's Completeness section links it as the "full playbook". An agent that trusts this row concludes `spec_conformance_scan` and `taint_scan` are covered by `scan_all` and never invokes them, losing the intent-divergence / NatSpec-vs-code seeds and the Slither taint pass for the whole engagement.

**Evidence.**

````
docs/phases.md:264 — "| Standalone (not in `scan_all`) | `code_hygiene_scan`, `process_defect_scan`, `vyper_scan`, `pause_coverage_scan` — opt-in passes kept out of the curated aggregate so it stays zero-FP |"

Actual exclusions (verified above): code_hygiene_scan, pause_coverage_scan, process_defect_scan, spec_conformance_scan, taint_scan, vyper_scan.

tests/test_scan_all.py:69-72 pins spec_conformance_scan in _INTENTIONALLY_UNREGISTERED, and both .claude/skills/p3-triage/checklist.md:46 ("Advisory review seeds (not in scan_all)") and docs/cli-reference.md:402-403 ("Spec conformance (advisory, not in `scan_all`)") say so — only docs/phases.md omits it.

$ grep -n "spec_conformance\|spec-conformance\|taint" docs/phases.md
(no output — neither is mentioned anywhere in docs/phases.md)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Add `spec_conformance_scan` and `taint_scan` to the standalone row (or split it: "advisory seeds" vs "noisy hygiene" vs "Slither-driven").

---

### 71. [P3 arithmetic-scan] `_operand_width` resolves widths only from integer declarations and inline integer casts, so operands of

**File:** `src/audit_core/phases/p3_automated_triage/arithmetic_scan.py:72`

**Claim.** `_operand_width` resolves widths only from integer declarations and inline integer casts, so operands of *fixed-width non-integer* types resolve to `None` and are reported. `uint160(someAddress)` — address is exactly 160 bits, provably lossless, and the canonical address→uint idiom — fires `unsafe-downcast`; so does `uint8(enumValue)`.

**Failure scenario.** Any contract that derives a salt/key from an address with `uint256(uint160(msg.sender))` (CREATE2 salts, ERC-6551 account ids, ERC-1967 slot math, token-id packing) gets a medium-severity `unsafe-downcast` telling the auditor to "use SafeCast" on a cast that cannot lose a bit. arithmetic-scan is in `_PASSES`, so this lands in every `/triage` run.

**Evidence.**

````
$ python -c "
src = 'contract C { function accountKey(address who) external pure returns (uint256) { return uint256(uint160(who)); } }'
for i in A.find_arithmetic_issues([('C.sol',src)]): print(i.line,'|',i.snippet)"
4 | return uint256(uint160(msg.sender));
7 | return uint256(uint160(address(this)));

Enum variant:
$ python -c "...contract C { enum S { A, B } S public st; function f() external view returns (uint8) { return uint8(st); } }..."
2 | ... return uint8(st); ...

And on a whole clean idiomatic distributor run through `scan_all.run_findings`, this is the only finding my six `_PASSES` detectors produce:
arithmetic-scan | unsafe-downcast medium medium L44        (line 44 is `return uint256(uint160(who));`)

Control (the detector is otherwise correct): a widening `uint256(x)` on a `uint128` param and a `SafeCast.toUint128(wide)` both stay silent, while `b = uint64(big)` on a `uint256` fires.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Extend `_operand_width` with the fixed-width non-integer types: resolve `address`-declared identifiers (and `address(...)`/`msg.sender`/`address(this)`) to 160 and `enum`-declared identifiers to 8, so a cast at or above that width is skipped like any other widening cast.

---

### 72. [P3 pragma-scan] The SOL-2023-1 trigger pattern `\.selector\b[^;\n{}]*\b\w+\s*\(` matches *any* call-shaped token later in the

**File:** `src/audit_core/phases/p3_automated_triage/pragma_scan.py:191`

**Claim.** The SOL-2023-1 trigger pattern `\.selector\b[^;\n{}]*\b\w+\s*\(` matches *any* call-shaped token later in the same statement, including a plain type conversion like `address(this)` — it does not match what the advisory summary claims ("a function-type `.selector` read inside a **side-effecting** expression"), so it fires at medium severity / **high confidence** on canonical OpenZeppelin `SafeERC20`.

**Failure scenario.** An audit target with the most common modern pragma `^0.8.20` and an OZ-style `_callOptionalReturn(token, abi.encodeWithSelector(token.transferFrom.selector, from, address(this), value))` gets `compiler-miscompilation:SOL-2023-1` at high confidence. pragma-scan is in `_PASSES`, so this contaminates every `/triage` run of a repo that vendors or copies SafeERC20 — a side-effect-free `abi.encodeWithSelector` argument list is not the advisory's shape.

**Evidence.**

````
$ python -c "
src = '''pragma solidity ^0.8.20;
library SafeERC20 {
    function safeTransferFrom(IERC20 token, address from, address to, uint256 value) internal {
        _callOptionalReturn(token, abi.encodeWithSelector(token.transferFrom.selector, from, address(this), value));
    }
    function _callOptionalReturn(IERC20 token, bytes memory data) private {}
}'''
for f in P.scan_findings([('SafeERC20.sol',src)]): print(f.detector, f.severity, f.confidence, f.line)"
floating-pragma low high 2
compiler-miscompilation:SOL-2023-1 medium high 2

What the regex actually accepts vs. rejects:
$ python -c "rx = re.compile(r'\.selector\b[^;\n{}]*\b\w+\s*\(', re.DOTALL); ..."
True  | bytes memory d = abi.encodeWithSelector(IERC20.transfer.selector, address(vault), amount);   <-- pure encoding, no side effect
True  | target.call(abi.encodeWithSelector(sig.selector, abi.encode(a, b)));                          <-- pure encoding
False | return this.onERC721Received.selector;
False | bytes4 s = IERC20.approve.selector;
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Require an actual side effect after the `.selector` read rather than any `ident(`: match `(?:\+\+|--|\.(?:call|delegatecall|transfer|send)\s*\(|=[^=])` in the trailing span, and/or exclude the `abi.encode*`/type-conversion argument-list case, so the pattern half of the two-predicate rule carries real signal.

---

### 73. [P3 pragma-scan] `_is_floating` recognises only `^` and an unbounded `>`/`>=`; a tilde range (`pragma solidity ~0.8.0;`) is

**File:** `src/audit_core/phases/p3_automated_triage/pragma_scan.py:45`

**Claim.** `_is_floating` recognises only `^` and an unbounded `>`/`>=`; a tilde range (`pragma solidity ~0.8.0;`) is classified as pinned. The module's own `_resolve_range` resolves `~0.8.0` to exactly the same interval as `^0.8.0` — `(0,8,0)`..`(0,9,0)` — so the two halves of the same file disagree, and both the Vyper sibling and the Phase-0 SBOM classifier treat `~` as a range.

**Failure scenario.** A target pins `pragma solidity ~0.8.0;`. solc will happily compile it with 0.8.0 through 0.8.30, i.e. exactly the exposure `floating-pragma` exists to report (unintended compiler version, e.g. the 0.8.13-0.8.16 inline-assembly optimiser bugs the same file's advisory matrix knows about). pragma-scan reports nothing, and the auditor's checklist records the pragma as locked.

**Evidence.**

````
$ python -c "for c in ['^0.8.20','~0.8.0','>=0.8.0 <0.9.0','>=0.7.0<0.9.0','0.8.26','>=0.6.0 || >=0.8.0']: ... print(repr(c),'->',[i.shape for i in P.find_pragma_issues(...)],'range=',P._resolve_range(c))"
'^0.8.20'            -> ['floating-pragma']                     range= ((0, 8, 20), (0, 9, 0))
'~0.8.0'             -> []                                      range= ((0, 8, 0), (0, 9, 0))   <-- same shape as a caret, not flagged
'>=0.8.0 <0.9.0'     -> []                                      range= ((0, 8, 0), (0, 9, 0))
'>=0.7.0<0.9.0'      -> ['outdated-pragma']                     range= ((0, 7, 0), (0, 9, 0))
'0.8.26'             -> []                                      range= ((0, 8, 26), (0, 8, 27))
'>=0.6.0 || >=0.8.0' -> ['floating-pragma', 'outdated-pragma']  range= None

Inconsistency inside the repo: `vyper_scan._FLOATING_RE = re.compile(r"[\^~<>*]|,")` does include `~`, and `tests/test_vyper_scan.py::test_floating_tilde_flagged` pins that. `tests/test_phase0_expansion.py:211` classifies `~1.0.0` as "tilde-range". No test in tests/test_pragma_scan.py / test_pragma_detectors.py / test_pragma_precision.py covers `~`.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Add `_TILDE_RE = re.compile(r"~")` to `_is_floating` (returning True alongside the caret branch), or better, derive floating-ness from `_resolve_range`: a resolved interval wider than one patch version is floating.

---

### 74. [P3 array-length-scan] `_LENGTH_CHECK_RE` matches any `.length ==` / `.length !=` comparison, not the two-array length-equality

**File:** `src/audit_core/phases/p3_automated_triage/array_length_scan.py:47`

**Claim.** `_LENGTH_CHECK_RE` matches any `.length ==` / `.length !=` comparison, not the two-array length-equality assertion the docstring specifies ("`a.length == b.length` or the `a.length != b.length` revert form"). A bare non-empty guard such as `if (to.length == 0) revert EmptyArray();` therefore silences the detector completely.

**Failure scenario.** The textbook vulnerable airdrop — `function airdrop(address[] calldata to, uint256[] calldata amt)` looping `pay(to[i], amt[i])` with no `to.length == amt.length` check — becomes invisible the moment the author adds the (very common) empty-batch guard `if (to.length == 0) revert EmptyArray();` or `require(users.length != 0)`. The identical function without that guard is reported, so the detector is silenced by a line that adds no safety for this bug class.

**Evidence.**

````
Vulnerable, no guard at all — correctly reported:
$ python -c "... function airdrop(address[] calldata to, uint256[] calldata amt) external { for (uint256 i; i < to.length; ++i) { pay(to[i], amt[i]); } } ..."
vuln: [(3, 'function airdrop')]

Same function, one extra empty-batch guard, still no length-equality check — silenced:
$ python -c "... if (to.length == 0) revert EmptyArray();\n    for (uint256 i; i < to.length; ++i) { pay(to[i], amt[i]); } ..."
nonempty guard only: []
$ python -c "print(L._LENGTH_CHECK_RE.search('if (to.length == 0) revert EmptyArray();'))"
<re.Match object; span=(6, 16), match='.length =='>

(The genuine guards all work: `require(to.length == amt.length)`, the reversed `require(amt.length == to.length)`, and the custom-error form `if (to.length != amt.length) revert LengthMismatch();` each suppress correctly, and the ERC-1155 `safeBatchTransferFrom` carve-out defers cleanly to `nft_scan`, which does report `erc1155-length-mismatch` on it.)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Require both sides to be array lengths, e.g. `re.compile(r"([A-Za-z_]\w*)\.length\s*(?:==|!=)\s*([A-Za-z_]\w*)\.length")`, and only treat it as a guard when both captured names are in the function's `arrays` set (or, minimally, when the right-hand side is not a numeric literal).

---

### 75. [P3 stuck-value-scan] The declaration-anchoring regex requires `<name>\s*;`, so it never matches a state variable declared with an

**File:** `src/audit_core/phases/p3_automated_triage/stuck_value_scan.py:204`

**Claim.** The declaration-anchoring regex requires `<name>\s*;`, so it never matches a state variable declared with an initializer (`uint256 public escrowTotal = 1;`). The fallback then uses `_MAPPING_DECL_RE.search(text) or _SCALAR_DECL_RE.search(text)` — the *first* value-holding declaration anywhere in the file — so the finding is anchored to an unrelated variable's line.

**Failure scenario.** A contract declares `mapping(address => uint256) public balances;` on line 3 and the actual stuck sink `uint256 public escrowTotal = 1;` on line 4. The `value-sink-no-drain` finding for `escrowTotal` is reported at line 3. In a real file the gap is arbitrary — the fallback picks the first matching declaration in the file, which can be hundreds of lines away — so the SARIF export, the report write-up and any hunk-anchored PR review point a reader at the wrong storage slot.

**Evidence.**

````
$ python -c "
src = '''pragma solidity 0.8.26;
contract C {
    mapping(address => uint256) public balances;
    uint256 public escrowTotal = 1;
    function credit(uint256 a) external { escrowTotal += a; }
}'''
for i in S.find_stuck_value_issues([('C.sol',src)]): print('reported line', i.line, 'for', i.snippet)"
reported line 3 for escrowTotal
actual decl line: 4

`re.search(r'\b\w[\w\s()=>,]*\bescrowTotal\s*;', text)` returns None because both occurrences are `escrowTotal = 1;` and `escrowTotal += a;`; control flow falls through to `decl = _MAPPING_DECL_RE.search(text)`, which matches `balances` on line 3.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Anchor on the variable's own declaration: re-run `_MAPPING_DECL_RE` / `_SCALAR_DECL_RE` with `finditer` and pick the match whose captured group(1) equals `name` (both regexes already tolerate the `=[^;]*` initializer), and only fall back to line 1 if none is found.

---

### 76. [P3 models] `StaticAnalysisFinding.severity` declares a Title-case canonical vocabulary

**File:** `src/audit_core/models.py:2213`

**Claim.** `StaticAnalysisFinding.severity` declares a Title-case canonical vocabulary (`Critical/High/Medium/Low/Informational`) and claims "every runner routes its native label through `_normalize_severity`", but all 60 in-repo `*_scan` detectors emit lowercase `high`/`medium`/`low` and leave `rawSeverity` empty.

**Failure scenario.** `bytecode_evm_analysis.cross_ref_bytecode_with_triage` ranks with the Title-case-only `_SEV_ORDER` (line 2879) and defaults an unrecognised label to 0 → every `high` finding from the `*_scan` family is reported as `highestSeverity: "Informational"` and sorted last, while the identical finding from Slither (`"High"`) is reported correctly.

**Evidence.**

````
$ python - <<'EOF'
from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import cross_ref_bytecode_with_triage
tr={'confirmedLeads':[{'detector':'unprotected-setter','file':'src/Vuln.sol','line':13}]}
for sev in ('high','High'):
    sa={'runs':[{'tool':'t','findings':[{'detector':'unprotected-setter','severity':sev,'file':'src/Vuln.sol','line':13,'description':'d'}]}]}
    print(sev,'->',cross_ref_bytecode_with_triage(sa,tr)[0]['highestSeverity'])
EOF
high -> Informational
High -> High

What the detectors actually emit (scan_all.run_findings over the whole detector_benchmark CORPUS):
  severities emitted: {'medium': 34, 'low': 6, 'high': 27}    # zero Title-case, zero Critical/Informational
  confidences emitted: {'medium': 47, 'high': 7, 'low': 13}
And on a real scan of a temp repo (scan_all.scan_repo -> fold_into_static_analysis) every finding carries e.g. `severity='high', rawSeverity=''`.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Either normalise in `scan_all.fold_into_static_analysis` / the per-detector `build_run` (map the lowercase label through `_normalize_severity` and keep the original in `rawSeverity`), or make every consumer case-fold. Case-folding `_SEV_ORDER` lookups is the minimal fix; normalising at the fold point is the one that matches the documented contract.

---

### 77. [P3 conservation-scan] `conservation_scan` treats any `++`/`+=` on any state variable as a value credit (`_MINT_RE`

**File:** `src/audit_core/phases/p3_automated_triage/conservation_scan.py:48`

**Claim.** `conservation_scan` treats any `++`/`+=` on any state variable as a value credit (`_MINT_RE`, typed_ir.py:103), so ordinary non-value counters (`nonce += 1`, `proposalCount++`) are reported as high-severity `asset-conservation` inflation.

**Failure scenario.** A clean, idiomatic registry contract with a nonce counter and a proposal counter yields two `severity="high"` `asset-conservation` findings claiming "value is duplicated off the conservation law", while the genuine mapping-based inflation in the same codebase yields none.

**Evidence.**

````
$ python - <<'EOF'
from audit_core.phases.p3_automated_triage import conservation_scan
clean='''pragma solidity 0.8.24;
contract Registry {
    uint256 public nonce;
    uint256 public proposalCount;
    uint256 private _lastId;
    event Registered(uint256 id);
    function register() external returns (uint256 id) { nonce += 1; id = nonce; emit Registered(id); }
    function propose() external { proposalCount++; }
    function nextId() external returns (uint256) { _lastId = _lastId + 1; return _lastId; }
}'''
for f in conservation_scan.scan_findings([('Registry.sol', clean)]):
    print('FP:', f.severity, f.detector, f.line, f.description[:60])
EOF
FP: high asset-conservation 11 [DASP-Value Conservation] Registry.register: credits value ...
FP: high asset-conservation 17 [DASP-Value Conservation] Registry.propose: credits value ...

(`_lastId = _lastId + 1` — the same semantics written differently — does NOT fire, showing the rule is syntactic, not semantic.)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Gate the MINT classification on a value-bearing target: require the written state var to be a balance/share/supply-shaped name or a mapping-to-uint (or require an explicit `mint`/`_mint` call), and drop the bare `++`/`+=` alternative from `_MINT_RE`. Add a golden clean/vulnerable pair before this detector is ever added to `scan_all._PASSES`.

---

### 78. [P3 render] `_render_static_analysis` and `_render_triage` crash with a `TypeError` on a null list field, which

**File:** `src/audit_core/render.py:1484`

**Claim.** `_render_static_analysis` and `_render_triage` crash with a `TypeError` on a null list field, which `validate._compatible` explicitly declares valid ("a `null` *actual* is a field left unset").

**Failure scenario.** An artefact with `"runs": null` (or `"confirmedLeads": null`) passes `audit-core validate` with "No schema or cross-phase issues found", then aborts the `_emit` / `_write_and_return` markdown step with an unhandled `TypeError` after the JSON has already been written — leaving a run with a JSON artefact and no `.md`, and (in the MCP path) a failed tool call.

**Evidence.**

````
$ python - <<'EOF'   # in a temp audit-output dir
from pathlib import Path; import json
from audit_core.validate import validate_audit_output, format_report
from audit_core.render import render
p=Path('audit-output/p3_automated_triage'); p.mkdir(parents=True)
doc={'runs':None,'customRuleSets':[],'notes':'','degraded':True}
doc2={'confirmedLeads':None,'suspicious':[],'dismissed':[],'extraReviewTargets':[],'notes':'','degraded':False}
(p/'static-analysis.json').write_text(json.dumps(doc)); (p/'triage.json').write_text(json.dumps(doc2))
print(format_report(validate_audit_output(Path('audit-output'))))
for n,d in (('static-analysis.json',doc),('triage.json',doc2)):
    try: render(n,d)
    except Exception as e: print('RENDER CRASH', n, type(e).__name__, e)
EOF
Artefacts present: 2/55
No schema or cross-phase issues found. ✓
RENDER CRASH static-analysis.json TypeError 'NoneType' object is not iterable
RENDER CRASH triage.json TypeError object of type 'NoneType' has no len()

Also crashes: {'runs':[{'tool':'x','findings':None}]} -> TypeError; {'runs':[None]} -> AttributeError.
(`_render_coverage_analysis` and `_render_visualizations` are null-safe — they guard with `if items:` — so this is inconsistent within the same phase.)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Use the `d.get(k) or []` idiom (as `scan_all.fold_into_static_analysis` already does for `runs`) at render.py:1483-1490 and 1562-1565, and coerce a non-dict run entry to `{}`.

---

### 79. [P3 render] The Phase-3 renderers drop `StaticAnalysis.degraded`, `StaticAnalysisRun.status`/`error`, and

**File:** `src/audit_core/render.py:1480`

**Claim.** The Phase-3 renderers drop `StaticAnalysis.degraded`, `StaticAnalysisRun.status`/`error`, and `Triage.degraded`, so a run where every analyzer crashed renders identically to a clean run.

**Failure scenario.** `static-analysis.json` with `degraded: true` and one run `{tool: slither, status: "error", returnCode: 1, error: "solc not installed"}` renders as "**Tools Run:** 1 / **Total Findings:** 0 / ## slither (0 findings)"; `triage.json` with `degraded: true` renders "**Confirmed:** 0 | **Suspicious:** 0". A human reading the Markdown deliverable cannot distinguish "target is clean" from "nothing ran" — the exact distinction #1027/#1279 added those fields to preserve.

**Evidence.**

````
$ python -c "
from audit_core.render import render
print(render('triage.json', {'confirmedLeads':[],'suspicious':[],'dismissed':[],'extraReviewTargets':[],'notes':'','degraded':True}))
print(render('static-analysis.json', {'runs':[{'tool':'slither','command':'slither .','findings':[],'status':'error','returnCode':1,'error':'solc not installed'}],'degraded':True,'notes':''}))"
# Triage

**Confirmed:** 0 | **Suspicious:** 0 | **Dismissed:** 0 | **Extra Review Targets:** 0

# Static Analysis

**Tools Run:** 1  
**Total Findings:** 0

## slither (0 findings)

No mention of degraded / error / returnCode anywhere. The repo's own convention is the opposite: `grep -n degraded tests/test_render.py` -> line 772 `test_review_degraded_note` asserts remediation.json's renderer emits "Review degraded".
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Emit a degradation banner in `_render_static_analysis` / `_render_triage` when `degraded` is true, and append `— ERROR (exit N): <error>` to the per-run `## <tool> (n findings)` heading when `run['status'] == 'error'`.

---

### 80. [P3 validate] `_check_invariants` has no Phase-3 rules at all: `static-analysis.json` / `triage.json` get only the

**File:** `src/audit_core/validate.py:245`

**Claim.** `_check_invariants` has no Phase-3 rules at all: `static-analysis.json` / `triage.json` get only the top-level JSON-category check, so an empty `file`, `line: 0`, an arbitrary severity string, and a string in the `float` `confidence` field all validate clean.

**Failure scenario.** The `file=""` findings that `conservation_scan.scan_findings` and `effect_scan.scan_findings` hardcode are NOT caught by the validator — an unlocatable finding flows to p4/p8 unchallenged. Likewise `severity: "BOGUS-SEVERITY"` passes even though the same validator enforces `_VALID_SEVERITIES` on p2 `checklist.items[].severity` and on every pack `findings.json`.

**Evidence.**

````
$ python - <<'EOF'   # in a temp audit-output dir
import json; from pathlib import Path
from audit_core.validate import validate_audit_output, format_report
p=Path('audit-output/p3_automated_triage'); p.mkdir(parents=True)
p.joinpath('static-analysis.json').write_text(json.dumps({'runs':[{'tool':'conservation-scan','command':'c','pathFilters':[],'findings':[{'detector':'asset-conservation','severity':'BOGUS-SEVERITY','rawSeverity':'','file':'','line':0,'description':'x','confidence':'not-a-confidence'}],'returnCode':None,'status':'ok','error':''}],'customRuleSets':[],'notes':'','degraded':False}))
p.joinpath('triage.json').write_text(json.dumps({'confirmedLeads':[{'detector':'d','file':'','line':0,'matchesRiskCluster':'','reason':'','confidence':'not-a-number','category':'','correlationGroup':''}],'suspicious':[],'dismissed':[],'extraReviewTargets':[],'notes':'','degraded':False}))
print(format_report(validate_audit_output(Path('audit-output'))))
EOF
Artefacts present: 2/55
No schema or cross-phase issues found. ✓

Reading validate.py:150-243 confirms the invariant set covers p2 threat-model, p0 scope, p1 fork-delta, p2 checklist and p6 validated-findings — nothing under p3_automated_triage.
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Add a p3 block to `_check_invariants`: for each `runs[].findings[]` require a non-empty `file` (error) and `line >= 1` (warning), require `severity` to be one of the canonical set (case-insensitively), and require `confirmedLeads[]/suspicious[].confidence` to be a number. That single rule would have caught the `conservation_scan` / `effect_scan` `file=""` bug automatically.

---

### 81. [P3 aa-scan] 55 of the ~60 Phase-3 detector value objects define a `to_dict()` that is executed by no test and called from

**File:** `src/audit_core/phases/p3_automated_triage/aa_scan.py:114`

**Claim.** 55 of the ~60 Phase-3 detector value objects define a `to_dict()` that is executed by no test and called from nowhere in `src/` — untested dead code that nonetheless has to stay in sync with each dataclass's fields.

**Failure scenario.** A field is added to (say) `AaIssue` and its `to_dict()` is not updated. Nothing fails — no test calls it and no producer calls it — so the drift is invisible; the moment someone wires an issue-level JSON export (as `unicode_scan.py:166` already does with `issue.to_dict()['codepoint']`) the export silently omits the field.

**Evidence.**

````
$ python (coverage.analysis2 over the full-suite run, per-class `to_dict` whose every body statement is missed)
55 untested to_dict methods in p3 — aa_ext_scan.AaExtIssue L76, aa_scan.AaIssue L114, account_compat_scan L79, account_sig_scan L75, accrual_scan L193, async_vault_scan L86, attested_settlement_scan L102, balance_scan L53, bridge_scan L100, checkpoint_scan L107, code_hygiene_scan L52, conservation_scan L34, context_hazard_scan L48, dos_scan L49, effect_scan L34, eip7702_scan L97, emergency_scan L62, encoding_scan L103, erc20_scan L52, erc2771_scan L134, erc3009_scan L70, ethvalue_scan L56, fiat_shamir_scan L113, gas_scan L33, gasparam_scan L52, governance_scan L47, hook_scan L71, identifier_scan L111, intent_scan L98, l2_scan L95, lowlevel_scan L97, mev_scan L58, modular_account_scan L98, nft_scan L61, oracle_guard_scan L50, pause_coverage_scan L87, permit_scan L88, pragma_scan L33, precompile_crypto_scan L140, randomness_scan L67, restaking_scan L133, safe_module_scan L92, selfdestruct_scan L63, slippage_scan L159, spec_conformance_scan L131, storage_scan L46, stuck_value_scan L87, tba_scan L75, token_standard_scan L89, transient_scan L75, validation_scan L51, vault_scan L64, vrf_scan L86, vyper_scan L58, xerc20_scan L68.

$ grep -rn '\.to_dict()' src/ | grep -v 'StaticAnalysis()\.to_dict'   -> the only p3 detector-issue caller is unicode_scan.py:166 (and unicode_scan is correspondingly NOT in the 55).
The five that ARE covered are exactly the ones with a `test_issue_to_dict_shape` test (tests/test_array_length_scan.py:189, tests/test_codeless_call_scan.py:165, tests/test_callback_auth_scan.py:552, tests/test_signature_replay.py:79, tests/test_token_assumptions.py:273).
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Either add the one-line `assert set(issue.to_dict()) == {"shape","file","line","snippet","rationale"}` check (the pattern already used in five test files) to each detector's golden test, or delete the unused `to_dict()` methods and let `dataclasses.asdict` do it — the `add-detector` scaffold should stop emitting an uncalled one.

---

### 82. [P3 test-triage-workflow] `test_category_empty_for_unknown_detector` asserts nothing about the category it is named for: the actual

**File:** `tests/test_triage_workflow.py:853`

**Claim.** `test_category_empty_for_unknown_detector` asserts nothing about the category it is named for: the actual value is `'DASP-10: Unknown'` (not empty), and the sole assertion `isinstance(item.category, str)` also passes vacuously when the result list is empty.

**Failure scenario.** The DASP categoriser regresses — an unknown detector starts getting mapped to a real category (say `DASP-1: Reentrancy`), or triage stops emitting the item at all. Both keep this test green, so the mis-categorisation flows unchallenged into severity and the report.

**Evidence.**

````
$ python -c "from tests.test_triage_workflow import _static_analysis,_run,_finding; from audit_core...triage_workflow import run_triage_workflow; sa=_static_analysis(_run('slither',[_finding(detector='totally-unknown-xyz',severity='High',file='src/X.sol')])); r=run_triage_workflow(sa,{'riskClusters':[],'reviewQueue':[]},{},{}); print(len(r.confirmedLeads+r.suspicious), [(i.detector, repr(i.category)) for i in r.confirmedLeads+r.suspicious])"
items: 1 [('totally-unknown-xyz', "'DASP-10: Unknown'")]

tests/test_triage_workflow.py:859-862:
    # Should still work — empty category is fine
    items = result.confirmedLeads + result.suspicious
    for item in items:
        assert isinstance(item.category, str)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Assert the real contract: `assert len(items) == 1` and `assert items[0].category == "DASP-10: Unknown"`, and rename the test to `test_unknown_detector_maps_to_dasp10_unknown`.

---

### 83. [P3 known-exploit-matcher] `prioritize_exploit_matches` — the public ranking function for known-exploit matches — has all 18 of its body

**File:** `src/audit_core/phases/p3_automated_triage/known_exploit_matcher.py:339`

**Claim.** `prioritize_exploit_matches` — the public ranking function for known-exploit matches — has all 18 of its body statements missed by the full test suite and is not named anywhere under tests/.

**Failure scenario.** The scoring table (`confidence == "high" → +2`, overlap with confirmed leads, …) is inverted or crashes on a JSON-null `matches` entry. No test fails; the mis-ranked or exception-raising output only shows up in a live Phase-3 run.

**Evidence.**

````
$ python (coverage.analysis2, full-suite .coverage, body statements only)
known_exploit_matcher.py  prioritize_exploit_matches  L339  body_stmts= 18  missed= 18

$ name-scan of every file under tests/ -> known_exploit_matcher.py UNREFERENCED-IN-TESTS: ['prioritize_exploit_matches']
(tests/test_known_exploit_matcher.py exists and has 53 passing tests, none of which touch this function.)
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Add cases to `tests/test_known_exploit_matcher.py`: a high/medium/low-confidence match set asserting the returned order and scores, plus a null/empty `kex`/`triage` case asserting `== []` rather than an exception.

---

### 84. [P3 cross-referencing] `cross_ref_custody_with_triage` has all 16 of its body statements missed by the full suite and appears in no

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:1166`

**Claim.** `cross_ref_custody_with_triage` has all 16 of its body statements missed by the full suite and appears in no test, despite `tests/test_cross_referencing.py` being one of the larger p3 test files.

**Failure scenario.** The `valueCustody.direct` ∩ confirmed-leads intersection breaks on the real artifact shape (e.g. `direct` entries are dicts, not strings — the same class of defect already found at `cross_referencing.py:383`). It returns an empty list or raises; nothing fails, and the custody cross-reference silently disappears from the Phase-3 synthesis.

**Evidence.**

````
$ python (coverage.analysis2, full-suite .coverage, body statements only)
cross_referencing.py  cross_ref_custody_with_triage  L1166  body_stmts= 16  missed= 16
(for comparison in the same file: find_uncovered_risk_clusters 3/8 missed, find_unvalidated_hypotheses 12/21, correlate_spec_drift_with_triage 9/16)

$ name-scan of tests/ -> cross_referencing.py UNREFERENCED-IN-TESTS: ['cross_ref_custody_with_triage', 'find_uncovered_risk_clusters', 'find_unvalidated_hypotheses', 'correlate_spec_drift_with_triage']
````

**Severity:** medium · **Verification:** reproduced (single-pass)

**Suggested fix.** Add a `TestCrossRefCustody` block to `tests/test_cross_referencing.py` covering: a value-flow with string `valueCustody.direct` entries, one with dict-shaped entries, and a null/absent `valueCustody` — asserting the intersection contents in the first two and `== []` (no exception) in the third.

---

### 85. [P3 standard-static-analyzers] `_parse_functions` classifies visibility/mutability with raw substring tests on the qualifier tail, so

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:1512`

**Claim.** `_parse_functions` classifies visibility/mutability with raw substring tests on the qualifier tail, so identifiers merely containing `view`/`pure`/`internal`/`private` drop the function from the entire reentrancy analysis.

**Failure scenario.** `function payout(address to, uint256 amt) external onlyReviewer { balances[to] -= amt; (bool ok,) = to.call{value: amt}(""); require(ok); }` — `qual_lower` contains `view`, so the function is discarded at line 1512 and never reaches `_detect_unguarded_external_calls`; same for a `returns (uint256 reviewCount)` tail.

**Evidence.**

````
REPRODUCED. Line 1511-1513 is `qual_lower = qualifiers.lower()` / `if "view" in qual_lower or "pure" in qual_lower: continue`, and 1533-1535 is the same substring test for `internal`/`private`. Identical body (`balances[to] -= amt; (bool ok,) = to.call{value: amt}(""); require(ok);`), only the qualifier text varies:
  external onlyAuditor (control)                 → funcs=['payout'] vulns=['payout()']
  external onlyReviewer                          → funcs=[] vulns=[]
  external onlyInternalOp                        → funcs=[] vulns=[]
  external whenNotPrivate                        → funcs=[] vulns=[]
  external onlyAuditor returns (uint256 reviewCount) → funcs=[] vulns=[]
So a textbook unguarded external call with a state write becomes invisible. Severity re-derived down to low: the mechanism is real and silent, but it needs a modifier name, modifier argument, or return-parameter name that contains one of those four substrings, which is uncommon in practice.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Tokenise the qualifier tail (`re.findall(r"\b\w+\b", qualifiers)` after stripping `(...)` argument groups and the `returns (...)` clause) and test for exact keyword tokens rather than substrings.

---

### 86. [P3 standard-static-analyzers] `_in_scope_rs_files` excludes test/build paths with substring matching (`"test/" in rel`), silently dropping

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:192`

**Claim.** `_in_scope_rs_files` excludes test/build paths with substring matching (`"test/" in rel`), silently dropping in-scope Rust sources whose directory name merely ends in `test` or contains `target`.

**Failure scenario.** A Soroban repo with `contracts/attest/lib.rs` or `contracts/subtarget/lib.rs`: both are dropped from `scan_soroban_auth_scope`, so any `pub fn` that writes storage without `require_auth` in those crates is never analysed.

**Evidence.**

````
REPRODUCED. Line 192: `if any(seg in rel for seg in ("target/", "test/", "tests/")): continue`. Created `contracts/{latest,subtarget,token}/lib.rs` and ran `_in_scope_rs_files(repo, {})` → `['contracts/token/lib.rs']`; `contracts/latest/lib.rs` (matches `test/`) and `contracts/subtarget/lib.rs` (matches `target/`) are silently dropped. This is exactly the bug the sibling `_in_scope_sol_files` fixed with a whole-segment check plus an explicit comment at 1335-1337, and the module's own `_collect_rs_source_files` (line 178) already uses `"target" not in p.parts`. Consumers: `scan_soroban_auth_scope` (line 2094) and the `rs_files` count at 2191, so a `pub fn` writing storage without `require_auth` in such a crate is never reported. NOTE: an identical substring implementation also exists at `src/audit_core/phases/p3_automated_triage/cross_referencing.py:72-88`, so this is a repo-wide pattern for `.rs`, not a one-off regression. Severity downgraded to low: it requires a Soroban target AND a directory name ending in `test` (e.g. `attest`, `latest`) or containing `target`.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Match whole path segments as `_in_scope_sol_files` does: `if {"target", "test", "tests"} & set(p.relative_to(repo).parts): continue` (and mirror the fix in cross_referencing.py:72).

---

### 87. [P3 standard-static-analyzers] `run_aderyn` reads the report with a bare `out_file.read_text()` (no `errors=`/`encoding=`), so a decode

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:423`

**Claim.** `run_aderyn` reads the report with a bare `out_file.read_text()` (no `errors=`/`encoding=`), so a decode error escapes the wrapper and aborts the whole Phase 3.1 orchestrator instead of degrading.

**Failure scenario.** aderyn installed, report contains any non-ASCII character (em dash in a finding title) and the process runs under an ASCII locale — `UnicodeDecodeError` propagates out of `run_aderyn` → `run_standard_static_analyzers` → the CLI/MCP command, discarding slither/wake/solhint/semgrep results too.

**Evidence.**

````
REPRODUCED, both variants. Line 423 is the only `read_text` in the module without `errors=` (grep: 423 bare; 1067, 1261, 1913, 2103 all `errors="replace"`).
(a) invalid UTF-8 byte in aderyn-report.json, `run` monkeypatched to a rc=0 result → `RAISED: UnicodeDecodeError 'utf-8' codec can't decode byte 0xff in position 31: invalid start byte` out of `run_aderyn`.
(b) valid UTF-8 report containing an em dash in a finding title: `python ad.py` (preferred encoding utf-8) → `ok ok 0`; `LC_ALL=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 python ad.py` (preferred encoding ANSI_X3.4-1968) → `RAISED: UnicodeDecodeError 'ascii' codec can't decode byte 0xe2 in position 37: ordinal not in range(128)`.
Consequence confirmed by reading callers: `run_standard_static_analyzers` calls `run_aderyn` at line 2255 with no try/except, and neither `cli.py:_cmd_standard_static_analyzers` (3086) nor `mcp_server.py` (1949) wraps it — so every other tool's results for the phase are discarded. Severity low rather than medium: it needs aderyn actually installed plus a non-UTF-8 locale or a malformed report.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `raw_json = out_file.read_text(encoding="utf-8", errors="replace")`, matching lines 1067/1261/1913/2103.

---

### 88. [P3 standard-static-analyzers] A multi-target runner that had zero targets records a `StaticAnalysisRun` with `status="ok"` (because

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:265`

**Claim.** A multi-target runner that had zero targets records a `StaticAnalysisRun` with `status="ok"` (because `_run_meta(None)` sees `returncode=None`), making the artefact-level `degraded` flag False even though no analyzer examined any code.

**Failure scenario.** An EVM target where `_in_scope_sol_files` resolves to nothing and the only installed analyzer is a per-file loop tool: `run_pyrometer(repo, [])` spawns no process yet returns `status="ok"`, so `degraded` stays False and Phase 3.2 treats the empty finding set as clean rather than unknown.

**Evidence.**

````
REPRODUCED. `_run_meta` line 265-270: `rc = getattr(result, "returncode", None)`; with `result=None`, `rc is None` so `failed` is False → `status="ok"`. Ran with `run`/`save_raw` stubbed:
  `run_pyrometer(repo, [])` → `ok None 0`
  `run_mythril(repo, [], addresses=[])` → `ok None 0`
End-to-end on a repo whose only .sol lives under `lib/` (excluded by `_in_scope_sol_files`) with `which` stubbed to `n == 'pyrometer'`:
  `[3.1.1] in-scope .sol files: 0, .rs files: 0` / `[3.1.1] total: 1 tools, 0 findings`
  `runs: [('pyrometer', 'ok', None, 0)]` / `degraded: False`
So `degraded = not any(r.status != "error" …)` (line 2342) is False although no process ever ran, and `triage_workflow._static_analysis_degraded` (line 181-193) reads an `ok` run as a genuinely clean target. Not pinned by a test: `tests/test_phase3_new_tools.py::TestRunPyrometer::test_empty_files` asserts only `result.findings == []`, never `status`. Severity low: it needs a target with zero in-scope sources AND only per-file loop tools (pyrometer / address-less mythril) installed.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** When a multi-target runner has no targets, either skip appending the run or emit `status="skipped"`/`skippedReason="no targets"` so the `degraded` computation (2342) and `_static_analysis_degraded` see it as "nothing examined".

---

### 89. [P3 standard-static-analyzers] `_parse_pyrometer_text` drops the description of a finding on the last line of the buffer: `raw.find("\n"

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:928`

**Claim.** `_parse_pyrometer_text` drops the description of a finding on the last line of the buffer: `raw.find("\n", start)` returns -1 and the `end > start` guard substitutes the generic placeholder.

**Failure scenario.** Pyrometer output whose final line is a finding and which does not end with a newline: the finding's `description` becomes `"range analysis finding"` instead of the analyzer's actual message.

**Evidence.**

````
REPRODUCED. Line 927-928: `end = raw.find("\n", start)` / `desc = raw[start:end].strip(" :-") if end > start else ""`. Same input with and without a trailing newline:
  no NL   → ['range analysis finding']
  with NL → ['possible overflow in transfer']
The finding is still emitted, only its description degrades to the placeholder, which also weakens the p3.2 correlation/dedup key. Reachable in production because `run_pyrometer` parses `combined = stdout + "\n" + stderr` (line 961), so an unterminated final stderr line hits it. Low severity — cosmetic-to-minor information loss, no finding is lost.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `end = raw.find("\n", start); if end == -1: end = len(raw)` then take `raw[start:end]` unconditionally.

---

### 90. [P3 fp-classification] `extract_context` derives `is_soroban` from `fingerprint["framework"]` — the exact dead-key bug already fixed

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:217`

**Claim.** `extract_context` derives `is_soroban` from `fingerprint["framework"]` — the exact dead-key bug already fixed as #1077 elsewhere (framework lives on environment.json / scope.target) — so the 15 Soroban static rules and 4 Soroban context rules never fire in the pipeline.

**Failure scenario.** On a Rust/Soroban target run through the main pipeline, `run_fp_classification` is handed `p1_fingerprinting/fingerprint.json`. `Fingerprint` (models.py) has no `framework` field and `to_dict()` is a plain asdict, so `is_soroban` is always False and `classify_static_fp` always uses the Solidity `_STATIC_FP_RULES`; clippy noise (`needless_pass_by_value`, `too_many_arguments`, `dead_code`, `unused_variables`, …) is never dismissed. `run_fp_classification` has no `environment`/`scope` parameter at all, so the value cannot be supplied.

**Evidence.**

````
CONFIRMED, with one nuance the claim overstated.
$ python -c "print([f.name for f in dataclasses.fields(Fingerprint)])" -> no 'framework'; `'framework' in Fingerprint().to_dict()` -> False.
Executed: `extract_context(Fingerprint(protocol='MySorobanDex').to_dict(), {})['is_soroban']` -> False. Then `run_fp_classification` on a suspicious `clippy::needless_pass_by_value` item:
  with real fingerprint.json  -> suspicious kept, dismissed []
  with {"framework":"soroban"} -> dismissed [('clippy::needless_pass_by_value','Env passed by value — Soroban convention')]
DECISIVE precedent, found by grepping for callers/fix patterns: automated_review_prep.py:181-201 `_resolve_is_soroban` documents verbatim — "``framework`` is produced by P1 ``detect_framework`` and lives on ``environment.json`` (and ``scope.target``), *not* the ``Fingerprint``. Reading it off the fingerprint always came back empty, so ``is_soroban`` was always False and every Soroban 4A path silently ran the EVM logic on a Rust repo. Resolve environment first, then fingerprint, then ``scope.target.framework`` (#1077)". p4 (semi_automated_review.py:244,660) and p5 (semi_automated_testing.py:368,601,741,1259; manual_dynamic_analysis.py:937) all use that helper; fp_classification.py:217 is the one place still on the unfixed pattern. environment.json template line 2 carries `"framework": ""`; cli.py:5036 comments "framework lives on environment.json / scope.json, not the fingerprint (#1077)".
NUANCE (why I derated severity to low, and why 'wholly unreachable' is slightly too strong): the soroban PACK does emit the key — soroban/fingerprint.py:60 `"framework": "soroban" if is_soroban else "unknown"` written to `<out>/soroban/fingerprint.json` — and `audit-core fp-classification --fingerprint <that path>` (arg confirmed present via `--help`) makes the rules fire. tests/test_fp_classification.py:720-722 pins `extract_context({"framework":"soroban"},{})['is_soroban'] is True`, i.e. the contract, not the wiring. But pack targets bridge straight to p7 (pack_bridge.py docstring: packs "emit findings.json … and then stop", folded into validated-findings.json for p7-p10), so p3 never sees a pack fingerprint in the documented flow. Net effect: unreachable in every automated path; the impact is unfiltered Clippy style noise staying `suspicious`, not a wrong dismissal — hence low, not medium.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `environment: dict | None = None, scope: dict | None = None` to `run_fp_classification`/`extract_context` and reuse the existing `_resolve_is_soroban` precedence (environment.framework -> fingerprint.framework -> scope.target.framework), then pass `environment.json`/`scope.json` from the p3 CLI subcommand and the MCP `triage_workflow` tool — the same fix already applied for #1077 in p4/p5.

---

### 91. [P3 triage-workflow] The in-scope confidence boost reads `fingerprint["sourceFiles"]`, a key no producer writes (the in-scope list

**File:** `src/audit_core/phases/p3_automated_triage/triage_workflow.py:672`

**Claim.** The in-scope confidence boost reads `fingerprint["sourceFiles"]`, a key no producer writes (the in-scope list is `fingerprint["scope"]["contracts"]`), so the +0.1 boost never applies.

**Failure scenario.** `scope_files` is always `set()`, so every `SuspiciousItem.confidence` is 0.1 lower than intended — a High finding on an in-scope contract scores 0.6 instead of 0.7. Same dead-key class the module already excised for `static_analysis["sarifFiles"]` (#1055, comment at lines 513-517).

**Evidence.**

````
CONFIRMED by grep + execution.
$ grep -rn "sourceFiles" over src/ tests/ docs/ -> the ONLY code hit in the whole repo is triage_workflow.py:672 (the remaining hits are the review-notes JSON). `'sourceFiles' in Fingerprint().to_dict()` -> False; the real key is `scope.contracts` (`Fingerprint().to_dict()['scope']` -> {'contracts': [], 'nsloc': 0, …}, populated by surface_scan.py:614-620 `fp.scope = Scope(contracts=[str(f.relative_to(repo)) …])`).
Executed run_triage_workflow with a High `reentrancy-eth` on src/Vault.sol and `Fingerprint(scope=Scope(contracts=['src/Vault.sol']))`:
  real fingerprint -> [('reentrancy-eth', 0.6)]
  same dict + 'sourceFiles': ['src/Vault.sol'] -> [('reentrancy-eth', 0.7)]
DERATED from claimed medium to low: I grepped every consumer of `.confidence` / `"confidence"` outside models.py — for the p3 suspicious path it is only ever rendered (render.py:1588, 3608) or carried; there is no numeric threshold in p4+ that this shifts, and because essentially every scanned file is in `scope.contracts` the miss is a near-uniform offset that does not change relative ranking. Real, but the consequence is cosmetic.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Read `((fingerprint.get("scope") or {}).get("contracts") or [])` (keeping the existing str/dict normalisation for robustness), matching the key surface_scan actually writes.

---

### 92. [P3 fp-classification] `_has_loop_bounds` reads `lifecycle` off fingerprint.json (it is an AttackSurface field) and looks for a

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:169`

**Claim.** `_has_loop_bounds` reads `lifecycle` off fingerprint.json (it is an AttackSurface field) and looks for a `bounded` key `LifecycleState` does not have, so it is permanently False and the bounded-loop DoS dismissal rule is dead.

**Failure scenario.** `run_fp_classification` is only ever passed fingerprint.json, which has no `lifecycle` key; even against attack-surface.json the entries carry only `state`/`entryFunctions`/`exitFunctions`/`files`. `context["has_loop_bounds"]` is therefore always False and the rule at lines 361-367 ("Unbounded-loop / DoS finding in contract with documented loop bounds") can never fire.

**Evidence.**

````
CONFIRMED by dataclass introspection + execution + repo-wide grep.
  [f.name for f in fields(LifecycleState)] -> ['state','entryFunctions','exitFunctions','files']  (no 'bounded')
  'lifecycle' in Fingerprint().to_dict() -> False ; AttackSurface has lifecycle -> True
  _has_loop_bounds(Fingerprint().to_dict()) -> False
  AttackSurface(lifecycle=[LifecycleState(state='active')]).to_dict()['lifecycle'] -> [{'state':'active','entryFunctions':[],'exitFunctions':[],'files':[]}] ; _has_loop_bounds(that) -> False
$ grep -rn '"bounded"|\'bounded\'' over src/ -> the single hit in the entire package is fp_classification.py:171 itself, i.e. no producer ever emits the key.
Not pinned as intended: tests/test_fp_classification.py:804 only asserts `"has_loop_bounds": False` in a context fixture. Severity low — the consequence is one dismissal rule never firing (extra suspicious items), never a wrong dismissal.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Either delete `_has_loop_bounds`, `context["has_loop_bounds"]` and the lines 361-367 rule as dead code, or give `run_fp_classification` an `attack_surface` parameter and key the check on a field that actually exists (e.g. an `unbounded-loop`/`growthClass` signal on the attack-surface loop entries) — and add a producer for whatever field it ends up reading.

---

### 93. [P3 fp-classification] The "initializer findings in non-upgradeable contracts" branch is unreachable — `_is_upgrade_detector`

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:339`

**Claim.** The "initializer findings in non-upgradeable contracts" branch is unreachable — `_is_upgrade_detector` already matches `initializ`, so the identical guard 15 lines above always returns first.

**Failure scenario.** Reaching line 340 requires `"initializ" in det_lower` under `context["upgradeModel"] and not context["is_upgradeable"]`. `_is_upgrade_detector` (lines 523-529) lists `"initializ"` among its keywords and lines 323-325 apply the same enclosing condition, so any such detector already returned "Upgrade-related finding in non-upgradeable contract". The reason string "Initializer finding in non-upgradeable contract — constructor suffices" can never be produced.

**Evidence.**

````
CONFIRMED by execution and by reading both guards. With ctx = {'upgradeModel':'none','is_upgradeable':False, everything else falsy}:
  initializer-not-disabled -> 'Upgrade-related finding in non-upgradeable contract'
  uninitialized-initializer -> 'Upgrade-related finding in non-upgradeable contract'
  reinitializer-abuse       -> 'Upgrade-related finding in non-upgradeable contract'
  'initializ'               -> 'Upgrade-related finding in non-upgradeable contract'
Never the line-340 string. Read lines 322-325 vs 337-340: the enclosing predicate `context.get("upgradeModel") and not context.get("is_upgradeable")` is byte-identical, and `_is_upgrade_detector` is `any(kw in detector for kw in ("upgrade","initializ",…))`, so the set of detectors reaching 339 is a strict subset of those that already returned at 325. No earlier branch can consume them either: the access-control block returns a different reason only for access-control detector keywords, and lines 327-335 need `compositionModel in (diamond, proxy, minimal-proxy)` plus a low-level-call/delegatecall detector.
Severity low: purely a dead reason string — the finding is dismissed either way, only the recorded rationale differs.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Delete lines 337-340, or move the more specific initializer check above the generic `_is_upgrade_detector` block at 322-325 if the distinct rationale is wanted.

---

### 94. [P3 fp-classification] `_is_l2_target` raises AttributeError on a `chains` dict entry with a missing or null `name` — the

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:185`

**Claim.** `_is_l2_target` raises AttributeError on a `chains` dict entry with a missing or null `name` — the `.get("name", ch)` default defeats the very branch added to tolerate dict entries.

**Failure scenario.** `name = ch.get("name", ch) if isinstance(ch, dict) else str(ch)` uses the dict itself as the default, so `{"chains": [{"chainId": 42161}]}` makes `name` a dict and `name.lower()` raises; `{"chains": [{"name": null}]}` makes it None and also raises. The exception propagates out of `extract_context` -> `run_fp_classification`, aborting 3.2.3 rather than degrading — the same present-but-missing/null case the sibling guards at lines 161 and 207 were explicitly hardened for (#1850).

**Evidence.**

````
REPRODUCED both variants:
  _is_l2_target({'chains':[{'chainId':42161}]})  -> RAISED AttributeError: 'dict' object has no attribute 'lower'
  _is_l2_target({'chains':[{'name':None}]})      -> RAISED AttributeError: 'NoneType' object has no attribute 'lower'
  _is_l2_target({'chains':[{'name':'arbitrum'}]}) -> True ; _is_l2_target({'chains':['arbitrum']}) -> True (happy paths fine)
Read lines 161 and 206-209: both sibling guards use the `or ""` / `str(... or "")` idiom with explicit #1850 comments about exactly this class; line 185 was missed. Also confirmed this is not swallowed anywhere: `run_fp_classification` is called directly by cli.py:2889 and mcp_server.py:2367 with no try/except, so it aborts the whole 3.2.3 step.
Severity low (I derated the reachability, not the mechanism): `Fingerprint.chains` is typed `list[str]`, and the only dict-shaped chain model in the repo, `ChainEntry` (models.py:67-70), defaults `name: str = ""` — so p0/p1-produced artefacts always carry the key. Triggering it needs a hand-written or foreign fingerprint.json (which the `--fingerprint` override does allow).
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `name = str(ch.get("name") or "") if isinstance(ch, dict) else str(ch)` — the same idiom already used at line 161.

---

### 95. [P3 fp-classification] `_has_transient_storage` and `_is_l2_target` read `chainChecks` off fingerprint.json (it is an Environment

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:154`

**Claim.** `_has_transient_storage` and `_is_l2_target` read `chainChecks` off fingerprint.json (it is an Environment field) AND use three key names `ChainChecks` does not define, so all three signals are doubly dead.

**Failure scenario.** `ChainChecks` is a field of `Environment` (models.py:661; environment.json carries it), not `Fingerprint`, and `run_fp_classification` has no `environment` parameter. Beyond that, `ChainChecks` declares `targetChains/evmVersion/push0Risk/blockPropertyUsage/sequencerAware/hardcodedAddresses/gasModelRisks/notes` — `transientStorage`, `sequencerDependency` and `push0Support` exist nowhere. `_has_transient_storage` therefore depends solely on the `unusualPatterns` text scan and `_is_l2_target` solely on the `chains` name list; a target whose L2 nature was recorded as `chainChecks.sequencerAware` is never treated as L2, so the L2-timestamp dismissal (lines 352-358) never fires for it.

**Evidence.**

````
CONFIRMED, and stronger than claimed (the key NAMES are wrong too, not just the artefact).
  'chainChecks' in Fingerprint().to_dict() -> False
  [f.name for f in fields(ChainChecks)] -> ['targetChains','evmVersion','push0Risk','blockPropertyUsage','sequencerAware','hardcodedAddresses','gasModelRisks','notes']  — no transientStorage / sequencerDependency / push0Support
$ grep -rn "transientStorage|sequencerDependency|push0Support" over src/ tests/ -> the only hits are fp_classification.py:155,179,181 themselves (plus an unrelated "transientStorageRisks" output key in triage_output.py:609). Zero producers.
Executed with a correctly-shaped environment.json payload {"chainChecks":{"targetChains":["arbitrum"],"push0Risk":True,"sequencerAware":True}}:
  _is_l2_target -> False ; _has_transient_storage -> False
  _is_l2_target({"chainChecks":{"sequencerDependency":True}}) -> True  (i.e. only a key nothing writes activates it)
Repo precedent confirms this is a recognised bug class already fixed twice: trust_boundaries.py:175-184 and environment_audit.py:746-752 both document "``chainChecks`` is a field of ``environment.json`` (the Environment model)" and use `cc = (environment or {}).get("chainChecks") or fingerprint.get("chainChecks", {})` (#913/#1268, pinned by tests/test_trust_boundaries.py:503-510). fp_classification has no `environment` parameter at all.
Severity low: both helpers still work via their fallbacks (unusualPatterns text scan; chain-name keyword match), so the effect is a weakened L2/transient signal, never a wrong dismissal or a crash.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add an `environment: dict | None = None` parameter to `run_fp_classification`/`extract_context` and use the established `cc = (environment or {}).get("chainChecks") or fingerprint.get("chainChecks", {})` precedence, then read the fields that actually exist — `sequencerAware` instead of `sequencerDependency`, `push0Risk is True` instead of `push0Support is False` — and drop `transientStorage` (no producer) in favour of the existing `unusualPatterns` scan or an evmVersion >= cancun check.

---

### 96. [P3 custom-pattern-matching] `parse_sarif` guards only `json.JSONDecodeError`/`TypeError` from `json.loads` and then assumes every level

**File:** `src/audit_core/phases/p3_automated_triage/custom_pattern_matching.py:85`

**Claim.** `parse_sarif` guards only `json.JSONDecodeError`/`TypeError` from `json.loads` and then assumes every level is a dict/list, so valid JSON that is not an object — or one with a null `runs`/`driver`/`physicalLocation`/`region` — raises out of the parser, unlike its two siblings in the same module.

**Failure scenario.** A SARIF file at `repo/codeql-results.sarif` that is valid JSON but not a conformant object (`null`, a top-level array, or `{"runs": null}`) makes `run_codeql` raise `AttributeError`/`TypeError` out of `run_custom_pattern_matching`, aborting Phase 3.1.2 instead of degrading to a zero-finding run.

**Evidence.**

````
CONFIRMED by execution.

$ python:
  RAISE null                                                   AttributeError 'NoneType' object has no attribute 'get'
  RAISE []                                                     AttributeError 'list' object has no attribute 'get'
  RAISE {"runs": null}                                         TypeError 'NoneType' object is not iterable
  RAISE {"runs":[{"tool":{"driver":null},"results":[]}]}        AttributeError
  RAISE {"runs":[{... "physicalLocation":null ...}]}            AttributeError
  RAISE {"runs":[{... "region":null, "artifactLocation":{} ...}]} AttributeError
  parse_sarif(None) -> []
  semgrep null -> [] | slither [] -> [] | slither null -> []
The inconsistency is real: `_parse_semgrep_json` type-checks at line 430 (`if not isinstance(data, dict): return findings`) and per-item at 434; `_parse_slither_json` type-checks at 488-496; `parse_sarif` (lines 79-134) does neither. `parse_sarif(None)` returning `[]` while `parse_sarif("null")` raises is the sharpest illustration.

One caller: `grep -rn parse_sarif src/` → only custom_pattern_matching.py:601 inside `run_codeql`, which has no try/except, and `run_custom_pattern_matching` has none either — so the exception would abort the whole 3.1.2 producer rather than degrade.

Severity downgraded to low (claim already said low; I concur, and I additionally REFUTE the claim's stated trigger): a *truncated* SARIF file raises `json.JSONDecodeError`, which IS caught at line 82. The genuine trigger is valid-but-non-conformant JSON from a third-party SARIF producer — plausible, but CodeQL, the only current producer, always emits a `{"runs": [...]}` object. Practical exposure is therefore small; it is an internal-consistency defect against the repo's graceful-degradation house rule more than a live crash.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Mirror the siblings: after `json.loads`, `if not isinstance(data, dict): return findings`; coerce each level with the already-imported `_as_dict` (`for sarif_run in (data.get("runs") or []): if not isinstance(sarif_run, dict): continue`, and `_as_dict(...)` around `tool`/`driver`/`physicalLocation`/`region`/`artifactLocation`).

---

### 97. [P3 spec-conformance-scan] `_SPEC_MARKER_RE` requires a `//` prefix, so `spec-todo-marker` misses every requirement-bearing marker

**File:** `src/audit_core/phases/p3_automated_triage/spec_conformance_scan.py:112`

**Claim.** `_SPEC_MARKER_RE` requires a `//` prefix, so `spec-todo-marker` misses every requirement-bearing marker written in a block comment or on a `*` continuation line of a NatSpec block.

**Failure scenario.** `/* TODO: the more recent snapshot must be compulsory here */` above a function produces no `spec-todo-marker`, while the byte-identical `// TODO: …` form does; the Karak F-006 class of spec seed is dropped whenever the developer used a block comment.

**Evidence.**

````
CONFIRMED by execution. Line 113 anchors the pattern with `//+\s*(?:TODO|FIXME|BUG|HACK|XXX)\b`; `//+` cannot match `/*` or a leading `*` continuation.

$ python:
  block: []      # '/* TODO: the more recent snapshot must be compulsory here */'
  line : ['spec-todo-marker']   # byte-identical text as '// TODO: …'
  natsp: []      # '/**\n * TODO: the more recent snapshot must be compulsory here\n */'

In scope per the docstring (lines 18-22): "a developer ``TODO`` / ``FIXME`` / ``BUG`` comment whose text states an unmet requirement", with the only stated narrowing being "Scoped to markers carrying a requirement word so cosmetic TODOs stay quiet" — no restriction to line comments. `python -m pytest tests/test_spec_conformance_scan.py -q` passes, so this is a gap not an intended pin.

Severity low (concur with claim): spec_conformance_scan is outside `_PASSES`, the shape emits `informational`/`low`, and `//`-style TODOs are by far the dominant spelling in Solidity — the missed forms are a real but narrow slice.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Widen the prefix alternation to `(?://+|/\\*+|^\\s*\\*+)` with `re.MULTILINE`, and stop the `[^\n]*` tail at `*/` so a block marker's text is captured without spilling.

---

### 98. [P3 scan-all] The `_PASSES` exclusion NOTE lists 4 of the 7 modules actually pinned as intentional exclusions and points at

**File:** `src/audit_core/phases/p3_automated_triage/scan_all.py:103`

**Claim.** The `_PASSES` exclusion NOTE lists 4 of the 7 modules actually pinned as intentional exclusions and points at a test name that does not exist anywhere in the repo.

**Failure scenario.** A contributor reads scan_all.py:90-103 to learn which detectors are deliberately outside the curated aggregate and why, concludes `spec_conformance_scan`/`conservation_scan`/`effect_scan` were forgotten rather than excluded, then goes looking for `test_every_scan_findings_module_is_registered` to check — and finds nothing.

**Evidence.**

````
CONFIRMED by reading both sides.

scan_all.py lines 90-103 name exactly four modules — `vyper_scan`, `code_hygiene_scan`, `process_defect_scan`, `pause_coverage_scan` — and close with `# test_every_scan_findings_module_is_registered pins this exclusion set.`

$ grep -rn "test_every_scan_findings_module_is_registered" over the whole repo → the only hit is that comment itself (plus an echo inside docs/reviews/phase-3-raw-findings.json, this review's own scratch output). No test of that name exists.

The real guard is tests/test_scan_all.py:75 `test_scan_findings_modules_registration_is_accounted_for`, whose allowlist at lines 69-72 is:
  _INTENTIONALLY_UNREGISTERED = {"vyper_scan", "code_hygiene_scan", "process_defect_scan", "pause_coverage_scan", "spec_conformance_scan", "conservation_scan", "effect_scan"}
— seven entries; `spec_conformance_scan`, `conservation_scan`, `effect_scan` are absent from the comment. All three modules exist on disk in the p3 package.

Severity low (concur): pure documentation drift with no runtime effect — the test's own assertions (lines 107-114) keep the allowlist honest, so the code stays correct; only a contributor reading the NOTE to learn the curated boundary is misled.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add the three missing modules with their rationale (`spec_conformance_scan` — advisory review seeds; `conservation_scan`/`effect_scan` — no `scan_repo`/registration row yet) and correct the pointer to `tests/test_scan_all.py::test_scan_findings_modules_registration_is_accounted_for`.

---

### 99. [P3 conservation-scan] `contract.state_vars` from the frontend never contains mapping variables, so a debit written to a mapping is

**File:** `src/audit_core/phases/p3_automated_triage/conservation_scan.py:44`

**Claim.** `contract.state_vars` from the frontend never contains mapping variables, so a debit written to a mapping is invisible and `find_conservation_issues` reports a bogus HIGH `inflation` — it fires on the repo's own clean fixture (evm_clean CLEAN[11], AsyncVault.deposit).

**Failure scenario.** `AsyncVault.deposit` debits `claimableDepositRequest[controller_] -= assets_` (a mapping write, invisible) and credits `_totalShares += shares` (a plain-uint MINT), so `has_credit and not (has_debit or has_move or has_inflow)` holds and an `asset-conservation` HIGH finding is emitted on a contract the repo asserts is clean.

**Evidence.**

````
Ran `find_conservation_issues` over every entry of `tests/evm_clean.py::CLEAN`: exactly one hit, `CONSERV 12 AsyncVault.deposit L56` (the ERC-7540 AsyncVault). Confirmed the root cause: `parse('contract A {\n mapping(address => uint256) public bal;\n mapping(uint256 => mapping(address => uint256)) public m2;\n uint256 public total;\n}','A.sol').contracts[0].state_vars` -> `[('uint256','total')]` — every mapping dropped. frontend.py:292-295 `_parse_state_vars` skips any line `startswith(... "mapping(" ...)`, and line 297's guard `"(" not in m.group("type").replace("mapping","",1)` rejects the spaced form too, even though `_STATEVAR_RE` (frontend.py:152) explicitly has a `mapping\s*\(.*?\)` type alternative — i.e. the regex intends to parse mappings and the two filters defeat it. SEVERITY DOWNGRADED from the claim's medium: conservation_scan is in `tests/test_scan_all.py::_INTENTIONALLY_UNREGISTERED` (verified at tests/test_scan_all.py:69-72), so it is not in `scan_all._PASSES` and the zero-FP floor test does not cover it; combined with the already-established 'no scan_repo / no registration row' finding it is currently unreachable from CLI and MCP, so today's real-world consequence is nil. It becomes a floor break the moment the module is wired up. Note the same frontend gap also feeds `shape_ast.py:125`.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Fix `frontend._parse_state_vars`: drop `"mapping("` from the startswith skip-list and make the paren guard operate on the type with a leading `mapping(...)` removed (or skip the guard entirely when the type matched the `mapping` alternative), so mapping state vars reach `contract.state_vars`.

---

### 100. [P3 effect-scan] Same mapping blind spot: because `contract.state_vars` omits mappings, the flagship CEI violation

**File:** `src/audit_core/phases/p3_automated_triage/effect_scan.py:44`

**Claim.** Same mapping blind spot: because `contract.state_vars` omits mappings, the flagship CEI violation `bal[msg.sender] -= amt` after an external call is never classified as a state write, so `extcall_before_write()` returns False and the detector misses it.

**Failure scenario.** `function withdraw(uint256 amt) external { (bool ok,) = msg.sender.call{value: amt}(""); bal[msg.sender] -= amt; }` with `mapping(address=>uint256) public bal;` produces zero effect-ordering violations; the same function writing a plain `uint256 total` produces the finding.

**Evidence.**

````
Ran a contract A with BOTH shapes side by side: `withdraw` (mapping debit after `.call`) and `withdraw2` (plain-uint debit after `.call`). Output: `state vars: [('uint256','total')]` and `violations: [('A','withdraw2',11)]` — `withdraw`, the textbook reentrancy, is missed while the rarer plain-uint variant is caught. Root cause identical to the conservation_scan verdict (frontend.py:292-297 dropping every mapping despite `_STATEVAR_RE`'s `mapping\s*\(.*?\)` alternative). SEVERITY DOWNGRADED from medium for the same reason: effect_scan is pinned in `_INTENTIONALLY_UNREGISTERED` (tests/test_scan_all.py:71) so it is outside `_PASSES`, and it is unreachable from CLI/MCP today (already-established finding), so current consequence is nil.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Same fix as the conservation_scan verdict — repair `frontend._parse_state_vars` so mapping declarations become `StateVarNode`s; both typed-IR passes then see mapping writes.

---

### 101. [P3 taint] `_param_list` uses `_last_identifier(decl)` as the parameter name, so an UNNAMED parameter gets its type

**File:** `src/audit_core/phases/p3_automated_triage/taint.py:224`

**Claim.** `_param_list` uses `_last_identifier(decl)` as the parameter name, so an UNNAMED parameter gets its type keyword as its name (`Param(name='address', type='')`); `any_param()` then seeds `address`/`uint256`/`calldata` as tainted identifiers and any statement containing an `address(...)` cast reports a bogus taint path.

**Failure scenario.** `function sweep(address, uint256) external { (bool ok,) = treasury.call{value: address(this).balance}(""); }` — both parameters are unnamed so no attacker data enters the function, yet `reaches(sources, any_param(), external_call_sink())` returns a path because `_uses(stmt,'address')` matches the `address(this)` cast.

**Evidence.**

````
Reproduced exactly: `parse_functions(src,'C.sol')[0].params` -> `[('address',''), ('uint256','')]` and `reaches([...], any_param(), external_call_sink())` -> `[(['sweep'], 5, 'tainted value flows to an external call')]`. Control with named params (`sweep(address to, uint256 amt)` and the same body) -> `[]`, proving the path is manufactured by the phantom `address` param name. Also confirmed the ubiquity claim: `onERC721Received(address, address, uint256, bytes calldata)` yields `[('address',''),('address',''),('uint256',''),('calldata','bytes')]`. SEVERITY DOWNGRADED from medium: I grepped every importer of this module — `grep -rln "from audit_core.phases.p3_automated_triage import taint|from .taint import|...taint import" src/ tests/` returns ONLY `tests/test_taint.py`; the production `taint-scan` CLI/MCP tool routes through `taint_datalog.run_taint_scan` (cli.py:3015, mcp_server.py:2425), not this module. So this is a genuine correctness bug in a library with no production consumers today — advisory rather than pipeline-affecting.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** In `_param_list`, treat a single-token declaration (or one whose last token is a type/data-location keyword such as `address`/`uint*`/`bytes*`/`bool`/`string`/`memory`/`calldata`/`storage`/`payable`) as unnamed and skip it, so an unnamed parameter contributes no tainted identifier.

---

### 102. [P3 signature-replay] `has_nonce` is a bare word-presence test over the function body, not a consumption test — merely naming an

**File:** `src/audit_core/phases/p3_automated_triage/signature_replay.py:274`

**Claim.** `has_nonce` is a bare word-presence test over the function body, not a consumption test — merely naming an unconsumed `nonce` parameter suppresses `missing-nonce`, the exact bug class the module docstring promises to catch.

**Failure scenario.** A payout contract that signs over a `nonce` field but never stores or increments any nonce is unconditionally replayable until the deadline; because the token `nonce` appears in `abi.encode(to, amount, nonce, block.chainid)`, `has_nonce(F)` is asserted and `missing_nonce(F) :- ecrecover_fn(F), not has_nonce(F)` never fires.

**Evidence.**

````
Reproduced the A/B: a `Payout.claim(...uint256 nonce...)` that signs over `nonce` but has no nonce storage at all -> `with unconsumed nonce param: []`. Deleting only the (unused) `nonce` word from the identical contract -> `nonce word removed: ['missing-nonce']`. A properly nonce-consuming variant (`mapping(address=>uint256) public nonces;` + `nonces[to]++` in the digest) -> `[]` (correct). So the check is purely lexical, as line 274 (`if _NONCE_RE.search(nd_scope)`) with `_NONCE_RE = r"\bnonce"` (line 46) shows, and the docstring (lines 4-6) explicitly promises 'a signature verified without consuming a nonce (replayable)'. Ran `pytest tests/test_signature_replay.py tests/test_signature_safety.py` -> passing, nothing pins the presence-only semantics. SEVERITY DOWNGRADED from medium: this is the FN face of the same lexical `_NONCE_RE` design whose FP face is already on the established list, and closing it requires real dataflow, so its incremental value is modest — flagging the adjacency so the parent can decide whether it is distinct enough to report.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Require evidence of *consumption*, not mention: assert `has_nonce` only when the body (or the file, for a validated helper) shows a nonce store/increment — e.g. `nonce\w*\s*\[[^\]]*\]\s*(?:\+\+|\+=|=)`, `\+\+\s*\w*[Nn]once`, `_useNonce`, `nonces\[...\]++` — rather than a bare `\bnonce` match.

---

### 103. [P3 taint] `_return_names` treats any 2-token return declaration as `<type> <name>`, so an unnamed return with a data

**File:** `src/audit_core/phases/p3_automated_triage/taint.py:242`

**Claim.** `_return_names` treats any 2-token return declaration as `<type> <name>`, so an unnamed return with a data location — `returns (bytes memory)` / `returns (uint256[] memory)` / `returns (address payable)` — records the location/mutability keyword as the return variable name.

**Failure scenario.** `parse_functions('contract D { function g(uint256 x) internal returns (bytes memory) { return abi.encode(x); } }')[0].return_names` is `('memory',)`; `_returns_taint` (line 717) checks `any(rn in tainted for rn in fn.return_names)` against a Solidity keyword that can never be a variable name, so that disjunct is permanently dead for such functions and any consumer of the documented `Function.return_names` gets a wrong identifier.

**Evidence.**

````
Ran the sweep: `returns (bytes memory)` -> `('memory',)`; `returns (uint256[] memory)` -> `('memory',)`; `returns (address payable)` -> `('payable',)`; correct cases `returns (uint256)` -> `()`, `returns (bytes4)` -> `()`, `returns (uint256 amount)` -> `('amount',)`. Line 240-243 is `toks = re.findall(r"\w+", decl); if len(toks) >= 2: names.append(toks[-1])` — a pure token-count heuristic with no keyword exclusion. Read `_returns_taint` at lines 704-721 and confirmed the `any(rn in tainted ...)` disjunct is exactly where the bogus name lands. Consequence is narrow: the preceding explicit `return <expr>` scan already covers most flows, and (as with the sibling `_param_list` verdict) grep shows this module has no production importers outside `tests/test_taint.py`.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Exclude data-location / mutability keywords before taking the last token: skip `memory`, `calldata`, `storage`, `payable` (and treat the declaration as unnamed if nothing remains after the type).

---

### 104. [P3 selfdestruct-scan] A `selfdestruct` in a `receive()` / `fallback()` / `modifier` body falls outside every `_functions()` span

**File:** `src/audit_core/phases/p3_automated_triage/selfdestruct_scan.py:140`

**Claim.** A `selfdestruct` in a `receive()` / `fallback()` / `modifier` body falls outside every `_functions()` span and is silently dropped as if it were constructor-time (EIP-6780-safe), which it is not.

**Failure scenario.** `receive() external payable { selfdestruct(owner); }` and `fallback() external payable { selfdestruct(owner); }` have no `function NAME(` header, so `_enclosing` returns None and line 139-140 `continue`s them as 'constructor-time (EIP-6780-safe) or non-function context' — yet they run long after the creation transaction and are exactly the post-Dencun broken teardown the pass exists to flag. A `modifier lastCall() { _; selfdestruct(owner); }` is dropped identically.

**Evidence.**

````
Ran the five-case matrix through `find_selfdestruct_issues`: normal function `function kill() external { selfdestruct(owner); }` -> `[('selfdestruct-removal-reliance', 3)]` (baseline works); `receive() external payable { selfdestruct(owner); }` -> NO FINDINGS; `fallback() external payable { selfdestruct(owner); }` -> NO FINDINGS; `modifier lastCall() { _; selfdestruct(owner); }` -> NO FINDINGS; constructor -> NO FINDINGS (correctly quiet). `_FUNC_RE` at line 40 is `\bfunction\s+(\w+)\s*\(`, which cannot match a `receive`/`fallback`/`modifier` header, and `_functions`' own docstring (lines 84-86) asserts the only consequence of the unmatched headers is the safe constructor case — which is wrong for receive/fallback. `pytest tests/test_selfdestruct_detectors.py` passes. SEVERITY DOWNGRADED from medium: `selfdestruct` inside `receive`/`fallback`/a modifier is a genuinely rare shape and the affected finding tiers are themselves medium/low, so the practical recall loss is small.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Broaden `_functions` to also span `receive\s*\(\s*\)`, `fallback\s*\(`, and `modifier\s+(\w+)` bodies (naming them `receive`/`fallback`/the modifier name), keeping `constructor` deliberately unmatched, and update the docstring accordingly.

---

### 105. [P3 cross-referencing] `run_cross_referencing` rebuilds ConfirmedLead / SuspiciousItem / DismissedItem field-by-field and silently

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:912`

**Claim.** `run_cross_referencing` rebuilds ConfirmedLead / SuspiciousItem / DismissedItem field-by-field and silently drops `tool` and `llmReasoning`, wiping data 3.2.1 wrote.

**Evidence.**

````
Read models.py:2452-2484 — ConfirmedLead and SuspiciousItem both carry `llmReasoning` and `tool` ('reporting tool, for independent-corroboration checks (#1051)'); DismissedItem carries `llmReasoning`. Read the four rebuild sites: cross_referencing.py:912-921 (enriched_confirmed), :998-1010 (promoted), :1019-1027 (remaining_suspicious), :1116-1123 (_reconstruct_dismissed) — none passes `tool` or `llmReasoning`. Ran the real pipeline order (mcp_server.py:2356-2364, 3.2.1 → 3.2.2): sa with runs tool='slither'/'aderyn' → after run_triage_workflow the suspicious item is ('arbitrary-send', tool='slither'); after run_cross_referencing it is ('arbitrary-send', tool=''). Also ran directly with llmReasoning='LLM said X' on a lead, a suspicious item and a dismissed item → all three come back with llmReasoning=''. Confirmed the write side: triage_workflow.py:607/620/649 set `tool=f.get("tool","")`. Severity downgraded from medium to low: I grepped p4/p7/p8 and found no in-repo consumer of the triage item's `tool` after 3.2.1's own `assign_correlation_groups` (which runs before 3.2.2), and no in-repo producer of `llmReasoning` at all — so the loss is real and silent but has no demonstrated in-repo downstream failure. It does matter for the agent-driven flow: fp_classification._match_text (fp_classification.py:554, 3.2.3, runs after 3.2.2) reads `llmReasoning`, and the standalone CLI `cross-referencing` subcommand overwrites triage.json in place (cli.py:2950-2952).
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `llmReasoning=…, tool=…` to all four constructors (carry through from the source item / dict), or replace the field-by-field rebuilds with `dataclasses.replace(item, …)` so new model fields can never be dropped again.

---

### 106. [P3 cross-referencing] The `e if isinstance(e, str) else ""` default in the extra-review-target loop is unreachable — `e.get` is

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:1054`

**Claim.** The `e if isinstance(e, str) else ""` default in the extra-review-target loop is unreachable — `e.get` is evaluated on the string first and raises AttributeError.

**Evidence.**

````
Read cross_referencing.py:1053-1056: `for e in existing_extra: f = e.get("file", e if isinstance(e, str) else "")`. Python evaluates the attribute lookup `e.get` before the default expression matters, so the `isinstance(e, str)` branch can only ever be taken when `e` is already a dict — i.e. never. Ran: `run_cross_referencing({'confirmedLeads':[],'suspicious':[],'dismissed':[],'extraReviewTargets':['src/Vault.sol'],'notes':''}, {}, {}, {}, repo=None, skip_tools=True)` → AttributeError: 'str' object has no attribute 'get' at cross_referencing.py:1054. Confirmed the reviewer's second point by reading line 1059-1060: `[ExtraReviewTarget(**e) for e in existing_extra]` would raise on a string too, so the defensive intent is dead in both places. Severity low: no in-repo producer emits string-shaped extraReviewTargets (triage_workflow builds ExtraReviewTarget dataclasses), so this is dead defensive code rather than a live crash path.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `f = e.get("file", "") if isinstance(e, dict) else (e if isinstance(e, str) else "")`, and normalise string entries to `ExtraReviewTarget(file=e)` before the list comprehension at line 1059 — or delete the dead `isinstance` default and document that entries must be dicts.

---

### 107. [P3 cross-referencing] `find_unvalidated_hypotheses` crashes on a JSON-null `riskCluster`, in the same function whose surrounding

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:1542`

**Claim.** `find_unvalidated_hypotheses` crashes on a JSON-null `riskCluster`, in the same function whose surrounding lines were explicitly hardened against exactly that null pattern (#1847).

**Evidence.**

````
Read cross_referencing.py:1522-1542. Lines 1523-1526 carry the comment 'Null confirmedLeads / dismissed (and their null string fields below) defeat the .get(k, default) defaults — coerce each shape. (#1847)' and duly use `triage.get("confirmedLeads") or []`, `(lead.get("matchesRiskCluster") or "")`, `(item.get("dismissalReason") or "")`. Line 1542 is `cluster = hypo.get("riskCluster", "").strip()` — uncoerced. Ran: `X.find_unvalidated_hypotheses({'hypotheses': [{'hypothesis':'h','riskCluster':None,'testStrategy':'t'}]}, {'confirmedLeads': [], 'dismissed': []})` → AttributeError: 'NoneType' object has no attribute 'strip' at line 1542. Confirmed `build_audit_synopsis` calls it unguarded at line 1674, so the whole synopsis dict fails to build. Severity low: models.py:1989-1992 declares Hypothesis.riskCluster as `str = ""`, so the null requires a hand-edited / agent-written threat-model.json — the same non-canonical input class #1847 was written for.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `cluster = (hypo.get("riskCluster") or "").strip()`; the same treatment is needed at line 1661 in `build_audit_synopsis` (`lead.get("matchesRiskCluster", "").strip()`).

---

### 108. [P3 cross-referencing] `match_recon_exploit`'s threshold contradicts the comment directly above it: the comment says every token of

**File:** `src/audit_core/phases/p3_automated_triage/cross_referencing.py:629`

**Claim.** `match_recon_exploit`'s threshold contradicts the comment directly above it: the comment says every token of a multi-word category must hit, the code accepts any 2.

**Evidence.**

````
Read cross_referencing.py:621-631. Comment: 'require every token of a multi-word category to hit; a single-word category (its one token being the whole category) is already a full-category match. (#1049)'. Code: `min_hits = 2 if len(cat_tokens) >= 2 else 1`, which equals 'every token' only when len(cat_tokens) == 2. Ran: `X.match_recon_exploit('oracle-staleness','f.sol','price feed staleness',[{'protocol':'Mango','category':'oracle price manipulation','relevance':''}])` → 'matches historical exploit on Mango (oracle price manipulation)' — 'manipulation' appears nowhere in the finding text (combined = 'oracle-staleness price feed staleness'), yet 2/3 tokens is enough. `match_recon_exploit` feeds `recon_exploit_match`, one of the OR terms in `should_promote` (:685). Checked tests/test_cross_referencing.py:826-889 — every #1049 test uses a 2-token category ('oracle manipulation'), so the ≥3-token case is unpinned. Severity low: needs a 3+-token category in recon.json's relatedExploits, and the resulting item still only lands in confirmedLeads for manual review.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `min_hits = len(cat_tokens)` (single-word categories then require their one token, matching the comment), or amend the comment to state the actual 'at least 2 of N' policy.

---

### 109. [P3 aa-scan] `aggregate-batch-unverified` requires an ECDSA/EIP-1271-flavoured token inside `validateSignatures`, so the

**File:** `src/audit_core/phases/p3_automated_triage/aa_scan.py:203`

**Claim.** `aggregate-batch-unverified` requires an ECDSA/EIP-1271-flavoured token inside `validateSignatures`, so the canonical eth-infinitism `BLSSignatureAggregator` — which verifies the batch with a BLS pairing check — is flagged as not verifying it.

**Evidence.**

````
Read aa_scan.py:94-98 and :203-213: `_SIG_VERIFY_RE = ecrecover|isValidSignature|SignatureChecker|_validateSignature|\.recover\(` and the condition is `not _BATCH_LOOP_RE.search(body) or not _SIG_VERIFY_RE.search(body)` — an aggregate pairing verification satisfies neither alternative. Ran the eth-infinitism `BLSSignatureAggregator.validateSignatures` shape verbatim (a `for (uint256 i = 0; i < userOpsLen; i++)` loop collecting public keys + messages, then `require(BLSOpen.verifyMultiple(blsSignature, blsPublicKeys, messages), "BLS: validateSignatures failed")`) → `aggregate-batch-unverified` line 4, medium/low, with the rationale claiming it 'lacks a loop over the ops and/or a per-op signature check' — the loop plainly exists. `aa-scan` is in `scan_all._PASSES`. Severity kept at low: the false claim is real but requires an actual BLS/aggregate aggregator in scope, and the finding lands at low confidence.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Extend `_SIG_VERIFY_RE` with aggregate-verification tokens (`verifyMultiple|verifyAggregate|pairing|BLSOpen|\bverify\w*\s*\(`), and split the two conditions so the rationale names whichever half actually failed instead of asserting both.

---

### 110. [P3 aa-ext-scan] `_INSTALL_FN` omits the public ERC-6900 entry points `installValidation` / `installExecution` while including

**File:** `src/audit_core/phases/p3_automated_triage/aa_ext_scan.py:49`

**Claim.** `_INSTALL_FN` omits the public ERC-6900 entry points `installValidation` / `installExecution` while including the internal `_installValidation`, so the ERC-7484 attestation check never runs on an ERC-6900 account's actual install path.

**Evidence.**

````
Read aa_ext_scan.py:49-50 (`_INSTALL_FN = ("installModule", "_installModule", "installValidator", "_installValidation")`) and :112 (`name in _INSTALL_FN` — exact-name membership). Ran the identical body (`require(msg.sender == address(this)); modules[entityId] = module; IModule(module).onInstall(installData);`) in an `IERC7484`-importing account under seven names: installModule → ['erc7484-module-no-attestation']; _installModule → flagged; installValidation → NOT FLAGGED; installExecution → NOT FLAGGED; _installValidation → flagged; installValidator → flagged; installPlugin → NOT FLAGGED. The presence of the internal `_installValidation` in the tuple shows ERC-6900 coverage was intended while its public counterpart is missed. The sibling detector gets it right by prefix: modular_account_scan.py:84 `_INSTALL_PREFIXES = ("install",)` with `name.lower().startswith(...)` at :128. Note `_SCOPE_RE` (:32-35) also lacks `installValidation`/`installExecution`, so such a file only enters scope via an `IERC7484`/`ERC-7484`/`registry`-style token. Severity low: a missed low-confidence advisory finding in a detector whose whole shape is medium/low.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace the exact-name tuple with the prefix test `modular_account_scan` already uses — `name.lstrip('_').lower().startswith('install')` — and add `installValidation|installExecution|installPlugin` to `_SCOPE_RE`.

---

### 111. [P3 account-compat-scan] `unsafe-erc721-transfer` line numbers come from `enumerate(text.splitlines())`, which splits on

**File:** `src/audit_core/phases/p3_automated_triage/account_compat_scan.py:102`

**Claim.** `unsafe-erc721-transfer` line numbers come from `enumerate(text.splitlines())`, which splits on `\f`/`\v`/`\x1c`-`\x1e`/`\x85`/` `/` ` as well as `\n`, so such sources report a line number that disagrees with `_solparse.line_of`.

**Evidence.**

````
Read account_compat_scan.py:101-110 — the ERC721 loop uses `for lineno, line in enumerate(text.splitlines(), start=1)` — versus :126 in the same function, where `missing-erc1271-support` uses `_line_of(text, m.start())`. Ran a source with a form feed on `\n`-line 3 (`    uint256 x;\x0c`) and `IERC721(n).transferFrom(msg.sender, t, tokenId);` on `\n`-line 5: `line_of(strip_noncode(src), off)` → 5 (correct, and what every other detector and any editor/SARIF consumer reports), while `scan_findings` reported `unsafe-erc721-transfer` at line 6. Confirmed the drift is exactly the extra `str.splitlines()` break. `account-compat-scan` is in `scan_all._PASSES` (scan_all.py:55) and its findings feed export_sarif. Severity low: requires one of those exotic code points in the .sol source, and the consequence is a one-off line anchor, not a missed or fabricated finding. (The `raw_lines[lineno-1]` snippet lookups at :104 and :127 drift in opposite directions for the same reason.)
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Iterate with `text.split("\n")` (matching `_solparse.line_of`'s `count("\n")` semantics) instead of `str.splitlines()`, in both the loop and the `raw_lines` construction.

---

### 112. [P3 coverage-analysis] The gambit target filter uses a bare substring test (`"test/" in rel`), silently excluding production

**File:** `src/audit_core/phases/p3_automated_triage/coverage_analysis.py:999`

**Claim.** The gambit target filter uses a bare substring test (`"test/" in rel`), silently excluding production directories such as src/attest/, src/latest/, src/contest/ — the exact bug class _is_production_path was added to this file (#1852) to fix.

**Failure scenario.** A repo with production contracts under src/attest/Verifier.sol or src/latest/Config.sol: those paths contain the substring 'test/', so they are dropped from gambit_files and never mutation-tested, with no note that they were skipped.

**Evidence.**

````
Read + executed end-to-end.
Line 999 is literally `if not any(seg in rel for seg in ("test/", "lib/", "node_modules/", "script/")):`.
Built a repo with src/attest/Verifier.sol, src/latest/Config.sol, src/contest/Prize.sol, src/protest/Foo.sol, src/Vault.sol, test/VaultTest.sol; patched which so only gambit exists and captured run_gambit's argument:
  gambit targets: ['src/Vault.sol']
Four production contracts dropped. The module's own header (lines 36-41) explicitly says path-segment anchoring 'is what stops latest/, greatest/, attest/, contest/ from being mistaken for a test/ directory'; `_is_production_path` (line 44) sits 950 lines above and is used by every other classifier. tests/test_coverage_analysis.py:1247-1292 pins exactly this scenario for classify_zero_coverage / prioritise_review_targets but never for the gambit filter — a real coverage gap.
Severity downgraded to low: gambit is additionally capped at max_targets=10 and only *generates* mutants (kill-rate is reported unmeasured, #1019), so the practical loss is narrow.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace the substring test with `_is_production_path(rel)` plus explicit `lib`/`node_modules` segment checks, e.g. add 'lib' and 'node_modules' to _NON_PRODUCTION_DIRS and use `if _is_production_path(rel):`.

---

### 113. [P3 coverage-analysis] classify_zero_coverage_functions is the only blind-spot classifier without the _is_production_path filter, so

**File:** `src/audit_core/phases/p3_automated_triage/coverage_analysis.py:372`

**Claim.** classify_zero_coverage_functions is the only blind-spot classifier without the _is_production_path filter, so test/mock/script functions inflate zeroCoverageFunctions and summary.zeroCoverageFunctionCount.

**Failure scenario.** An lcov.info covering src/mocks/MockToken.sol and test/Helper.sol alongside src/Vault.sol: every zero-hit mock/test function is emitted as a review blind spot and counted, so a repo with one genuine untested production function reports three.

**Evidence.**

````
Read + executed.
Lines 376-379 are an unconditional comprehension: `[{...} for r in lcov_records if r['hits'] == 0]` — no path filter, unlike classify_zero_coverage (line 126), classify_low_branch (line 160), identify_happy_path_only (line 323), prioritise_review_targets (lines 207/231/256) and find_uncovered_custody_contracts (line 1125), all of which call _is_production_path.
Ran it on an lcov with SF:src/mocks/MockToken.sol, SF:test/Helper.sol, SF:src/Vault.sol (all FNDA:0):
  [{'file': 'src/mocks/MockToken.sol', 'function': 'mint', 'line': 10}, {'file': 'test/Helper.sol', 'function': 'setUp', 'line': 5}, {'file': 'src/Vault.sol', 'function': 'deposit', 'line': 3}]
Checked for downstream filtering and found none: p4 semi_automated_review.py:871-873 and p8 coverage_dashboard.py:250-259 both consume `zeroCoverageFunctions` verbatim. No test pins the unfiltered behaviour (tests/test_coverage_analysis.py:998 only asserts a single-function case).
Severity low: the consequence is noise in an advisory blind-spot list/count, not a missed vulnerability.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `and _is_production_path(r['file'])` to the comprehension at line 377-379, matching every sibling classifier.

---

### 114. [P3 detector-benchmark] detector_benchmark and _benchmark_corpus form an import cycle, so _benchmark_corpus cannot be imported first

**File:** `src/audit_core/phases/p3_automated_triage/detector_benchmark.py:198`

**Claim.** detector_benchmark and _benchmark_corpus form an import cycle, so _benchmark_corpus cannot be imported first — doing so raises ImportError instead of loading the corpus.

**Failure scenario.** Any consumer that reaches _benchmark_corpus before detector_benchmark (a module walker visiting the package in sorted order, pytest --doctest-modules, a per-module lint/coverage pass, a future corpus-only test) crashes with ImportError.

**Evidence.**

````
Reproduced exactly:
  $ python -c "import audit_core.phases.p3_automated_triage._benchmark_corpus as m; print(len(m.CORPUS))"
  File .../_benchmark_corpus.py:10 `from ...detector_benchmark import BenchmarkCase`
  File .../detector_benchmark.py:198 `from ..._benchmark_corpus import CORPUS`
  ImportError: cannot import name 'CORPUS' from partially initialized module '..._benchmark_corpus' (most likely due to a circular import)
Importing detector_benchmark first succeeds, which is why the 390-test suite for these modules is green. Checked for an existing module-walker test: tests/test_scan_all.py only globs `*_scan.py` (line 94), so _benchmark_corpus is not visited today.
Severity low: no current consumer triggers it; the defect is a genuine fragility and it does defeat the stated design goal in _benchmark_corpus.py's docstring ('kept separate so the case list can grow without touching the scoring code').
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Move BenchmarkCase (and the other value objects) into a small leaf module both import, or have _benchmark_corpus define its own lightweight case tuple; either way break the cycle so the corpus is independently importable.

---

### 115. [P3 viz-arch-extraction] run_slither_cfg copies collected .dot files with a bare read_text() (no errors="replace") and no try/finally

**File:** `src/audit_core/phases/p3_automated_triage/viz_arch_extraction.py:248`

**Claim.** run_slither_cfg copies collected .dot files with a bare read_text() (no errors="replace") and no try/finally cleanup, so a non-UTF-8 .dot aborts phase 3.1.4 and leaves the generated .dot files in the target repo.

**Failure scenario.** A newly-appearing *.dot in the repo root is not valid UTF-8: dot.read_text() raises UnicodeDecodeError, which propagates out of run_slither_cfg -> run_viz_arch_extraction so visualizations.json is never written, and the unlink at line 258 (not in a finally) leaves the offending and unprocessed .dot files behind to pollute the next run's `before` snapshot.

**Evidence.**

````
Reproduced: patched which/run so the fake slither writes A.dot = b'digraph { "\xff\xfeX" }' and B.dot (valid) into the repo, then called run_slither_cfg:
  RAISED UnicodeDecodeError 'utf-8' codec can't decode byte 0xff in position 11: invalid start byte
  leftover dots: ['A.dot', 'B.dot']
Both halves of the claim confirmed — it raises, and nothing is cleaned up. Verified the exception is not contained: run_viz_arch_extraction has no try/except around line 441, and neither cli.py:_cmd_viz_arch_extraction nor mcp_server.py:1973 wraps the call.
Verified the cited asymmetry: the p1 sibling _run_slither_dot_printer (source_level_arch_viz.py:249-270) does `parts = [f.read_text(errors='replace') for f in new_dots]` inside `try: ... finally:` that unlinks. coverage_analysis.py:516/710/809/981 all use errors='replace'.
Severity low (not medium): the `before` snapshot means only *newly created* .dot files are read, and slither's DOT output is derived from ASCII Solidity identifiers, so a real-world non-UTF-8 trigger is unlikely.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** `dest.write_text(dot.read_text(errors="replace"))` and wrap the per-file loop body in try/finally (or collect first and unlink in a finally) exactly as source_level_arch_viz.py:249-270 does.

---

### 116. [P3 coverage-analysis] parse_tarpaulin_json reports 0.0% line/statement/function coverage for a file with zero coverable lines, so

**File:** `src/audit_core/phases/p3_automated_triage/coverage_analysis.py:662`

**Claim.** parse_tarpaulin_json reports 0.0% line/statement/function coverage for a file with zero coverable lines, so classify_zero_coverage flags 'nothing to cover' files as zero-coverage review blind spots — the 0/0 sentinel problem the module already solved for branches via hasBranch.

**Failure scenario.** A Rust crate whose src/lib.rs is re-exports only (or whose lines are all #[cfg(test)]) yields {'covered':0,'coverable':0} from tarpaulin, so the record becomes line=0.0/function=0.0 and lands in zeroCoverage, summary.zeroCoverageCount and reviewTargets alongside genuinely untested contracts.

**Evidence.**

````
Reproduced:
  raw = {'files':[{'path':['src','lib.rs'],'covered':0,'coverable':0},{'path':['src','vault.rs'],'covered':8,'coverable':10}]}
  parse_tarpaulin_json -> [{'file':'src/lib.rs','line':0.0,'statement':0.0,'branch':0.0,'function':0.0,'hasBranch':False}, {'file':'src/vault.rs','line':80.0,...}]
  classify_zero_coverage -> ['src/lib.rs']
  prioritise_review_targets -> [{'file':'src/lib.rs','reason':'zero coverage','priority':'high'}]
Line 662 is the `pct = round(covered/coverable*100, 2) if coverable else 0.0` that collapses 0/0 to 0.0%; line 669 in the same dict literal already carries the correct treatment for the analogous branch case (`'hasBranch': False,  # no branch data -- do not read 0.0 as 0% (#1057)`), consumed by _has_branches (line 130). No equivalent sentinel exists for lines/functions. Checked tests/test_coverage_analysis.py:628-690 — every parse_tarpaulin_json test uses coverable > 0, so the 0/0 case is unpinned.
Severity low, and reachability is currently double-blocked: the only production feeder of parse_tarpaulin_json is run_cargo_tarpaulin, which sits behind the dead is_soroban gate (finding at line 912). This becomes a live false positive the moment that gate is fixed.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Emit a `hasLines: bool(coverable)` sentinel alongside hasBranch and skip records with hasLines=False in classify_zero_coverage (or simply drop coverable==0 files from the record list entirely).

---

### 117. [P3 bytecode-evm-analysis] _worst_case_gas_path resolves a JUMP target only from the immediately-preceding PUSH, so the walk aborts at

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:2517`

**Claim.** _worst_case_gas_path resolves a JUMP target only from the immediately-preceding PUSH, so the walk aborts at Solidity's first stack-passed return jump and the body of any argument-taking function is never reached — its worst-case gas is reported as a few hundred.

**Failure scenario.** solc routes an external function with parameters through a shared ABI-decode helper that terminates with a stack-passed JUMP; prev_push_map.get(pc) misses, the else branch at 2520-2521 records the accumulated total and returns, so mint()/transfer() (two cold SSTOREs each, >=40,000 gas) are profiled at 212 gas and function-gas-high never fires for them.

**Evidence.**

````
Mechanism CONFIRMED, but the claim's absolute ('function-gas-high can never fire for real solc output') is REFUTED — I set real:true for the underlying defect and downgraded severity accordingly.
Confirmed with real solc 0.8.26 (no optimizer), contract Token:
  _worst_case_gas_path(bc, 130 /*mint*/,...) = 212;  (264 /*transfer*/) = 212;  profile finding: 'worst-case 212 gas (selector 40c10f19)'
  Instrumented replay of the same DFS from mint's entry: visited 73 pcs, ABORT at JUMP pc=940 prev_push=None, acc=212. Disassembly at 933-940: DUP3 / 0x16 / SWAP1 / POP / SWAP2 / SWAP1 / POP / JUMP — the stack-passed return jump exactly as claimed.
  SSTORE pcs in code: [429, 511, 597, 621, 764, 846]; visited? [False]*6. The body is genuinely never reached.
REFUTATION of the 'can never fire' clause: compiled contract Big{ boom() external { 12 storage writes } } (no arguments, so no decode helper) with the same solc:
  function-gas-profile | Gas profile: 1 function(s), worst-case 240,190 gas (selector a169ce09)
  function-gas-high | 1 function(s) exceed 50,000 gas: a169ce09=240,190
Also Heavy.sol reached 20,252 gas via its no-arg sumAll(). So the detector works for zero-argument functions and is truncated for argument-taking ones.
Severity low: it is an Informational/heuristic gas profile, not a security detector, and it still fires on part of the surface — but the under-reporting for parameterised functions (212 vs >=40,000) is real and systematic.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Track a lightweight return-address stack across the walk (push the PUSH value that precedes a call-site PUSH+PUSH+JUMP pair and resume there when the callee's stack-passed JUMP is hit), or fall back to continuing at the next JUMPDEST when the JUMP target is unresolved instead of terminating the path.

---

### 118. [P3 bytecode-evm-analysis] _parse_whatsabi_output calls data.get(...) without checking the decoded JSON is a dict, so

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:698`

**Claim.** _parse_whatsabi_output calls data.get(...) without checking the decoded JSON is a dict, so valid-but-non-object JSON raises AttributeError that escapes run_whatsabi and aborts the whole Phase 3.1.3 orchestrator.

**Failure scenario.** Shim stdout is valid JSON that is not an object (an array, null, a number, a string): json.loads succeeds, the except clause is not entered, and data.get('isProxy') raises AttributeError which propagates out of run_whatsabi and run_bytecode_evm_analysis, so every remaining bytecode tool and built-in analysis never runs.

**Evidence.**

````
Function-level behaviour reproduced:
  '[]'    -> RAISED AttributeError 'list' object has no attribute 'get'
  'null'  -> RAISED AttributeError 'NoneType' object has no attribute 'get'
  '123'   -> RAISED AttributeError 'int' object has no attribute 'get'
  '"abc"' -> RAISED AttributeError 'str' object has no attribute 'get'
  '{"abi":[]}' -> [] (ok)
Containment checked and refuted: with npm/node mocked (rc=0, stdout='[{"type":"function"}]'), `run_whatsabi([...], Path('.'))` -> 'run_whatsabi RAISED AttributeError'. run_bytecode_evm_analysis:2768 calls it with no try/except.
The cited asymmetry is real: _parse_evmole_output (lines 865/875/880) dispatches on isinstance(data, dict) / isinstance(data, list) / else.
Severity downgraded from medium to low because the trigger is not reachable through the shipped shim: _WHATSABI_SHIM (lines 746-751) is written by audit-core itself and always emits `JSON.stringify({abi: abi})`, i.e. always an object, and node warnings go to stderr. This is a genuine latent hardening gap, not a live crash.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Guard with `if not isinstance(data, dict): data = {}` (or fall through to the regex path) right after json.loads at line 683, matching _parse_evmole_output.

---

### 119. [P3 bytecode-evm-analysis] Bytecode hex is never case-normalised, so an upper-case hex bytecode silently defeats the EIP-1167

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:1371`

**Claim.** Bytecode hex is never case-normalised, so an upper-case hex bytecode silently defeats the EIP-1167 minimal-proxy detector and the bytecode-clone hash comparison.

**Failure scenario.** _clean_hex strips 0x/0X but does not lowercase; the EIP-1167 prefix test and the SHA-256 taken over the hex STRING are both case-sensitive, so an upper-case minimal proxy is not flagged and two byte-identical targets sourced in different cases produce different code_hash values.

**Evidence.**

````
Reproduced:
  run_bytecode_similarity on lower('363d3d373d3d3d363d73be...5bf3') -> ['bytecode-hash','bytecode-minimal-proxy','bytecode-small']
  same string .upper()                                             -> ['bytecode-hash','bytecode-small']   # minimal-proxy lost
  run_bytecode_similarity([{'A': lower}, {'B': lower.upper()}])    -> ['bytecode-hash','bytecode-minimal-proxy','bytecode-small','bytecode-hash','bytecode-small']; clone reported: False
Read-confirmed the cause: _clean_hex (lines 102-107) only strips the prefix; line 1351 hashes `bc.encode()` and line 1352 hashes `stripped.encode()` — the hex string, not the decoded bytes; line 1370 does `stripped.startswith("363d3d373d3d3d363d73")`. bytes.fromhex elsewhere is case-insensitive, hence the inconsistency.
Severity low: the realistic feeders are solc build artifacts and block explorers, both of which emit lower-case hex; the failure needs a hand-entered upper-case scope.json addresses[].bytecode.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Lower-case in _clean_hex (`cleaned = raw.strip().lower()` after prefix strip), or hash `bytes.fromhex(stripped)` instead of the hex string so the hash is representation-independent.

---

### 120. [P3 bytecode-evm-analysis] _collect_bytecodes fully json.loads every *.json under out/ and artifacts/, including Foundry/Hardhat

**File:** `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:72`

**Claim.** _collect_bytecodes fully json.loads every *.json under out/ and artifacts/, including Foundry/Hardhat build-info/*.json compiler dumps that contain no bytecode.

**Failure scenario.** artifacts_dir.rglob('*.json') matches out/build-info/<hash>.json and artifacts/build-info/<hash>.json, which hold the whole standard-JSON input plus every source AST. Each is read into a string and fully deserialised before the code discovers there is no top-level deployedBytecode/bytecode key and discards it.

**Evidence.**

````
Measured with tracemalloc, not asserted. Line 72 is `for jf in artifacts_dir.rglob("*.json"):` with no directory exclusion, no size cap and no key pre-check anywhere in lines 69-98 (read-confirmed).
Run 1 (input-shaped build-info, 8.04 MB): targets=[] time 0.15s peak 27.4 MB (3.4x).
Run 2 (AST-shaped build-info, 81.69 MB): targets=[] time 13.83s peak 485.7 MB (5.9x file size), for zero useful output.
So the cost scales with build-info size at ~4-6x peak heap; a 300 MB Hardhat build-info would need roughly 1.2-1.8 GB transiently. The reviewer's 7.9x/2.4 GB figure is somewhat high but the direction and order of magnitude hold.
Severity low rather than a hard OOM claim: the read is one file at a time so peak is per-file, and typical repos produce 10-50 MB build-info; the real-world symptom is a multi-second stall and a few-hundred-MB spike in a step that should be instant.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Skip `build-info` directories explicitly (`if 'build-info' in jf.parts: continue`), and/or pre-check with a cheap read of the first N KB for the substring '"deployedBytecode"' / '"bytecode"' plus a file-size cap before json.loads.

---

### 121. [P3 encoding-scan] The `extcodesize-eoa-check` line scan runs over text produced by `strip_noncode(text, strings=False)`, so a

**File:** `src/audit_core/phases/p3_automated_triage/encoding_scan.py:383`

**Claim.** The `extcodesize-eoa-check` line scan runs over text produced by `strip_noncode(text, strings=False)`, so a string literal mentioning `isContract(` / `extcodesize(` / `.code.length` fabricates a finding — the one detection in the file that does not need string literals is the one harmed by keeping them.

**Evidence.**

````
Line 383 is `text = strip_noncode(text, strings=False)` and the codesize loop at 398-405 inherits it. Reproduced:
```
contract T { function f(address a) external view returns (uint256) {
    require(a != address(0), "use isContract(a) instead");
    return a.balance; } }
-> [('extcodesize-eoa-check', 4, 'isContract(')]
```
The finding points at a revert-message literal, not code. The `strings=False` choice is genuinely required by the other three detections in the module (`_DYNAMIC_EXPR_RE` counts `"` as a dynamic operand; `_TYPEHASH_LITERAL_RE` / `_TYPEHASH_ASSIGN_RE` / `_DOMAIN_SCOPE_RE` read EIP-712 type strings), so the fix is local to the codesize pass. Severity downgraded to low: comments *are* blanked, so only a string literal containing one of three fairly technical tokens triggers it — real, but rarely reached in practice.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Run the codesize loop over a separately computed `strip_noncode(text)` (strings stripped) while keeping the string-preserving text for the encodePacked / EIP-712 detections.

---

### 122. [P3 rounding-scan] `_DIVMUL_RE` requires the divisor to be immediately followed by `*`, so the parenthesised

**File:** `src/audit_core/phases/p3_automated_triage/rounding_scan.py:269`

**Claim.** `_DIVMUL_RE` requires the divisor to be immediately followed by `*`, so the parenthesised divide-before-multiply form `(a / b) * c` is not detected.

**Evidence.**

````
`_DIVMUL_RE = re.compile(r"/\s*[A-Za-z0-9_.\[\]]+(?:\s*\*\*\s*[A-Za-z0-9_.\[\]]+)?\s*\*(?!\*)")` — the character class admits `[` and `]` but not `)`, so a closing paren after the divisor breaks the match. Via `find_precision_shapes(src, 'C.sol')`:
```
a / b * c              -> [('div-before-mul', 1)]
(a / b) * c            -> []
(amount / total) * price -> []
a / 10**18             -> []      (correctly excluded, #1867)
a / 10**18 * p         -> [('div-before-mul', 1)]
```
And end-to-end through `scan_findings`: `(amount / total) * price` -> `[]` vs `amount / total * price` -> `[('divide-before-multiply', 1)]`. The comment block at 259-268 enumerates the deliberately-excluded forms (`a / (b * c)`, the `x / 10 ** 18` scale idiom); the parenthesised numerator is not among them, so this is an unintended gap. Severity low: a redundant-paren spelling of the same expression, and the more common unparenthesised form is caught.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Allow a closing paren between the divisor and the `*` — e.g. `r"/\\s*[A-Za-z0-9_.\\[\\]]+(?:\\s*\\*\\*\\s*[A-Za-z0-9_.\\[\\]]+)?\\s*\\)?\\s*\\*(?!\\*)"` — while keeping the `(?!\\*)` exponent guard.

---

### 123. [P3 validation-scan] Only the FIRST address parameter is ever examined (`addr_params[0]`), and the inline guard test

**File:** `src/audit_core/phases/p3_automated_triage/validation_scan.py:158`

**Claim.** Only the FIRST address parameter is ever examined (`addr_params[0]`), and the inline guard test `_ZERO_ADDR_RE.search(f.body)` is body-wide rather than per-parameter, so a guard on one parameter silently clears every other address parameter of the same function.

**Failure scenario.** `function setAddrs(address newFeed, address newTreasury) external onlyOwner { require(newFeed != address(0)); feed = newFeed; treasury = newTreasury; }` produces no finding, even though `newTreasury` is stored with no zero-address guard — the exact omission the module docstring says it catches.

**Evidence.**

````
$ python /tmp/.../t1.py
2nd param  : []                         # guard present on newFeed only; newTreasury unguarded
no guard   : [('missing-zero-address-check', 4, '[input-validation] stores an address argument (newFeed)')]   # same fn, guard removed

validation_scan.py:155  addr_params = _ADDR_PARAM_RE.findall(f.params)
validation_scan.py:158  and not _param_guarded(f, addr_params[0])):   # [0] only
validation_scan.py:157  and not _ZERO_ADDR_RE.search(f.body)         # body-wide, not per-param
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Loop over every element of `addr_params` and make the guard test parameter-specific (e.g. `address(0)` appearing in the same statement/comparison as that parameter name), emitting one finding per unguarded stored address argument.

---

### 124. [P3 governance-scan] `live-balance-voting` fires on any function in a governance-scoped file that calls `balanceOf` and merely

**File:** `src/audit_core/phases/p3_automated_triage/governance_scan.py:93`

**Claim.** `live-balance-voting` fires on any function in a governance-scoped file that calls `balanceOf` and merely mentions `proposalId`/`support`/`weight`/`votes` (`_VOTE_BODY_RE`), regardless of whether the balance feeds voting weight.

**Failure scenario.** A governance treasury executor that reads its own token balance for a solvency check — `Payment storage p = payments[proposalId]; require(token.balanceOf(address(this)) >= p.amount);` — is reported as high-severity `live-balance-voting` with the rationale "voting weight read from a live balanceOf", even though the balance is the contract's own treasury, not a voter's weight.

**Evidence.**

````
$ python - <<'PY'
contract GovernorTreasury {
    mapping(uint256 => Payment) public payments;
    function executeProposal(uint256 proposalId) external onlyGovernor {
        Payment storage p = payments[proposalId];
        require(token.balanceOf(address(this)) >= p.amount, "insufficient");
        token.safeTransfer(p.to, p.amount);
    }
}
[('live-balance-voting', 5, '[governance] voting weight read from a live balanceOf with no past-sna')]

(The canonical OZ Governor + ERC20Votes `getPastVotes` snapshot path is correctly clean — verified separately, zero findings.)
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Require the `balanceOf` result to flow into a weight/vote variable (e.g. `weight`/`votes` assigned from the `balanceOf` call, or the call appearing on the same statement as the vote tally), and exclude `balanceOf(address(this))`.

---

### 125. [P3 restaking-scan] `collateral-depeg` fires on Lido's `WstETH.sol` — the wrapper that *defines* the stETH conversion, where a

**File:** `src/audit_core/phases/p3_automated_triage/restaking_scan.py:177`

**Claim.** `collateral-depeg` fires on Lido's `WstETH.sol` — the wrapper that *defines* the stETH conversion, where a depeg/deviation guard is neither possible nor meaningful — because `_LST_RATE_READ_RE` matches any `.getPooledEthByShares(` call regardless of whether the caller is a dependent protocol.

**Failure scenario.** A 1:1 share-accounting wrapper (wstETH-style) or any adapter whose sole job is to expose the LST rate is reported as pricing collateral 1:1 with no depeg handling, so bad debt accrues — a finding with no possible remediation in that contract.

**Evidence.**

````
lidofinance/lido-dao `contracts/0.6.12/WstETH.sol` fetched verbatim:

  == WstETH.sol
     collateral-depeg L71 medium: uint256 stETHAmount = stETH.getPooledEthByShares(_wstETHAmount);

The detector's own docstring scopes this shape to "a dependent protocol that values LST collateral off a live rate"; wstETH is the rate source, not a dependent protocol, and holds no collateral position to guard. A real consumer with a guard (`require(rate >= MIN_RATE); require(rate <= MAX_RATE);`) is correctly quiet (verified).
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Require a collateral/valuation context before firing — e.g. the same file must also reference a borrow/liquidation/collateral surface — or exclude files whose contract is itself the LST/wrapper (it defines `stEthPerToken`/`getPooledEthByShares`-derived views rather than only consuming them).

---

### 126. [P3 docs] The Phase-3 detector count is stated five different ways across README / CLAUDE.md / docs / commands (58

**File:** `README.md:30`

**Claim.** The Phase-3 detector count is stated five different ways across README / CLAUDE.md / docs / commands (58, ~58, 63, ~54, ~53) and none matches the live 66; the gated-tool counts ("~61 tools to ~16") are also stale (live: 21 visible under `set_phase("p3")`). None of these is covered by the drift-check regexes or test_readme_counts.py.

**Failure scenario.** An agent reconciling completeness ("reconcile run / N/A / skipped") uses the stated count as its target and stops at 53-58 of the 66 gated detectors, or hand-checks `list_tool_groups` against "~16" and assumes something is broken when 21 tools appear. Because none of these phrasings matches the regexes in generate_references.py::run_drift_check (which only pins 'N MCP tools', 'N CLI subcommands', 'N `_Artefact` classes', …), the drift check reports "no drift" while every one of these numbers is wrong.

**Evidence.**

````
Live surface:
$ python -c "from audit_core import mcp_server as m; print(len({n for n,g in m._GROUP_MAP.items() if g.startswith('p3-scan')}))"
66
$ python -c "...parse_phase_selector('p3'); print(len(m.mcp._tool_manager._tools))"
21

Stated:
  README.md:30            '**58 source-level detectors**'
  README.md:98            'the 58 source-level passes'
  docs/phases.md:249      '**58 source-level `*_scan` detectors**'
  docs/cli-reference.md:368 'The **~58 curated source-level detectors**'
  docs/mcp-reference.md:205/224/232  '63 scanners' / '(63)' / 'core (35)'   (live 66 / 66 / 36)
  CLAUDE.md:129-130       'p3 drops from ~61 tools to ~16, and the ~54 individual scanners'
  .claude/commands/triage.md:10  'The ~53 individual `*_scan` detectors'
  docs/configuration.md:198, docs/detectors.md:691, docs/glossary.md:232, docs/troubleshooting.md:171 repeat '~61'/'~16'/'~54'

The drift check passes anyway:
$ PYTHONPATH=src python .claude/skills/sync-references/generate_references.py | grep '→'
  → no drift: every stated count matches the live surface.
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Normalise to one number (66 gated detectors, of which 60 are in `scan_all`; 21 tools visible under `set_phase("p3")`) and add regex rules to `generate_references.py::run_drift_check` for 'N source-level detectors' / 'N individual scanners' / 'p3-scan:core (N)' so these can't drift silently again.

---

### 127. [P3 docs] The p3-triage-crypto skill description and its "Applies when" clause route cross-chain-messaging targets to

**File:** `.claude/skills/p3-triage-crypto/SKILL.md:3`

**Claim.** The p3-triage-crypto skill description and its "Applies when" clause route cross-chain-messaging targets to `p3-scan:crypto`, but the two cross-chain-messaging detectors (`bridge_scan`, `l2_scan`) are gated to `p3-scan:core` and are invisible under that selector.

**Failure scenario.** A target with an LayerZero/OP-Stack messaging surface trips the skill's stated trigger ("cross-chain messaging"). The agent invokes p3-triage-crypto, calls `set_phase("p3-scan:crypto")`, and works the 11 detectors in that checklist — none of which is `bridge_scan` or `l2_scan`. The targeted cross-chain re-run therefore omits exactly the two detectors that cover untrusted-remote / blocking-receive and Arbitrum aliasing / OP-Stack xDomainMessageSender.

**Evidence.**

````
SKILL.md:3 (description) and :20-22 ("Applies when … cross-chain messaging"); the generated checklist.md for this skill lists 11 tools and contains neither bridge_scan nor l2_scan.

$ python -c "
from audit_core import mcp_server as m, mcp_phases
m._active_groups = mcp_phases.parse_phase_selector('p3-scan:crypto'); m._apply_gating()
for n in ['bridge_scan','l2_scan','intent_scan']: print(n, n in m.mcp._tool_manager._tools)"
bridge_scan False
l2_scan False
intent_scan True

$ python -c "from audit_core import mcp_server as m; print(m._GROUP_MAP['bridge_scan'], m._GROUP_MAP['l2_scan'])"
p3-scan:core p3-scan:core
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Either narrow the skill's trigger text to what the group actually holds (ERC-7683 intents, attested settlement — not general cross-chain messaging), or re-gate `bridge_scan` / `l2_scan` into `p3-scan:crypto` in `mcp_phases` and regenerate the checklists.

---

### 128. [P3 render] `_render_visualizations` iterates `storageMaps`, `cfgs`, `decompilations` but omits `dfgs`, so the DFG

**File:** `src/audit_core/render.py:803`

**Claim.** `_render_visualizations` iterates `storageMaps`, `cfgs`, `decompilations` but omits `dfgs`, so the DFG section of `visualizations.json` is never rendered even though `viz_arch_extraction` produces it and `graph_analysis` consumes it.

**Failure scenario.** `viz_arch_extraction.run_viz_arch_extraction` populates `dfgs` (viz_arch_extraction.py:367,447-458 and reports "DFGs: N total" in its summary) and `p1_fingerprinting/graph_analysis.py:3189` reads `visualizations.get("dfgs")`, but `visualizations.md` never lists a single DFG artefact path — the reader has no way to find the generated files.

**Evidence.**

````
$ python -c "
from audit_core.render import render
d={'callGraphs':[{'tool':'surya','scope':'all','format':'dot','path':'cg.dot'}],'storageMaps':[{'tool':'slither','contract':'C','format':'md','path':'s.md','upgradeBaseline':True}],'cfgs':[{'tool':'heimdall','address':'0xA','format':'dot','path':'cfg.dot'}],'dfgs':[{'tool':'heimdall','address':'0xA','format':'dot','path':'dfg.dot'}],'decompilations':[{'tool':'panoramix','address':'0xA','format':'txt','path':'d.txt'}],'notes':''}
md=render('visualizations.json',d); print(md); print('mentions dfg?', 'dfg' in md.lower())"
... sections rendered: Call Graphs, Storage Maps, CFGs, Decompilations ...
mentions dfg? False
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Add `("dfgs", "DFGs")` to the second section list at render.py:803-806 (its entries share the `tool/address/format/path` shape the loop already handles).

---

### 129. [P3 schema] The golden templates lag the models on nested fields: `static-analysis.json` `runs[]` omits

**File:** `src/audit_core/json/p3_automated_triage/static-analysis.json:3`

**Claim.** The golden templates lag the models on nested fields: `static-analysis.json` `runs[]` omits `status`/`returnCode`/`error`, and `triage.json` omits `tool`/`llmReasoning` on `confirmedLeads[]`/`suspicious[]` and `llmReasoning` on `dismissed[]` — all of which every producer actually writes.

**Failure scenario.** This is the exact drift class the repo pinned in `tests/test_init.py::test_severity_prep_template_documents_calibrated_blocks` (#1760): the generic guard "only catches *extra* keys and *top-level* omissions, so nested drift slipped through and left the canonical template lagging the model". A reader (or `doctor`, which treats `json/<phase>/*.json` as "the canonical contract") consulting the template concludes a run has no status field, so the degraded/errored-run signal is invisible in the documented schema.

**Evidence.**

````
$ python -c "
import json; from pathlib import Path
from audit_core.artifact_io import schema_report
from audit_core import models
for n,m in [('static-analysis.json',models.StaticAnalysis),('triage.json',models.Triage)]:
    r=schema_report(json.loads(Path('src/audit_core/json/p3_automated_triage',n).read_text()), m)
    print(n,'missing:',r.missing_keys)"
static-analysis.json missing: ['runs.error', 'runs.returnCode', 'runs.status']
triage.json missing: ['confirmedLeads.llmReasoning', 'confirmedLeads.tool', 'dismissed.llmReasoning', 'suspicious.llmReasoning', 'suspicious.tool']

And the produced artefacts DO carry them (real scan_all.scan_repo -> fold_into_static_analysis -> triage_workflow run):
  run keys      -> ['tool','command','pathFilters','findings','returnCode','status','error']
  suspicious[0] -> {..., 'correlationGroup':'', 'llmReasoning':'', 'tool':'access-scan'}

`test_golden_artifact_loads_with_zero_field_miss` and `test_template_keys_match_model` only assert `unknown_keys == []` and top-level completeness, so nothing guards this.
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Add `"returnCode": null, "status": "", "error": ""` to the `runs[0]` object and `"llmReasoning": "", "tool": ""` to the triage item objects, and extend `test_template_keys_match_model` to assert `_model_keys_recursive(cls) - _collect_keys(tmpl)` is empty for list-element shapes too.

---

### 130. [P3 docs] docs/artifacts.md states that `coverage-analysis.json` "uses the `CoverageAnalysis` element type", but the

**File:** `docs/artifacts.md:423`

**Claim.** docs/artifacts.md states that `coverage-analysis.json` "uses the `CoverageAnalysis` element type", but the artefact `coverage_analysis.run_coverage_analysis` produces shares only 2 of 11 top-level keys with that model; `tests/test_init.py::_NO_MODEL` correctly calls it "schemaless P3 cov".

**Failure scenario.** A consumer following the docs writes `load_artifact(path, CoverageAnalysis)` and silently gets an object with 9 of the artefact's fields dropped (`tool`, `contractsScanned`, `summary`, `reviewTargets`, `happyPathOnly`, `zeroCoverageFunctions`, `mutationScore`, `gasSnapshot`, `notes`) plus three fabricated defaults (`untestedCriticalPaths=[]`, `untestedPrivilegedFunctions=[]`, `adversarialTestsExist=False`) that the producer never emits; with `strict=True` it raises `ArtifactSchemaError`.

**Evidence.**

````
$ python -c "
import json; from pathlib import Path
from audit_core.artifact_io import schema_report, load_artifact
from audit_core.models import CoverageAnalysis
d=json.loads(Path('audit-output/p3_automated_triage/coverage-analysis.json').read_text())  # produced by run_coverage_analysis(skip_tools=True)
r=schema_report(d, CoverageAnalysis); print('unknown:',r.unknown_keys); print('missing:',r.missing_keys)
print(load_artifact('audit-output/p3_automated_triage/coverage-analysis.json', CoverageAnalysis))"
unknown: ['contractsScanned','gasSnapshot','happyPathOnly','mutationScore','notes','reviewTargets','summary','tool','zeroCoverageFunctions']
missing: ['adversarialTestsExist','lowBranchCoverage.branch','lowBranchCoverage.contract','lowBranchCoverage.statement','untestedCriticalPaths','untestedPrivilegedFunctions']
CoverageAnalysis(zeroCoverage=[], lowBranchCoverage=[], untestedCriticalPaths=[], untestedPrivilegedFunctions=[], adversarialTestsExist=False)
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Reword the note to say `coverage-analysis.json` is schemaless (no backing `_Artefact`; `models.CoverageAnalysis` is a *different*, p1-nested type carried in `AttackSurface.testCoverage`), or introduce a real `CoverageAnalysisArtefact` model matching the 11 keys `run_coverage_analysis` emits and register it in `_TEMPLATE_MODEL_MAP`.

---

### 131. [P3 standard-static-analyzers] `run_semgrep_rust` has all 8 of its body statements missed by the full suite and is not named in any test, so

**File:** `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py:1278`

**Claim.** `run_semgrep_rust` has all 8 of its body statements missed by the full suite and is not named in any test, so neither its happy path nor its graceful-degradation `skippedReason` path is guarded.

**Failure scenario.** The semgrep-Rust wrapper raises instead of no-opping when the `semgrep` binary is absent (a direct violation of the graceful-degradation contract), or emits a `StaticAnalysisRun` with the wrong `tool` name. Nothing fails; the whole Phase-3 run aborts on a machine without semgrep.

**Evidence.**

````
$ python (coverage.analysis2, full-suite .coverage, body statements only)
standard_static_analyzers.py  run_semgrep_rust  L1278  body_stmts= 8  missed= 8
(other public runners in the same file are covered: run_olympix 2/13 missed, run_slither 17/31)

$ name-scan of tests/ -> standard_static_analyzers.py UNREFERENCED-IN-TESTS: ['run_olympix']  (run_semgrep_rust is referenced only by name in a parametrised list, never invoked — its body never runs).
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Add the two standard wrapper tests used elsewhere in `tests/test_standard_static_analyzers.py`: binary-absent → run with a `skippedReason` and no exception; binary-present (mocked `subprocess.run`) → findings parsed into a run named `semgrep-rust`.

---

### 132. [P3 viz-arch-extraction] `run_slither_dfg` has 14 of its 17 body statements missed and is not named in any test, even though

**File:** `src/audit_core/phases/p3_automated_triage/viz_arch_extraction.py:266`

**Claim.** `run_slither_dfg` has 14 of its 17 body statements missed and is not named in any test, even though `tests/test_viz_arch_extraction.py` exercises its sibling `run_slither_cfg` in detail.

**Failure scenario.** The data-flow-graph runner leaks a temp dir, crashes on an undecodable `.dot` file (the exact defect already found in the sibling `run_slither_cfg`), or returns entries with the wrong `format`. Nothing fails and the Phase-3 visualization set is silently short one artifact.

**Evidence.**

````
$ python (coverage.analysis2, full-suite .coverage, body statements only)
viz_arch_extraction.py  run_slither_dfg  L266  body_stmts= 17  missed= 14

$ name-scan of tests/ -> viz_arch_extraction.py UNREFERENCED-IN-TESTS: ['run_slither_dfg']
(`tests/test_viz_arch_extraction.py` patches `run_slither_cfg`, `run_slither_call_graph`, `run_slither_inheritance_graph`, `run_surya_*`, `run_sol2uml_class` — never `run_slither_dfg`.)
````

**Severity:** low · **Verification:** reproduced (single-pass)

**Suggested fix.** Mirror the existing `run_slither_cfg` tests: binary-absent → `[]` with no exception; mocked slither run producing a `.dot` → one `VisualizationEntry` with the expected tool/format/path; a `.dot` with undecodable bytes → still no exception.

---
