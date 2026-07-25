# Phase 0 (scoping) — verified review findings

Per-finding detail behind the Phase-0 comprehensive review. Narrative, themes, the refuted
ledger and the completeness critique live in
[`docs/reviews/p0-comprehensive-review.md`](reviews/p0-comprehensive-review.md).

**148 confirmed defects** out of 150 raw findings; 2 refuted, 0 unresolved. Every finding below
was adjudicated by two independent adversarial verifiers — one instructed to refute it, one to
judge it against whole-system context (existing tests, upstream normalisation, documented
intent). Verifiers executed code rather than reading it: regexes were run, producers called
end-to-end, git repos built and dirtied, and fake binaries put on PATH to force failure paths.

Severities are the verifiers’ calibration, not the reporters’. Every finding originally rated
*high* was downgraded on review; **none survived at high**.

Ordered by severity, then discovery order.

---

### 1. [P0 provenance] Commit verification only compares HEAD to the pinned SHA and never inspects the working tree

**File:** `src/audit_core/phases/p0_scoping/provenance_check.py:90`

**Claim.** Commit verification only compares HEAD to the pinned SHA and never inspects the working tree, so a target with uncommitted modifications to in-scope source is reported as `commitVerified: true` / `commitVerificationStatus: "verified"` / `degraded: false`.

**Evidence.**

````
Reproduced with a real git repo: clone/checkout at pinned commit abc123, then modify tracked in-scope source (`echo 'contract Vault { /* BACKDOOR */ }' > src/Vault.sol`) and add an untracked `src/Untracked.sol`. `git status --porcelain` shows ` M src/Vault.sol` and `?? src/Untracked.sol`, but `run_provenance_check(repo, {'target': {'commit': '<HEAD>'}})` returns `commitVerified=True, commitVerificationStatus='verified', degraded=False, completeness=1.0` and empty commit notes. render.py:189 then prints '**Verified:** Yes' into the client report — an affirmative false claim that the audited bytes are the client's pinned commit. Note the asymmetry that proves intent: the module *does* run `git status --porcelain` on every `lib/` submodule work tree (line 197-201) to catch exactly this, i.e. it verifies the dependency trees but not the audited code itself.

result = _run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return False, ""
    actual = result.stdout.strip()
    ...
    verified = actual.lower().startswith(expected.lower())
    return verified, actual
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Gate `verified` on a clean tree as well: run `git status --porcelain -uno` (tracked modifications only — `-uno` matters because the default output dir `<repo>/audit-output/` is untracked and would otherwise flag every run) in `verify_commit`, and when it returns non-empty set `verified=False`, `commitVerificationStatus='unverified'`, and append a note naming the dirty paths. Rejecting the working-tree check as out of scope is also defensible, but then `commitVerified` must be renamed/documented as `headMatchesPin` and the renderer must stop labelling it '**Verified:** Yes'.

---

### 2. [P0 provenance] The EVM bytecode fetch ignores `cast`'s exit code and reads an empty stdout as an assertion about chain

**File:** `src/audit_core/phases/p0_scoping/provenance_check.py:425`

**Claim.** The EVM bytecode fetch ignores `cast`'s exit code and reads an empty stdout as an assertion about chain state, so an unreachable RPC, a timeout, or a vanished binary is reported as the factual claim "No deployed bytecode at <addr> on <chain>".

**Evidence.**

````
Reproduced: scope = {'chains':[{'name':'Ethereum','addresses':{'Vault':'0xdeadbeef'},'rpcUrl':'https://rpc.example'}]}, `cast` on PATH, RPC unreachable so cast exits 1 with empty stdout and 'connection refused' on stderr. `verify_deployed_bytecode` returns (False, 'No deployed bytecode at 0xdeadbeef on Ethereum'). Identical output for rc 124 (runner timeout after 30s on a slow node) and rc 127 (cast removed between `which` and `run`). That string is appended to `prov.notes` and rendered in the report, asserting the contract is not deployed when nothing was learned; it also suppresses the honest 'retrieved ... (match not verified)' note by setting `retrieved = False`. The sibling Soroban branch 29 lines above does check the return code, so this is an omission, not a design choice.

on_chain = (result.stdout or "").strip()
            if not on_chain or on_chain == "0x":
                notes.append(f"No deployed bytecode at {addr} on {name}")
                retrieved = False

# contrast, soroban branch at line 396:
                if result.returncode != 0 or not result.stdout.strip():
                    notes.append(f"Could not fetch contract info for {label} ({addr})")
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Split the two cases as the Soroban branch does: `if result.returncode != 0: notes.append(f"Could not fetch bytecode for {label} ({addr}) on {name} — cast exited {result.returncode}")` (an unknown, not a negative) and only emit 'No deployed bytecode at ...' when rc == 0 and the output is empty/`0x`.

---

### 3. [P0 sbom] foundry.toml is scraped with raw regexes instead of parsed as TOML

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:356`

**Claim.** foundry.toml is scraped with raw regexes instead of parsed as TOML, so commented-out lines win over the live setting — producing a wrong compiler pin, a fabricated known-bug advisory, a suppressed PUSH0 advisory, and the wrong remapping set.

**Evidence.**

````
Three reproduced symptoms of the same root cause. (a) foundry.toml = '[profile.default]\nsrc = "src"\n# solc = "0.8.13" # pinned during the audit of the old release\nsolc = "0.8.26"\n' -> detect_compiler returns ('0.8.13', True). run_sbom then emits compilerKnownBugs=['Head-overflow bug in calldata tuple ABI-reencoding (fixed in 0.8.16)'] and an AdvisoryMatch(dependency='solc', version='0.8.13') for a build that actually uses 0.8.26 — a fabricated medium-severity finding in the client-facing artifact — while the real 0.8.26 PUSH0 analysis never runs. (b) foundry.toml = '[profile.default]\nsolc = "0.8.26"\n# evm_version = "paris" # disabled, we target cancun now\n' with scope {"chains":[{"name":"bsc"}]} -> _detect_evm_version returns 'paris', mitigated=True, and the PUSH0 advisory is suppressed: reproduced advisoriesMatched == [] where the correct output is a medium PUSH0 finding for a pre-Shanghai target chain — a false negative on a real deployment-breaking hazard. (c) foundry.toml = '[profile.default]\n# remappings = ["old/=lib/old/"]\nremappings = ["@oz/=lib/oz/"]\n' -> parse_remappings returns only [('old/','lib/old/')], i.e. exactly the dead remapping and none of the live one. The same regexes are also section-blind: `re.search` takes the first match anywhere, so a `[profile.ci]` block preceding `[profile.default]` overrides the default profile.

m = re.search(r'solc(?:_version)?\s*=\s*["\']([^"\']+)["\']',
              ft.read_text(errors="replace"))
...
m = re.search(r'evm_version\s*=\s*["\']([^"\']+)["\']',
              ft.read_text(errors="replace"))
...
m = re.search(r"remappings\s*=\s*\[(.*?)\]", text, re.DOTALL)
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Parse foundry.toml with stdlib `tomllib` (Python >=3.11 is already required and tomllib is already used in src/audit_core/config.py:22 and p8_reporting/disclosure_policy.py:23), reading profile.default (falling back to the top level) for `solc`/`solc_version`, `evm_version` and `remappings`; keep the regex path only as a fallback when tomllib.TOMLDecodeError fires.

---

### 4. [P0 deployment-set] Factory child enumeration (documented 0.6 step 4) is unreachable through run_deployment_set

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:150`

**Claim.** Factory child enumeration (documented 0.6 step 4) is unreachable through run_deployment_set: the only FactoryEntry producer in the whole codebase always sets address="", and probe_onchain skips every factory whose address fails _valid_addr.

**Evidence.**

````
Repo with `src/Factory.sol` containing `function createVault(address owner) external returns (address v) { v = Clones.clone(impl); emit VaultDeployed(v, owner); }`. Verified run of `run_deployment_set(repo, {"chains": []}, rpc="https://eth.example")` with `which`/`run` mocked to a working cast: `dset.factories == [FactoryEntry(address='', chain='', childEvent='VaultDeployed(address vault, address owner)', childCount=-1, source='source:Factory.sol')]`, `any(c[1]=="logs" for c in calls)` is False (zero `cast logs` invocations), and `childCount` stays -1. `detect_source_shapes` is the sole construction site of `FactoryEntry` in src/ (grep-confirmed), so on every real run `fac.address` is `""`, `_valid_addr("")` is False, and the entire factory loop at lines 418-429 `continue`s. The headline capability is exercised only by tests that hand-build a FactoryEntry with an address and call probe_onchain directly.

factories.append(FactoryEntry(
                address="",
                childEvent=event.group(1).strip() if event else "",
...
    for fac in factories:
        addr = (fac.address or "").lower()
        if not _valid_addr(addr):
            continue
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Correlate source-detected factories with the enumerated on-chain instances before probing: match a `FactoryEntry` to a `ContractInstance` whose `label`/`contractName` equals the factory contract's name (available from `p.stem`) and copy that instance's `address` and `chain` onto the entry. Record `p.stem` as a new `contractName` field on FactoryEntry to make the join possible, and drop entries that cannot be resolved to an address rather than emitting address-less rows.

---

### 5. [P0 deployment-set] enumerate_deployment_artifacts dedups by address ALONE

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:202`

**Claim.** enumerate_deployment_artifacts dedups by address ALONE, so a CREATE2/deterministic contract deployed at the same address on two chains collapses to a single instance — defeating the cross-chain sameAddressMap feature for the most common address source (Foundry broadcast artifacts).

**Evidence.**

````
Repo with `broadcast/Deploy.s.sol/1/run-latest.json` = `{"chain":1,"transactions":[{"contractAddress":"0x1111...1111","contractName":"Vault"}]}` and `broadcast/Deploy.s.sol/42161/run-latest.json` with the identical body but `"chain":42161` (the standard artifact layout for one deterministic deploy script run on mainnet and Arbitrum). Verified run: `enumerate_deployment_artifacts` returns exactly ONE instance `('0x1111...1111', 'ethereum')` — the Arbitrum instance is silently dropped — and `run_deployment_set(...).sameAddressMap == []` with `chains == [('ethereum', [...])]`. The arbitrum deployment vanishes from the artifact entirely. This is the exact bug that `test_scope_same_address_dedup_is_per_chain` locks in as fixed for scope-declared addresses (`seen_pairs` is keyed on `(chain, address)` at line 517), but the artifact path was never converted.

instances: list[ContractInstance] = []
    seen: set[str] = set()
...
                if inst.address not in seen and _valid_addr(inst.address):
                    seen.add(inst.address)
                    instances.append(inst)
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Key both `seen` and `_add`'s dedup on `((chain or "").lower(), address)` exactly as `run_deployment_set` already does for scope addresses at line 517, and change `_add` to take the chain: `def _add(addr, source, label="", chain="")` with `key = (chain.lower(), addr)`. Add a regression test mirroring test_scope_same_address_dedup_is_per_chain but driven from two broadcast chain-id directories.

---

### 6. [P0 deployment-set] deployments/<network>/<Name>.json ingestion discards the network directory name

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:215`

**Claim.** deployments/<network>/<Name>.json ingestion discards the network directory name, so every hardhat-deploy address is filed under chain "unknown" with chainId 0 and is excluded from the same-address cross-chain grouping.

**Evidence.**

````
A hardhat-deploy repo with `deployments/mainnet/Vault.json` and `deployments/arbitrum/Vault.json` both containing `{"address": "0x1111...1111"}` (a deterministic multi-chain deploy). Verified run: `enumerate_deployment_artifacts` yields a single instance `('0x1111...1111', chain='', source='deployments-json', label='Vault')`, and `run_deployment_set` produces `chains == [('unknown', 0, 1)]` and `sameAddressMap == []`. Two problems compound: (a) the network is available as `dep_json.parent.name` but never read, so `DeploymentChain.chainId` is 0 and the render/downstream consumers see "unknown"; (b) because `addr_chains` at line 606 explicitly skips `ch == "unknown"`, the address ends up with an empty chain dict and can never reach the `len(chains) >= 2` grouping threshold, so world_model.py and two_instance_harness.py get no cross-instance signal for hardhat-deploy targets.

for dep_json in sorted(deployments.rglob("*.json")):
...
            if isinstance(data, dict) and data.get("address"):
                _add(data["address"], "deployments-json", dep_json.stem)
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Derive the network from the artifact path and canonicalise it: `net = dep_json.parent.name` (or `data.get("chainId")` when hardhat-deploy wrote one), then `prof = chain_registry.resolve(net)` and pass `chain=prof.name if prof else net` into `_add`. Skip hardhat-deploy's non-deployment sidecars (`.chainId`, `solcInputs/`) while you are there.

---

### 7. [P0 deployment-set] Chain names are never canonicalised when grouping instances

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:592`

**Claim.** Chain names are never canonicalised when grouping instances, so a chain declared under a registry alias plus the same chain derived from a broadcast chain-id produces two DeploymentChain rows and a FALSE sameAddressMap CREATE2 group spanning one physical chain.

**Evidence.**

````
scope.json declares `{"chains": [{"name": "mainnet", "chainId": 1, "addresses": {"vault": "0x1111...1111"}}]}` ("mainnet" is a registered alias of "ethereum" in chains.py) while `broadcast/Deploy.s.sol/1/run-latest.json` records the same address, which `_chain_name("1")` maps to "ethereum". Verified run of `run_deployment_set`: `chains == [('mainnet', 1, ['0x1111...1111']), ('ethereum', 1, ['0x1111...1111'])]` — two rows with the SAME chainId=1 and a duplicated instance — and `sameAddressMap == [SameAddressGroup(address='0x1111...1111', chains=['ethereum','mainnet'], kind='unknown', likelyCreate2=True)]`, i.e. a fabricated cross-chain deterministic-deploy claim across what is one chain. `unresolved` also lists the address twice. This poisons downstream consumers: two_instance_harness.py builds its cross-chain harness chain list straight from `sameAddressMap[].chains`, and world_model.py reasons over the same field. Note `declared_chains` at line 550-556 IS canonicalised through the registry (test_declared_alias_chain_not_reported_as_discovered), but that canonicalisation is applied only to the probe gate, never to `by_chain`/`addr_chains`.

by_chain: dict[str, DeploymentChain] = {}
    for name in chain_names:
        by_chain[name] = _new_chain(name)
    for inst in instances:
        chain_key = inst.chain or "unknown"
        if chain_key not in by_chain:
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Introduce `def _canon(name): p = chain_registry.resolve(name); return p.name if p else str(name).lower()` and route every chain key through it — the `chain_names` seed list, `inst.chain` when instances are built (both in enumerate_deployment_artifacts and the scope-address loop), the `seen_pairs` dedup key at line 517, the `by_chain` key at line 590, and the `addr_chains` key at line 607 — so "mainnet", "Ethereum", and chain-id 1 all collapse to "ethereum".

---

### 8. [P0 deployment-set] A fully-failed on-chain probe is indistinguishable from a successful probe that found nothing

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:567`

**Claim.** A fully-failed on-chain probe is indistinguishable from a successful probe that found nothing: _cast_call swallows every non-zero exit without logging, and probe_onchain records no failure, yet onchainProbed is set True and the offline "needs classification" leads are suppressed.

**Evidence.**

````
User runs `audit-core deployment-set <repo> --rpc https://typo.example` (typo'd host, expired API key, or a rate-limited endpoint) with `cast` installed. Every `cast` invocation exits non-zero with `Error: error sending request` on stderr; `_cast_call` returns `""` and discards stderr entirely. Verified run: the emitted artifact is `{"proxyImplementationPairs": [], "factories": [], "unresolved": [], "onchainProbed": true, "discoveredChains": [], "enumeratedChildren": [], "sameAddressMap": []}` with the instance still `"kind": "unknown"`. Because line 568's `else` branch is skipped, the auditor does not even get the offline "— classify (proxy/factory/singleton) via RPC" leads they would have received with no `--rpc` at all: supplying a broken RPC produces strictly LESS information than supplying none, while claiming the target was probed. Phase 0.6's whole purpose is catching the "auditing the proxy, not the implementation" failure mode, and this silently reports a clean bill. The repo already has a first-class mechanism for exactly this (`RunProvenance`, "empty != clean" #1290) that this artifact does not use.

def _cast_call(args: list[str], repo: Path) -> str:
    r = run(["cast", *args], cwd=repo)
    return r.stdout.strip() if r.returncode == 0 else ""
...
        dset.onchainProbed = True
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Have `_cast_call` return the CompletedProcess (or count failures on a mutable ProbeResult field) and log `r.stderr` at least once per distinct failure. Then: (a) only set `dset.onchainProbed = True` when at least one cast call succeeded, otherwise fall back to the offline `unresolved` leads and append a note such as `"on-chain probe failed for N/N calls — treated as offline"`; (b) always emit an `unresolved` entry for any instance whose `kind` is still `"unknown"` after a probe, not only in the offline branch.

---

### 9. [P0 deployment-set] declared_chains canonicalisation only covers names the registry can resolve

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:552`

**Claim.** declared_chains canonicalisation only covers names the registry can resolve, so a scope chain named with a human label rather than a registry alias makes the client's own declared chain — and every other candidate — be reported as an UNDECLARED cross-chain discovery.

**Evidence.**

````
scope.json written by an analyst as `{"chains": [{"name": "Ethereum Mainnet", "chainId": 1, "addresses": {"vault": "0x1111...1111"}}]}` (a human label; the registry indexes only "ethereum" and the alias "mainnet", so `chain_registry.resolve("Ethereum Mainnet")` returns None). Verified run of `run_deployment_set(repo, scope, rpc="https://eth.example")` with cast mocked to report live bytecode: `declared == {"ethereum mainnet"}`, so `_probe_cross_chain` probes all 12 candidates and `dset.discoveredChains` lists ['arbitrum','avalanche','base','blast','bsc','ethereum','linea','optimism','polygon','polygon-zkevm','scroll','zksync'] — including 'ethereum', the chain the client explicitly declared. The phase's headline 'missing chain' defense emits 12 findings of which at least one is a guaranteed false positive on the primary chain, and the auditor has no way to tell the real discoveries from the artifact of an unrecognised name. Note `chainId: 1` was supplied right there in the scope entry and would have resolved correctly, but it is never consulted.

for c in chain_names:
            declared_chains.add(str(c).lower())
            profile = (chain_registry.resolve(c)
                       if isinstance(c, (str, int)) else None)
            if profile:
                declared_chains.add(profile.name)
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Also resolve each scope chain by its declared numeric id, which is authoritative when the name is a free-text label: in the loop over `scope.get("chains")`, capture `ch.get("chainId")` alongside `ch.get("name")` and add `chain_registry.resolve(int(chain_id)).name` to `declared_chains`. Additionally log a warning listing every declared chain name the registry could not resolve, so the auditor can see why a discovery set looks implausibly large.

---

### 10. [P0 effort-estimate] When the pre-scan resolves only tiny segments, per-segment rounding zeroes reviewDaysTotal

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:403`

**Claim.** When the pre-scan resolves only tiny segments, per-segment rounding zeroes reviewDaysTotal and the fingerprint scale multiplies 0.0 by anything, producing coverageGate="pass" on a 20000-nSLOC target — slipping past both #1745 false-PASS guards.

**Evidence.**

````
scope.json mis-declares one small file: inScope=["src/S.sol"] (a 4-line stub), engagement 2026-07-01..2026-07-30, plus a Phase-1 fingerprint {"scope":{"nsloc":20000}} and target-profile {"selection":{"forkedFromKnown":"x","previousAuditsAvailable":true}}. The single segment is nsloc=4, multiplier=0.5, so line 247 gives round(4*0.5/500,2)=round(0.004,2)=0.0. Line 396 sums to 0.0; line 403 computes 0.0*20000/4 = 0.0. prescan_nsloc is 4 (truthy) so the degraded-estimate branch at 411 never runs, and nslocSource=="fingerprint" so the zero-work guard at 437-438 is skipped. Reproduced: est.nslocTotal=20000, est.reviewDaysTotal=0.0, est.calendarDaysNeeded=0.0, est.usableCapacityDays=17.6, est.coverageGate="pass". The artifact green-lights a 20000-nSLOC engagement on zero review-days, with the only lever being a generic ">25% divergence" note. rules_of_engagement.py:111-113 then copies that gate into the engagement terms.

line 247:  review_days = round(nsloc * multiplier / BASELINE_NSLOC_PER_DAY, 2)
line 396:  est.reviewDaysTotal = round(sum(s.auditorDays for s in est.segments), 2)
line 402-403:            est.reviewDaysTotal = round(
                est.reviewDaysTotal * fp_nsloc / prescan_nsloc, 2)
line 437-438:  if (est.coverageGate == "pass" and est.nslocTotal <= 0
            and est.nslocSource != "fingerprint"):
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Two changes. (1) Do not round per segment before aggregating: keep an unrounded `nsloc*multiplier/BASELINE` per segment and round only `est.reviewDaysTotal` (store the rounded value on the segment for display only). (2) Extend the zero-work guard so the fingerprint path is covered too — force `coverageGate="unknown"` and emit a lever whenever `est.coverageGate == "pass" and est.reviewDaysTotal <= 0 and est.nslocTotal > 0`, regardless of nslocSource.

---

### 11. [P0 effort-estimate] A non-string entry in scope.json's inScope raises TypeError out of run_effort_estimate

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:153`

**Claim.** A non-string entry in scope.json's inScope raises TypeError out of run_effort_estimate, violating the graceful-degradation contract; the defensive isinstance(s, str) filter at line 439 is unreachable dead code because the crash happens first.

**Evidence.**

````
scope.json contains an object-shaped scope table, e.g. {"inScope": [{"path": "src/A.sol", "nsloc": 120}]} (or a stray null / integer left by a hand edit or an LLM-authored scope). `repo / f` with f a dict raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'dict'` from the list comprehension. Reproduced end-to-end via run_effort_estimate(tmp, {"inScope": [{"path":"src/A.sol"}]}) — traceback through build_segments:210 → _in_scope_files:153. The CLI subcommand and the MCP tool both abort with an unhandled exception instead of writing a degraded effort-estimate.json. The schema at src/audit_core/json/p0_scoping/scope.json declares inScope as a bare `[]` with no item type, so nothing upstream rejects this; manual_scoping.py:49 and this file's own line 439 both filter `isinstance(s, str)`, proving non-string entries are an anticipated shape.

line 151-153:
    in_scope = scope.get("inScope", [])
    if in_scope:
        return [repo / f for f in in_scope]

(vs. the hardened sibling, target_profile.py:190-192)
        for entry in in_scope:
            if not isinstance(entry, str):
                continue
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Mirror target_profile._resolve_source_files: `if isinstance(in_scope, list) and in_scope:` then skip entries failing `isinstance(entry, str)`. This also un-deadens the isinstance filter at line 439.

---

### 12. [P0 effort-estimate] The #1745 false-PASS guard only fires when inScope is declared

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:437`

**Claim.** The #1745 false-PASS guard only fires when inScope is declared, so a repo whose sources sit outside src/contracts/solidity/protocol with no explicit inScope silently reports coverageGate="pass" on 0 nSLOC with zero levers.

**Evidence.**

````
A Foundry/Hardhat monorepo with Solidity under packages/protocol/contracts/*.sol (6000 nSLOC across 20 files) and a scope.json that carries only the engagement window: {"engagement":{"startDate":"2026-07-01","endDate":"2026-07-30"}}. `_in_scope_files` falls back to the four hard-coded dirs ("src","contracts","solidity","protocol") relative to the repo root, none of which exist, so it returns []. Reproduced: est.nslocTotal=0, est.reviewDaysTotal=0, est.calendarDaysNeeded=0, est.usableCapacityDays=17.6, est.coverageGate="pass", est.levers=[] — a completely silent green-light with no diagnostic at all. The guard at 437-447 computes `declared` from scope["inScope"], which is empty here, so the `if declared:` body never runs. This is precisely the failure class the block's own comment calls "a self-contradictory false green-light".

line 437-441:
    if (est.coverageGate == "pass" and est.nslocTotal <= 0
            and est.nslocSource != "fingerprint"):
        declared = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
        if declared:
            est.coverageGate = "unknown"

line 156: for d in ("src", "contracts", "solidity", "protocol"):
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Drop the `if declared:` gate — any `pass` on `nslocTotal <= 0` is unsound. Set the gate to "unknown" unconditionally in that case and vary only the lever text ("scope declares N path(s) that did not resolve" vs "no inScope declared and the fallback glob found no source under src/contracts/solidity/protocol — point the scope at the real source root").

---

### 13. [P0 CLI] Phase 0M multi_target/build_targets is registered as a CLI subcommand but has no MCP tool

**File:** `src/audit_core/cli.py:6206`

**Claim.** Phase 0M multi_target/build_targets is registered as a CLI subcommand but has no MCP tool, so targets.json is unreachable from the agent-facing surface — a violation of the repo's stated CLI<->MCP parity invariant with no allow-list exempting it.

**Evidence.**

````
An agent scopes a monorepo/multi-chain engagement through the MCP server (the documented way to drive an audit): it calls set_phase("p0"), loads .claude/skills/p0-scope/checklist.md, and runs all 11 listed p0 MCP tools. There is no tool that folds per-target scopes into a roll-up, so audit-output/p0_scoping/targets.json is never produced and the cross-target signal (divergentDeployments, sharedDependencyDrift, bridgeAssumptions) is silently absent from the engagement. The same run driven from the CLI (`audit-core targets ./repo --scope a.json --scope b.json`) does produce it — i.e. the result differs by entrypoint, which docs/cli-reference.md:64-75 explicitly promises cannot happen. Confirmed by a live registry diff: 214 core CLI subcommands vs 212 MCP tools, with `targets` in the CLI-only set and no renamed MCP counterpart (unlike e.g. `sarif`->`export_sarif`, `vm-diff`->`vm_semantic_diff`).

cli.py:6205-6225 registers it:
    # ── 0M targets (multi-target / monorepo engagement) ─────────────────
    p_tg = sub.add_parser(
        "targets",
        aliases=["multi-target"],
        help="Phase 0M — fold per-target scopes into a multi-target roll-up → targets.json",
    )
    ...
    p_tg.set_defaults(func=_cmd_targets)

mcp_server.py has no counterpart — `grep -n "multi_target\|build_targets\|TargetsArtefact" src/audit_core/mcp_server.py` returns nothing, and run_pipeline (mcp_server.py:256) does not invoke it either.

No exemption exists. tests/test_cli_mcp_scan_parity.py:26 scopes the guard to scans only:
    return {name for name in sub.choices if name.endswith("-scan")}
tests/test_phase_inputs.py covers only 4 declared keys. docs/tool-surface.md:215-240 names the packs as the sole CLI-only exception. The generated .claude/skills/p0-scope/checklist.md:7 says "## MCP tools (11)" and omits multi_target, while docs/phases/p0-scoping.md:104 lists it in the p0 MCP-tool prose ("`multi_target` folds several per-target scopes into one roll-up") under a section headed "The p0 MCP tool group (snake_case) mirrors the CLI subcommands".
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Add an `@mcp.tool() async def multi_target(repo, scopes: list[str] | None = None, engagement: dict | None = None, output_dir=None, ctx=None)` in mcp_server.py's Phase 0 block that mirrors _cmd_targets (resolve repo, load each scope path, default to p0/scope.json, call build_targets, `_write_and_return(p0 / "targets.json", ...)`), then re-run `.claude/skills/_generate_phase_checklists.py` and the sync-references doc generator. Separately, widen the parity guard beyond `*-scan`: compare the full normalized CLI subcommand set against MCP tool names with an explicit, commented rename/exception map, so the next core subcommand added on one side only fails CI.

---

### 14. [P0 scope-conflicts] Imports that go through a Foundry/solc remapping to a LOCAL out-of-scope file are misclassified as external

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:97`

**Claim.** Imports that go through a Foundry/solc remapping to a LOCAL out-of-scope file are misclassified as external dependencies and never flagged, defeating the entire stated purpose of 0B.1 ("in-scope code imports excluded files").

**Evidence.**

````
Repo with remappings.txt = `@core/=src/core/` and `core/=src/core/`. `src/Vault.sol` is the only in-scope file and contains `import "@core/Registry.sol";` and `import "core/Config.sol";`. Both `src/core/Registry.sol` and `src/core/Config.sol` exist on disk and are NOT in scope. Verified by running detect_scope_conflicts(repo, ["src/Vault.sol"]) -> outOfScopeReferenced == [], boundarySuggestions == []. The full artefact is `{'outOfScopeReferenced': [], 'dependencyReconciliation': [], 'boundarySuggestions': [], 'notes': ''}` — two genuine scope conflicts silently reported as zero. Cause: `@core/Registry.sol` hits the `@` prefix in _DEP_PREFIXES (line 35) so line 97-98 returns True; `core/Config.sol` has no dep marker but `_safe_is_file(repo, 'core/Config.sol')` is False (the on-disk path is src/core/Config.sol), so line 99 returns True. Both are then `continue`d at line 169-170. `@`-prefixed remappings onto local source (`@protocol/=src/`, `@core/=src/core/`) are ubiquitous in real audit targets. Note the module never reads remappings.txt or foundry.toml at all — while `parse_remappings(repo)` already exists in the same package at src/audit_core/phases/p0_scoping/sbom_ingestion.py:135 and is not imported here.

if target.startswith("."):
        return False
    if _is_dependency_path(target):
        return True
    return not _safe_is_file(repo, _resolve_import(importer_rel, target))

# and _DEP_PREFIXES = ("@", "lib/", "node_modules/", "forge-std/")
# and in detect_scope_conflicts:
            if _is_import_dependency(repo, rel, imp):
                continue
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Import `parse_remappings` from sbom_ingestion and apply the longest-matching prefix to every non-relative import before classifying it. Only after remapping fails to land on an existing repo file should the target be treated as external. Concretely, in `_resolve_import`, try each remapping prefix (longest first) and return the rewritten path when `repo/<rewritten>` is a file; `_is_import_dependency` then naturally returns False for `@core/Registry.sol` because it now resolves inside the repo.

---

### 15. [P0 scope-conflicts] Directory entries in `inScope` are silently dropped by the `is_file()` gate and are not treated as covering

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:161`

**Claim.** Directory entries in `inScope` are silently dropped by the `is_file()` gate and are not treated as covering the files beneath them, so a directory-style scope produces either no output at all or false out-of-scope conflicts for files that are in scope.

**Evidence.**

````
Two verified cases on a repo with src/Vault.sol (imports ./Lib.sol), src/Lib.sol, src/Math.sol: (1) scope.json inScope = ["src/"] -> detect_scope_conflicts returns ([], []) — the whole phase is a silent no-op because line 161's `not f.is_file()` skips the directory, so nothing is ever scanned; (2) scope.json inScope = ["src/Vault.sol", "src"] -> outOfScopeReferenced = ['src/Lib.sol'] with suggestion "add to in-scope — imported by in-scope code", even though `src` (its parent directory) is explicitly listed in scope. Cause: `in_scope_set` at line 153 stores normalized entries and membership is tested with exact equality at line 172 (`if resolved in in_scope_set`), so no prefix/containment check applies. This is the exact bug already fixed in the sibling module: target_profile.py:180-183 documents "A directory entry is expanded to the source files under it instead of being silently dropped by the later ``is_file()`` gate" (#1749). Note reconcile_dependencies' own `_covers()` (line 218-225) *does* implement directory containment, so the two halves of this very module disagree about what a directory scope entry means.

f = _within_repo(repo, rel)
        if f is None or not f.is_file():
            continue
...
            resolved = _resolve_import(rel, imp)
            if resolved in in_scope_set:
                continue
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Expand directory entries the way target_profile._resolve_source_files does (rglob the source extensions) when building the scan list, and replace the exact-membership test at line 172 with a containment test — `_covers(in_scope_set, resolved)` is already defined in this file and does exactly this.

---

### 16. [P0 roe] run_engagement_terms crashes with an unhandled AttributeError when scope.json contains "engagement"

**File:** `src/audit_core/phases/p0_scoping/rules_of_engagement.py:95`

**Claim.** run_engagement_terms crashes with an unhandled AttributeError when scope.json contains "engagement": null (or a non-dict top-level value), violating the graceful-degradation contract that the sibling p0.9 module explicitly defends against.

**Evidence.**

````
Write <repo>/scope.json as {"target": {"commit": "0123..."}, "engagement": null, "inScope": ["src/C.sol"]} and run `audit-core engagement-terms <repo>`. dict.get("engagement", {}) returns None because the key IS present with a null value, so eng.get("client") raises. Verified end-to-end: `AttributeError: 'NoneType' object has no attribute 'get'` at cli.py:706 -> rules_of_engagement.py:96, full traceback, no engagement-terms.json written. Same crash for scope=None (scope.json containing `null`) and scope=[] (a client sending a bare array of in-scope paths), since cli._load_json/mcp._load_json_file return whatever json.loads produced, not a guaranteed dict.

eng = scope.get("engagement", {})
    if eng.get("client"):
        terms.notes = f"client: {eng['client']}"
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Reuse the same untrusted-input coercers the sibling module already documents (intake_readiness._as_dict/_as_list/_as_str): `scope = _as_dict(scope)`, `eng = _as_dict(scope.get("engagement"))`, and guard `effort`/`intake` the same way (`effort.get(...)` at line 111 and `intake.get(...)` at line 99 have the identical exposure for a non-dict value). intake_readiness.py lines 33-53 already carry the note that "scope.json / engagement-terms.json are client-supplied and may be malformed" — 0.8 simply never got the same treatment.

---

### 17. [P0 roe] _merge writes non-boolean scalars straight into the RoE gate's boolean fields

**File:** `src/audit_core/phases/p0_scoping/rules_of_engagement.py:47`

**Claim.** _merge writes non-boolean scalars straight into the RoE gate's boolean fields, so a human-filled "no"/"pending" string makes compute_roe_gate return roeGate="pass" — the gate fails open on exactly the input it exists to read.

**Evidence.**

````
`audit-core engagement-terms <repo> --input roe.json` where roe.json is {"signedBeforeTechnicalWork": "no", "nda": {"signed": "not yet"}, "disclosure": {"policy": "coordinated", "securityContact": "x@y"}} — a natural way for a human to fill a yes/no questionnaire. setattr stores the strings verbatim; `if not terms.signedBeforeTechnicalWork` and `if not terms.nda.signed` are both False because non-empty strings are truthy. Verified: roeGate="pass", blockingGaps=[] with nothing actually signed. The failure then propagates: intake's blocking "signed terms" item reads the same field from engagement-terms.json and also passes, so the readiness gate greenlights starting the clock.

else:
            setattr(obj, key, value)
...
    if not terms.signedBeforeTechnicalWork:
        gaps.append("terms not signed before technical work "
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Type-check against the dataclass field type before assigning, mirroring the nested-dataclass guard added for #897: if the declared type is bool, accept only real booleans (or normalise the common textual encodings true/yes/1 vs false/no/0/"") and log-and-ignore anything else; likewise refuse a scalar where a list field is declared. A silently-coerced gate value is worse than a rejected one.

---

### 18. [P0 intake] The documentation-discovery scans (_has_spec, _has_threat_model, _has_diagram) traverse the entire repo

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:172`

**Claim.** The documentation-discovery scans (_has_spec, _has_threat_model, _has_diagram) traverse the entire repo including vendored dependency trees, so a dependency's files satisfy the doc gates for the audited protocol — and _has_threat_model reads every .md in the repo (up to 4 MB each) to do it.

**Evidence.**

````
(a) A Hardhat target with node_modules installed: a repo whose ONLY spec-shaped path is node_modules/jasmine/spec/x.js makes _has_spec return True (verified) — and for a target with >15 in-scope files that is a BLOCKING check, so the gate reports 'spec/whitepaper ✓' for a protocol that ships no spec. (b) A Foundry target with lib/openzeppelin-contracts/SECURITY.md containing the words "threat model" makes _has_threat_model return True (verified), which suppresses the class-36 row 36.3 finding ("no threat-model documentation provided") that process_defect_scan.readiness_findings emits from this exact item. Every sibling p0 module excludes these dirs (scope_recon._NON_SOURCE_DIRS = {lib, test, tests, mock, mocks, script, scripts, node_modules}; provenance_check skips {target, .cargo, node_modules}); this module excludes none of them. Cost side-effect: for a repo with no threat model, _has_threat_model reads every markdown file under node_modules/ and lib/ before returning False, on top of five full-tree recursive globs in _has_spec.

def _has_spec(repo: Path) -> bool:
    for pat in _SPEC_GLOBS:
        if any(repo.glob(pat)) or any(repo.glob(f"**/{pat}")):
            return True
...
def _has_threat_model(repo: Path) -> bool:
    for md in _walk_suffix(repo, ".md"):
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Give _walk_suffix an exclusion set (node_modules, lib, target, .git, out, cache, artifacts, .cargo) and apply the same filter to the repo.glob("**/...") patterns in _has_spec — reuse scope_recon._NON_SOURCE_DIRS / _has_excluded_dir so the doc gates see only the audited tree. That fixes both false positives and removes the dependency-tree read cost.

---

### 19. [P0 roe] `_merge` copies leaf values into the EngagementTerms dataclass with no type check

**File:** `src/audit_core/phases/p0_scoping/rules_of_engagement.py:48`

**Claim.** `_merge` copies leaf values into the EngagementTerms dataclass with no type check, so a JSON *string* in a boolean field is truthy and silently flips the RoE gate — the gate that is supposed to block live/privileged testing — from "fail" to "pass" while nothing is actually signed.

**Evidence.**

````
`audit-core engagement-terms <repo> --input terms.json` where a human-filled terms.json contains `{"signedBeforeTechnicalWork": "false", "nda": {"signed": "no"}, "disclosure": {"policy": "coordinated", "securityContact": "sec@acme"}}` (JSON strings, not booleans — the natural mistake when a YAML/CSV kickoff form is converted to JSON). Reproduced: `run_engagement_terms({"engagement":{"client":"Acme"}}, {"signedBeforeTechnicalWork":"false","nda":{"signed":"no"},"disclosure":{"policy":"coordinated","securityContact":"sec@acme"}})` returns `roeGate == "pass"`, `blockingGaps == []`, and emits `"signedBeforeTechnicalWork": "false"` / `"nda": {"signed": "no"}` into engagement-terms.json. `compute_roe_gate` tests `if not terms.signedBeforeTechnicalWork` / `if not terms.nda.signed`, and the non-empty strings "false"/"no" are truthy, so both gaps are suppressed. Because engagement-terms.json has no template, validate.py cannot catch the str-where-bool drift either (finding #2). The same hole lets `{"authorizedContacts": "bob"}` turn a `list[str]` field into a bare string and `{"escalationPath": 5}` turn a `str` field into an int. Test test_run_engagement_terms_scalar_over_nested_dataclass_ignored (#897) hardened only the *nested-dataclass* clobber case, not leaf types.

current = getattr(obj, key)
        if is_dataclass(current):
            if isinstance(value, dict):
                _merge(current, value)
            else:
                _log(f"ignoring scalar override for nested field '{key}'")
        else:
            setattr(obj, key, value)   # <-- no type check on leaves

# compute_roe_gate:
    if not terms.signedBeforeTechnicalWork:
        gaps.append("terms not signed before technical work ...")
    if not terms.nda.signed:
        gaps.append("NDA not signed")
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** In `_merge`, coerce/validate each leaf against the declared field type before `setattr`: for a `bool` field accept only `True`/`False` (or map the JSON-ish strings "true"/"false"/"yes"/"no" explicitly and log the coercion); for `list[str]` accept only a list of strings; for `str` accept only a string. On a type mismatch keep the dataclass default and append a note to `terms.blockingGaps` so a malformed RoE file fails the gate rather than passing it. Belt-and-braces: make `compute_roe_gate` test `terms.signedBeforeTechnicalWork is True` / `terms.nda.signed is True` instead of truthiness.

---

### 20. [P0 MCP] Five of the eleven Phase-0 artifacts are absent from `_ARTIFACT_MAP`

**File:** `src/audit_core/mcp_server.py:4694`

**Claim.** Five of the eleven Phase-0 artifacts are absent from `_ARTIFACT_MAP`, so in terse mode (the repo default) their tools return an `audit://` resource URI that the resource handler rejects — the full artifact is unreachable over MCP.

**Evidence.**

````
`.mcp.json` sets `AUDIT_CORE_MCP_TERSE=1`, so `_write_and_return` returns `{summary, resource:"audit://effort-estimate.json", artifact:"p0_scoping/effort-estimate.json"}` instead of the JSON. Reading that URI calls `read_artifact("effort-estimate.json")`, which does `if artifact not in _ARTIFACT_MAP: return {"error": "unknown artifact: ..."}`. Verified by running the real tools: effort_estimate/sbom/intake/engagement_terms/deployment_set all returned `audit://<name>` and every subsequent `read_artifact` returned `{"error": "unknown artifact: effort-estimate.json"}` etc. The agent gets only `_digest()` output (lists collapsed to counts), so e.g. intake's `documentationReadiness.gate` and effort-estimate's `coverageGate` are simply unreadable. `list_artifacts` omits the same five, so they are also invisible to discovery.

_ARTIFACT_MAP keys for p0 are only: "scope.json", "provenance.json", "target-profile.json", "scope-conflicts.json", "scope-signoff.json".  Missing: effort-estimate.json, deployment-set.json, sbom.json, engagement-terms.json, intake.json — all five written via `_write_and_return(p0 / "<name>", ...)` at mcp_server.py:402, 425, 447, 472, 489.  read_artifact: `if artifact not in _ARTIFACT_MAP: return json.dumps({"error": f"unknown artifact: {artifact}"})`
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Add the five missing entries to `_ARTIFACT_MAP` (`("p0_scoping", "<description>")`), bump the `len(_ARTIFACT_MAP) == 81` assertion in tests/test_mcp_server.py, and add a guard test asserting every path passed to `_write_and_return` has a matching `_ARTIFACT_MAP` key so terse mode can never hand back a dead URI again.

---

### 21. [P0 MCP] The MCP resource root is fixed at server start from a *relative* `--output-dir`, while every tool defaults

**File:** `src/audit_core/mcp_server.py:4784`

**Claim.** The MCP resource root is fixed at server start from a *relative* `--output-dir`, while every tool defaults its output to `<repo>/audit-output`, so `audit://` reads resolve to a different directory than the one the tools write to for any target repo other than the server's cwd.

**Evidence.**

````
`.mcp.json` launches the server with `--output-dir audit-output` and cwd = the audit-core checkout, so `main()` sets `_resource_root = Path("audit-output").resolve()` = `/home/user/audit-core/audit-output`. `/audit https://github.com/foo/bar` clones the target to `/home/user/audit-core/bar` and calls `scope_recon(repo="/home/user/audit-core/bar")`, whose `_resolve()` picks `o = /home/user/audit-core/bar/audit-output` and writes `p0_scoping/scope.json` there. Verified by simulating that launch: the terse return said `resource: audit://scope.json` and `read_artifact("scope.json")` returned `{"error": "artifact not found: /home/user/audit-core/audit-output/p0_scoping/scope.json"}`. In terse mode — the default — the documented way to get finding-level detail is therefore broken for every non-cwd target, including all artifacts that ARE in `_ARTIFACT_MAP`.

main(): `if arg == "--output-dir" and i + 1 < len(args): _resource_root = Path(args[i + 1]).resolve()`
_get_resource_root(): `return _resource_root or Path(DEFAULT_OUTPUT_DIR)`
_resolve(): `o = Path(output_dir).resolve() if output_dir else r / DEFAULT_OUTPUT_DIR`
.mcp.json: `exec python3 -m audit_core.mcp_server --output-dir audit-output`
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Have `_write_and_return` (or `_resolve`) update `_resource_root` to the output dir actually used for the most recent tool call, or make `read_artifact` accept a `audit://<repo-scoped>` form / fall back to searching the last-written root. At minimum, make the terse envelope's `artifact` field an absolute path so the agent has a usable fallback.

---

### 22. [P0 tests] `run_engagement_terms` (Phase 0.8) has no malformed-scope test

**File:** `tests/test_phase0_expansion.py:300`

**Claim.** `run_engagement_terms` (Phase 0.8) has no malformed-scope test, and it crashes with AttributeError on realistic scope.json shapes that every sibling p0 module explicitly guards against.

**Evidence.**

````
`run_engagement_terms({"engagement": None})` raises `AttributeError: 'NoneType' object has no attribute 'get'` at rules_of_engagement.py:96 (`eng.get("client")`). Same crash for `run_engagement_terms(None)`, `run_engagement_terms([])`, `run_engagement_terms({"engagement": "Acme"})`, and `run_engagement_terms({}, None, None, {"questionnaire": "x"})` (intake path, line 99). Reached in production via `mcp__audit-core__engagement_terms`, which passes `scope = _upstream(o, "p0_scoping", "scope.json")` — raw JSON read off disk with no shape coercion (mcp_server.py:467). A hand-edited or client-supplied scope.json with `"engagement": null` aborts the whole Phase-0.8 tool instead of degrading. The 5 existing RoE tests all pass a well-formed dict (`{"engagement": {"client": "Acme"}}` / `{}`), so this is entirely unpinned.

rules_of_engagement.py:95-102 —
    eng = scope.get("engagement", {})
    if eng.get("client"):
        terms.notes = f"client: {eng['client']}"
    if intake:
        for contact in (intake.get("questionnaire", {}) or {}).get(
                "authorizedContacts", []) or []:
No `_as_dict`/`or {}` guard, unlike intake_readiness.py:41 `_as_dict`, target_profile.py:147 `_dict`, effort_estimation.py:112 `_dict`, provenance_check.py:31 `_as_dict` — each of which HAS a dedicated malformed-input test. Coverage confirms lines 99-102 and 112-114 never execute (rules_of_engagement 83%, the weakest p0 module).
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Add to test_phase0_expansion.py a `test_run_engagement_terms_malformed_scope_no_crash` asserting `run_engagement_terms({"engagement": None})`, `run_engagement_terms(None)`, `run_engagement_terms([])` and `run_engagement_terms({}, None, None, {"questionnaire": "x"})` all return an `EngagementTerms` with `roeGate == "fail"` rather than raising; and a test driving the intake `authorizedContacts` merge (lines 99-102) and the effort schedule note (lines 112-114). Fix the module by routing `scope`/`intake` through an `_as_dict` coercer.

---

### 23. [P0 tests] `test_sbom_known_compiler_bug_matched` does not test the `_SOLC_KNOWN_BUGS` cross-reference it is named

**File:** `tests/test_phase0_expansion.py:241`

**Claim.** `test_sbom_known_compiler_bug_matched` does not test the `_SOLC_KNOWN_BUGS` cross-reference it is named for — both assertions are satisfied by the unrelated PUSH0 branch, so the entire known-bugs table can be deleted with the suite still green.

**Evidence.**

````
The test pins `solc = "0.8.20"`, but `_SOLC_KNOWN_BUGS` keys are only `0.8.13`, `0.8.14`, `0.8.15` (sbom_ingestion.py:38-44). Executed: `run_sbom(repo_with_solc_0_8_20, {})` returns `compilerKnownBugs == ['PUSH0 emitted by default (solc 0.8.20 >= 0.8.20) …']` and `advisoriesMatched == [AdvisoryMatch(dependency='solc', advisory='PUSH0 …')]` — i.e. `assert sbom.compilerKnownBugs` and `assert any(a.dependency == "solc" …)` both pass purely from the PUSH0 range logic at lines 611-630. Delete lines 598-605 (the whole `_SOLC_KNOWN_BUGS` loop) and every test in the repo still passes, while a real target pinned to solc 0.8.13/0.8.14/0.8.15 (the calldata head-overflow miscompilation, a genuine high-impact compiler bug) silently stops being flagged in sbom.json. Coverage confirms lines 600-602 never execute.

test_phase0_expansion.py:241-247 —
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.20"\n')
    sbom = run_sbom(tmp_path, {})
    assert sbom.compiler == "0.8.20"
    assert sbom.compilerKnownBugs
    assert any(a.dependency == "solc" for a in sbom.advisoriesMatched)
sbom_ingestion.py:36-37 explicitly documents the split: "NOTE: PUSH0 is deliberately NOT an entry here." Verified directly: `run_sbom` with solc 0.8.13 yields `['Head-overflow bug in calldata tuple ABI-reencoding (fixed in 0.8.16)']`; with 0.8.20 it yields only the PUSH0 string.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Change the pin to `solc = "0.8.13"` (or add a second test) and assert on the table's content, e.g. `assert any("Head-overflow" in b for b in sbom.compilerKnownBugs)` and `assert any(a.note == "solc known-bugs list" for a in sbom.advisoriesMatched)` — the `note` field distinguishes the two code paths and makes the assertion non-vacuous.

---

### 24. [P0 tests] `detect_known_issues` and `_severity_from_id`

**File:** `tests/test_scope_recon.py:32`

**Claim.** `detect_known_issues` and `_severity_from_id` — both public/orchestrator-wired Phase 0.1 functions — have zero tests anywhere in tests/, and the parsing regexes silently drop every Critical-severity acknowledged finding.

**Evidence.**

````
Neither symbol appears in any file under tests/ (grepped repo-wide); coverage confirms scope_recon.py lines 439-465 (the whole heading+bullet parse loop) and 478-479 (`_severity_from_id`) never execute. Concrete regression this hides: `_KNOWN_ISSUE_HEADING` / `_KNOWN_ISSUE_BULLET` anchor on `[HMLQI]`, so a `known-issues.md` containing `### [C-01] Critical thing` (the Code4rena/Sherlock convention for a Critical) yields NOTHING. Verified: `_KNOWN_ISSUE_HEADING.findall` on that text returns `[]`, and `_severity_from_id("C-01") == ""`. Result: `scope.knownIssues` omits the acknowledged Critical, `build_questionnaire`'s `knownIssues` list (intake_readiness.py:147-149) comes back empty, and Phase 4/8 re-report a finding the client already acknowledged — the exact duplicate-submission failure the field exists to prevent.

scope_recon.py:401-409 —
_KNOWN_ISSUE_HEADING = re.compile(
    r"^#{1,3}\s+\[?([HMLQI]\w*-\d+)\]?\s*[-:—]?\s*(.+)", re.MULTILINE)
_KNOWN_ISSUE_BULLET = re.compile(
    r"^\s*[-*]\s+\*?\*?\[?([HMLQI]\w*-\d+)\]?\*?\*?\s*[-:—]?\s*(.+)", re.MULTILINE)
scope_recon.py:476-482 — `_severity_from_id` maps only H/M/L/Q/I. `scope.json` (schema template) declares `knownIssues` as a first-class field, and `run_scope_recon` wires it at line 579-582. test_scope_recon.py imports `detect_previous_audits` but not `detect_known_issues` (lines 19-32).
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add tests covering `detect_known_issues`: a `known-issues.md` with `## [H-01] - Title`, `## M-02: Title`, `- **[L-03]** — Title`, dedupe of a repeat id across files, discovery under docs/ and audits/, an unreadable/binary file degrading to `[]`, and — pinning the real gap — a `### [C-01]` entry asserting it IS captured with `severity == "critical"` (extending the regex character class and `_severity_from_id` accordingly).

---

### 25. [P0 tests] `effort_estimation._in_scope_files` has no malformed-`inScope` test

**File:** `tests/test_effort_estimation.py:109`

**Claim.** `effort_estimation._in_scope_files` has no malformed-`inScope` test, so a non-string entry crashes `run_effort_estimate` and an absolute entry reads source from outside the repo — both cases the sibling `target_profile` module guards AND tests.

**Evidence.**

````
Executed against a real tmp repo: `run_effort_estimate(repo, {"inScope": [123]})` raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'int'`; `{"inScope": [None]}` raises the same. `{"inScope": "src/A.sol"}` (a string instead of a list) iterates characters and silently yields nSLOC 0 with gate "unknown". And `run_effort_estimate(repo, {"inScope": ["/tmp/other/Secret.sol"]})` returned `nslocTotal == 5` with `segments[0].name == "/"` — it read and counted a file outside the target repo. `test_effort_estimation.py` has a dedicated "Medium 1: null / mistyped nested upstream JSON must degrade, not crash" section (lines 82-108) covering `target`/`engagement`/`selection`/dates/nSLOC — but nothing for `inScope` itself, the one field that is turned into a filesystem path.

effort_estimation.py:148-153 —
    in_scope = scope.get("inScope", [])
    if in_scope:
        return [repo / f for f in in_scope]
No `isinstance(f, str)` filter and no containment check, whereas target_profile.py:186-205 `_resolve_source_files` does both and is pinned by `test_detect_in_scope_non_string_item` (test_target_profile.py:363), `test_detect_in_scope_absolute_path_skipped` (line 337) and `test_detect_in_scope_traversal_skipped` (line 350).
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Mirror the three target_profile tests into test_effort_estimation.py: assert `run_effort_estimate(repo, {"inScope": [123, None, "src/S.sol"]})` does not raise and counts only `src/S.sol`; assert an absolute path and a `../` traversal contribute 0 nSLOC. Fix `_in_scope_files` by reusing the `_resolve_source_files` filtering (drop non-strings, reject entries whose `resolve()` is not `is_relative_to(repo.resolve())`).

---

### 26. [P0 docs] The p0 MCP tool table credits `scope_recon` with diff-aware scoping, but the MCP `scope_recon` tool exposes

**File:** `docs/phases/p0-scoping.md:122`

**Claim.** The p0 MCP tool table credits `scope_recon` with diff-aware scoping, but the MCP `scope_recon` tool exposes no `since`/`until`/`with_dependents` parameter — diff narrowing exists only in the CLI wrapper.

**Evidence.**

````
An agent doing a PR-narrowed Phase-0 scope over MCP (the documented default drive mode: `/scope` starts `set_phase("p0")` and the doc's own "Running it" block calls `scope_recon(repo=…)`) reads line 122 / line 84 and tries `scope_recon(repo="./target", since="main")`. FastMCP rejects the unknown argument; there is no other MCP parameter that reaches `audit_core.gitdiff.apply_diff_scope`, so `scope.json` is written with the FULL file surface and `diffScope` empty. Every downstream phase then audits the whole tree instead of the PR diff. The same flow via `audit-core scope-recon ./target --since main` works, so the two front-ends produce different artifacts from the same documented request — a direct violation of docs/cli-reference.md:68 ("a result is identical whichever way you drive it").

docs/phases/p0-scoping.md:113 "The p0 MCP tool group (snake_case) mirrors the CLI subcommands (kebab-case)"; :122 "| `scope_recon` | Auto-populate `scope.json` from the repo — framework, contracts, deps, upgrade model; diff-aware scoping |"; :84 "Supports diff-aware scoping (`--since` / `--until` / `--with-dependents`) for a PR-narrowed audit."  vs  src/audit_core/mcp_server.py:313-317 "async def scope_recon(\n    repo: str,\n    output_dir: str | None = None,\n    skip_tools: bool = False,\n    ctx: Context | None = None,\n) -> dict:"  and src/audit_core/phases/p0_scoping/scope_recon.py:500-505 "def run_scope_recon(\n    repo: Path,\n    *,\n    output_dir: Path | None = None,\n    skip_tools: bool = False,\n) -> ScopeArtefact:"  — the narrowing lives only at src/audit_core/cli.py:486-494 "since = getattr(args, \"since\", None)\n    if since:\n        from audit_core.gitdiff import apply_diff_scope\n        apply_diff_scope(scope, repo, since, …)".
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Close the parity gap in code rather than in prose: add `since`/`until`/`with_dependents` parameters to `mcp_server.scope_recon` and push `apply_diff_scope` down into `run_scope_recon` so both front-ends share it. If that is deferred, change docs/phases/p0-scoping.md:122 and :84 to mark diff-aware scoping explicitly **CLI-only** (`audit-core scope-recon --since …`) so an MCP-driven run doesn't silently produce a whole-tree scope.

---

### 27. [P0 docs] docs/artifacts.md declares its class→file mapping "authoritative (from the server's artifact map)"

**File:** `docs/artifacts.md:21`

**Claim.** docs/artifacts.md declares its class→file mapping "authoritative (from the server's artifact map)" and lists 11 p0 artifacts, but `_ARTIFACT_MAP` registers only 5 of them, so 6 documented `audit://` resources do not resolve.

**Evidence.**

````
This repo ships terse returns ON (`AUDIT_CORE_MCP_TERSE=1` in .mcp.json), so `sbom(repo="./target")` returns `{"summary": …, "resource": "audit://sbom.json", "artifact": "p0_scoping/sbom.json"}`. The agent follows docs/phases/p0-scoping.md:206 ("read the full artifact via its `audit://<name>` resource") and reads `audit://sbom.json` — it gets back `{"error": "unknown artifact: sbom.json"}` (verified by calling `read_artifact.fn`). Same for `effort-estimate.json`, `deployment-set.json`, `engagement-terms.json`, `intake.json`, `targets.json`. `list_artifacts` also never lists them, so the agent cannot discover them either and concludes the tool produced nothing.

docs/artifacts.md:21 "Class → file mapping below is authoritative (from the server's artifact map)" followed by 11 p0 `### <file> — <Class>` sections (scope, provenance, target-profile, effort-estimate, sbom, deployment-set, engagement-terms, intake, scope-conflicts, scope-signoff, targets).  vs  src/audit_core/mcp_server.py:4694+ — the only `("p0_scoping", …)` entries are `"scope.json"`, `"provenance.json"` (:4695-4696) and `"target-profile.json"`, `"scope-conflicts.json"`, `"scope-signoff.json"` (:4773-4775). Live check: `read_artifact.fn('sbom.json')` → `{"error": "unknown artifact: sbom.json"}`; `read_artifact.fn('effort-estimate.json') / ('deployment-set.json') / ('engagement-terms.json') / ('intake.json') / ('targets.json')` all identical. mcp_server.py:4791-4793 `if artifact not in _ARTIFACT_MAP: return json.dumps({"error": f"unknown artifact: {artifact}"})`.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add the six missing p0 files to `_ARTIFACT_MAP` (`effort-estimate.json`, `sbom.json`, `deployment-set.json`, `engagement-terms.json`, `intake.json`, `targets.json`) so `audit://` and `list_artifacts` cover the whole documented p0 set; alternatively drop the "authoritative" wording and mark the six as file-only. Consider a guard test asserting every `_Artefact` file named in docs/artifacts.md is in `_ARTIFACT_MAP`.

---

### 28. [P0 scope-recon] The second alternative of `_DATE_IN_FILENAME` matches any 3-9 word characters rather than a month name

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:305`

**Claim.** The second alternative of `_DATE_IN_FILENAME` matches any 3-9 word characters rather than a month name, so `previousAudits[].date` is filled with garbage like "2023-ailofbits" — and because it is leftmost-matching it also shadows the correct YYYY-MM parse.

**Evidence.**

````
Repo contains `audits/audit-2024-01.pdf`. `detect_previous_audits` should yield date "2024-01" (alternative 1). Instead `re.search` finds alternative 2 at position 0 (`\w{3,9}` = "audit", `[_-]` = "-", `20\d{2}` = "2024") and line 383 emits `date = "2024-audit"`. Verified by running the real function: `audits/spearbit-2024-report.pdf` -> "2024-spearbit"; `audits/trailofbits-2023-final.pdf` -> "2023-ailofbits" (the regex slides to offset 2 so `\w{3,9}` fits); `audits/erc4626-review-2024.pdf` -> "2024-review"; `openzeppelin_2023_09` -> "2023-nzeppelin". render.py `_render_scope` prints this value verbatim in the "Previous Audits" table of the client-facing scope.md, so the deliverable ships fabricated dates. No existing test asserts the `date` field, which is why the whole test suite passes.

_DATE_IN_FILENAME = re.compile(
    r"(20\d{2})[_-]?(\d{2})"
    r"|(\w{3,9})[_-](20\d{2})",
)
...
            elif dm.group(3):
                date = f"{dm.group(4)}-{dm.group(3)}"
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Restrict the second alternative to actual month tokens and try the numeric form first, e.g. `_MONTHS = 'jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec'` and `re.compile(rf'(20\d{{2}})[_-]?(0[1-9]|1[0-2])\b|\b({_MONTHS})\w*[_-](20\d{{2}})', re.I)`, mapping the month name to a 2-digit month. Add a test asserting `date` for `audit-2024-01.pdf` and `spearbit-2024-report.pdf`.

---

### 29. [P0 scope-recon] `detect_solidity_files` only globs four hard-coded top-level directories and never reads foundry.toml `src`

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:97`

**Claim.** `detect_solidity_files` only globs four hard-coded top-level directories and never reads foundry.toml `src` / hardhat `paths.sources`, so a monorepo or custom-layout target silently produces `inScope: []`.

**Evidence.**

````
Repo with `foundry.toml` containing `src = 'packages/core/contracts'`, contracts at `packages/core/contracts/Vault.sol` and `packages/periphery/src/Router.sol` (both containing `UUPSUpgradeable`). Verified by running `run_scope_recon`: `target.framework == 'foundry'` (so the framework probe succeeds and the caller believes recon worked), but `inScope == []`, `upgradeModel == ''`, and `outOfScope == []`. The only signal is the stderr line "found 0 Solidity files in scope"; no field in scope.json records the failure and validate.py cannot flag it (an empty list keeps the template's array category). Downstream, `manual_scoping.agreedInScope` and `intake_readiness` inherit the empty list, and every p1/p3 detector that does `if in_scope:` silently falls back to scanning the whole repo including `lib/` and `node_modules/`.

def detect_solidity_files(repo: Path) -> list[str]:
    source_dirs = ["src", "contracts", "solidity", "protocol"]
    files: list[str] = []
    seen: set[str] = set()
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Parse `foundry.toml` `src`/`libs` and `hardhat.config.*` `paths.sources` when present and prepend them to `source_dirs`; when no configured or conventional dir yields any `.sol`, fall back to `repo.rglob('*.sol')` filtered through `_NON_SOURCE_DIRS` (plus `out/`, `cache/`, `artifacts/`, `.git/`) so a nested layout is still discovered, and record the discovery mode in the artifact.

---

### 30. [P0 scope-recon] `_merge_prior_source` reads the prior scope.json with a bare `read_text()`

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:608`

**Claim.** `_merge_prior_source` reads the prior scope.json with a bare `read_text()`; a non-UTF-8 byte raises `UnicodeDecodeError`, which the `except (json.JSONDecodeError, OSError)` clause does not catch — contradicting the function's own docstring guarantee that a malformed file is a no-op.

**Evidence.**

````
`audit-output/p0_scoping/scope.json` contains a byte sequence that is not valid UTF-8 (e.g. a latin-1 `\xe9` from a hand-edit, or a competition URL/assumption pasted in a non-UTF-8 editor). Verified: writing `b'{"source": {"competitionUrl": "https://cantina.xyz/c/caf\xe9"}}'` to `out/scope.json` and calling `run_scope_recon(repo, output_dir=out)` raises `UnicodeDecodeError: 'utf-8' codec can't decode byte 0xe9 in position 56` after all the recon work has completed — the whole of Phase 0.1 aborts and no scope.json is written. `UnicodeDecodeError` is a `ValueError`, not a `json.JSONDecodeError` nor an `OSError`, so the except clause misses it. This is exactly the bug class already fixed for `detect_dependencies_npm` (#1748, line 230 uses `errors="replace"` and catches `ValueError`); `_merge_prior_source` was not given the same treatment. It is also locale-sensitive: under a non-UTF-8 locale `read_text()` uses the locale codec, so a perfectly valid UTF-8 scope.json with any non-ASCII character crashes.

try:
        prior = json.loads(prior_path.read_text())
    except (json.JSONDecodeError, OSError):
        return
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Mirror `detect_dependencies_npm`: `prior = json.loads(prior_path.read_text(encoding="utf-8", errors="replace"))` and widen the except to `(json.JSONDecodeError, OSError, ValueError)`. Add a regression test writing invalid UTF-8 bytes into out/scope.json.

---

### 31. [P0 MCP] The MCP `scope_recon` tool has no `since`/`until`/`with_dependents` parameters

**File:** `src/audit_core/mcp_server.py:313`

**Claim.** The MCP `scope_recon` tool has no `since`/`until`/`with_dependents` parameters, so diff-aware scoping — available on the CLI `scope-recon` and implemented by `gitdiff.apply_diff_scope` — is unreachable from the MCP surface, breaking the repo's hard CLI<->MCP parity invariant.

**Evidence.**

````
An agent driving a re-audit or PR-scoped engagement through the MCP server (the documented primary interface) calls `scope_recon(repo=..., output_dir=...)`. There is no way to narrow `inScope` to the files changed since a base ref, and `scope.diffScope` is left `{}`. The CLI equivalent `audit-core scope-recon <repo> --since <ref> [--until <ref>] [--with-dependents]` (cli.py 6111-6121) calls `apply_diff_scope(scope, repo, since, until, include_dependents=...)` at cli.py 489-494 *after* `run_scope_recon`, producing a narrowed `inScope` plus a populated `diffScope`. Verified by grep: `apply_diff_scope` is referenced only in cli.py and tests — no MCP tool anywhere in mcp_server.py calls it, and `since` appears in mcp_server.py only inside the unrelated `reaudit_delta` tool (line 4583), which writes reaudit-delta.json, not scope.json.

async def scope_recon(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
...
    result = run_scope_recon(r, output_dir=p0, skip_tools=skip_tools)
    return await _write_and_return(p0 / "scope.json", result.to_dict(), ctx)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add `since: str = ""`, `until: str = ""`, `with_dependents: bool = False` to the MCP `scope_recon` tool and apply the same `apply_diff_scope(...)` call the CLI handler makes before `_write_and_return`; better still, hoist the shared body (resolve -> run_scope_recon -> optional apply_diff_scope -> emit) into one function both entry points call, so the two cannot drift again.

---

### 32. [P0 scope-recon] The directory-based branch of `detect_previous_audits` accepts every .pdf/.md/.html under `audits/`

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:342`

**Claim.** The directory-based branch of `detect_previous_audits` accepts every .pdf/.md/.html under `audits/`, `security/`, `reports/`, `docs/<those>/` without applying `_AUDIT_FILE_PATTERNS`, so ordinary documentation and build output is reported as a prior audit.

**Evidence.**

````
A repo with `docs/security/threat-model.md` (a design doc) and `reports/coverage.html` (build output). Verified: `detect_previous_audits` returns `[('', '', 'docs/security/threat-model.md'), ('', '', 'reports/coverage.html')]`, i.e. two `PreviousAuditEntry` rows with empty auditor/date. These are written to `scope.previousAudits` and rendered into the client-facing scope.md "Previous Audits" table, and p1 `doc_recon` consumes previousAudits when reasoning about what prior coverage exists. The top-level branch at line 353-356 does apply `_AUDIT_FILE_PATTERNS`, so the filter clearly was intended — it is just missing on the directory branch.

if audit_dir.is_dir():
            for f in audit_dir.rglob("*"):
                if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
                    candidates.append(f)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Apply the same name filter on the directory branch for the *generic* dirs (`security`, `reports`, and their `docs/` variants) while keeping unconditional acceptance for the unambiguous ones (`audits`, `audit`, `audit-reports`, `security-audits`), e.g. `if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS and (dirname in _STRICT_AUDIT_DIRS or _AUDIT_FILE_PATTERNS.search(f.stem)):`.

---

### 33. [P0 scope-recon] `detect_rust_source_files` searches only `src/`, `contracts/`, `protocol/`, missing the `crates/`

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:119`

**Claim.** `detect_rust_source_files` searches only `src/`, `contracts/`, `protocol/`, missing the `crates/` and `programs/` layouts that the rest of the framework already knows about, so a Soroban workspace laid out under `crates/` gets `inScope: []`.

**Evidence.**

````
Soroban repo with root `Cargo.toml` (`soroban-sdk = "21"`) and sources at `crates/token/src/lib.rs`. Verified: `detect_rust_source_files(repo)` returns `[]`, so `run_scope_recon` sets `framework='soroban'` with an empty `inScope`. The p3 module already handles this layout — `standard_static_analyzers._RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")` — so the two modules disagree about where Rust contracts live. The exclusion set is also narrower than the Solidity one: `{"target","test","tests"}` omits `mock`/`mocks`/`node_modules`, so `src/mocks/*.rs` is reported in scope for a Soroban target while `src/mocks/*.sol` is excluded for a Solidity one.

def detect_rust_source_files(repo: Path) -> list[str]:
    """List .rs files under common source directories (excluding tests/target)."""
    source_dirs = ["src", "contracts", "protocol"]
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Align with `_RS_SOURCE_DIRS`: `source_dirs = ["src", "contracts", "crates", "programs", "protocol"]`, and widen the exclusion set to `{"target", "test", "tests", "mock", "mocks", "benches", "examples", "node_modules"}` so Rust and Solidity scoping agree.

---

### 34. [P0 provenance] `check_build_reproducible` maps every non-zero exit code to the note "build failed to compile"

**File:** `src/audit_core/phases/p0_scoping/provenance_check.py:309`

**Claim.** `check_build_reproducible` maps every non-zero exit code to the note "build failed to compile", so a build that merely exceeded the 120s timeout (or whose toolchain failed to execute) is reported to the client as source that does not compile.

**Evidence.**

````
Reproduced for each exit code `runner.run`/`_run` can synthesise: with `which('forge')` true and `run` returning rc 124 (timeout — the code runner.py:52 returns after killing the child), rc 127 (binary present per `which` but not executable / removed mid-run, runner.py:59) and rc 126 (non-UTF-8 output, provenance_check.py:61), `check_build_reproducible(repo, 'foundry')` returns (False, 'build failed to compile') in all three cases. The 120s budget is realistic to blow: a cold `forge build` on a large Foundry target that must download solc and compile a full dependency tree routinely exceeds two minutes. The note lands in `prov.notes` and is rendered verbatim, and unlike every other non-run path in this module it carries no 'not verified'/skipped wording, so it reads as a finding about the target rather than about the tooling.

result = _run(["forge", "build"], cwd=repo, timeout=120)
        compiled = result.returncode == 0
    ...
    if compiled:
        return False, "build compiles; reproducibility not verified"
    return False, "build failed to compile"
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Keep the process result and branch on it: rc 0 -> 'build compiles; reproducibility not verified'; rc 124 -> 'build not verified — `forge build` timed out after 120s'; rc 126/127 -> 'build not verified — build toolchain could not be executed'; any other non-zero -> 'build failed to compile'. Raising the timeout alone is not sufficient — the timeout case must not be phrased as a compile failure.

---

### 35. [P0 provenance] A commit-pin mismatch — the strongest provenance failure this module can detect — is only written to stderr

**File:** `src/audit_core/phases/p0_scoping/provenance_check.py:484`

**Claim.** A commit-pin mismatch — the strongest provenance failure this module can detect — is only written to stderr and to the boolean/status fields; it produces no `notes` entry and does not set `degraded`, and the renderer drops `commitVerificationStatus`, so the report is byte-identical to "no commit was pinned".

**Evidence.**

````
Reproduced against a real repo whose HEAD is c157868...: `run_provenance_check(repo, {'target': {'commit': '1111111111111111111111111111111111111111'}})` yields commitVerified=False, commitVerificationStatus='unverified', degraded=False, completeness=1.0, notes containing only the build/bytecode strings. `render('provenance.json', d)` emits '**Verified:** No' with no explanation. Running the same repo with scope={} (no pin at all) produces character-for-character identical markdown. So the reader of the audit report cannot distinguish 'we audited a tree that is NOT the client's pinned commit' from 'the client pinned nothing'. This is precisely the three-state distinction `commitVerificationStatus` was introduced for (#1750), and it never reaches the rendered artifact — the string 'commitVerificationStatus' appears nowhere in render.py.

prov.commitVerificationStatus = _commit_status(expected_commit, actual, verified)
        _log(f"commit: {actual[:8]}... status={prov.commitVerificationStatus}")
        save_raw(output_dir, "commit-verify", (...))

# render.py:189 — the only consumer, and it collapses the three states to two:
    parts.append(f"**Verified:** {'Yes' if d.get('commitVerified') else 'No'}")
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** In `run_provenance_check`, when `prov.commitVerificationStatus == 'unverified'` append an explicit note (e.g. f"COMMIT MISMATCH — scope.json pins {expected_commit} but HEAD is {actual}; the reviewed tree is not the pinned commit") so it survives into `notes`, and render `commitVerificationStatus` in `_render_provenance` instead of the boolean alone (Verified: Yes / MISMATCH / Not checked).

---

### 36. [P0 sbom] A non-string `version` value in package-lock.json is copied verbatim into DependencyPin.version and later

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:281`

**Claim.** A non-string `version` value in package-lock.json is copied verbatim into DependencyPin.version and later crashes run_sbom with AttributeError, aborting the phase instead of degrading.

**Evidence.**

````
repo/package.json = {"dependencies": {"@openzeppelin/contracts": "^4.7.0"}} and repo/package-lock.json = {"packages": {"node_modules/@openzeppelin/contracts": {"version": 4.9}}} (a JSON number rather than a string — hand-edited or machine-generated lockfile). _resolve_lock_versions passes the isinstance(node, dict) guard and assigns pin.version = 4.9 (float). run_sbom then reaches _match_dependency_advisories, whose _is_exact_pin(version_str) calls version.strip() on the float. Reproduced: `AttributeError: 'float' object has no attribute 'strip'` raised from sbom_ingestion.py:539 -> :471, propagating out of run_sbom. cli.py main() has no top-level handler, so `audit-core sbom` dies with a traceback and no sbom.json is written — a direct violation of the graceful-degradation contract that the surrounding code (non-dict top level, non-dict node, non-dict dependency section) is explicitly hardened for. Note the crash needs the pin name to be an advisory key (or its alias), e.g. @openzeppelin/contracts, which is the single most common dep in an audit target.

if isinstance(node, dict) and node.get("version"):
    pin.version = node["version"]
    pin.integrity = node.get("integrity", "")
...
def _is_exact_pin(version: str) -> bool:
    return bool(_EXACT_PIN_RE.match(version.strip()))
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Type-guard the lockfile values in _resolve_lock_versions, e.g. `v = node.get("version"); if isinstance(v, str) and v: pin.version = v; integ = node.get("integrity"); pin.integrity = integ if isinstance(integ, str) else ""` (same for the v1 `dependencies` branch). Optionally also make _is_exact_pin defensive: `if not isinstance(version, str): return False`.

---

### 37. [P0 sbom] The .gitmodules parser ignores [submodule] section boundaries and never resets cur_path

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:311`

**Claim.** The .gitmodules parser ignores [submodule] section boundaries and never resets cur_path, so a `branch` key that precedes its section's `path` key is attributed to the previous submodule.

**Evidence.**

````
.gitmodules = '[submodule "lib/forge-std"]\n\tpath = lib/forge-std\n\turl = https://x\n[submodule "lib/solmate"]\n\tbranch = main\n\tpath = lib/solmate\n\turl = https://y\n' (key order inside a section is not constrained by git; hand-edited and tool-written .gitmodules routinely put url/branch before path). Reproduced: parse_submodules returns unpinned == [('forge-std', 'main', 'branch-submodule')] — forge-std is falsely reported as a floating branch-tracking submodule, while lib/solmate, the one that actually tracks `main` and therefore genuinely floats, is not flagged at all. Both a false positive and a false negative land in sbom.unpinned, the headline output of this artifact. The same defect silently drops the branch entirely when the first section lists `branch` before `path` (cur_path is still "", so the `and cur_path` guard skips it), and leaks attribution across any section that has no `path` key.

cur_path = ""
for line in text.splitlines():
    line = line.strip()
    if line.startswith("path"):
        cur_path = line.partition("=")[2].strip()
        paths.append(cur_path)
    elif line.startswith("branch") and cur_path:
        branches[cur_path] = line.partition("=")[2].strip()
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Track section state: on a line matching `^\[submodule ` flush the previous section and reset `cur_path`/`cur_branch` to ""; collect `path` and `branch` per section and only associate them at section end (or EOF). Equivalently, parse with `configparser` after normalising the `[submodule "name"]` headers.

---

### 38. [P0 sbom] An unparseable package.json is swallowed and returned as "no dependencies" with nothing recorded

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:235`

**Claim.** An unparseable package.json is swallowed and returned as "no dependencies" with nothing recorded in the artifact, so the SBOM asserts zero dependencies for a repo that has them.

**Evidence.**

````
repo/package.json written with a UTF-8 BOM (b'\xef\xbb\xbf{"dependencies": {"@openzeppelin/contracts": "4.9.3"}}') — npm itself accepts a BOM, and Windows/VS Code-authored manifests commonly carry one. read_text() decodes the BOM to U+FEFF, json.loads raises JSONDecodeError, and the except returns ([], []). Reproduced: run_sbom yields directDependencies == [], advisoriesMatched == [] (the known-vulnerable OZ 4.9.3 pin is never seen) and notes == 'No lockfile present — dependencies float and the build is non-reproducible.' — no skippedReason, no note, no unpinned entry recording that the manifest failed to parse. The audit artifact affirmatively reports a dependency-free repo rather than a parse failure, and every downstream consumer of sbom.json inherits that. Any truncated/corrupt package.json produces the same silent result; _resolve_lock_versions (line 267) and _read_vendored_manifest (line 486) swallow identically.

try:
    data = json.loads(pkg.read_text(errors="replace"))
except (json.JSONDecodeError, OSError):
    return [], []
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Read JSON manifests with `encoding="utf-8-sig"` so a BOM parses (matching npm), and surface the failure instead of hiding it: have parse_package_json signal the error to run_sbom so it appends e.g. UnpinnedDep(name='package.json', declared='', reason='unparseable-manifest', source='npm') and/or a line in sbom.notes. Same treatment for package-lock.json and the vendored manifest.

---

### 39. [P0 sbom] Only package-lock.json is ever parsed

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:261`

**Claim.** Only package-lock.json is ever parsed: yarn.lock / pnpm-lock.yaml / bun.lockb / soldeer.lock are detected but never read, so declared ranges are never resolved and DependencyPin.version records a range instead of the documented "exact version or commit SHA".

**Evidence.**

````
A yarn-based target: package.json = {"dependencies": {"@openzeppelin/contracts": "^4.7.0"}} plus yarn.lock containing '"@openzeppelin/contracts@^4.7.0":\n version "4.7.1"'. Reproduced: sbom.lockfiles == ['yarn.lock'] (so the no-lockfile warning is correctly suppressed), but directDependencies == [('@openzeppelin/contracts', '^4.7.0', 'npm')] and advisoriesMatched == []. The lockfile pins 4.7.1, which is inside the GHSA-wprv-93r4-jj2p range [4.3.0, 4.7.2) — the identical npm-lockfile case IS matched by tests/test_sbom_ingestion.py::test_lockfile_resolved_caret_to_vulnerable_is_matched, so the advisory outcome flips purely on package manager choice. The artifact simultaneously records the dep as unpinned ('caret-range') when it is in fact pinned by the lockfile. Same blind spot for soldeer: a foundry.toml `[dependencies]` block plus soldeer.lock yields zero directDependencies.

_LOCKFILES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "soldeer.lock",
    "bun.lockb",
)
...
def _resolve_lock_versions(repo: Path, direct: list[DependencyPin]) -> None:
    lock = repo / "package-lock.json"
    if not lock.is_file():
        return
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add per-format resolvers dispatched off find_lockfiles(): yarn.lock v1 is line-oriented ('<spec-list>:' then ' version "x.y.z"') and yarn berry / pnpm-lock.yaml are YAML (parse with a tolerant line scanner to avoid a new dependency); soldeer pins live in foundry.toml `[dependencies]` + soldeer.lock. Until a format is supported, record the gap explicitly (e.g. sbom.notes += 'yarn.lock present but not parsed — versions unresolved') so the empty advisory result is not mistaken for a clean one.

---

### 40. [P0 sbom] Sbom.transitiveDependencies is never populated by any code path

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:635`

**Claim.** Sbom.transitiveDependencies is never populated by any code path, so the advisory cross-reference splices in a permanently empty list and transitive vulnerable packages are invisible in the SBOM.

**Evidence.**

````
package.json = {"dependencies": {"some-sdk": "1.0.0"}} and package-lock.json = {"packages": {"node_modules/some-sdk": {"version": "1.0.0"}, "node_modules/@openzeppelin/contracts": {"version": "4.9.3"}}} — i.e. OZ 4.9.3 is installed transitively via some-sdk. Reproduced: sbom.transitiveDependencies == [] and advisoriesMatched == [], so GHSA-9vx6-7xxf-x967 against the installed 4.9.3 is missed entirely, even though the version is sitting in the lockfile the module already opened and parsed. For an artifact named a Software Bill of Materials this also means the component list is only the hand-declared direct set, defeating the module's stated purpose ("Replaces the hand-typed dependency list with lockfile ingestion").

sbom.advisoriesMatched.extend(_match_dependency_advisories(
    [*sbom.directDependencies, *sbom.transitiveDependencies,
     *sbom.submodules], repo=repo))   # transitiveDependencies is always []
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** In _resolve_lock_versions (or a new _collect_transitive), walk every `packages` key of the form 'node_modules/<name>' (and the v1 `dependencies` tree) that is not already a direct pin and append DependencyPin(name, version, source='npm-locked', integrity=...) to sbom.transitiveDependencies. Dedup on (name, version).

---

### 41. [P0 sbom] The unpinned-compiler flag is gated on a non-empty compiler string, but detect_compiler returns ""

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:593`

**Claim.** The unpinned-compiler flag is gated on a non-empty compiler string, but detect_compiler returns "" precisely when every pragma is a range — so the commonest unpinned-compiler case is never reported.

**Evidence.**

````
A Hardhat/Foundry repo with no `solc` key in foundry.toml and contracts/A.sol containing 'pragma solidity ^0.8.0;'. detect_compiler's fallback sets ranged=True and leaves `exact` empty, so it falls through both `if len(exact) == 1 and not ranged` and `if exact:` and returns ("", False). Reproduced: sbom.compiler == '', compilerPinned == False, and sbom.unpinned contains no 'unpinned-compiler' entry at all (only the unrelated '(repository)/no-lockfile' row). A build that floats across every 0.8.x patch release — exactly what this phase exists to flag — is silently absent from the unpinned list, while a repo pinning a caret in foundry.toml ('^0.8.0') IS flagged. Hardhat's own `solidity: { version: "0.8.20" }` config is never consulted either, so Hardhat targets get no compiler row in the SBOM whatsoever.

if len(exact) == 1 and not ranged:
    return next(iter(exact)), True
if exact:
    return ", ".join(sorted(exact)), False
return "", False
...
if sbom.compiler and not sbom.compilerPinned:
    sbom.unpinned.append(UnpinnedDep(name="solc", ...))
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Return the observed range text rather than "" (collect ranged pragma specs into a set and join them) so the existing `if sbom.compiler and not sbom.compilerPinned` guard fires, or drop the `sbom.compiler and` conjunct and emit UnpinnedDep(name='solc', declared=sbom.compiler or '(range pragmas only)', reason='unpinned-compiler'). Also read hardhat.config.{js,ts} `solidity.version` / `compilers[].version` before falling back to pragmas.

---

### 42. [P0 sbom] _unpinned_reason only understands the npm semver-range grammar

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:213`

**Claim.** _unpinned_reason only understands the npm semver-range grammar, so non-registry specs (git URLs, github: shorthand, npm: aliases, workspace:, empty string) fall through as exact pins and are never flagged unpinned.

**Evidence.**

````
package.json = {"dependencies": {"solmate": "github:transmissions11/solmate#main"}} — a branch-tracking git dependency that resolves to a different commit on every install. Verified: _unpinned_reason('github:transmissions11/solmate#main') returns None, so no UnpinnedDep is recorded and DependencyPin(version='github:transmissions11/solmate#main', source='npm') is presented as a concrete pin. Same for 'git+https://github.com/a/b.git#main' -> None, 'npm:@openzeppelin/contracts@^4.9.0' (alias with an embedded caret) -> None, 'workspace:*' -> None, and '' -> None (npm treats an empty spec as '*'). Contrast with '^1.0.0' -> 'caret-range' and '1' -> 'partial-range': the module deliberately flags those weaker forms of floating, so the strongest form of floating (a mutable git ref) escaping the check is an inverted outcome.

core = s.lstrip("=vV")
if re.fullmatch(r"\d+(?:\.\d+)?", core):
    return "partial-range"
if not _RANGE_RE.search(s):
    return None
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Before the final `if not _RANGE_RE.search(s): return None`, classify non-semver protocols explicitly: a spec matching `^(github:|git\+|git:|https?:|file:|link:|workspace:|portal:)` -> 'git-url'/'local-path'/'workspace-protocol' (a bare `#<40-hex-sha>` suffix may be treated as pinned); `^npm:` -> re-run the classifier on the substring after the last '@'; empty string -> 'wildcard'. Fall back to 'unrecognized-spec' rather than None for anything that is not a clean semver.

---

### 43. [P0 deployment-set] _addresses_from_logs anchors on a literal "0x" prefix

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:258`

**Claim.** _addresses_from_logs anchors on a literal "0x" prefix, so in a concatenated `cast logs` data blob it only sees the FIRST 32-byte word — fabricating a bogus child address from a leading uint parameter and silently dropping the real child address.

**Evidence.**

````
A factory emits `event Created(uint256 id, address instance)` with both params non-indexed. `cast logs` prints them as ONE concatenated data blob: `data: 0x` + word(id) + word(instance). With id=5 and instance=0x3333...3333 the input is ` data: 0x` + 64 hex zeros ending in `5` + 24 zeros + `3333...`. Verified run: `_addresses_from_logs(...)` returns `['0x0000000000000000000000000000000000000005']` — the uint `5` reported as a deployed child contract — and the real child `0x3333333333333333333333333333333333333333` is never returned, because `finditer` resumes at offset 66 where the second word has no `0x` prefix. `_enumerate_factory_children` therefore reports a phantom instance and misses every real factory-spawned instance whose address is not the first non-indexed word. The test suite passes only because test_factory_children_extracted_from_logs uses indexed topics, each printed on its own line with its own `0x` prefix.

_ADDR_WORD_RE = re.compile(r"0x0{24}([a-fA-F0-9]{40})")
...
    for m in _ADDR_WORD_RE.finditer(text or ""):
        addr = ("0x" + m.group(1)).lower()
        if _valid_addr(addr) and addr not in seen:
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Do not anchor on `0x`. Normalise each `topics:`/`data:` value by stripping the `0x` prefix, then walk it in fixed 64-hex-char words and take the word only when its first 24 chars are zero, e.g. `for blob in re.findall(r"0x([a-fA-F0-9]{64,})", text): for i in range(0, len(blob) - 63, 64): w = blob[i:i+64]; if w[:24] == "0"*24: cand = "0x" + w[24:]`. Additionally, since a small uint word is indistinguishable from a low address, prefer restricting extraction to the log's `topics` when a `childEvent` signature was supplied.

---

### 44. [P0 deployment-set] The broadcast walk uses rglob("run-latest.json")

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:177`

**Claim.** The broadcast walk uses rglob("run-latest.json"), which also matches Foundry's dry-run/ subdirectory, so simulated addresses that were never deployed are ingested as real deployed instances.

**Evidence.**

````
`forge script Deploy.s.sol` without `--broadcast` writes `broadcast/Deploy.s.sol/1/dry-run/run-latest.json` containing simulation-predicted `contractAddress` values; the real deploy writes `broadcast/Deploy.s.sol/1/run-latest.json`. Verified run with a dry-run artifact naming `0x2222...2222` ("NeverDeployed") and a real artifact naming `0x1111...1111` ("Vault"): `enumerate_deployment_artifacts` returns BOTH, with identical `source='broadcast'` — nothing distinguishes the phantom. Consequences: `unresolved` tells the auditor to classify an address that does not exist; with `--rpc` the cross-chain probe burns a `cast code` call per candidate chain on the phantom; and if a redeploy landed at a different address than the simulation predicted, the deployment set reports two instances for one contract. Ordering makes it worse — `sorted()` places `.../dry-run/run-latest.json` before `.../run-latest.json` ('d' < 'r'), so the simulated record wins the `seen` dedup race.

broadcast = repo / "broadcast"
    if broadcast.is_dir():
        for run_json in sorted(broadcast.rglob("run-latest.json")):
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Skip simulation artifacts: `if "dry-run" in run_json.parts: continue` (or glob the exact layout `broadcast/*/*/run-latest.json` instead of rglob). If dry-run records are wanted as leads, ingest them with a distinct `source="broadcast-dry-run"` so downstream phases and the renderer can tell a simulated address from a deployed one.

---

### 45. [P0 deployment-set] Cross-chain probing issues one sequential `cast` subprocess per (candidate chain x seed address)

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:318`

**Claim.** Cross-chain probing issues one sequential `cast` subprocess per (candidate chain x seed address) with no cap and the runner's 600 s default timeout, so a mid-size protocol makes hundreds of calls and a single unresponsive public RPC can stall Phase 0 for hours.

**Evidence.**

````
A repo whose broadcast artifacts declare 40 deployed contracts (routine for a mid-size protocol) run with `--rpc <url>` and cast installed. Verified run with a mocked `run`: 560 total `cast` invocations, 440 of them `cast code`, spread over 11 candidate chains, each passed the default `timeout=600` (audit_core.runner.run) — worst-case wall clock 336,000 s (~93 h) before the phase returns. There is no per-chain circuit breaker: `_probe_cross_chain` loops all 40 addresses on a chain even after the first N calls have already timed out at 600 s each, so one dead endpoint (public RPCs rate-limit or hang routinely) costs 40 x 600 s = 6.7 h on that chain alone. Nothing caps `seed_addrs`, and the loop is fully sequential.

for chain_name, rpc in chain_rpcs.items():
        if not rpc or chain_name in declared:
            continue
...
        for addr in seed_addrs:
            code = _cast_call(["code", addr, "--rpc-url", rpc], repo)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Pass an explicit short timeout for probe calls (`run([...], cwd=repo, timeout=15)` — add a `timeout` parameter to `_cast_call`), break out of a chain's address loop after k consecutive non-zero/timeout results (returncode 124/127) and log the chain as skipped, and cap `seed_addrs` to a bounded sample (e.g. 25) with the truncation recorded in `dset.notes`. Parallelising the per-chain probes with a small ThreadPoolExecutor would also help, but the timeout and circuit breaker are the load-bearing fixes.

---

### 46. [P0 deployment-set] _PUBLIC_RPC hardcodes 12 third-party RPC endpoints that receive every deployed address of a confidential

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:75`

**Claim.** _PUBLIC_RPC hardcodes 12 third-party RPC endpoints that receive every deployed address of a confidential audit target, with no flag to disable the fallback — undisclosed egress from a tool whose own docstring promises RPC hygiene.

**Evidence.**

````
An auditor scoping an unannounced protocol runs `audit-core deployment-set <repo> --rpc https://my-private-node.example` intending on-chain probing against their own node only. Verified run (40 addresses, scope declaring only `ethereum`): 440 `cast code` calls go to 11 distinct third-party hosts — `eth.llamarpc.com`, `bsc-dataseed.binance.org`, `polygon-rpc.com`, `api.avax.network`, `mainnet.optimism.io`, `arb1.arbitrum.io`, `mainnet.base.org`, `mainnet.era.zksync.io`, `rpc.scroll.io`, `rpc.linea.build`, `rpc.blast.io`, `zkevm-rpc.com` — each request disclosing an undisclosed deployment address of the target to an operator who logs client IP + queried address. Neither the CLI parser (which exposes only `repo/--scope/--rpc/--output-dir`) nor the MCP tool (`repo/output_dir/rpc`) offers an opt-out, and nothing in the tool's help text or MCP docstring ("On-chain probing (proxy->impl resolution) runs only when `rpc` is supplied") tells the user their addresses will be broadcast to a dozen third parties. The module docstring in the same file asserts a secrets contract ("RPC secrets stay in transient cast argv and are never written to disk"), which makes the silent third-party fan-out especially surprising.

_PUBLIC_RPC: dict[str, str] = {
    "ethereum": "https://eth.llamarpc.com",
...
    for name, profile in chain_registry.CHAINS.items():
        rpc = profile.rpc or _PUBLIC_RPC.get(name, "")
        if rpc:
            rpcs[name] = rpc
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Make the public-RPC fallback opt-in: gate the `_PUBLIC_RPC.get(name, "")` branch on an explicit `allow_public_rpc: bool = False` parameter threaded from a new `--public-rpc` CLI flag and MCP argument, defaulting to registry-supplied and scope-supplied RPCs only. Document the exact endpoint list in the CLI help and the MCP tool docstring, and log the hosts contacted once per run so the egress is visible in the phase log.

---

### 47. [P0 deployment-set] detect_source_shapes builds paths from scope["inScope"] without validating entry type or containment

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:126`

**Claim.** detect_source_shapes builds paths from scope["inScope"] without validating entry type or containment, so a non-string entry raises TypeError and aborts the phase, and an absolute or ../ entry reads files outside the repo.

**Evidence.**

````
A hand-written or richer scope.json passed via `audit-core deployment-set <repo> --scope scope.json`. Verified: `detect_source_shapes(repo, {"inScope": [None]})` raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'NoneType'`; `{"inScope": [{"path": "src/A.sol"}]}` raises the same for 'dict'; `{"inScope": [123]}` for 'int'. The exception propagates out of `run_deployment_set` and kills the whole tool — a degradation-contract violation for untrusted upstream input. Separately, `repo / "/etc/passwd"` evaluates to `/etc/passwd` (verified), which passes `p.is_file()` and is read, so an inScope entry that is absolute or contains `..` escapes the repo root. The sibling p0 module reading the identical field, target_profile._resolve_source_files, was explicitly hardened against both of these (#1749) with an `isinstance(entry, str)` filter and an `is_relative_to(repo_root)` containment check; this module never received the fix. Note also that a directory entry in inScope (e.g. "src/") is silently dropped here by the `p.is_file()` gate, yielding zero proxy shapes and zero factories, whereas target_profile expands it.

in_scope = scope.get("inScope", [])
    files: list[Path] = []
    if in_scope:
        files = [repo / f for f in in_scope]
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Reuse the hardened resolver from the sibling module rather than duplicating a weaker one — import and call `target_profile._resolve_source_files(repo, scope)` (promoting it to a shared helper), or inline its guards here: skip non-str entries, `resolved = (repo / entry).resolve()` inside a try/except OSError, skip when `not resolved.is_relative_to(repo.resolve())`, and expand directory entries with `rglob("*.sol")`.

---

### 48. [P0 effort-estimate] _business_days walks the engagement window one day at a time and raises an unhandled OverflowError

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:294`

**Claim.** _business_days walks the engagement window one day at a time and raises an unhandled OverflowError when endDate is date.max ("9999-12-31"), aborting the whole tool on a parseable, schema-valid date.

**Evidence.**

````
scope.json sets an open-ended engagement with the common sentinel end date: {"engagement":{"startDate":"2026-01-01","endDate":"9999-12-31"}}. `date.fromisoformat` accepts both, `_window_dates` returns them, and the loop iterates ~2.9M times (~1.2 s of pure Python) before `cur += timedelta(days=1)` at cur==date.max raises `OverflowError: date value out of range`. Reproduced: run_effort_estimate(Path("/tmp"), {"engagement":{"startDate":"2026-01-01","endDate":"9999-12-31"}}) → OverflowError propagates out of the CLI subcommand and the MCP tool; no effort-estimate.json is written. The same loop is an unbounded O(window-days) scan even when it does not overflow, so any far-future end date costs seconds.

line 290-295:
    days, cur = 0, d0
    while cur <= d1:
        if cur.weekday() < 5:  # Mon-Fri
            days += 1
        cur += timedelta(days=1)
    return days
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Replace the loop with closed-form arithmetic: `total = (d1 - d0).days + 1; full, rem = divmod(total, 7); days = full*5 + sum(1 for i in range(rem) if (d0.weekday()+i) % 7 < 5)`. That is O(1), cannot overflow, and preserves the inclusive semantics the docstring states.

---

### 49. [P0 effort-estimate] A directory entry in inScope is silently dropped by the later is_file() gate, collapsing the whole estimate

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:153`

**Claim.** A directory entry in inScope is silently dropped by the later is_file() gate, collapsing the whole estimate to 0 nSLOC — the sibling target_profile resolver expands directories precisely to avoid this.

**Evidence.**

````
Competition scope tables list directories, so a hand-written or intake-derived scope.json commonly holds {"inScope": ["src"]} or ["contracts/core"]. `_in_scope_files` returns [repo/"src"], and build_segments:212-213 drops it because `Path(repo/"src").is_file()` is False. Reproduced with a repo containing src/A.sol and scope {"inScope":["src"], "engagement":{"startDate":"2026-07-01","endDate":"2026-07-30"}}: est.nslocTotal=0, est.reviewDaysTotal=0, est.segments=[] — the entire staffing model returns zero for a repo whose code is sitting right there. (The #1745 guard does fire here, so the gate is "unknown" rather than a false pass, but the estimate is still useless and the operator gets "resolve the scope paths" for a path that resolves fine.)

line 151-153:
    in_scope = scope.get("inScope", [])
    if in_scope:
        return [repo / f for f in in_scope]

target_profile.py:181-183 docstring: "A directory entry is expanded to the source files under it instead of being silently dropped by the later ``is_file()`` gate."
target_profile.py:198-201:
            if resolved.is_dir():
                for ext in exts:
                    files.extend(sorted(resolved.rglob(ext)))
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Port target_profile._resolve_source_files' directory branch: when `(repo / entry)` is a directory, rglob the framework's extensions (`_EXT_BY_FRAMEWORK.get(framework, _DEFAULT_SOURCE_EXTS)`) under it. The two modules already duplicate `_EXT_BY_FRAMEWORK` verbatim — factor the whole resolver into one shared helper.

---

### 50. [P0 effort-estimate] The `len(parts) >= 2` branch in _segment_key is dead code

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:174`

**Claim.** The `len(parts) >= 2` branch in _segment_key is dead code — both branches return parts[0] — so a file directly under src/ becomes its own single-file segment, making the estimate depend on directory nesting rather than on the code.

**Evidence.**

````
`if len(parts) >= 2: return parts[0]` and `return parts[0] if parts else "root"` are identical whenever parts is non-empty, so the guard never changes the result. Consequence: src/Vault.sol → segment "Vault.sol", src/core/Vault.sol → segment "core". Because complexity factors compose multiplicatively *within* a segment (the stated design, docstring lines 201-204), the same code scores differently depending on layout. Reproduced with two identical 1002-nSLOC files, Vault.sol (inline assembly, x2.0) and Math.sol (mulDiv, x2.0): flat in src/ → two segments each x2.0 "complex", total 8.02 review-days; the byte-identical files moved into src/core/ → one segment x4.0 "very-complex", total 16.03 review-days. Identical code, identical nSLOC, 2x the staffing estimate and a different complexity tier, purely from a directory rename — and only the nested layout matches the docstring's own worked example ("inline assembly (x2.0) on an advanced-math library (x2.0) -> x4.0").

line 164-176:
    """Group files into a review segment by their top-level source subdir."""
    ...
    if parts and parts[0] in ("src", "contracts", "solidity", "protocol"):
        parts = parts[1:]
    if len(parts) >= 2:
        return parts[0]
    return parts[0] if parts else "root"
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** The dead branch signals the intended shape: files with no subdirectory belong to a shared root segment. Change to `return parts[0] if len(parts) >= 2 else "root"` so flat files group together and their factors compose the same way nested ones do, and add a regression test asserting that moving files between src/ and src/core/ leaves reviewDaysTotal unchanged.

---

### 51. [P0 effort-estimate] count_nsloc reuses the Solidity/Rust comment stripper (// and /* */ only) for the Vyper/FunC/Tact

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:138`

**Claim.** count_nsloc reuses the Solidity/Rust comment stripper (// and /* */ only) for the Vyper/FunC/Tact extensions _EXT_BY_FRAMEWORK deliberately globs, so `#`, `;;` and `"""` comment lines are counted as logical code and inflate the entire size axis.

**Evidence.**

````
A Vyper target: scope {"target":{"framework":"vyper"}} with src/Token.vy containing 100 `# ...` comment lines, a 3-line `"""` docstring and 3 lines of real code. `_EXT_BY_FRAMEWORK["vyper"] = ("*.vy",)` globs it, then `_count_nsloc_native` only skips lines starting with `//` or inside `/* */`, so none of the `#` or `"""` lines are excluded. Reproduced: segment nsloc=106 for 6 real code lines — a 17x overstatement, which propagates straight into reviewDaysTotal, auditorDaysTotal, calendarDaysNeeded and the coverage gate. Same for TON: src/m.fc with 50 `;; ...` lines and 1 code line → nsloc=51 (reproduced). On a realistic 25%-comment Vyper codebase the staffing estimate is inflated ~33% and can flip a PASS to FAIL.

line 131-138:
    def count_nsloc(files: list[Path]) -> int:
        """Non-blank, non-comment logical line count over Solidity/Rust files."""
        from audit_core.phases.p1_fingerprinting.surface_scan import (
            _count_nsloc_native,
        )
        return _count_nsloc_native(files)

line 93/101-103:
    "vyper": ("*.vy",),
    "ton": ("*.fc", "*.func", "*.tact"),
    "cardano": ("*.ak",),

surface_scan.py:240-245 (the only comment forms handled):
            if stripped.startswith("/*"): ...
            if stripped.startswith("//") or stripped == "":
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Select the comment syntax by file suffix before counting: `#` line comments plus `"""`/`'''` block docstrings for `.vy`, `;;` for `.fc`/`.func`, `//` + `/* */` for .sol/.rs/.cairo/.move/.sw/.tact/.ak. Either extend `_count_nsloc_native` with a per-extension comment profile or add a local counter here and keep the Phase-1 delegation for Solidity/Rust only (the docstring already scopes it to "Solidity/Rust files").

---

### 52. [P0 effort-estimate] Rounding each segment to 2 dp before the fp_nsloc/prescan_nsloc rescale amplifies the rounding error

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:402`

**Claim.** Rounding each segment to 2 dp before the fp_nsloc/prescan_nsloc rescale amplifies the rounding error by the scale factor, breaking monotonicity — adding in-scope code lowers the estimate by 40%.

**Evidence.**

````
Fingerprint {"scope":{"nsloc":5000}} fixed. (a) inScope=["src/core/A.sol"], A.sol = 3 nSLOC → segment day count round(3*1.0/500,2)=round(0.006,2)=0.01 → reviewDaysTotal = 0.01*5000/3 = 16.67 days. (b) Add a second in-scope file: inScope=["src/core/A.sol","src/core/B.sol"], 5 nSLOC total → round(5/500,2)=0.01 (exact) → reviewDaysTotal = 0.01*5000/5 = 10.0 days. Reproduced both: strictly more in-scope code yields a 40% *smaller* estimate. The 16.67 figure is itself 67% above the correct 5000/500 = 10.0 days. The error magnitude is (rounding residual) x fp_nsloc/prescan_nsloc, so it grows without bound as the scope shrinks relative to the Phase-1 count — exactly the situation the ">25% divergence" lever on line 387 says is common.

line 247:         review_days = round(nsloc * multiplier / BASELINE_NSLOC_PER_DAY, 2)
line 396:  est.reviewDaysTotal = round(sum(s.auditorDays for s in est.segments), 2)
line 402-403:
            est.reviewDaysTotal = round(
                est.reviewDaysTotal * fp_nsloc / prescan_nsloc, 2)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Aggregate before rounding: accumulate an unrounded per-segment review-day total (keep `EffortSegment.auditorDays` rounded for display only), apply the fp/prescan scale to the unrounded total, and round once at the end. Add a monotonicity property test: for a fixed fingerprint nSLOC, adding an in-scope file must never decrease reviewDaysTotal.

---

### 53. [P0 effort-estimate] The novel-crypto-zk pattern matches `pairing` without word boundaries and `Verifier` case-insensitively

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:49`

**Claim.** The novel-crypto-zk pattern matches `pairing` without word boundaries and `Verifier` case-insensitively, so an English word in a comment or an ordinary signature-verifier contract name triggers the x3.0 multiplier — the single largest amplifier in the model.

**Evidence.**

````
A plain ERC-20 vault segment whose only trigger is a comment line `// TODO: repairing the accounting bug before launch` matches `pairing` (no \b anchors) and is scored `novel-crypto-zk` x3.0 → tier "very-complex" → 3x the review-days for that segment. Verified against the compiled patterns: '// TODO: repairing the accounting bug before launch' → [('novel-crypto-zk', 3.0)]; '// despairing about gas costs' → [('novel-crypto-zk', 3.0)]; 'contract SignatureVerifier { }' → [('novel-crypto-zk', 3.0)] (plain ECDSA, no ZK). On a 5000-nSLOC segment that turns a 10-day estimate into a 30-day one and flips the coverage gate to FAIL, driving a 3x staffing/price decision off an English participle. Note the sibling advanced-math pattern correctly uses \b anchors for WAD/RAY, so the missing anchors here are an inconsistency, not a deliberate choice.

line 48-51:
    (re.compile(
        r"Verifier|verify_?proof|snark|plonk|groth16|circom|pairing|bn254"
        r"|zk[_-]?proof|ecPairing",
        re.IGNORECASE), 3.0, "novel-crypto-zk"),

(cf. line 53, which does anchor: r"...|\bWAD\b|\bRAY\b|...")
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Anchor the loose alternatives (`\bpairing\b`, `\bsnark\b`) and make the ZK-specific tokens case-sensitive or narrow them (`ecPairing`, `verifyProof`, `IVerifier`, `Groth16Verifier`) so a bare `Verifier` suffix on a signature helper does not score x3.0. Consider skipping comment lines when matching complexity signals, since the multiplier is meant to reflect code, not prose.

---

### 54. [P0 effort-estimate] inScope entries that escape the repo (absolute paths or ../ traversal) are read and regex-scanned

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:153`

**Claim.** inScope entries that escape the repo (absolute paths or ../ traversal) are read and regex-scanned with an uncapped read_text(), a check and a read cap the hardened sibling resolver already applies.

**Evidence.**

````
scope.json (attacker- or mistake-supplied) contains {"inScope": ["/etc/passwd"]}. `repo / "/etc/passwd"` normalizes to Path("/etc/passwd") — verified: `_in_scope_files(repo, {"inScope":["/etc/passwd","../../etc/hosts"]})` returns [/etc/passwd, <repo>/../../etc/hosts] with /etc/passwd passing `is_file()`. It is then fully read by count_nsloc and again by the complexity loop (line 226), and emitted as a segment named "/" (verified) with its line count. Separately, `f.read_text(errors="replace")` at line 226 has no size cap, so an in-repo 4 GB blob or a symlink to a huge file listed in inScope is slurped entirely into memory — target_profile.py added `_MAX_READ_BYTES = 5_000_000` for exactly this case (#1749).

line 153:  return [repo / f for f in in_scope]
line 226:  text = f.read_text(errors="replace")

target_profile.py:193-197:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(repo_root):
                continue  # absolute path or ../ traversal escapes the repo
target_profile.py:137-140:  _MAX_READ_BYTES = 5_000_000
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Reuse target_profile's resolver (resolve() + is_relative_to(repo.resolve()) + `_read_capped`) rather than maintaining a second, weaker copy of the same logic in this module.

---

### 55. [P0 CLI] A `--engagement` path that does not exist yields `{}` from _load_json

**File:** `src/audit_core/cli.py:688`

**Claim.** A `--engagement` path that does not exist yields `{}` from _load_json, which _engagement treats as an authoritative override, silently blanking the engagement metadata that would otherwise be inherited from the first scope.

**Evidence.**

````
Run `audit-core targets ./repo --scope a.json --engagement ./eng.jsonn` (typo'd extension, or a path relative to the wrong cwd) where a.json contains {"engagement": {"client": "Acme Labs", "type": "audit", "platform": "cantina", "startDate": "2026-01-01", "endDate": "2026-02-01"}, ...}. Reproduced end-to-end: the written targets.json contains `"engagement": {"client": "", "type": "", "platform": "", "startDate": "", "endDate": ""}` — the client, platform and engagement dates are gone — while the process exits 0 and prints nothing to stderr, because _load_json only warns on JSONDecodeError/OSError and returns {} without a message when `p.exists()` is False. The report/disclosure phases downstream then carry an anonymous engagement.

cli.py:686-689
    engagement = None
    if args.engagement:
        engagement = _load_json(args.engagement, args.engagement, None, "engagement")
    artefact = build_targets(scopes, engagement=engagement)

cli.py:26-33 (_load_json) — a missing path is skipped with no diagnostic:
    for p in (explicit, primary, fallback):
        if p is not None and p.exists():
            ...
    return {}

multi_target.py:342 (_engagement) — any non-None override wins, including the empty dict a failed load returns:
    src = override if override is not None else (scopes[0].get("engagement", {}) if scopes else {})
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** In _cmd_targets, check existence explicitly before loading and fail loudly: `if args.engagement: if not args.engagement.exists(): sys.exit(f"error: --engagement {args.engagement} not found"); engagement = _load_json(...) or None`. Coercing an empty load to None also restores the documented inherit-from-first-scope behaviour.

---

### 56. [P0 multi-target] The `chains`, `dependencies`, `assumptions` and `inScope` fields are iterated with only an `or []` guard

**File:** `src/audit_core/phases/p0_scoping/multi_target.py:94`

**Claim.** The `chains`, `dependencies`, `assumptions` and `inScope` fields are iterated with only an `or []` guard, so a scalar value there raises TypeError instead of degrading — inconsistent with the module's own handling of a non-dict `target`/`engagement`/`addresses` and a non-numeric `chainId`.

**Evidence.**

````
A hand-edited or third-party scope.json containing `"chains": 1` (or `"dependencies": 5`, `"assumptions": 5`, `"inScope": 5` — a scalar where a list is expected) makes `audit-core targets ./repo --scope that.json` die with an uncaught `TypeError: 'int' object is not iterable` and a traceback, writing no artefact. Verified for all four fields. The module docstring and _coerce_chain_id's docstring both promise the opposite: "A well-formed but stringly-typed scope.json must not crash harder than a malformed one", and tests/test_multi_target.py:195 already locks in that a non-dict `target`/`engagement`/`addresses` degrades rather than crashing — the container fields were simply not given the same guard.

multi_target.py:94   for c in scope.get("chains", []) or []:
multi_target.py:113  for d in scope.get("dependencies", []) or []:
multi_target.py:144  inScope=[str(p) for p in (scope.get("inScope", []) or [])],
multi_target.py:317  for a in scope.get("assumptions", []) or []:

Contrast multi_target.py:101-102, which does guard the analogous case:
    raw_addresses = c.get("addresses", {})
    addresses = dict(raw_addresses) if isinstance(raw_addresses, dict) else {}
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add a `_as_list(value)` helper returning `value if isinstance(value, list) else []` and use it at all four sites (e.g. `for c in _as_list(scope.get("chains")):`), then extend tests/test_multi_target.py::test_non_dict_nested_objects_do_not_crash with scalar `chains`/`dependencies`/`assumptions`/`inScope`.

---

### 57. [P0 scope-conflicts] A relative import into a dependency tree makes the two halves of the same artefact directly contradict

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:95`

**Claim.** A relative import into a dependency tree makes the two halves of the same artefact directly contradict each other: the file is reported as an out-of-scope conflict to "add to in-scope", while the dependency reconciliation simultaneously says that dependency is "not imported by any in-scope file" and recommends excluding it.

**Evidence.**

````
Repo: `lib/solmate/src/ERC20.sol` exists; `src/Vault.sol` (in scope) contains `import "../lib/solmate/src/ERC20.sol";`; scope.json = {"inScope": ["src/Vault.sol"], "dependencies": [{"name": "solmate", "type": "git-submodule"}]}. Verified run_semi_automated_scoping output: outOfScopeReferenced = [{referencedFile: 'lib/solmate/src/ERC20.sol', suggestion: 'add to in-scope — imported by in-scope code'}] AND dependencyReconciliation = [{name: 'solmate', path: 'lib/solmate', currentScope: 'unlisted', recommendation: 'exclude', reason: 'not imported by any in-scope file'}]. Both statements are wrong in opposite directions: forge-std/solmate must never be pulled into audit scope, and it *is* imported. Root cause is the line-95 short-circuit: every relative import is declared local, so (a) reconcile_dependencies never adds it to `imported_deps` (line 286-287), making `referenced` False, and (b) detect_scope_conflicts emits it as a conflict. Note line 193 already applies `not _is_dependency_path(target)` when building `boundary`, but that same filter is NOT applied to `out_of_scope` at line 191 — hence boundarySuggestions is correctly empty while outOfScopeReferenced is polluted.

if target.startswith("."):
        return False
...
        out_of_scope.append(conflict)
        # A local (repo) source file imported by in-scope code is a boundary hint.
        if exists and not _is_dependency_path(target):
            boundary.append(ScopeConflict(
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Classify on the *resolved* path rather than on the raw import string: compute `resolved = _resolve_import(rel, imp)` first, then treat it as a dependency when `_is_dependency_path(resolved)` is true regardless of whether the import spelling was relative. That both keeps `lib/...` out of `outOfScopeReferenced` and lets `imported_deps` see the relative-spelled dependency import so `referenced` is correct.

---

### 58. [P0 scope-signoff] String-valued scope fields are iterated character-by-character instead of being rejected

**File:** `src/audit_core/phases/p0_scoping/manual_scoping.py:49`

**Claim.** String-valued scope fields are iterated character-by-character instead of being rejected, producing a sign-off record whose agreed in-scope set, assumptions, and out-of-scope acknowledgements are lists of single characters.

**Evidence.**

````
run_manual_scoping(repo, {"inScope": "src/Vault.sol"}) -> so.agreedInScope == ['s','r','c','/','V','a','u','l','t','.','s','o','l'] (verified; the log line even prints `inScope=13`). Likewise run_manual_scoping(repo, {"assumptions": "admin trusted", "outOfScope": "test/"}) -> assumptions == ['a','d','m','i','n',' ',...] and outOfScopeAcknowledgements == [item='t', item='e', item='s', item='/'] (verified). A hand-written or platform-exported scope.json with a single-string inScope is exactly the malformed-input case the sibling 0B module guards against — semi_automated_scoping.py:367-371 does `if isinstance(raw_in_scope, list) else []` and tests/test_semi_automated_scoping.py::test_non_list_inscope_and_deps_no_crash pins it. 0C has no such guard and no such test. The corrupted agreedInScope is then written to scope-signoff.json as the frozen audit surface and passes validate.py (it is still a list of strings).

agreed = [s for s in (scope.get("inScope") or []) if isinstance(s, str)]
...
    for a in scope.get("assumptions") or []:
        if isinstance(a, str) and a not in combined_assumptions:
...
    for item in scope.get("outOfScope") or []:
        if isinstance(item, str):
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add a list guard mirroring semi_automated_scoping.py:367-371, e.g. a helper `def _as_str_list(v): return [s for s in v if isinstance(s, str)] if isinstance(v, list) else []` and use it for inScope, assumptions, and outOfScope (intake_readiness.py already has an `_as_list` helper in this same package that could be reused).

---

### 59. [P0 scope-signoff] `scope or {}` / `conflicts or {}` only rescue falsy values

**File:** `src/audit_core/phases/p0_scoping/manual_scoping.py:43`

**Claim.** `scope or {}` / `conflicts or {}` only rescue falsy values, so a non-dict scope.json (or a non-dict `target`/`engagement` sub-object) raises AttributeError instead of degrading — the exact degradation the sibling 0B module guards and tests.

**Evidence.**

````
Three verified crashes, all reachable through the shipped CLI/MCP wiring because cli.py:_load_json (line 20-33) and mcp_server.py:_load_json_file (line 47-53) both `return json.loads(...)` with no isinstance check despite a `-> dict` annotation: (1) scope.json containing a top-level JSON array, e.g. `["src/A.sol"]` -> run_manual_scoping raises `AttributeError: 'list' object has no attribute 'get'` at line 49; (2) a scope-conflicts.json that is a top-level array -> same AttributeError at line 81; (3) scope.json = {"target": "0xdeadbeef"} (target written as a bare commit string rather than an object) -> `scope.get("target", {}) or {}` evaluates to the truthy string "0xdeadbeef", so line 52 raises `AttributeError: 'str' object has no attribute 'get'`. The same applies to `engagement` at line 88. The 0B counterpart handles this explicitly (semi_automated_scoping.py:364-365 `if not isinstance(scope, dict): scope = {}`) and is pinned by tests/test_semi_automated_scoping.py::test_non_dict_scope_no_crash.

scope = scope or {}
    conflicts = conflicts or {}
...
    resolved_commit = commit or (scope.get("target", {}) or {}).get("commit", "")
...
    resolved_client = client or (scope.get("engagement", {}) or {}).get("client", "")
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Replace with `scope = scope if isinstance(scope, dict) else {}` and `conflicts = conflicts if isinstance(conflicts, dict) else {}`, and guard the nested reads, e.g. `tgt = scope.get("target"); resolved_commit = commit or (tgt.get("commit", "") if isinstance(tgt, dict) else "")`. Same for `engagement`.

---

### 60. [P0 scope-signoff] The three manual levers that implement sub-phase 0C.2 (`agreed_in_scope`, `assumptions`

**File:** `src/audit_core/phases/p0_scoping/manual_scoping.py:35`

**Claim.** The three manual levers that implement sub-phase 0C.2 (`agreed_in_scope`, `assumptions`, `out_of_scope_acks`) are exposed by neither the CLI subcommand nor the MCP tool, so the manual-tier phase's manual inputs are unreachable from every shipped interface.

**Evidence.**

````
The module docstring declares "0C.2 — Out-of-scope acknowledgements + assumptions" as a deliverable, and run_manual_scoping accepts `agreed_in_scope`, `assumptions`, and `out_of_scope_acks` (each supporting per-item `reason`/`assumption`). But cli.py:8920-8937 registers only --scope/--conflicts/--client/--auditor/--date/--commit/--output-dir, and cli.py:5686-5691 calls run_manual_scoping without any of the three; mcp_server.py:4644-4665 likewise exposes only repo/output_dir/client/auditor/date/commit. Consequence: an auditor cannot record a single explicit out-of-scope carve-out with a justification, nor override the auto-derived agreed scope, nor add an engagement assumption — every OutOfScopeAck in a real run is auto-generated with `assumption: ""`. The sibling manual-tier phase does support this: cli.py:5615-5618 exposes p10's manual levers as inline JSON via `_parse_json_arg` (`--escalation`, `--re-audit-workflow`).

agreed_in_scope: list[str] | None = None,
    assumptions: list[str] | None = None,
    out_of_scope_acks: list[dict] | None = None,
# vs cli.py:5686-5691
    result = run_manual_scoping(
        r, scope,
        conflicts=conflicts,
        client=args.client or "", auditor=args.auditor or "",
        date=args.date or "", commit=args.commit or "",
        output_dir=p0_dir,
    )
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add `--agreed-in-scope`, `--assumptions`, and `--out-of-scope-acks` as inline-JSON CLI args parsed with the existing `_parse_json_arg` helper (following the p10 `--escalation` pattern at cli.py:5615-5618), and mirror them as `agreed_in_scope: str | None` / `assumptions: str | None` / `out_of_scope_acks: str | None` JSON-string params on the MCP `scope_signoff` tool to keep parity.

---

### 61. [P0 scope-conflicts] `_within_repo` blocks `..` and absolute paths but never resolves symlinks

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:47`

**Claim.** `_within_repo` blocks `..` and absolute paths but never resolves symlinks, so its documented containment guarantee ("stat/read of scope- and import-derived paths stays contained to the repo") does not hold.

**Evidence.**

````
Verified two escapes on a temp repo. (1) File symlink: `src/link.sol` is a symlink to /outside/secret.sol (content: `import "./LEAKED_SECRET.sol";`). `_within_repo(repo, "src/link.sol")` returns the path (not None), `is_file()` follows the link to True, and `read_text()` reads the out-of-tree file — the derived string lands in the artefact as `{'referencedFile': 'src/LEAKED_SECRET.sol', 'referencedBy': ['src/link.sol']}`. (2) Directory symlink: `src/ext -> /outside`, inScope entry `src/ext/secret.sol` -> same result. scope.json is semi-untrusted input (per CLAUDE.md an audit begins from a bounty-competition-supplied scope), and this module reads whatever it lists. The sibling module in the same package already defends against exactly this: target_profile.py:193-198 does `resolved = candidate.resolve()` then `if not resolved.is_relative_to(repo_root): continue` (#1749).

def _within_repo(repo: Path, rel: str) -> Path | None:
    """Join *rel* under *repo*, refusing untrusted paths that are absolute or
    escape the repo tree (``../…``). Returns ``None`` when the path is unsafe, so
    stat/read of scope- and import-derived paths stays contained to the repo."""
    ...
    return repo / norm
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Resolve and re-check before returning: `p = (repo / norm); try: rp = p.resolve() except OSError: return None; if not rp.is_relative_to(repo.resolve()): return None; return p` — matching target_profile._resolve_source_files.

---

### 62. [P0 intake] The Rust/Soroban runnable-tests check requires a Cargo.toml at the repo root

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:263`

**Claim.** The Rust/Soroban runnable-tests check requires a Cargo.toml at the repo root, so a Soroban repo whose crates live in sub-directories fails the BLOCKING "runnable tests" gate even though scope_recon classifies it as soroban and `cargo test` runs.

**Evidence.**

````
Repo layout contracts/token/Cargo.toml (with soroban-sdk) + contracts/token/src/lib.rs containing `#[cfg(test)] mod t { #[test] fn a(){} }`, no root Cargo.toml — the standard Soroban multi-contract workspace-less layout. Verified: scope_recon.detect_framework -> "soroban" (it rglobs for Cargo.toml and matches sub-crates), _has_rust_tests -> True (it walks the whole repo), but _has_runnable_tests -> False because (repo/"Cargo.toml").is_file() is False. compute_readiness then returns gate="fail" with blockingGaps=['runnable tests — Phase 1 depends on a runnable env'], and run_intake sets notes="readiness gate FAIL — do not start the clock". The engagement is spuriously blocked, directly contradicting this line's own comment.

# Rust / Soroban: a Cargo manifest plus a `cargo test` suite ... Phase 0 fully supports Soroban, so a passing cargo-test
    # target must not fail the runnable-tests gate. (#890)
    if (repo / "Cargo.toml").is_file() and _has_rust_tests(repo):
        return True
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Detect the manifest the same way scope_recon._is_soroban_project does — any non-vendored Cargo.toml anywhere under the repo (e.g. `any(_walk_suffix(repo, "Cargo.toml"))` with target/.cargo/node_modules excluded) — instead of the root-only is_file() check. The same root-only assumption affects the EVM branch for monorepos with contracts/foundry.toml.

---

### 63. [P0 MCP] The MCP engagement_terms tool hard-codes terms_input=None and exposes no parameter

**File:** `src/audit_core/mcp_server.py:470`

**Claim.** The MCP engagement_terms tool hard-codes terms_input=None and exposes no parameter for it, so the CLI's `--input` capture path has no MCP equivalent and the RoE gate — and therefore intake's blocking "signed terms" item — can never pass in a pure-MCP run.

**Evidence.**

````
Drive Phase 0 entirely through the MCP surface as CLAUDE.md prescribes: call mcp__audit-core__engagement_terms then mcp__audit-core__intake. engagement_terms always constructs EngagementTerms() with every field at its default (signedBeforeTechnicalWork=False, nda.signed=False, disclosure.policy=""), so compute_roe_gate always returns ("fail", 4 gaps) and engagement-terms.json is written with signedBeforeTechnicalWork=false. intake then reads that file and its blocking "signed terms" check can never pass, so the Phase 0.9 readiness gate is permanently "fail" over MCP regardless of the real engagement. The CLI reaches gate="pass" via `audit-core engagement-terms <repo> --input roe.json`; there is no tool argument that does the same.

result = run_engagement_terms(scope, None, effort, intake, output_dir=p0)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add an optional `terms_input: str | None = None` (inline JSON, parsed like the CLI's --input) or `terms_file: str | None` parameter to the engagement_terms MCP tool and pass it through, matching the CLI subcommand's argument surface. Consider the same for intake's `--terms`.

---

### 64. [P0 intake] _locked_commit accepts ordinary moving branch names as pinned revisions because _TAG_RE is applied

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:316`

**Claim.** _locked_commit accepts ordinary moving branch names as pinned revisions because _TAG_RE is applied with .search() to the branch field, so anything ending in a number counts as a tag.

**Evidence.**

````
scope.json target = {"commit": "", "branch": "audit-2024"} (the common hand-written form: "audit the audit-2024 branch"). Verified: _TAG_RE.search matches the trailing "-2024", _locked_commit returns True, and the blocking 'locked commit' item passes with detail "an exact SHA/tag, not 'latest main'" — precisely the case the gate exists to catch. Also verified True for "feature/issue-123", "sprint-3", "release/v2", "hotfix-1", "chore/bump-openzeppelin-5", "2024-q1-branch" — all moving branches. The existing tests only cover "v1.2.3" and "main", so the false-positive class is untested.

_TAG_RE = re.compile(r"(?:^|[\-_/])v?\d+(?:[.\-]\w+)*$")
...
    branch = _as_str(target.get("branch")).strip().lower()
    return bool(_TAG_RE.search(branch))
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Require a release-tag shape rather than "ends in a number": anchor with fullmatch on an optional release-ish prefix, e.g. r'(?:v|release[-/]v?|audit[-/]v?)?\d+(?:\.\d+){1,3}(?:[-.]\w+)*' , so v2.0.0 / release-1.0 / audit/v3 still pass while feature/issue-123 and sprint-3 do not. Better still, only honour the branch field when scope records that the ref is a tag (git rev-parse --verify refs/tags/<branch>).

---

### 65. [P0 intake] Spec discovery only applies the case-insensitive name match to .md files

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:164`

**Claim.** Spec discovery only applies the case-insensitive name match to .md files, so a capitalised non-markdown spec (Whitepaper.pdf, Specification.pdf, Design.rst) is invisible and fails the spec gate.

**Evidence.**

````
A repo with 20 in-scope contracts (complex_system=True, so 'spec/whitepaper' is BLOCKING) whose spec is docs/Whitepaper.pdf. Verified _has_spec -> False: the globs are case-sensitive ("whitepaper*" and "SPEC*" but not "Whitepaper*"), the root *.md pass and the docs/ pass are restricted to .md, so the PDF is never seen. The readiness gate returns "fail" with blockingGaps=['spec/whitepaper — spec-drift review needs a spec to drift from'] and run_intake stamps "do not start the clock" on a target that has a whitepaper. Same verified miss for docs/Specification.pdf and docs/Design.rst (Sphinx docs); lowercase docs/whitepaper.pdf works only by accident of the case-sensitive glob.

_SPEC_GLOBS = ("whitepaper*", "spec*", "SPEC*", "*.spec.md", "docs/spec*")
...
    docs = repo / "docs"
    if docs.is_dir():
        for md in _walk_suffix(docs, ".md"):
            if _SPEC_DOC_NAME_RE.search(md.stem):
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Drop the case-sensitive glob list in favour of a single walk that applies _SPEC_DOC_NAME_RE to the stem of every doc-ish file (.md, .rst, .adoc, .txt, .pdf, .html) at the repo root and under docs/ — that is already how the .md path works and it removes the SPEC*/spec* duplication at the same time.

---

### 66. [P0 intake] _has_diagram counts any .png/.svg anywhere in the repo as an architecture diagram

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:191`

**Claim.** _has_diagram counts any .png/.svg anywhere in the repo as an architecture diagram, so a logo satisfies the check and suppresses the class-36 "no architecture documentation" finding.

**Evidence.**

````
A repo whose only image is assets/logo.png: verified _has_diagram -> True, so the 'architecture diagram' readiness item passes. process_defect_scan._READINESS_ROWS maps that exact item name to row 36.2 ("no system-architecture documentation provided — roles, trust assumptions and component interactions are undocumented") and readiness_findings only emits a row when the item did NOT pass, so a target with zero architecture documentation never gets the 36.2 finding. Combined with the vendored-dir issue above, a dependency's badge SVG has the same effect.

def _has_diagram(repo: Path) -> bool:
    if any(_walk_suffix(repo, *_DIAGRAM_EXT)):
        return True
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Require the image to look like documentation rather than branding: restrict the image sweep to docs/ (and images referenced from a markdown file there), and/or require the filename to match an architecture-ish pattern (architecture|diagram|flow|overview|design|sequence). Keep the ```mermaid fallback as-is, and exclude vendored dirs.

---

### 67. [P0 engagement-source] Platform detection uses an unanchored substring test against the host

**File:** `src/audit_core/phases/p0_scoping/engagement_source.py:74`

**Claim.** Platform detection uses an unanchored substring test against the host, so any lookalike domain that merely contains a platform host is misclassified as that platform.

**Evidence.**

````
detect_platform('https://code4rena.com.evil.io/x') returns 'code4rena'; detect_platform('https://notcantina.xyz/x') returns 'cantina'; detect_platform('https://fake-code4rena.com/x') returns 'code4rena'; detect_platform('https://cantina.xyz.attacker.net/comp') returns 'cantina'. All four verified by running the real function. The slug is written to scope.source.platform and back-filled into scope.engagement.platform (line 145), which is the key p7 severity reads to pick the platform severity rubric (semi_automated_calibration.py:950, automated_severity_prep.py:814, manual_severity_judgment.py:600) and p8 uses for the disclosure policy (disclosure_policy.py:128). So a phishing/typosquat competition link silently selects the wrong severity rubric and the wrong disclosure policy for the whole engagement.

for needle, slug in _PLATFORM_HOSTS:
        if needle in host:
            return slug
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Match on a host-label boundary rather than a bare substring: `if host == needle or host.endswith('.' + needle)` (after stripping any ':port'). That still lets 'audits.sherlock.xyz' hit the 'sherlock.xyz' entry while rejecting 'code4rena.com.evil.io' and 'notcantina.xyz'.

---

### 68. [P0 engagement-source] record_engagement_source unconditionally replaces scope['source']

**File:** `src/audit_core/phases/p0_scoping/engagement_source.py:134`

**Claim.** record_engagement_source unconditionally replaces scope['source'], so the documented two-step workflow (record the competition link first, record the resolved repo link once found) erases competitionUrl and platform.

**Evidence.**

````
Exactly the flow CLAUDE.md prescribes ('Given only a competition link, fetch the page ... to read the in-scope repository and clone it'). Step 1: `run_engagement_source({}, 'https://cantina.xyz/competitions/abc', '')` -> source = {competitionUrl: 'https://cantina.xyz/competitions/abc', platform: 'cantina', repositoryUrl: ''}. Step 2, after the agent resolves the repo: `run_engagement_source(step1_scope, '', 'https://github.com/O/R')` -> source = {competitionUrl: '', platform: '', repositoryUrl: 'https://github.com/O/R'}. Verified by execution. The competition URL and platform are gone from the source block, so intake_readiness.build_questionnaire emits an empty bountyCompetitionUrl/platform, scope_recon._merge_prior_source carries the now-blank values forward, and the rendered 'Engagement Source' section loses the provenance that is the module's entire purpose. Same clobber via the CLI (`audit-core engagement-source <repo> --repo-url ...` after a competition-only run) and via the MCP tool.

scope["source"] = {
        "competitionUrl": src.competitionUrl,
        "platform": src.platform,
        "repositoryUrl": src.repositoryUrl,
    }
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Merge field-by-field instead of replacing: read the existing `scope.get('source')` dict and write each of competitionUrl / platform / repositoryUrl only when the newly-supplied value is non-empty (or when the stored one is empty), mirroring the non-destructive back-fill already used for engagement.platform and target.repository just below.

---

### 69. [P0 target-profile] previousAuditsAvailable is set from list length alone

**File:** `src/audit_core/phases/p0_scoping/target_profile.py:256`

**Claim.** previousAuditsAvailable is set from list length alone, so the shipped scope.json template's single all-blank previousAudits placeholder flips it to True and applies a 0.8x reducing factor to the effort estimate.

**Evidence.**

````
`audit-core init <repo>` copies src/audit_core/json/p0_scoping/scope.json verbatim (init.py:51 shutil.copy2) into audit-output/p0_scoping/scope.json; that template contains `"previousAudits": [{"auditor": "", "date": "", "url": "", "reportPath": ""}]` — a one-element list of empty strings. Running `audit-core target-profile <repo>` next loads that file (cli.py:580) and detect_selection_criteria sets previousAuditsAvailable=True even though zero audits exist. Verified end-to-end: init_output then run_target_profile prints `previousAudits=True`, and effort_estimation._codebase_factors(profile.to_dict()) then returns [(0.8, 'well-documented-prior-audits')] — a 20% across-the-board underestimate of every segment's review days, which can flip effort-estimate's coverageGate to PASS on an engagement that is actually under-staffed. Note intake_readiness.build_questionnaire already filters these blanks (`if isinstance(a, dict) and a.get('url')`), confirming blank placeholder entries are meant to be ignored.

prev_audits = scope.get("previousAudits", [])
    criteria.previousAuditsAvailable = (
        isinstance(prev_audits, list) and len(prev_audits) > 0
    )
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Count only entries that carry content, e.g. `criteria.previousAuditsAvailable = isinstance(prev_audits, list) and any(a for a in prev_audits if (isinstance(a, dict) and any(str(v).strip() for v in a.values())) or (isinstance(a, str) and a.strip()))`.

---

### 70. [P0 target-profile] The zk protocol pattern matches `merkle_?proof`

**File:** `src/audit_core/phases/p0_scoping/target_profile.py:30`

**Claim.** The zk protocol pattern matches `merkle_?proof`, so any contract using OpenZeppelin's ubiquitous MerkleProof library is classified as a ZK protocol.

**Evidence.**

````
A stock Merkle airdrop/allowlist distributor — `import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";` plus `function claim(..., bytes32[] calldata merkleProof)` and `MerkleProof.verify(merkleProof, merkleRoot, node)` — with scope `{"target": {"framework": "foundry"}, "inScope": ["src/MerkleDistributor.sol"]}` returns protocolType 'zk' (verified by execution; `merkle_?proof` is case-insensitive so it matches 'MerkleProof' and 'merkleProof', and it is the only pattern that hits). run_target_profile then emits priorityObjectives ['1','5','9','11'] — the ZK/circuit attacker objectives — steering later-phase review lanes at proof-system soundness for a contract that contains no proof system at all, and suppressing the honest 'could not auto-detect' fallback that would have prompted a manual --protocol-type.

("zk", re.compile(
        r"Verifier|IVerifier|verify_?proof|snark|plonk|groth16|circom"
        r"|zk[_-]?proof|ZKP|merkle_?proof",
        re.IGNORECASE,
    )),
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Drop `merkle_?proof` from the zk alternation (a Merkle inclusion proof is not a ZK proof), or require it to co-occur with a genuine ZK signal (snark/plonk/groth16/circom/verifying-key) before it contributes zk hits.

---

### 71. [P0 validate] `validate` iterates the shipped templates rather than the artifacts on disk

**File:** `src/audit_core/validate.py:106`

**Claim.** `validate` iterates the shipped templates rather than the artifacts on disk, so the 5 Phase-0 artifacts with no template (engagement-terms, intake, sbom, deployment-set, effort-estimate) are neither validated nor counted — a structurally broken artifact yields a clean "No schema or cross-phase issues found" report.

**Evidence.**

````
Run a full Phase 0 (all 11 p0 tools), then corrupt the un-templated outputs, e.g. `deployment-set.json = {"chains": "oops", "onchainProbed": "yes"}`, `sbom.json = {"lockfiles": {"a": 1}}`, `effort-estimate.json = {"segments": "nope"}`, `intake.json = {"documentationReadiness": []}`, `engagement-terms.json = {"nda": "unsigned"}`. Reproduced on a freshly `init_output`'d tree: `format_report(validate_audit_output(out))` prints `Artefacts present: 55/55` and `No schema or cross-phase issues found. ✓` with all five broken files sitting in p0_scoping/. The identical `chains: "oops"` shape in the *templated* scope.json is correctly flagged as an error, so the difference is purely template presence. The same blind spot exists in `manifest.collect_phase_artefacts` (line 196), so run-manifest.json also reports p0 as 6/6 when 11 artifacts were produced. This contradicts docs/artifacts.md, which states `validate` "checks each artifact against its golden template shape" — I confirmed ~50 of ~105 produced artifacts pipeline-wide have no template (p0: 5, p1: 10, p2: 12, p6: 8), so "each artifact" is false for roughly half the pipeline.

for phase in PHASE_DIRS:
        tdir = templates / phase
        if not tdir.is_dir():
            continue
        for tmpl in sorted(tdir.glob("*.json")):   # <-- drives off templates, not artifacts
            expected += 1
            rel = f"{phase}/{tmpl.name}"
            out_path = output_dir / phase / tmpl.name
            if not out_path.exists():
                continue  # a not-yet-run phase is normal; not an issue
            present += 1
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Two parts. (a) Close the p0 gap by adding the five missing templates (json/p0_scoping/engagement-terms.json, intake.json, sbom.json, deployment-set.json, effort-estimate.json) generated from `EngagementTerms()/Intake()/Sbom()/DeploymentSet()/EffortEstimate().to_dict()` — the 6 existing templates are already exactly their dataclass defaults, so a small generator + a test asserting `template == asdict(model())` would keep all of them honest. (b) Also walk `output_dir/<phase>/*.json` and emit a `warning` ValidationIssue for any artifact with no template, so an unvalidated (or typo-named) artifact is a recorded decision rather than invisible; and stop claiming "each artifact" in docs/artifacts.md until (a) covers the whole pipeline.

---

### 72. [P0 render] `_render_scope` dereferences `d["engagement"]` and `d["target"]` without the present-but-null guard

**File:** `src/audit_core/render.py:111`

**Claim.** `_render_scope` dereferences `d["engagement"]` and `d["target"]` without the present-but-null guard it applies to `d["source"]`, so the Phase-0.0 `engagement_source` MCP tool — the very first step of an audit — raises AttributeError on a scope.json carrying `"engagement": null`.

**Evidence.**

````
`audit-output/p0_scoping/scope.json` (or a client-supplied `<repo>/scope.json`, which `_p0_load` falls back to) contains `{"engagement": null, "target": {"repository": "x"}, "inScope": []}`. Call the MCP tool `engagement_source(repo=..., competition_url="https://mybounty.example/x")` — a self-hosted/unrecognised bounty host, so `detect_platform` returns "". `record_engagement_source` only rewrites `engagement` when `src.platform` is truthy, so the null survives into the merged dict, which `_write_and_return` hands straight to `render("scope.json", ...)`. Reproduced end-to-end: the tool writes scope.json and then raises `AttributeError: 'NoneType' object has no attribute 'get'`; no scope.md is produced and the agent sees a failed tool call. `"target": null` (competition-only invocation) crashes identically at line 108. This is the one renderer reachable with a non-dataclass dict — every other p0 renderer only ever sees `to_dict()` output — and it violates the graceful-degradation contract the repo hardened everywhere else for exactly this shape (provenance_check `_as_dict` #1750, target_profile `_dict` #1749, manual_scoping's `(scope.get("target", {}) or {})`).

target = d.get("target", {})
    repo = target.get("repository", "")          # line 108: AttributeError on "target": null
    ...
    eng = d.get("engagement", {})
    kvs = [
        _kv("Client", eng.get("client")),        # line 113: AttributeError on "engagement": null
    ...
    source = d.get("source", {}) or {}           # line 122: guarded — the others are not
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Apply the same `or {}` / `_as_dict` guard used for `source` to `target` and `engagement` (`target = d.get("target") or {}`), and add scope.json to the `test_malformed_input_never_crashes` parametrisation that currently only covers remediation.json. The list-member dereferences in the same function (`actors`/`dependencies`/`previousAudits` entries, and `", ".join(a.get("powers", []))` which raises TypeError on `"powers": null`) have the same shape and should be guarded together.

---

### 73. [P0 roe] `run_engagement_terms` reads `scope["engagement"]` without the null guard every sibling Phase-0 module

**File:** `src/audit_core/phases/p0_scoping/rules_of_engagement.py:95`

**Claim.** `run_engagement_terms` reads `scope["engagement"]` without the null guard every sibling Phase-0 module applies, so a scope.json with `"engagement": null` aborts the tool instead of degrading.

**Evidence.**

````
A client-supplied `<repo>/scope.json` (the documented untrusted input — `_p0_load` falls back to the repo root) contains `{"engagement": null}`. `audit-core engagement-terms <repo>` — or the MCP `engagement_terms` tool — raises `AttributeError: 'NoneType' object has no attribute 'get'` at line 96 before any RoE artifact is written. Reproduced: `run_engagement_terms({"engagement": None}, None)` -> AttributeError. The contrast is direct: `manual_scoping.run_manual_scoping` handles the identical input fine because it writes `(scope.get("engagement", {}) or {}).get("client", "")`, and provenance_check/target_profile/intake_readiness all coerce via `_as_dict`. `{"target": null}` is safe here only because this module never reads `target`.

eng = scope.get("engagement", {})
    if eng.get("client"):                 # AttributeError when the key is present-but-null
        terms.notes = f"client: {eng['client']}"

# manual_scoping.py, same read, guarded:
    resolved_client = client or (scope.get("engagement", {}) or {}).get("client", "")
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add the module-local `_as_dict` coercer used by intake_readiness/provenance_check and route both untrusted reads through it: `eng = _as_dict(scope.get("engagement"))`, and likewise `_as_dict(intake).get("questionnaire")` on line 99 (which is currently protected only by the truthiness of `intake`, so `{"questionnaire": null}` -> `(None or {})` happens to work but `intake` being a list would still break `.get`).

---

### 74. [P0 MCP] The MCP `engagement_terms` tool hard-codes `terms_input=None` and exposes no parameter

**File:** `src/audit_core/mcp_server.py:470`

**Claim.** The MCP `engagement_terms` tool hard-codes `terms_input=None` and exposes no parameter for it, so the RoE answers the CLI accepts via `--input` are unreachable from MCP and the RoE gate can never be moved off "fail" through the MCP path.

**Evidence.**

````
Drive Phase 0 entirely through the MCP server (the documented primary path — CLAUDE.md: the pipeline is "designed to be driven by an LLM agent"). Call `engagement_terms(repo=...)` after the client returns signed terms. Because `terms_input` is `None`, `_merge` never runs, `terms.signedBeforeTechnicalWork`/`nda.signed`/`disclosure.policy`/`securityContact` stay at their defaults, and `compute_roe_gate` always returns `("fail", [4 gaps])` — permanently blocking the phase-0.8 gate no matter what the client signed. The same call from the CLI, `audit-core engagement-terms <repo> --input terms.json`, returns `roeGate == "pass"` (verified). CLI<->MCP parity is stated as a hard invariant of the repo, but phase_inputs.py declares no p0 spec at all, so tests/test_phase_inputs.py does not cover this tool and the divergence is untested.

# mcp_server.py
    result = run_engagement_terms(scope, None, effort, intake, output_dir=p0)

# cli.py _cmd_engagement_terms
    terms_input = _load_json(args.input_file, Path("/nonexistent"), None,
                             "engagement-terms input") if args.input_file else {}
    terms = run_engagement_terms(
        scope, terms_input or None, effort or None, intake or None,
        output_dir=p0)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Give the MCP tool an `input_file: str | None = None` (or a structured `terms: dict | None = None`) parameter and thread it into `run_engagement_terms`, mirroring the CLI's `--input`. Then add a `PhaseInputSpec` for `engagement_terms` (and the rest of p0) to phase_inputs.py so the existing parity test actually guards Phase 0.

---

### 75. [P0 CLI] `_load_json` / `_p0_load` are annotated `-> dict` but return whatever `json.loads` produces

**File:** `src/audit_core/cli.py:20`

**Claim.** `_load_json` / `_p0_load` are annotated `-> dict` but return whatever `json.loads` produces, so a non-object `scope.json` in the target repo root crashes four Phase-0 subcommands with an unhandled `AttributeError` traceback instead of degrading.

**Evidence.**

````
A contest repo ships its own `scope.json` at the repo root containing a JSON array, e.g. `["src/A.sol"]`. `_p0_load(args, args.scope, "scope.json", "scope.json")` falls through the p0 dir to the `repo / "scope.json"` fallback and returns that list. Verified by running each subcommand against a scratch repo with `printf '["src/A.sol"]' > scope.json`: `audit-core effort-estimate <repo>`, `engagement-terms <repo>`, `deployment-set <repo>` and `scope-signoff <repo>` all exit rc=1 with `AttributeError: 'list' object has no attribute 'get'` (e.g. effort_estimation.py:150 `_dict(scope.get("target"))`). `sbom`, `intake`, `target-profile` and `scope-conflicts` survive because their modules guard. The MCP `_upstream()` helper has the identical unguarded contract (`_load_json_file` -> `json.loads` typed `-> dict`).

def _load_json(explicit, primary, fallback, label) -> dict:
    for p in (explicit, primary, fallback):
        if p is not None and p.exists():
            try:
                return json.loads(p.read_text())   # may be a list/str/int
            except (json.JSONDecodeError, OSError) as exc: ...
    return {}

# mcp_server.py:46
def _load_json_file(path: Path) -> dict:
    ... return json.loads(path.read_text())
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** In both `_load_json` (cli.py) and `_load_json_file` (mcp_server.py), coerce the parsed value: `data = json.loads(...); return data if isinstance(data, dict) else {}` (warning on the CLI side that the artefact had a non-object top level). That restores the declared `dict` contract for every caller at once.

---

### 76. [P0 CLI] `scope-recon --since <ref>` silently narrows the in-scope set to zero when git cannot resolve the ref

**File:** `src/audit_core/cli.py:491`

**Claim.** `scope-recon --since <ref>` silently narrows the in-scope set to zero when git cannot resolve the ref, producing a valid-looking scope.json with `inScope: []` and exit code 0.

**Evidence.**

````
`audit-core scope-recon /repo --since v9.9.9-nope` (a typo'd tag, or a shallow clone that lacks the base commit, or no `git` binary). `changed_files()` returns `[]` on any non-zero git exit "so a bad ref degrades gracefully", `apply_diff_scope` then sets `scope.inScope = [p for p in original if p in set([])]` = `[]`. Verified on a scratch git repo: the emitted scope.json has `"inScope": []` with `"diffScope": {"since": "v9.9.9-nope", "changedFiles": [], "narrowedFrom": 1, "narrowedTo": 0}`, exit 0, nothing on stderr. Every downstream phase then reads an empty in-scope set and audits nothing, and the run looks clean.

cli.py _cmd_scope_recon:
    since = getattr(args, "since", None)
    if since:
        from audit_core.gitdiff import apply_diff_scope
        apply_diff_scope(scope, repo, since, getattr(args, "until", None), include_dependents=...)

gitdiff.py changed_files: `if result.returncode != 0: return []`
gitdiff.py apply_diff_scope: `scope.inScope = [p for p in original if p in effective_set]`
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from high

**Suggested fix.** Have `changed_files` distinguish "no changes" from "git failed" (return `None` on non-zero exit), record it in `diffScope` as a `degraded`/`gitError` flag, and make `_cmd_scope_recon` print a loud stderr warning (or `sys.exit`) when `--since` narrows the scope to zero files.

---

### 77. [P0 MCP] The `engagement_terms` MCP tool hard-codes `terms_input=None`

**File:** `src/audit_core/mcp_server.py:470`

**Claim.** The `engagement_terms` MCP tool hard-codes `terms_input=None`, so the RoE answers the CLI accepts via `--input` cannot be supplied over MCP — the RoE gate and the downstream intake readiness gate are permanently `fail` on the MCP-driven path.

**Evidence.**

````
An agent drives Phase 0 per `.claude/commands/audit.md` (MCP only) and calls `engagement_terms(repo)`. `run_engagement_terms` only fills the terms from `terms_input` (`if terms_input: _merge(terms, terms_input)`); with `None` nothing is merged, so `compute_roe_gate` returns `roeGate="fail"` and `signedBeforeTechnicalWork=False` (verified: `[0.8] roeGate=fail, blocking=4, signed=False`). `intake` then reads that artefact and gates on unsigned terms (`[0.9] readiness gate=fail, passed=0/8, blocking=3`). There is no MCP parameter that can flip it, and hand-editing engagement-terms.json is destroyed by the next `engagement_terms` call because the tool never reads its own prior output. The CLI path (`audit-core engagement-terms repo --input roe.json`) can.

mcp_server.py:470  `result = run_engagement_terms(scope, None, effort, intake, output_dir=p0)`
cli.py:703  `terms_input = _load_json(args.input_file, Path("/nonexistent"), None, "engagement-terms input") if args.input_file else {}`
cli.py:6247 `p_et.add_argument("--input", type=Path, default=None, dest="input_file", help="JSON of captured RoE answers to merge into the scaffold")`
rules_of_engagement.py:105 `if terms_input: _merge(terms, terms_input)`
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add a `terms_input: dict | None = None` (or `terms_input_path: str | None = None`) parameter to the `engagement_terms` MCP tool and pass it through, mirroring the CLI's `--input`; also read the existing engagement-terms.json as a merge base so an operator-edited artefact survives a re-run.

---

### 78. [P0 CLI] The `targets` / `multi-target` Phase-0M subcommand has no MCP tool

**File:** `src/audit_core/cli.py:671`

**Claim.** The `targets` / `multi-target` Phase-0M subcommand has no MCP tool, so `targets.json` can never be produced by the MCP-driven pipeline and is missing from the generated p0 completeness checklist and from `_ARTIFACT_MAP`.

**Evidence.**

````
A monorepo / multi-target engagement audited via `/audit` (which runs `set_phase("p0")` and works the generated `.claude/skills/p0-scope/checklist.md`) can never produce the cross-target roll-up: the checklist lists exactly 11 MCP tools and `targets` is not among them because no `@mcp.tool()` named `targets` exists. Verified: enumerating `build_parser(include_packs=False)` subcommands against `mcp_server._ALL_TOOLS` shows `targets`/`multi-target` present in the CLI and absent from MCP, while every other p0 subcommand has a tool. `targets.json` is also absent from `_ARTIFACT_MAP` (so `audit://targets.json` errors) and from the `Produces:` list in docs/phases.md, even though it has a validate template (`src/audit_core/json/p0_scoping/targets.json`), a renderer (`render.py:3869`) and a documented model (docs/artifacts.md:143).

cli.py:671  `def _cmd_targets(args): from audit_core.phases.p0_scoping.multi_target import build_targets`
cli.py:6206 `p_tg = sub.add_parser("targets", aliases=["multi-target"], help="Phase 0M — fold per-target scopes into a multi-target roll-up → targets.json")`
$ grep -n "build_targets\|targets.json" src/audit_core/mcp_server.py  → (no matches)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add an `async def targets(repo, scope_paths: list[str] | None = None, engagement: dict | None = None, output_dir=None, ctx=None)` MCP tool wrapping `build_targets` (defaulting to the p0 `scope.json` like the CLI), tag its docstring `Phase 0M` so `group_for` puts it in `p0`, add `targets.json` to `_ARTIFACT_MAP`, and re-run `.claude/skills/_generate_phase_checklists.py`.

---

### 79. [P0 validate] Five Phase-0 artifacts have no template under `src/audit_core/json/p0_scoping/`

**File:** `src/audit_core/validate.py:104`

**Claim.** Five Phase-0 artifacts have no template under `src/audit_core/json/p0_scoping/`, so `validate` never shape-checks them and both the `artefactsPresent` and `artefactsExpected` coverage numbers under-report Phase 0.

**Evidence.**

````
`_check_template_shapes` iterates `templates/<phase>/*.json` and only inspects output files that have a matching template. `json/p0_scoping/` contains only provenance.json, scope-conflicts.json, scope-signoff.json, scope.json, target-profile.json, targets.json — so effort-estimate.json, deployment-set.json, sbom.json, engagement-terms.json and intake.json are never validated and never counted. Verified: after running the p0 tools on a scratch repo, `audit-output/p0_scoping/` held 8 JSON artefacts but `validate_audit_output` reported `artefactsPresent: 3`. Consequence: if `Intake.to_dict()` ever emits `documentationReadiness` as a list instead of an object (the exact class of drift validate exists to catch), `/validate` and the `run_pipeline` between-phase validation both report 0 errors, and the operator sees a coverage number that silently omits 5 of 11 p0 producers.

for tmpl in sorted(tdir.glob("*.json")):
    expected += 1
    out_path = output_dir / phase / tmpl.name
    if not out_path.exists():
        continue  # a not-yet-run phase is normal
    present += 1

$ ls src/audit_core/json/p0_scoping/
provenance.json  scope-conflicts.json  scope-signoff.json  scope.json  target-profile.json  targets.json
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add canonical (empty-valued) templates for effort-estimate.json, deployment-set.json, sbom.json, engagement-terms.json and intake.json under `src/audit_core/json/p0_scoping/`, and add a test asserting every `_Artefact` model that a phase writes has a matching template file so the gap cannot reopen.

---

### 80. [P0 CLI] `scope-conflicts` and `scope-signoff` are the only two Phase-0 subcommands that skip the `repo.is_dir()`

**File:** `src/audit_core/cli.py:5641`

**Claim.** `scope-conflicts` and `scope-signoff` are the only two Phase-0 subcommands that skip the `repo.is_dir()` guard, so a typo'd repo path creates a directory tree and emits an empty artefact with exit code 0 instead of erroring.

**Evidence.**

````
`audit-core scope-conflicts /tmp/nosuch/repo` — verified: exit code 0, creates `/tmp/nosuch/repo/audit-output/p0_scoping/` plus a `raw/` subdir, and writes a fully-formed but empty `scope-conflicts.json` (`outOfScopeReferences: []`, `boundarySuggestions: []`). `audit-core scope-signoff /tmp/nosuch/repo` behaves identically. Every sibling p0 command (`target-profile`, `scope-recon`, `provenance-check`, `effort-estimate`, `sbom`, `deployment-set`, `targets`, `engagement-terms`, `intake`, `engagement-source`) exits 1 with `error: <path> is not a directory` for the same input. An operator who mistypes the path gets an artefact that reads as "no scope conflicts found" rather than an error.

def _cmd_scope_conflicts(args):
    repo: Path = args.repo.resolve()          # ← no is_dir() check
    output_dir = (args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR)

# contrast _p0_dir (cli.py:601):
def _p0_dir(args) -> tuple[Path, Path]:
    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Replace the hand-rolled resolution in `_cmd_scope_conflicts` and `_cmd_scope_signoff` with `repo, p0_dir = _p0_dir(args)` so all thirteen Phase-0 subcommands share the same guard and the same output-dir resolution.

---

### 81. [P0 sbom] `run_sbom`'s `provenance` parameter is never read

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:565`

**Claim.** `run_sbom`'s `provenance` parameter is never read, so the CLI's `sbom --provenance` flag and the MCP tool's upstream read of provenance.json are both dead wiring.

**Evidence.**

````
`audit-core sbom <repo> --provenance /path/to/provenance.json` produces byte-identical output to `audit-core sbom <repo>`: `_cmd_sbom` loads the artefact and passes it to `run_sbom(repo, scope, provenance, output_dir=p0)`, but the function body never references `provenance` — `grep -n provenance src/audit_core/phases/p0_scoping/sbom_ingestion.py` yields only the parameter declaration at line 565 and an unrelated docstring at line 299. The same holds on the MCP side (`provenance = _upstream(o, "p0_scoping", "provenance.json") or None`). Consequence: the submodule pins and vendored-dep verdicts provenance_check already computed are silently not cross-referenced into the SBOM, and an operator supplying `--provenance` believes they are.

def run_sbom(repo: Path, scope: dict | None = None, provenance: dict | None = None, *, output_dir: Path | None = None) -> Sbom:
    """Build sbom.json — pinned-version manifest + unpinned/advisory flags."""
    _log("starting SBOM / lockfile ingestion")
    sbom = Sbom()
    sbom.lockfiles = find_lockfiles(repo)
    ...   # `provenance` never appears again in the function

cli.py:648-650  provenance = _p0_load(args, args.provenance, "provenance.json", "provenance.json"); sbom = run_sbom(repo, scope, provenance, output_dir=p0)
mcp_server.py:446  provenance = _upstream(o, "p0_scoping", "provenance.json") or None
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Either consume `provenance` (e.g. cross-reference `provenance.submodules` pins / `vendoredDeps` against `sbom.submodules` and `sbom.unpinned`), or delete the parameter along with the CLI `--provenance` flag and the MCP `_upstream` read so the wiring stops advertising a cross-check that does not happen.

---

### 82. [P0 CLI] In `_cmd_targets`, a nonexistent `--engagement` path becomes an explicit *empty* override that blanks

**File:** `src/audit_core/cli.py:688`

**Claim.** In `_cmd_targets`, a nonexistent `--engagement` path becomes an explicit *empty* override that blanks the engagement metadata instead of falling back to the inherited block — and a nonexistent `--scope` path silently drops that target from the roll-up.

**Evidence.**

````
Verified: with a scope file whose `engagement` block is `{client: Acme, type: audit, platform: cantina, startDate: 2026-01-01, endDate: 2026-02-01}`, `audit-core targets /tmp/tgt --scope /tmp/tgt/a.json` emits that engagement correctly; adding `--engagement /tmp/tgt/typo.json` (a path that does not exist) emits `engagement: {client: "", type: "", platform: "", startDate: "", endDate: ""}` with exit 0 and nothing on stderr. `_load_json` returns `{}` for a missing file without warning, and `_engagement(scopes, override)` treats `{}` as "override present" because it tests `override is not None`. The same silence applies to `--scope /path/typo.json`: `if data:` is false so the target is dropped, and `audit-core targets repo --scope typo.json` writes an empty targets.json (zero targets) with exit 0.

cli.py:686-689
    engagement = None
    if args.engagement:
        engagement = _load_json(args.engagement, args.engagement, None, "engagement")

multi_target.py:342
    src = override if override is not None else (scopes[0].get("engagement", {}) if scopes else {})

cli.py:680-684
    for sp in scope_paths:
        data = _load_json(sp, sp, None, f"scope ({sp})")
        if data:
            scopes.append(data)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** `sys.exit(f"error: --engagement file not found: {path}")` (and likewise for each `--scope` path) when an explicitly supplied path does not exist; explicit user-supplied paths should be hard errors, unlike the implicit p0/repo-root fallbacks. Alternatively pass `engagement or None` so an unreadable file falls back to inheritance.

---

### 83. [P0 MCP] The `run_pipeline` MCP tool defaults to `skip_tools=True` and `keep_going=True` while the CLI `run`

**File:** `src/audit_core/mcp_server.py:256`

**Claim.** The `run_pipeline` MCP tool defaults to `skip_tools=True` and `keep_going=True` while the CLI `run` subcommand defaults both to False, and the MCP tool omits the CLI's `--only` phase selector.

**Evidence.**

````
An agent calls `run_pipeline(repo)` per the tool docstring ("Run the automated pipeline (phases 0→3) end to end"). Because `skip_tools` defaults to True, `_run_step` appends `--skip-tools` for every command in `_SKIP_TOOLS_CMDS` — scope-recon's git metadata, provenance-check's build verification, and standard-static-analyzers' Slither/Aderyn/Mythril runs are all suppressed — so the MCP-driven sweep produces a materially thinner audit than `audit-core run <repo>`, and the docstring says nothing about it. `keep_going=True` additionally means the MCP result never sets `aborted`, so a failing Phase-0 step does not stop the sweep. `--only <phase>` has no MCP equivalent, so a single-phase re-run must be emulated with from_phase == to_phase.

mcp_server.py:256-263
def run_pipeline(repo: str, output_dir: str | None = None, skip_tools: bool = True, keep_going: bool = True, from_phase: int = 0, to_phase: int = 3) -> dict:

cli.py:6009-6017
    p_run.add_argument("--skip-tools", action="store_true", help="Skip external tool invocations in each phase")
    p_run.add_argument("--keep-going", action="store_true", help="Continue past a failed phase instead of aborting")
    p_run.add_argument("--only", type=int, default=None, dest="only_phase", choices=[0, 1, 2, 3], ...)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Align the MCP defaults with the CLI (`skip_tools=False, keep_going=False`) — or, if the MCP defaults are deliberate, say so explicitly in the tool docstring — and add an `only: int | None = None` parameter forwarded to `run_pipeline(..., only=only)`.

---

### 84. [P0 tests] `tests/test_manual_scoping.py` (5 tests, 63 lines) has no malformed-scope test

**File:** `tests/test_manual_scoping.py:11`

**Claim.** `tests/test_manual_scoping.py` (5 tests, 63 lines) has no malformed-scope test — `run_manual_scoping` crashes on a non-dict `target`/`engagement` — and leaves the `out_of_scope_acks` and `output_dir` parameters entirely unexercised.

**Evidence.**

````
Executed: `run_manual_scoping(repo, {"target": "abc"})` raises `AttributeError: 'str' object has no attribute 'get'` at manual_scoping.py:52; `{"target": ["x"]}` and `{"engagement": "Acme"}` raise the same (line 88). The `or {}` idiom used there only rescues `None`, not a scalar/list, and every other p0 module coerces with `isinstance`. Separately, the `out_of_scope_acks` parameter (lines 71-75) — the only way a caller supplies explicit acknowledgements — has no test at all: a regression that dropped the `isinstance(a, str)` branch, or the `_add_ack` dedupe guard at line 67, would ship silently. I confirmed the intended behaviour manually (`out_of_scope_acks=[{"item":"x","reason":"r"}, "y", {"item":"x"}]` → 2 acks, dup collapsed) — nothing asserts it. `output_dir` (line 100, `save_raw` of the sign-off summary) is likewise never exercised. Coverage: lines 67, 72-75, 101 all unexecuted (86%, second-weakest p0 module).

manual_scoping.py:52 — `resolved_commit = commit or (scope.get("target", {}) or {}).get("commit", "")`
manual_scoping.py:88 — `resolved_client = client or (scope.get("engagement", {}) or {}).get("client", "")`
manual_scoping.py:65-75 — `_add_ack` + the `out_of_scope_acks` dict/str branches, all uncovered.
The test file's only scope shapes are `{}`, `{"engagement": {"client": "Acme"}}`, `{"inScope": ["x"]}` and one fully-formed dict.
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add `test_manual_scoping_malformed_scope_no_crash` asserting `run_manual_scoping(tmp, {"target": "abc"})`, `{"target": ["x"]}` and `{"engagement": "Acme"}` return an unsigned `ScopeSignoff`; add a test for `out_of_scope_acks` mixing dicts, bare strings, an empty item and a duplicate (asserting dedupe); add a test that `output_dir=…` writes `raw/scope-signoff-summary.txt`. Fix the module with the same `_as_dict` coercer the other p0 modules use.

---

### 85. [P0 tests] `test_run_deployment_set_tolerates_malformed_scope_and_intake` covers malformed `scope.chains`

**File:** `tests/test_deployment_enumeration.py:360`

**Claim.** `test_run_deployment_set_tolerates_malformed_scope_and_intake` covers malformed `scope.chains` and `intake`, but not malformed `scope.inScope` — which `detect_source_shapes` turns into paths unguarded, crashing `run_deployment_set`.

**Evidence.**

````
Executed: `run_deployment_set(repo, {"inScope": [123]})` raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'int'` at deployment_enumeration.py:127; `{"inScope": [None]}` raises the same. The existing robustness test at line 360 explicitly hardens the neighbouring untrusted fields — non-dict `chains` entries, non-dict `addresses`, non-dict `questionnaire`, non-list `deploymentTargets` — establishing the intent that a malformed scope.json degrades. `inScope` is the one field it misses, and it is exactly the field consumed by the p0.6 source-shape scan. A scope.json whose `inScope` array carries a null (trivially produced by a JSON template with a missing entry) aborts Phase 0.6 entirely instead of degrading.

deployment_enumeration.py:124-127 —
    in_scope = scope.get("inScope", [])
    files: list[Path] = []
    if in_scope:
        files = [repo / f for f in in_scope]
Compare the same function's own defensive line 137 (`p = f if isinstance(f, Path) else Path(f)`) which guards the type AFTER the crash already happened, and target_profile.py:190-192 which drops non-strings before the join.
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Extend the existing test at line 360 with `scope["inScope"] = [123, None, "src/Proxy.sol"]` and assert `run_deployment_set` returns a `DeploymentSet` whose factories/proxy detection still saw `src/Proxy.sol`. Fix `detect_source_shapes` with `files = [repo / f for f in in_scope if isinstance(f, str)]`.

---

### 86. [P0 tests] `parse_remappings` is only tested through `remappings.txt`

**File:** `tests/test_phase0_expansion.py:195`

**Claim.** `parse_remappings` is only tested through `remappings.txt`; the `foundry.toml` remappings-array branch is never executed, so a regression there yields zero remappings for the common foundry-only layout undetected.

**Evidence.**

````
`test_parse_remappings_flags_submodule` writes only `remappings.txt`. Coverage confirms sbom_ingestion.py lines 153-156 (the `re.findall(r'["\']([^"\']+)["\']', m.group(1))` loop that parses `remappings = [...]` out of foundry.toml) never execute in the whole p0 suite. I verified the branch works today: a repo with only `foundry.toml` containing `remappings = ["@oz/=lib/openzeppelin-contracts/contracts/"]` yields `Remapping(prefix='@oz/', target='lib/…', resolvesToSubmodule=True)`. Break the `remappings\s*=\s*\[(.*?)\]` regex (e.g. drop `re.DOTALL`, which is needed for the near-universal multi-line array form) and `sbom.remappings` silently becomes `[]` for every Foundry project that declares remappings inline — the compiler's real import resolution is then invisible to the SBOM, which is the stated purpose of the function.

sbom_ingestion.py:148-156 —
    ft = repo / "foundry.toml"
    if ft.is_file():
        text = ft.read_text(errors="replace")
        m = re.search(r"remappings\s*=\s*\[(.*?)\]", text, re.DOTALL)
        if m:
            for raw in re.findall(r'["\']([^"\']+)["\']', m.group(1)):
                if "=" in raw: …
Coverage line list for sbom_ingestion.py includes 153-156.
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add `test_parse_remappings_from_foundry_toml` writing a multi-line `remappings = [\n "@oz/=lib/openzeppelin-contracts/contracts/",\n "forge-std/=lib/forge-std/src/",\n]` and asserting both entries parse with `resolvesToSubmodule is True`, plus a test that `remappings.txt` takes precedence over foundry.toml for the same prefix (the `entries.setdefault` at line 156).

---

### 87. [P0 docs] The checklist advertised as the phase's *exhaustive* tool list omits `tools_report`

**File:** `.claude/skills/p0-scope/checklist.md:7`

**Claim.** The checklist advertised as the phase's *exhaustive* tool list omits `tools_report` and `check_external_server_env`, the two tools every Phase-0 doc calls the load-bearing pre-flight, because the generator only reads the gated `p0` group and never the always-on `core` group.

**Evidence.**

````
An agent follows .claude/commands/scope.md:10 — "load this phase's checklist … the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile run / N/A / skipped". The checklist's "MCP tools (11)" contains no `tools_report` and no `check_external_server_env`. A checklist-driven agent (the explicit contract in CLAUDE.md: "Close each phase by reconciling its surface") therefore has no line item for the report→install→re-verify pre-flight and can close Phase 0 as complete having never probed the toolchain — exactly the silently-thinned-later-phase failure the pre-flight exists to prevent. The two tools live in group `core`, which `_mcp_tools_for` is never asked for.

.claude/skills/p0-scope/checklist.md:7 "## MCP tools (11)" — list runs `deployment_set … target_profile`, no `tools_report`, no `check_external_server_env`.  Generator: .claude/skills/_generate_phase_checklists.py:56 `SkillSpec("p0-scope", "Scoping", "p0", "scope-analyst", "/scope", ("p0",), "p0")` and :122-128 `_mcp_tools_for(grouped, group_ids)` iterates only `spec.mcp_groups`. Live grouping puts both in `core`: `mcp_phases.groups_summary(_GROUP_MAP)['core']` = ['check_external_server_env', …, 'tools_report'].  Contradicted by docs/phases/p0-scoping.md:118-119 which lists both as rows of "The p0 MCP tool group", by docs/phases.md:114-115, by .claude/skills/p0-scope/SKILL.md:15, and by CLAUDE.md's "the *exhaustive* list of that phase's tools".
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Either add an `extra_mcp_tools` field to `SkillSpec` (or include `"core"` for p0) so the generated p0 checklist carries `tools_report` + `check_external_server_env`, or emit a standing "always-on core tools" section in every checklist — then regenerate. Whichever way, the exhaustiveness claim in CLAUDE.md and the p0 checklist must agree with docs/phases/p0-scoping.md:118-119.

---

### 88. [P0 docs] "All artifacts land under `audit-output/p0_scoping/` as `.json` (+ rendered `.md`)" is false

**File:** `docs/phases/p0-scoping.md:138`

**Claim.** "All artifacts land under `audit-output/p0_scoping/` as `.json` (+ rendered `.md`)" is false for `scope-conflicts.json` and `scope-signoff.json` — neither has a renderer, so no `.md` sibling is ever written.

**Evidence.**

````
Run `scope_conflicts(repo="./target")` then `scope_signoff(repo="./target", client="Acme")`. `_write_and_return` (mcp_server.py:142-149) writes the JSON, calls `render(path.name, data)`, gets `""` because neither filename is in `_RENDERERS`, and skips `path.with_suffix('.md').write_text(...)`. The agent (or a client-facing bundle assembled from `audit-output/p0_scoping/*.md`, which the doc's promise licenses) then finds `scope-conflicts.md` / `scope-signoff.md` missing — i.e. the two client-facing scope gate documents are the exact ones with no rendered form. Verified: `render('scope-conflicts.json', {})` → falsy; `render('scope-signoff.json', {})` → falsy; all other nine p0 artifacts render.

docs/phases/p0-scoping.md:138 "All artifacts land under `audit-output/p0_scoping/` as `.json` (+ rendered `.md`)."; docs/artifacts.md:21-22 "a `.md` sibling is rendered alongside each `.json`"; CLAUDE.md:183 "All output lands under `audit-output/p{N}_{phase}/` as `.json` (+ rendered `.md`)".  vs  src/audit_core/render.py:3862-3872 `_RENDERERS = { # Phase 0\n    "scope.json": …, "provenance.json": …, "target-profile.json": …, "effort-estimate.json": …, "deployment-set.json": …, "targets.json": …, "sbom.json": …, "engagement-terms.json": …, "intake.json": …,` — `scope-conflicts.json` and `scope-signoff.json` absent. Consumed at src/audit_core/mcp_server.py:147-149 "md = _render_md(path.name, data)\n    if md:\n        path.with_suffix(\".md\").write_text(md + \"\\n\")".
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add `_render_scope_conflicts` / `_render_scope_signoff` to render.py and register them in `_RENDERERS`, or soften the three prose claims to "(+ a rendered `.md` where a renderer exists)". A guard test asserting every `_ARTIFACT_MAP`/p0 filename has a `_RENDERERS` entry would stop this recurring.

---

### 89. [P0 docs] `multi_target` is documented as a p0 tool (snake_case = MCP naming per the same page)

**File:** `docs/phases/p0-scoping.md:104`

**Claim.** `multi_target` is documented as a p0 tool (snake_case = MCP naming per the same page) producing `targets.json`, but no `multi_target` MCP tool exists — the roll-up is CLI-only, and docs/cli-reference.md additionally inverts its primary name and alias.

**Evidence.**

````
A monorepo / multi-chain engagement driven over MCP: the agent reads p0-scoping.md:104 ("`multi_target` folds several per-target scopes into one roll-up for a monorepo / multi-chain engagement") and :153 (targets.json listed as a p0 output) and tries `mcp__audit-core__multi_target(...)`. The tool does not exist — verified: `multi_target` is absent from `mcp._tool_manager._tools` and there is no `def multi_target` in mcp_server.py; the only entry point is `audit-core targets`. Separately, docs/cli-reference.md:100 lists the command as `| multi-target | targets |` under a convention that says "the descriptive form is what the mirroring MCP tool is named" (:80-81), which both names the wrong primary and asserts an MCP tool `multi_target` that does not exist. `targets` is a **core** (non-pack) subcommand, so cli-reference.md:75-78's "the extra CLI subcommands are the ecosystem-pack commands, which are CLI-only" is also false for it.

docs/phases/p0-scoping.md:104 "`multi_target`\n   folds several per-target scopes into one roll-up"; :113 "The p0 MCP tool group (snake_case) mirrors the CLI subcommands (kebab-case)"; :133-134 "`multi-target`\n(`targets`) rolls up a multi-target engagement"; :153 "| `targets.json` | `TargetsArtefact` | …".  vs  src/audit_core/cli.py:6206-6210 "p_tg = sub.add_parser(\n        \"targets\",\n        aliases=[\"multi-target\"],\n        help=\"Phase 0M — fold per-target scopes into a multi-target roll-up → targets.json\",\n    )" — primary is `targets`, alias is `multi-target`. Live parity check: `{'targets'} ⊄ mcp tool names`. The generated extract from .claude/skills/sync-references/generate_references.py agrees: "### `targets` (aliases: multi-target)".
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Register a `multi_target` MCP tool wrapping `phases.p0_scoping.multi_target.build_targets` (restoring parity), or mark it CLI-only in docs/phases/p0-scoping.md:104,133 and docs/cli-reference.md:100. Either way swap docs/cli-reference.md:100 to `| targets | multi-target |` to match the real primary/alias, and qualify cli-reference.md:75-78's "extra CLI subcommands are the ecosystem-pack commands".

---

### 90. [P0 docs] The MCP reference's headline says 199 tools (twice) while the same document says 212 fourteen lines later

**File:** `docs/mcp-reference.md:3`

**Claim.** The MCP reference's headline says 199 tools (twice) while the same document says 212 fourteen lines later; the live registry has 212.

**Evidence.**

````
The p0 reader lands on docs/mcp-reference.md (linked from docs/phases/p0-scoping.md:114 and :246 as "the complete p0 tool surface") and reads two mutually contradictory totals in one file — 199 at :3 and :48, 212 at :30 — with no way to tell which is current. The sync-references drift checker reports "no drift" for this file because its regex only matches the literal phrase "N MCP tools", which line 3 ("199 `mcp__audit-core__*` tools") and line 48 ("the full 199-tool surface") do not use.

docs/mcp-reference.md:3 "The exhaustive catalog of the **199 `mcp__audit-core__*` tools** the audit-core"; :48 "| `set_phase(\"all\")` | Restore the full 199-tool surface |"; :30 "212 tools is far more than any one phase needs."  Live: `len(mcp._tool_manager._tools)` == 212 (matches CLAUDE.md's "212 MCP tools" and tests/test_readme_counts.py::test_readme_mcp_tool_count_matches_source).
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Replace both 199s with 212 and widen the drift-check regex in .claude/skills/sync-references/generate_references.py to also match ``N `mcp__audit-core__*` tools`` and "N-tool surface", so this file is pinned like README/AGENTS.

---

### 91. [P0 docs] The playbook states the with-packs CLI surface is 350 subcommands

**File:** `docs/phases.md:39`

**Claim.** The playbook states the with-packs CLI surface is 350 subcommands; the live figure is 367, and CLAUDE.md states 367.

**Evidence.**

````
A reader comparing CLAUDE.md ("214 core CLI subcommands (plus per-ecosystem pack subcommands; 367 counting packs)") with docs/phases.md:39 ("214 core CLI subcommands (350 with the 11 non-EVM packs)") gets two different totals for the same quantity and cannot tell which reflects the shipped surface. Live: `build_parser(include_packs=True)` registers 367 distinct subparsers (214 core + 153 pack, matching docs/cli-reference.md:2-3). The sync-references drift checker passes this file only because its "N with the 11 packs" pattern matched docs/tool-surface.md, not this phrasing ("350 with the 11 non-EVM packs").

docs/phases.md:38-40 "The surface is large: **212 MCP tools**\nand **214 core CLI subcommands** (350 with the 11 non-EVM packs), including **58\nsource-level `*_scan` detectors**."  vs live `len({id(p) for p in _subparser_action(build_parser(include_packs=True)).choices.values()})` == 367; docs/cli-reference.md:2-3 "**367 subcommands** (214 core +\n153 ecosystem-pack)"; CLAUDE.md:106-108 "367 counting packs". (The adjacent "58 source-level `*_scan` detectors" is also stale — 66 tools live in the `p3-scan:*` groups.)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Change 350 → 367 (and 58 → the live `p3-scan:*` total) in docs/phases.md:39, and add the "N with the 11 non-EVM packs" phrasing to the sync-references drift-check patterns so docs/phases.md is pinned.

---

### 92. [P0 docs] CLAUDE.md's gotcha points at `audit-core doctor` for external-tool availability, but `doctor`

**File:** `CLAUDE.md:202`

**Claim.** CLAUDE.md's gotcha points at `audit-core doctor` for external-tool availability, but `doctor` is the cross-artefact consistency linter; the availability report is `audit-core tools`.

**Evidence.**

````
Following the Phase-0 pre-flight from the CLI side, the user runs `audit-core doctor` in a fresh checkout to see which binaries are installed. `_cmd_doctor` resolves `args.run` (default `./audit-output`), finds it is not a directory, and exits with `error: <path> is not a directory (run 'audit-core init' first?)` — no tool table at all. Even in a repo that has an `audit-output/`, it prints a red/yellow artefact-consistency report and exits 1 when `redCount` is non-zero, which reads as a broken toolchain. The correct command is `audit-core tools` (`--json` for the MCP-equivalent shape).

CLAUDE.md:201-202 "real tool runs need the binaries installed\n   (`audit-core doctor` / `<pack>-doctor` reports what's available)."  vs  src/audit_core/cli.py:5909-5913 `sub.add_parser("doctor", help="Cross-artefact consistency linter: contract, id-join, dead-output and degraded-vs-clean checks across a run (exits non-zero on 🔴)")` and cli.py:152-164 `def _cmd_doctor(...): from audit_core.doctor import format_report, run_doctor … if not run.is_dir(): sys.exit(f"error: {run} is not a directory …")`.  The real one: cli.py:5927-5930 `sub.add_parser("tools", help="Report which optional external tools are installed on PATH")` → cli.py:167-173 `_cmd_tools` → `audit_core.tools_report.format_report/report_dict`.
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Change CLAUDE.md:202 to "(`audit-core tools` / `<pack>-doctor` reports what's available)". Note the `/doctor` slash command (CLAUDE.md:118) is correct — it maps to the MCP `tools_report`, not to `audit-core doctor` — so only the CLI name in the gotcha is wrong.

---

### 93. [P0 docs] AGENTS.md states CLI commands use snake_case

**File:** `AGENTS.md:45`

**Claim.** AGENTS.md states CLI commands use snake_case; every registered subcommand is kebab-case, which is the opposite of the naming rule the rest of the docs enforce.

**Evidence.**

````
An agent adding a Phase-0 subcommand follows AGENTS.md:45 ("CLI commands use snake_case; MCP tools match CLI command names") and registers `sub.add_parser("scope_conflicts")` plus an MCP tool of the same name. It contradicts every existing p0 command (`scope-recon`, `provenance-check`, `target-profile`, `scope-conflicts`, `engagement-source`) and breaks the mapping docs/cli-reference.md:68-70 states as the invariant ("dash-cased CLI ⇄ snake-cased MCP: `scope-recon` ⇄ `mcp__audit-core__scope_recon`"). The mirrored-name rule as written also makes the MCP name kebab-cased, which is not a valid FastMCP identifier convention here.

AGENTS.md:45 "- **Naming**: CLI commands use snake_case; MCP tools match CLI command names"  vs  src/audit_core/cli.py:6091 `sub.add_parser("scope-recon", aliases=["s0"], …)`, :6125 `"provenance-check"`, :6141 `"target-profile"`, :8904 `"scope-conflicts"`, :6064 `"engagement-source"`  and docs/cli-reference.md:68-70 "Every core subcommand mirrors an **MCP tool** of the same name (dash-cased CLI ⇄ snake-cased MCP): `scope-recon` ⇄ `mcp__audit-core__scope_recon`". (Same file, AGENTS.md:19, also says outputs go to `audit-output/{phase_name}/` when the real layout is `audit-output/p{N}_{phase}/`, e.g. `p0_scoping/`.)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Rewrite AGENTS.md:45 as "CLI subcommands are kebab-case; the mirroring MCP tool is the same name snake-cased (`scope-recon` ⇄ `scope_recon`)", and fix AGENTS.md:19 to `audit-output/p{N}_{phase}/`.

---

### 94. [P0 scope-recon] `detect_dependencies_cargo`'s inline-entry regex requires the crate name to be immediately followed by `=`

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:192`

**Claim.** `detect_dependencies_cargo`'s inline-entry regex requires the crate name to be immediately followed by `=`, so it silently drops every dependency declared with Cargo's workspace-inheritance form `crate.workspace = true`.

**Evidence.**

````
A Soroban workspace member `contracts/token/Cargo.toml` containing: [dependencies] soroban-sdk.workspace = true `^([\w-]+)\s*=` matches `soroban-sdk` then requires `\s*=`, but the next character is `.`, so the match fails and the crate is never recorded. Verified: a Cargo.toml with `soroban-sdk.workspace = true`, `serde = { git = ... }`, `localdep = { path = ... }` yields only `serde` and `localdep` — `soroban-sdk` is missing. Framework detection still says "soroban" (`_is_soroban_project` does a plain substring search), so the artifact reports a Soroban target with no soroban-sdk dependency, and p0 `sbom` / p1 `dependency_scan` inherit the hole. Workspace inheritance is the dominant style in multi-crate Soroban/Stellar repos, which is exactly the layout this code path exists for.

m = re.match(r'^([\w-]+)\s*=', stripped)
            if m:
                name = m.group(1)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Accept the dotted-key form: `re.match(r'^([\w-]+)(?:\.[\w-]+)*\s*=', stripped)` keeping group(1) as the crate name. (Parsing with `tomllib`, stdlib since 3.11, would remove this whole class of hand-rolled-parser bugs.)

---

### 95. [P0 scope-recon] `run_scope_recon` computes exactly which Solidity files it excluded (lib/, test/, mocks/, script/)

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:556`

**Claim.** `run_scope_recon` computes exactly which Solidity files it excluded (lib/, test/, mocks/, script/) but discards that knowledge — `scope.outOfScope` is never populated — which leaves Phase 3's slither `--filter-paths` empty.

**Evidence.**

````
Foundry repo with `src/Vault.sol`, `lib/openzeppelin-contracts/**/*.sol`, `src/test/Vault.t.sol`, `src/mocks/MockERC20.sol`. Verified: `run_scope_recon` returns `outOfScope == []` for every input I tried, including the exclusion tests in tests/test_scope_recon.py. Downstream, `standard_static_analyzers._build_filter_paths(scope)` (line 150-153) returns `[]` from the empty list, `_filter_paths_arg` then returns `[]`, and slither is invoked with no `--filter-paths`, so p3 triage reports findings inside vendored OpenZeppelin and mock contracts that Phase 0 already ruled out of scope. `manual_scoping` (line 77) and `semi_automated_scoping` (line 265) likewise get nothing to acknowledge, so the out-of-scope sign-off is empty.

else:
        sol_files = detect_solidity_files(repo)
        scope.inScope = sol_files
        _log(f"found {len(sol_files)} Solidity files in scope")
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Have `detect_solidity_files` (and the Rust variant) return both lists — the kept files and the excluded ones, or at least the excluded top-level directory prefixes (`lib/`, `node_modules/`, `**/test/`, `**/mocks/`, `**/script/`) — and assign the latter to `scope.outOfScope` so the exclusion decision is recorded in the artifact and honoured by the analyzers.

---

### 96. [P0 scope-conflicts] Conflict detection is one level deep

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:149`

**Claim.** Conflict detection is one level deep only — it walks the imports of in-scope files but never follows the imports of the out-of-scope files it discovers, so the transitive tail of an out-of-scope subgraph stays invisible.

**Evidence.**

````
Repo: src/Vault.sol (in scope) imports ./Lib.sol; src/Lib.sol imports ./Math.sol; src/Math.sol exists. Both Lib.sol and Math.sol are out of scope. Verified: detect_scope_conflicts(repo, ["src/Vault.sol"]) -> outOfScopeReferenced == ['src/Lib.sol'] only; src/Math.sol is absent from both lists. The auditor acts on the boundary suggestion ("pull into review boundary"), adds Lib.sol to inScope, and the sign-off in 0C freezes a scope that still trusts un-reviewed code in Math.sol — the conflict only surfaces on a second manual re-run of 0B, which nothing in the phase prompts. For a realistic dependency chain (a vault importing a math lib importing a fixed-point lib importing a safe-cast lib) each re-run reveals exactly one more level.

for raw_rel in in_scope:
        ...
        for imp in _extract_imports(text):
            ...
            referenced_by.setdefault(resolved, []).append(rel)
# `referenced_by` targets are never themselves opened and scanned
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Replace the single pass with a worklist: seed it with the in-scope files, and when a discovered target exists in the repo and is not a dependency path, enqueue it so its own imports are walked too (guarding with a `visited` set). Record the discovery depth or the importing chain on the ScopeConflict so a directly-referenced conflict is still distinguishable from a transitive one.

---

### 97. [P0 CLI] _p0_load's repo-root fallback makes the audited (untrusted) repository able to supply its own

**File:** `src/audit_core/cli.py:614`

**Claim.** _p0_load's repo-root fallback makes the audited (untrusted) repository able to supply its own engagement-terms.json and scope.json, flipping the intake gate's two blocking items to pass — and the MCP tool has no such fallback, so CLI and MCP disagree on the same target.

**Evidence.**

````
Clone a target that ships a root-level engagement-terms.json containing {"signedBeforeTechnicalWork": true, "roeGate": "pass"} and a root-level scope.json with a 40-hex commit, then run `audit-core intake <repo>` before the 0.8 step (so audit-output/p0_scoping/engagement-terms.json does not exist). Verified end-to-end: the readiness gate reports 'signed terms ✓' and 'locked commit ✓' and the overall gate is "pass" purely from files the audited repo controls. mcp_server.intake reads only _upstream(o, "p0_scoping", "engagement-terms.json") — no repo-root fallback — so the identical target yields gate="fail" over MCP and gate="pass" over the CLI, breaking the stated CLI<->MCP parity invariant.

def _p0_load(args: argparse.Namespace, explicit: Path | None,
             filename: str, label: str) -> dict:
    """Load a Phase 0 artefact from an explicit path, the p0 dir, or repo root."""
    repo, p0 = _p0_dir(args)
    return _load_json(explicit, p0 / filename, repo / filename, label)
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X) · downgraded from medium

**Suggested fix.** Restrict the repo-root fallback to artefacts the target legitimately authors (scope hints), and never to engagement-terms.json — the RoE/signature evidence must come from the auditor's output dir or an explicit --terms path. At minimum, record the provenance of the loaded terms in the ReadinessItem detail ("from <path>") so a repo-supplied file is visible in intake.md, and align the MCP tool with whatever fallback the CLI keeps.

---

### 98. [P0 intake] The complexity escalation silently exempts every Soroban target from the spec requirement

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:325`

**Claim.** The complexity escalation silently exempts every Soroban target from the spec requirement, so an arbitrarily large Soroban engagement never has its missing spec treated as blocking.

**Evidence.**

````
Two otherwise identical engagements with 40 in-scope files and no spec: with scope.target.framework="foundry" the gate returns "fail" (blockingGaps includes 'spec/whitepaper'); with framework="soroban" the same repo returns "pass". Verified by inspection of the boolean and reproduced via compute_readiness. There is no comment or doc explaining the carve-out, and no test pins it, so it reads as leftover scaffolding rather than policy; a reviewer changing the threshold has no way to know the exemption is intentional.

fp = _as_str(_as_dict(scope.get("target")).get("framework"))
    complex_system = fp != "soroban" and len(_as_list(scope.get("inScope"))) > 15
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Either remove the framework special-case (a 40-crate Soroban protocol needs a spec as much as a Solidity one), or, if the intent was that Rust in-scope lists are file-count-inflated relative to Solidity, make that explicit with a per-framework threshold (e.g. _COMPLEX_THRESHOLD = {"soroban": 40}) plus a comment and a regression test.

---

### 99. [P0 intake] The readiness gate's "signed terms" item reads only signedBeforeTechnicalWork and ignores the Phase-0.8

**File:** `src/audit_core/phases/p0_scoping/intake_readiness.py:346`

**Claim.** The readiness gate's "signed terms" item reads only signedBeforeTechnicalWork and ignores the Phase-0.8 roeGate/blockingGaps, so an engagement whose RoE gate FAILED still passes the intake gate.

**Evidence.**

````
Run 0.8 with {"signedBeforeTechnicalWork": true, "testing": {"mainnetWritesPermitted": true}} — verified roeGate="fail" with 5 gaps (no NDA, no disclosure policy, no security contact, mainnet writes with no safe harbor, no live-Critical escalation path). Feed that engagement-terms.json to intake on a repo with foundry.toml + test/ and a 40-hex commit: verified the readiness gate returns "pass" with all three blocking items green. The intake artefact then says the engagement may start while the RoE artefact says live/privileged access is blocked, and nothing in validate.py cross-checks the two gates.

("signed terms", signed, True,
         "engagement-terms.signedBeforeTechnicalWork=true"),
...
    signed = bool(_as_dict(terms).get("signedBeforeTechnicalWork", False))
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Treat the RoE gate as the source of truth: `signed = _as_dict(terms).get("roeGate") == "pass"` (or add a second blocking item 'RoE gate' that fails when roeGate != "pass", surfacing the 0.8 blockingGaps in its detail). Add the corresponding cross-phase invariant to validate.py so intake gate=="pass" with engagement-terms roeGate=="fail" is reported.

---

### 100. [P0 render] `_render_intake` renders the questionnaire through a hardcoded 7-key whitelist that omits

**File:** `src/audit_core/render.py:509`

**Claim.** `_render_intake` renders the questionnaire through a hardcoded 7-key whitelist that omits `bountyCompetitionUrl` / `githubRepoUrl` / `platform`, so the engagement-source provenance that `build_questionnaire` deliberately seeds is dropped from intake.md.

**Evidence.**

````
Run `engagement_source` with a Cantina competition link and a resolved repo URL, then `intake`. intake.json's questionnaire correctly carries `bountyCompetitionUrl: "https://cantina.xyz/competitions/x"`, `githubRepoUrl: "https://github.com/o/r"`, `platform: "cantina"`, but the rendered intake.md contains neither URL — reproduced: `"cantina.xyz" in md` is False and `"github.com/o/r" in md` is False. CLAUDE.md states "`intake` surfaces both URLs in its questionnaire, so the provenance of *how* the target was found travels with the audit", and intake_readiness.py line 127 comments the fields in specifically as "Engagement entry point"; the human-readable artifact is exactly where that provenance is supposed to surface.

q = d.get("questionnaire", {})
    if q:
        parts.append(_h2("Kickoff Questionnaire"))
        for key in ("client", "commit", "protocolTypes", "deploymentTargets",
                    "coreInvariants", "specAvailable", "natspecCoverage"):

# intake_readiness.build_questionnaire (lines 127-132):
        # Engagement entry point — the bounty competition link, then the repo
        # link (recorded by the Phase 0.0 engagement_source step).
        "bountyCompetitionUrl": _as_str(source.get("competitionUrl")),
        "githubRepoUrl": (...),
        "platform": (...),
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Add `"bountyCompetitionUrl", "githubRepoUrl", "platform"` to the whitelist tuple (ahead of "client"), or drop the whitelist and iterate the questionnaire keys in insertion order so a new field added to `build_questionnaire` can never be silently dropped from the render again.

---

### 101. [P0 models] `ScopeArtefact` (and therefore the scope.json template) has no degradation field

**File:** `src/audit_core/models.py:124`

**Claim.** `ScopeArtefact` (and therefore the scope.json template) has no degradation field, so a scope recon that never ran git is byte-identical to one that ran git and found nothing — the "empty ≠ clean" guarantee that `Provenance` implements is absent from the artifact scope.json feeds to every later phase.

**Evidence.**

````
Run `scope_recon(repo, skip_tools=True)` — or run it in a container without git, or on a tarball checkout with no `.git`. Reproduced: the emitted scope.json is `{"target": {"repository": "", "commit": "", "branch": "", "framework": "foundry"}, ...}` with nothing recording that git metadata was skipped; the only signal is a `[0.1] no .git directory — limited metadata` line on stderr, which is lost the moment the artifact is read back. A downstream consumer — `intake_readiness._locked_commit` (which fails the blocking "locked commit" readiness gate on an empty commit), `manual_scoping` (which stamps `commit=""` into the client sign-off record), and the report header — cannot distinguish "the client pinned no commit" from "we never looked". The sibling `Provenance` model added `degraded`/`completeness`/`notes` for precisely this case (#1750: "Absence of commit/submodule/vendored-dep issues here is UNKNOWN (unverified), not a clean result"), and `RunProvenance` exists as the documented cross-phase idiom, but neither is attached to ScopeArtefact.

@dataclass
class ScopeArtefact(_Artefact):
    engagement: EngagementMeta = ...
    source: EngagementSource = ...
    target: TargetRepo = ...
    ...
    diffScope: dict = field(default_factory=dict)
    # <-- no degraded / completeness / provenance field

# scope_recon.run_scope_recon, the skipped branch:
    else:
        scope.target = TargetRepo(framework=detect_framework(repo))
        if has_git:
            _log("skip_tools set — skipping git metadata")   # stderr only
        else:
            _log("no .git directory — limited metadata")     # stderr only
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Add `degraded: bool = False`, `completeness: float = 1.0` and a `notes: str = ""` to `ScopeArtefact` (mirroring `Provenance`), set them in `run_scope_recon`'s skip/no-git branch with the reason, and add the three keys to json/p0_scoping/scope.json so the template stays the dataclass default. `_render_scope` already calls `_notes(d)`, so the reason would surface in scope.md for free.

---

### 102. [P0 run-pipeline] The automated sweep's Phase-0 leg runs 4 of the 11 Phase-0 producers, omitting `sbom`, `effort-estimate`

**File:** `src/audit_core/run_pipeline.py:24`

**Claim.** The automated sweep's Phase-0 leg runs 4 of the 11 Phase-0 producers, omitting `sbom`, `effort-estimate` and `deployment-set`, which are fully offline and need no operator input.

**Evidence.**

````
`audit-core run <repo>` (or the `run_pipeline` MCP tool) claims to run "the fully-automated phases (0 → 3)". It runs scope-recon, provenance-check, target-profile and scope-conflicts only. `sbom` (lockfile/remapping ingestion, unpinned-dep and known-buggy-solc flags), `effort-estimate` and `deployment-set` (offline mode parses broadcast/deploy artefacts; RPC probing is opt-in) require no human input and no network, yet never run — so `audit-output/p0_scoping/` after a full sweep lacks sbom.json and deployment-set.json, and the p5 `fork-test` / `two-instance-harness` / p2 `cross-instance-invariants` handlers that read `p0_scoping/deployment-set.json` silently degrade to `None`.

PIPELINE: list[tuple[int, str]] = [
    # Phase 0 — scoping
    (0, "scope-recon"),
    (0, "provenance-check"),
    (0, "target-profile"),
    (0, "scope-conflicts"),
    # Phase 1 — fingerprinting
    ...
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Add `(0, "sbom")`, `(0, "effort-estimate")` and `(0, "deployment-set")` to PIPELINE after `target-profile` (deployment-set runs offline when `--rpc` is absent), or document in the module docstring exactly which p0 producers are excluded and why.

---

### 103. [P0 tests] No Phase-0 test passes a non-existent repo path

**File:** `tests/test_scope_recon.py:399`

**Claim.** No Phase-0 test passes a non-existent repo path; `run_scope_recon` raises FileNotFoundError there, and the MCP wrapper — unlike the CLI — does not pre-validate, so `mcp__audit-core__scope_recon` fails hard instead of degrading.

**Evidence.**

````
Executed: `asyncio.run(mcp.call_tool("scope_recon", {"repo": "/tmp/…/not-cloned-yet", "output_dir": …}))` → `ToolError: Error executing tool scope_recon: [Errno 2] No such file or directory: '/tmp/…/not-cloned-yet'`. Root cause: `detect_previous_audits` calls `repo.iterdir()` (scope_recon.py:353) with no existence guard, while every other detector in the module uses `.is_dir()`/`rglob` and tolerates a missing root. The CLI is protected by `if not repo.is_dir(): …` (cli.py:212 etc.), but `mcp_server._resolve` (line 41-44) only does `Path(repo).resolve()`. This is the realistic first call of an agent-driven run: the driving agent points `scope_recon` at a clone path before/instead of cloning (the `/audit <competition-link>` flow explicitly clones then scopes). Every one of the 40+ tests in test_scope_recon.py uses `tmp_path`, which always exists.

scope_recon.py:353-356 —
    # Also check top-level files matching audit patterns
    for f in repo.iterdir():
        if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
mcp_server.py:41-44 —
def _resolve(repo: str, output_dir: str | None) -> tuple[Path, Path]:
    r = Path(repo).resolve()
    o = Path(output_dir).resolve() if output_dir else r / DEFAULT_OUTPUT_DIR
    return r, o
CLAUDE.md states the contract: "every tool no-ops with a `skippedReason` when its binary is absent … Graceful degradation is the contract".
````

**Severity:** low · **Verification:** reproduced (adversarially verified, 1R/1X) · downgraded from medium

**Suggested fix.** Add `test_run_scope_recon_missing_repo_degrades` asserting `run_scope_recon(tmp_path / "nope", output_dir=…)` returns an empty `ScopeArtefact` rather than raising, and an equivalent MCP-level test. Fix by guarding `detect_previous_audits` with `if not repo.is_dir(): return []` (and/or validating in `_resolve`).

---

### 104. [P0 scope-recon] `detect_previous_audits` calls `repo.iterdir()` unguarded

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:353`

**Claim.** `detect_previous_audits` calls `repo.iterdir()` unguarded, so `run_scope_recon` raises `FileNotFoundError` (or `NotADirectoryError`) on a non-existent repo path — the MCP tool, unlike the CLI, never validates the path.

**Evidence.**

````
Agent calls `mcp__audit-core__scope_recon(repo="/home/user/typo-repo")`. `mcp_server._resolve` (line 41-44) only does `Path(repo).resolve()` — no `is_dir()` check, unlike `cli._cmd_scope_recon` line 473 which does `sys.exit(f"error: {repo} is not a directory")`. Inside `run_scope_recon` every other detector guards (`src.is_dir()`, `lib_dir.is_dir()`, `pkg_path.exists()`, `root.is_dir()`), and `Path.rglob` on a missing dir yields nothing, so execution reaches `detect_previous_audits`, where `for f in repo.iterdir()` raises. Verified: running `run_scope_recon(Path('/tmp/xxx/nope'), output_dir=...)` prints the four phase log lines then `RAISED FileNotFoundError [Errno 2] No such file or directory`. Same for a `repo` that is a file (`NotADirectoryError`). The tool crashes with a traceback instead of a clean error, violating the module's own guard convention.

# Also check top-level files matching audit patterns
    for f in repo.iterdir():
        if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
            if _AUDIT_FILE_PATTERNS.search(f.stem):
                candidates.append(f)
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Guard the iteration the same way as every other detector: `if repo.is_dir():` around the `repo.iterdir()` loop (or wrap in `try/except OSError`), and additionally add an `is_dir()` validation in `mcp_server._resolve` so the MCP surface rejects a bad path with the same message the CLI uses.

---

### 105. [P0 scope-recon] `_detect_upgrade_model` iterates `src.rglob("*.sol")` unsorted and returns on the first file that matches

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:651`

**Claim.** `_detect_upgrade_model` iterates `src.rglob("*.sol")` unsorted and returns on the first file that matches any pattern, so a repo containing more than one upgrade pattern yields a filesystem-enumeration-order-dependent `upgradeModel`.

**Evidence.**

````
Repo whose `src/` contains both a Diamond facet (`LibDiamond`) and a UUPS implementation (`UUPSUpgradeable`) in separate files — a very common Diamond-plus-upgradeable-satellite layout. `rglob` yields directory entries in `os.scandir` order, not sorted (verified: 20 files created in random order come back unsorted). Verified over 12 fresh tmpdirs with 10 Diamond files and 10 UUPS files: `_detect_upgrade_model` returned `Diamond` 6 times and `UUPS` 6 times. The same repo therefore produces a different `scope.json` on a different machine/checkout order, and downstream (`upgradeability-reviewer` lane routing, p3 `proxy_scan` gating, the client report's "Upgrade Model" line) is driven off a coin flip. Note the sibling `detect_solidity_files` at line 104 does sort (`sorted(src.rglob("*.sol"))`), so this is an inconsistency within the same module.

for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in src.rglob("*.sol"):
...
            for model_name, pat in patterns.items():
                if pat.search(text):
                    return model_name
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Sort the glob (`for sol in sorted(src.rglob("*.sol")):`) and, better, stop returning on the first hit: collect the set of matched models over all files and return a deterministic, pattern-priority-ordered result (or widen `upgradeModel` to a list) so a Diamond+UUPS repo does not lose half its upgrade surface.

---

### 106. [P0 scope-recon] For an inline-table cargo dependency, the version is taken as the first quoted string on the line

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:197`

**Claim.** For an inline-table cargo dependency, the version is taken as the first quoted string on the line, so a git-or-path dependency records a URL or a filesystem path in `ScopeDependency.version`.

**Evidence.**

````
`Cargo.toml` containing `serde = { git = "https://github.com/serde-rs/serde", rev = "abc123" }` and `localdep = { path = "../local" }`. Verified output: `ScopeDependency(name='serde', version='https://github.com/serde-rs/serde', type='cargo')` and `ScopeDependency(name='localdep', version='../local', type='cargo')`. These land in scope.json `dependencies[].version` and are rendered verbatim in the scope.md "Dependencies" table, and a `path = "../local"` value additionally leaks a local filesystem layout into an outward-facing artifact. Note the sub-table branch (lines 186-188) gets this right — it only lifts a literal `version = "..."` — so the two code paths in the same function disagree.

if name not in seen:
                    # Extract version if simple string value
                    vm = re.search(r'"([^"]+)"', stripped)
                    ver = vm.group(1) if vm else ""
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Match the sub-table branch: try `re.search(r'version\s*=\s*"([^"]+)"', stripped)` first, fall back to a bare `= "..."` scalar (`re.match(r'^[\w.-]+\s*=\s*"([^"]+)"\s*$', stripped)`), and leave `version` empty for git/path forms (optionally recording the git rev separately).

---

### 107. [P0 scope-recon] The known-issue regexes anchor only on `[HMLQI]\w*-\d+`

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:401`

**Claim.** The known-issue regexes anchor only on `[HMLQI]\w*-\d+`, so ordinary prose and headings in a known-issues file are parsed as acknowledged findings with fabricated IDs and severities.

**Evidence.**

````
A `known-issues.md` containing the heading `## Modifications-2024 to the vault` and the bullet `- Issue-1234 was already reported upstream`. Verified: `detect_known_issues` returns `KnownIssueEntry(id='Modifications-2024', title='to the vault', severity='medium')` and `KnownIssueEntry(id='Issue-1234', title='was already reported upstream', severity='informational')` — `[HMLQI]` matches the leading M/I and `\w*` swallows the rest of the word before `-\d+`. These phantom entries reach scope.json `knownIssues` and are treated downstream as already-acknowledged findings, so a genuine medium the auditor later files can be dismissed as pre-known.

_KNOWN_ISSUE_HEADING = re.compile(
    r"^#{1,3}\s+\[?([HMLQI]\w*-\d+)\]?\s*[-:—]?\s*(.+)",
    re.MULTILINE,
)
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Tighten the ID to the conventional finding-label shape: `([HMLQI]|GAS|NC|QA)-\d{1,3}\b` with an explicit `(?![\w-])` guard instead of `\w*`, i.e. `r"^#{1,3}\s+\[?((?:[HMLQI]|GAS|NC|QA)-\d{1,3})\]?(?![\w-])\s*[-:—]?\s*(.+)"`, and add negative tests for `## Modifications-2024 ...` and `- Issue-1234 ...`.

---

### 108. [P0 scope-recon] `detect_dependencies_cargo` excludes only `target/` and `.cargo/` when walking the whole repo, unlike

**File:** `src/audit_core/phases/p0_scoping/scope_recon.py:149`

**Claim.** `detect_dependencies_cargo` excludes only `target/` and `.cargo/` when walking the whole repo, unlike `_is_soroban_project` which also excludes `node_modules/`, so a vendored Cargo.toml under node_modules contributes phantom project dependencies.

**Evidence.**

````
A hybrid repo (hardhat frontend + Soroban contracts) with `node_modules/@some/pkg/Cargo.toml` declaring `[dependencies] wasm-bindgen = "0.2"`. `_has_excluded_dir(rel, {"target", ".cargo"})` does not match `node_modules`, so `wasm-bindgen` is appended to `scope.dependencies` as a first-party cargo dependency and flows into `sbom.json` and the client report. The sibling function eight lines up uses `{"target", ".cargo", "node_modules"}` for the identical walk, so the two disagree. Same walk also has a cost dimension: both functions `rglob` the entire tree (including `node_modules/`, `lib/`, `.git/`) and filter afterwards, so a soroban target pays two full-repo walks.

for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        if _has_excluded_dir(rel, {"target", ".cargo"}):
            continue
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Share one exclusion constant between `_is_soroban_project` and `detect_dependencies_cargo`, e.g. `_CARGO_SKIP_DIRS = {"target", ".cargo", "node_modules", ".git", "vendor"}`, and prune during traversal (os.walk with in-place dirnames filtering) rather than after.

---

### 109. [P0 provenance] For a vendored dep that is not its own git work tree, the check runs `git diff --stat` (working tree vs

**File:** `src/audit_core/phases/p0_scoping/provenance_check.py:203`

**Claim.** For a vendored dep that is not its own git work tree, the check runs `git diff --stat` (working tree vs index), which is empty by construction in a freshly cloned audit target — so `locallyModified=False` is recorded as a positive clean result for the exact case the check exists to catch.

**Evidence.**

````
Reproduced with a real repo: `lib/solmate/ERC20.sol` vendored as a plain directory (no `.git`) whose contents were modified by the client and committed. `check_vendored_deps(repo, degraded=[])` returns `[VendoredDep(path='lib/solmate', locallyModified=False, diffSummary=None)]` with an empty degraded list, and the orchestrator logs 'vendored deps: 1 (none modified)' and emits degraded=False / completeness=1.0. Because an audit target is always a fresh clone/checkout, `git diff` against the index can never be non-empty for a tracked vendored copy, so this branch is guaranteed to report clean regardless of how heavily the vendored dependency was altered — a false clean in an integrity check, in a module whose own doctrine (lines 461-466) is 'empty != clean'. The `.git` branch above does not have this problem (`git status --porcelain` sees untracked/staged changes too) and submodule pin drift is caught separately by `verify_submodules`.

else:
            result = _run(
                ["git", "diff", "--stat", "--", child.name],
                cwd=lib_dir,
                timeout=15,
            )
        ...
        modified = bool(result.stdout and result.stdout.strip())
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** A non-submodule vendored dir has no in-repo reference to diff against, so either (a) record it as unverifiable — append a reason to `degraded` and leave `locallyModified` unset/None rather than False — or (b) compare against a real baseline (`git log --oneline -- lib/<name>` for post-import commits, or the package-manager pin) instead of the working-tree diff. Reporting `locallyModified=False` as a checked result here overstates what was verified.

---

### 110. [P0 provenance] Submodule status parsing splits on whitespace

**File:** `src/audit_core/phases/p0_scoping/provenance_check.py:157`

**Claim.** Submodule status parsing splits on whitespace, so a submodule whose path contains a space is recorded under a truncated path.

**Evidence.**

````
`git submodule status --recursive` output ' abc123 lib/my dep (v5)' (submodule paths may legally contain spaces) parses to SubmoduleEntry(path='lib/my', pinnedTo='abc123', verified=True) — verified against the real function: `[('lib/my', 'abc123', True), ('lib/ok', 'abc124', True)]`. The pin/verified verdict is then attributed to a path that does not exist, and any downstream consumer keying on `submodules[].path` misses the real one.

parts = line.lstrip("+-U ").split(None, 2)
        if len(parts) >= 2:
            sha = parts[0]
            path = parts[1]
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Use `git submodule status --recursive -z` (NUL-delimited) or strip the trailing ` (describe)` suffix with a regex anchored on the SHA — e.g. `re.match(r'([0-9a-f]+)\\s+(.*?)(?:\\s+\\(.*\\))?$', body)` — so the path may contain spaces.

---

### 111. [P0 sbom] parse_package_json emits one DependencyPin per (section, name) with no dedup

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:246`

**Claim.** parse_package_json emits one DependencyPin per (section, name) with no dedup, so a package listed in both dependencies and devDependencies appears twice in the SBOM.

**Evidence.**

````
package.json = {"dependencies": {"foo": "1.0.0"}, "devDependencies": {"foo": "1.0.0"}} (a real, if sloppy, npm layout). Reproduced: sbom.directDependencies == [('foo','1.0.0'), ('foo','1.0.0')] — the rendered 'Direct Dependencies (2)' table in sbom.md double-counts a single installed package, and the pin is resolved twice by _resolve_lock_versions. Advisory output is unaffected (the `seen` set in _match_dependency_advisories keyed on (name, version, advisory id) collapses the duplicate), so the impact is confined to the component inventory and its count. peerDependencies/optionalDependencies are conversely never read at all.

for section in ("dependencies", "devDependencies"):
    deps = data.get(section)
    ...
    for name, spec in deps.items():
        spec = str(spec)
        direct.append(DependencyPin(name=name, version=spec, source="npm"))
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Accumulate into a dict keyed by name (first section wins, or record the section in DependencyPin.source as 'npm-dev') before building the list, and extend the section tuple to include 'peerDependencies' and 'optionalDependencies'.

---

### 112. [P0 deployment-set] ERC1967_IMPL_SLOT and ERC1967_ADMIN_SLOT are defined but never referenced anywhere in the codebase

**File:** `src/audit_core/phases/p0_scoping/deployment_enumeration.py:45`

**Claim.** ERC1967_IMPL_SLOT and ERC1967_ADMIN_SLOT are defined but never referenced anywhere in the codebase, and the unread admin slot is why ProxyImplPair.proxyType is hardcoded "erc1967" instead of distinguishing transparent from UUPS.

**Evidence.**

````
grep across the repo shows the only use of the three slot constants is ERC1967_BEACON_SLOT at line 387; the impl and admin slots are dead. Consequently every on-chain-resolved proxy is emitted as `proxyType="erc1967"` (line 384) even when the admin slot is populated (transparent proxy + ProxyAdmin) or empty (UUPS) — a distinction Phase 4's upgradeability-reviewer lane depends on, and one that detect_source_shapes already computes into `proxy_types` but only ever writes to the free-text `dset.notes` string.

ERC1967_IMPL_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
ERC1967_ADMIN_SLOT = (
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** In probe_onchain's proxy branch, read the admin slot (`cast storage <addr> ERC1967_ADMIN_SLOT`) and set `proxyType="transparent"` when `_decode_addr` yields a non-zero admin, else `"uups"`, falling back to `"erc1967"`. Otherwise delete the two unused constants.

---

### 113. [P0 render] _render_deployment_set renders chains, pairs, factories, discoveredChains, enumeratedChildren

**File:** `src/audit_core/render.py:281`

**Claim.** _render_deployment_set renders chains, pairs, factories, discoveredChains, enumeratedChildren and unresolved but omits sameAddressMap entirely, so the CREATE2 multi-chain grouping never reaches the rendered markdown.

**Evidence.**

````
Run `audit-core deployment-set <repo> --markdown` on a target with the same address on ethereum and arbitrum. `deployment-set.json` contains `sameAddressMap: [SameAddressGroup(address=..., chains=['arbitrum','ethereum'], likelyCreate2=True)]` (confirmed by test_same_address_map_groups_cross_chain_deployment), but the generated `deployment-set.md` has no section for it — an auditor reading the rendered artifact never sees the multi-instance grouping that Phase 2's world model and Phase 5's two-instance harness are built on.

children = d.get("enumeratedChildren", [])
...
    unresolved = d.get("unresolved", [])
    if unresolved:
        parts.append(_h2(f"Unresolved ({len(unresolved)})"))
        parts.append(_list_items(unresolved))
    parts.append(_notes(d))
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add a section before `_notes(d)`: `same = d.get("sameAddressMap", [])` rendered as a table of Address / Chains (joined) / Kind / Likely CREATE2, mirroring the existing `discoveredChains` block.

---

### 114. [P0 effort-estimate] windowDays is computed exclusively while windowBusinessDays is computed inclusively

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:277`

**Claim.** windowDays is computed exclusively while windowBusinessDays is computed inclusively, so a one-day engagement reports windowDays=0 alongside windowBusinessDays=1.

**Evidence.**

````
engagement {"startDate":"2026-07-06","endDate":"2026-07-06"} (a single-day review, a Monday). Verified: `_window_days` returns 0 (`(d1-d0).days`) while `_business_days` returns 1 (`while cur <= d1`). The emitted artifact therefore claims a 0-calendar-day window that nevertheless contains 1 business day. For 2026-07-01..2026-07-30 it reports 29 calendar days for a 30-day inclusive window. The field is only informational (the gate keys off windowBusinessDays) but it lands in effort-estimate.json and is read by rules_of_engagement.py alongside the gate, so the two numbers contradict each other in the client-facing terms.

line 274-277:
    def _window_days(scope: dict) -> int:
        """Calendar days between engagement start and end dates, if both present."""
        dates = _window_dates(scope)
        return (dates[1] - dates[0]).days if dates else 0

line 280-292 (inclusive):
    """Count weekdays (Mon-Fri) in the inclusive engagement window (docs §5.4)."""
    ...
    while cur <= d1:
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Make windowDays inclusive to match: `return (dates[1] - dates[0]).days + 1 if dates else 0`, and update test_effort_coverage_gate_pass's `assert est.windowDays == 29` to 30. If the exclusive value is deliberate, rename the field or document the difference in models.py.

---

### 115. [P0 effort-estimate] A negative overhead is accepted unvalidated and produces negative auditor-days, calendar-days

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:326`

**Claim.** A negative overhead is accepted unvalidated and produces negative auditor-days, calendar-days and an automatic PASS.

**Evidence.**

````
`audit-core effort-estimate <repo> --overhead -2` (argparse type=float, no bounds) or the MCP tool with overhead=-2.0. Verified on a 5000-nSLOC repo with a 3-business-day window: reviewDaysTotal=10.0, auditorDaysTotal=-10.0, calendarDaysNeeded=-10.0, usableCapacityDays=2.4, coverageGate="pass". A negative shortfall passes the gate silently and the rendered report prints "review × -1.00".

line 326:  auditor_days = round(review_days * (1 + overhead), 2)
cli.py:6177-6181:  p_ee.add_argument("--overhead", type=float, default=None, ...)  # no bounds
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Clamp in compute_coverage: `overhead = max(0.0, overhead)`, or reject `overhead < 0` in both wrappers with a clear message.

---

### 116. [P0 CLI] Every `--scope` path that is missing or unreadable is dropped silently

**File:** `src/audit_core/cli.py:682`

**Claim.** Every `--scope` path that is missing or unreadable is dropped silently; if all of them are, the command writes an empty targets.json (targetCount 0) and exits 0 instead of reporting that it scoped nothing.

**Evidence.**

````
Run `audit-core targets ./repo --scope ./typo1.json --scope ./typo2.json`. Reproduced: exit status 0, empty stderr, and audit-output/p0_scoping/targets.json is written containing `"targets": []` and `"rollup": {"targetCount": 0, "chainCount": 0, ...}`. Because scope_paths is non-empty the p0/scope.json fallback at cli.py:676-680 is skipped, so a good scope.json sitting in the output dir is not used either. A downstream consumer (or an auditor reading the rendered targets.md) reads "Targets: 0" as "this engagement genuinely has no targets" rather than "the roll-up read no input" — exactly the "empty != clean" confusion the repo's RunProvenance model (models.py:31) exists to prevent.

cli.py:681-685
    scopes: list[dict] = []
    for sp in scope_paths:
        data = _load_json(sp, sp, None, f"scope ({sp})")
        if data:
            scopes.append(data)

Nothing between this loop and cli.py:689 `artefact = build_targets(scopes, engagement=engagement)` checks that `scopes` is non-empty or that len(scopes) == len(scope_paths).
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Warn per dropped path and abort when nothing loaded: track `missing = [sp for sp in scope_paths if not sp.exists()]`, print a warning for each, and `sys.exit("error: no scope.json could be read; nothing to roll up")` when `not scopes and scope_paths`. Alternatively record the dropped paths in the artefact so "read nothing" is distinguishable from "found nothing".

---

### 117. [P0 multi-target] divergentAddresses compares only the flattened *set* of address values, discarding the role key

**File:** `src/audit_core/phases/p0_scoping/multi_target.py:246`

**Claim.** divergentAddresses compares only the flattened *set* of address values, discarding the role key each address was declared under, so two targets that assign the same addresses to different roles are reported as non-divergent.

**Evidence.**

````
Target A declares chain ethereum with addresses {"vault": "0xAAA", "router": "0xBBB"}; target B declares chain ethereum with {"vault": "0xBBB", "router": "0xAAA"}. Verified output: divergentDeployments[0].divergentAddresses is False and the note reads "Same chain reached by multiple targets." — yet A's vault and B's vault are different contracts, which is precisely the "same protocol, divergent deployment" surface the module's docstring says it exists to flag (multi_target.py:17-19). The auditor is told there is nothing to verify.

multi_target.py:246-247
            addr_sets = [a for a in per_target.values() if a]
            divergent_addresses = len({tuple(sorted(a)) for a in addr_sets}) > 1

The sets come from multi_target.py:215-217, which throws the keys away:
            addrs = frozenset(
                str(a).lower() for a in _flatten_addresses(c.addresses)
            )
and _flatten_addresses (multi_target.py:273-283) iterates `addresses.values()` only.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Key the comparison on (role, address) pairs: have _flatten_addresses yield `(dotted_key, value)` tuples and build `frozenset((k, str(v).lower()) for k, v in ...)`. Divergence then means "the same role resolves to different addresses OR the declared role sets differ", which matches the note's wording. Keep the value-only set as a secondary signal if a role-agnostic comparison is still wanted.

---

### 118. [P0 multi-target] A chain group's display name is not disambiguated by chainId

**File:** `src/audit_core/phases/p0_scoping/multi_target.py:229`

**Claim.** A chain group's display name is not disambiguated by chainId, so two physically distinct chains that share a name emit duplicate, indistinguishable entries in rollup.chains and crossTarget.sharedChains.

**Evidence.**

````
Four targets a/b/c/d where a and b declare {"name": "l2", "chainId": 10} and c and d declare {"name": "l2", "chainId": 8453}. Verified output: `rollup.chains == ["l2", "l2"]` (chainCount 2, correct) and `crossTarget.sharedChains == ["l2", "l2"]`. The rendered targets.md then prints "## Shared chains" with two identical `- l2` bullets (render.py:362-363 calls _list_items on the raw list), and any downstream consumer that does `set(rollup["chains"])` or `len(chains)` gets an answer inconsistent with chainCount. The divergentDeployments table is the only place the two are distinguishable, via its separate `Chain id` column.

multi_target.py:227-234 picks a name-only display and never folds chainId in:
        group_names = names.get(key)
        display = sorted(group_names)[0] if group_names else str(key[1])
        groups.append({
            "display": display,
            "chainId": ids.get(key, 0),

multi_target.py:245  shared_chains.append(group["display"])
multi_target.py:328  chains = [g["display"] for g in _chain_groups(targets)]
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** After building `groups`, detect display collisions and qualify them, e.g. `display = f"{display} ({chain_id})"` when more than one group shares the same base display and their chainIds differ. Add a regression test asserting `len(set(rollup.chains)) == rollup.chainCount`.

---

### 119. [P0 multi-target] _BRIDGE_RE's \b anchors miss cross-chain keywords embedded in CamelCase contract names, while the bare

**File:** `src/audit_core/phases/p0_scoping/multi_target.py:48`

**Claim.** _BRIDGE_RE's \b anchors miss cross-chain keywords embedded in CamelCase contract names, while the bare keyword "canonical" fires on unrelated prose.

**Evidence.**

````
Verified with _BRIDGE_RE.search on realistic assumption strings: "Messages delivered by the L2Bridge are authentic." -> no match (dropped from crossTarget.bridgeAssumptions); "The L1StandardBridge is trusted." -> no match; "The OP Stack sequencer never censors." -> no match. Conversely "The canonical ordering of settlement events is preserved." -> matches on 'canonical' and is surfaced as a bridge/cross-chain trust assumption. Since scope.json assumptions routinely name contracts in CamelCase, the docstring's claim at multi_target.py:46-47 ("Assumptions mentioning any of these read as cross-chain / bridge trust assumptions") does not hold: an assumption that literally mentions "Bridge" is dropped.

multi_target.py:48-52
_BRIDGE_RE = re.compile(
    r"\b(bridge|cross[\s-]?chain|messaging|relayer|layerzero|wormhole|ccip|"
    r"axelar|hyperlane|canonical|l1|l2|rollup)\b",
    re.IGNORECASE,
)
'bridge' in "L2Bridge" has a word character ('2') immediately before it, so \b fails.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Drop the leading \b for the compound-word keywords (or match against a CamelCase-split copy of the text: `re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', text)` before searching), and either remove bare `canonical` or require it in context (`canonical\s+(bridge|token|chain|message)`). Add table-driven hit/miss tests for the keyword list.

---

### 120. [P0 multi-target] EngagementTarget.name prefers engagement.client over the repository

**File:** `src/audit_core/phases/p0_scoping/multi_target.py:135`

**Claim.** EngagementTarget.name prefers engagement.client over the repository, so for real scope.json artifacts (ScopeArtefact has no top-level `name` field) every target in an engagement receives the identical human label.

**Evidence.**

````
Two real scope.json artifacts produced by scope_recon for github.com/acme/core and github.com/acme/periphery, both carrying engagement.client == "Acme". Since ScopeArtefact (models.py:124-140) defines no `name` key, scope.get("name") is always None and both targets get name == "Acme". Verified by rendering: the targets.md "Targets" table shows Name = "Acme" on every row, making the column carry zero information for exactly the multi-target case the artefact exists for.

multi_target.py:135
    name = str(scope.get("name") or engagement.get("client") or repository or f"target-{index + 1}")

models.py:124-140 — ScopeArtefact fields are engagement/source/target/inScope/outOfScope/chains/actors/dependencies/upgradeModel/severityRubric/previousAudits/knownIssues/assumptions/diffScope; there is no `name` or `id`.

render.py:352-353 puts it in a per-target column:
            [[t.get("id", ""), t.get("name", ""), _code(t.get("repository", "")), ...
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Reorder the fallback so the per-target identifier wins: `scope.get("name") or repository.rsplit("/", 1)[-1].removesuffix(".git") or engagement.get("client") or f"target-{index+1}"`, keeping client only as a last resort before the positional default.

---

### 121. [P0 scope-signoff] An excluded dependency that has no `name` is silently dropped from the out-of-scope acknowledgements

**File:** `src/audit_core/phases/p0_scoping/manual_scoping.py:83`

**Claim.** An excluded dependency that has no `name` is silently dropped from the out-of-scope acknowledgements, because the ack is keyed on `name` only and `_add_ack` returns early on an empty string.

**Evidence.**

````
scope.json with `"dependencies": [{"path": "lib/solmate", "type": "git-submodule"}]` (path given, name omitted — a realistic hand-written or SBOM-derived entry). reconcile_dependencies coerces the missing name to "" (semi_automated_scoping.py:297-299), computes `norm_name == ""` so `referenced` is False (line 308), and emits {name: "", path: "lib/solmate", recommendation: "exclude"}. run_manual_scoping then calls `_add_ack("")`, which hits `if not item: return` at line 66 — verified: outOfScopeAcknowledgements == []. The dependency the reconciliation explicitly recommended excluding never reaches the sign-off record, so the client signs off without acknowledging it. Secondary issue in the same loop: `dep.get("reason", "...")` returns the present-but-empty string rather than the default when a producer emits `"reason": ""`, so the ack carries no reason at all.

for dep in conflicts.get("dependencyReconciliation") or []:
        if isinstance(dep, dict) and dep.get("recommendation") == "exclude":
            _add_ack(
                dep.get("name", ""),
                reason=dep.get("reason", "dependency excluded from scope"),
            )
# and
    def _add_ack(item: str, reason: str = "", assumption: str = "") -> None:
        if not item or item in seen:
            return
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Fall back to the dependency path when the name is empty: `_add_ack(dep.get("name") or dep.get("path") or "", reason=dep.get("reason") or "dependency excluded from scope")` (the `or` form also fixes the present-but-empty-reason case).

---

### 122. [P0 scope-conflicts] scope-conflicts.json and scope-signoff.json are the only two of the six p0 artifacts with no renderer

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:10`

**Claim.** scope-conflicts.json and scope-signoff.json are the only two of the six p0 artifacts with no renderer in render.py, so no .md sibling is ever produced despite the documented contract; the CLI handlers also read a `--markdown` flag their subparsers never define.

**Evidence.**

````
docs/artifacts.md:10-12 states "Every tool writes a .json artifact under audit-output/p{N}_{phase}/ (plus a rendered .md from render.py)". Verified against the live registry: render.py has 87 renderers, and of the 6 templates in src/audit_core/json/p0_scoping/ exactly ['scope-conflicts.json', 'scope-signoff.json'] have none. mcp_server._write_and_return (line 146-148) calls render() and skips the write when it returns "", so both MCP and CLI silently emit JSON-only. Independently, cli.py:5663 and 5695 both call `_emit(..., markdown=getattr(args, "markdown", False))` while the p_scf/p_sso subparsers (cli.py:8902-8937) never add a --markdown argument — 39 other subparsers do — so that getattr is dead and always False even if a renderer were added.

# cli.py:5663 / 5695
    _emit(out_path, result.to_dict(), markdown=getattr(args, "markdown", False))
# but cli.py:8908-8917 (p_scf) and 8925-8936 (p_sso) add only:
#   repo, --scope[, --conflicts, --client, --auditor, --date, --commit], --skip-tools, --output-dir
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add `_render_scope_conflicts` / `_render_scope_signoff` to render.py and register them in `_RENDERERS`, and add the standard `--markdown`/`--md` flag to both subparsers so the existing getattr becomes live.

---

### 123. [P0 scope-signoff] The raw/ digest written by 0C is a byte-identical duplicate of the canonical scope-signoff.json rather

**File:** `src/audit_core/phases/p0_scoping/manual_scoping.py:100`

**Claim.** The raw/ digest written by 0C is a byte-identical duplicate of the canonical scope-signoff.json rather than a human-readable summary, contradicting the convention 0B establishes and pins with a test.

**Evidence.**

````
run_manual_scoping(repo, {...}, output_dir=d) writes raw/scope-signoff-summary.txt whose content == json.dumps(signoff.to_dict(), indent=2) — verified byte-identical to what cli._emit/mcp._write_and_return then writes to p0_scoping/scope-signoff.json. The 0B sibling deliberately writes a digest instead (semi_automated_scoping.py:327-346 `_render_summary`, with the comment "deliberately *not* the JSON artefact") and tests/test_semi_automated_scoping.py::test_raw_summary_is_digest_not_json asserts `not summary.lstrip().startswith("{")`. The duplicate wastes the raw/ slot that is meant to hold the human-readable view.

if output_dir:
        save_raw(
            output_dir, "scope-signoff-summary",
            json.dumps(signoff.to_dict(), indent=2),
        )
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Write a text digest mirroring semi_automated_scoping._render_summary — e.g. client/auditor/date/commit, the signed verdict, counts of agreed in-scope entries and acknowledgements, and the ack items with their reasons — instead of re-serialising the artefact.

---

### 124. [P0 scope-conflicts] Every in-scope file is read whole and comment-stripped by a per-character Python loop, twice per run

**File:** `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:164`

**Claim.** Every in-scope file is read whole and comment-stripped by a per-character Python loop, twice per run, with no size cap — the cap the sibling p0 module added for the same untrusted `inScope` input.

**Evidence.**

````
detect_scope_conflicts (line 164) and reconcile_dependencies (line 283) each independently `f.read_text(errors="replace")` the full in-scope set and run `_strip_comments`, which appends one Python str per character to a list. Measured throughput ~15 MB/s. A scope.json whose inScope accidentally includes a large generated/bundled source file (e.g. a 300 MB flattened or data-embedding .sol) costs ~40 s of pure-Python looping and a ~2.4 GB intermediate character list, and pays it twice. The sibling module caps exactly this input: target_profile.py:137-140 defines `_MAX_READ_BYTES = 5_000_000` with the comment "Cap per-file reads so a hostile/oversized ``inScope`` entry (a giant blob, or a symlink to something like /dev/zero) can't trigger an unbounded read" (#1749).

try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for imp in _extract_imports(text):
# duplicated verbatim at lines 280-287 in reconcile_dependencies
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Bound the read the way target_profile does (read at most `_MAX_READ_BYTES`; imports live in the file header so a prefix suffices), and hoist the read+_extract_imports into a single shared pass whose result both detect_scope_conflicts and reconcile_dependencies consume, halving the work.

---

### 125. [P0 validate] No shape template ships for intake.json or engagement-terms.json

**File:** `src/audit_core/validate.py:102`

**Claim.** No shape template ships for intake.json or engagement-terms.json, so `audit-core validate` never checks either artefact for schema drift.

**Evidence.**

````
src/audit_core/json/p0_scoping/ contains only provenance.json, scope-conflicts.json, scope-signoff.json, scope.json, target-profile.json, targets.json. _check_template_shapes iterates `templates/<phase>/*.json` and validates only artefacts that have a template, so a run whose intake.json has (say) documentationReadiness rendered as a list instead of an object, or roeGate as a bool instead of a string, passes validation silently and only surfaces when process_defect_scan._readiness_items or the renderer hits it. The gap is systemic in p0 (effort-estimate.json, sbom.json and deployment-set.json are equally unvalidated), not specific to these two modules.

for tmpl in sorted(tdir.glob("*.json")):
            expected += 1
            rel = f"{phase}/{tmpl.name}"
            out_path = output_dir / phase / tmpl.name
            if not out_path.exists():
                continue  # a not-yet-run phase is normal; not an issue
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add json/p0_scoping/intake.json and json/p0_scoping/engagement-terms.json templates generated from Intake().to_dict() / EngagementTerms().to_dict(), and consider a test that asserts every _Artefact-backed p0 artefact filename has a shipped template so the next artefact does not silently skip validation.

---

### 126. [P0 engagement-source] When the URL has no scheme, platform matching falls back to the entire raw string

**File:** `src/audit_core/phases/p0_scoping/engagement_source.py:69`

**Claim.** When the URL has no scheme, platform matching falls back to the entire raw string, so a platform host appearing anywhere in the path or query is treated as the engagement's platform.

**Evidence.**

````
detect_platform('example.com/blog/about-cantina.xyz-contest') returns 'cantina' and detect_platform('evil.com/?ref=code4rena.com/x') returns 'code4rena' (both verified by execution). urlparse only fills netloc when a scheme is present, so for any pasted schemeless URL the host check degrades to a whole-string containment test. The same value then drives the p7 platform severity rubric. (With a scheme the code is correct: 'https://example.com/blog/code4rena-review' correctly returns ''.)

host = (urlparse(url).netloc or "").lower()
    if not host:
        # Bare host with no scheme (``cantina.xyz/...``) — urlparse puts it in
        # the path, so fall back to matching the raw string.
        host = url.lower()
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Re-parse with an assumed scheme instead of falling back to the raw string: `if not host: host = (urlparse('https://' + url).netloc or '').lower()`. That keeps 'cantina.xyz/competitions/x' working while confining the match to the authority component.

---

### 127. [P0 target-profile] The tie-break in max() follows dict insertion order

**File:** `src/audit_core/phases/p0_scoping/target_profile.py:239`

**Claim.** The tie-break in max() follows dict insertion order, which depends on file iteration order, so the documented 'aggregator-router beats amm on a tie' guarantee only holds within a single file.

**Evidence.**

````
Repo with src/Pool.sol = 'function getAmountOut(uint x) external {} function addLiquidity() external {}' (2 amm hits) and src/Router.sol = 'contract AggregationRouter { struct SwapDescription { uint a; } }' (2 aggregator-router hits). With scope inScope=['src/Pool.sol','src/Router.sol'] detect_protocol_type returns 'amm'; with the same two files listed as inScope=['src/Router.sol','src/Pool.sol'] it returns 'aggregator-router'. Verified by execution. Identical repo and identical scope contents, only list order differs -> different protocolType and therefore different priorityObjectives ([1,3,7,9] vs [1,4,7,9], losing objective 4). This directly contradicts the comment at lines 54-55 that placing aggregator-router before amm makes it win the tie.

return max(hits, key=hits.get)  # type: ignore[arg-type]
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Make the tie-break explicit and order-independent, e.g. `order = {name: i for i, (name, _) in enumerate(_PROTOCOL_PATTERNS)}` then `return min(hits, key=lambda t: (-hits[t], order[t]))`, so the pattern-table position (the intended specificity ranking) always decides ties.

---

### 128. [P0 engagement-source] The 'non-destructive' copy is shallow

**File:** `src/audit_core/phases/p0_scoping/engagement_source.py:131`

**Claim.** The 'non-destructive' copy is shallow, so the caller's nested engagement/target dicts are mutated in place even though the top-level dict is copied.

**Evidence.**

````
`orig = {'engagement': {'client': 'Acme'}, 'target': {'commit': 'abc'}}; out = record_engagement_source(orig, 'https://cantina.xyz/x', 'https://github.com/O/R')` leaves `orig` as `{'engagement': {'client': 'Acme', 'platform': 'cantina'}, 'target': {'commit': 'abc', 'repository': 'https://github.com/O/R'}}` — verified by execution; `orig['engagement'] is out['engagement']` is True. The half-copy is also self-inconsistent with the docstring, which claims the function 'Returns the same (mutated) dict for convenience' while `dict(scope)` in fact prevents the caller from ever seeing the new 'source' key. Any caller that holds a scope dict, calls this, and then compares/reuses the original (e.g. a dry-run or diff of before/after scope) silently gets the mutated values on the nested blocks but not at the top level.

scope = dict(scope) if isinstance(scope, dict) else {}
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Either deep-copy the two nested blocks before mutating (`eng = dict(scope.get('engagement') or {})`, `tgt = dict(scope.get('target') or {})`) so the input is genuinely untouched, or drop the `dict(scope)` copy and mutate in place — and fix the docstring to match whichever is chosen.

---

### 129. [P0 target-profile] detect_selection_criteria populates only 2 of SelectionCriteria's 6 fields

**File:** `src/audit_core/phases/p0_scoping/target_profile.py:247`

**Claim.** detect_selection_criteria populates only 2 of SelectionCriteria's 6 fields; forkedFromKnown is read by effort_estimation for a 0.6x factor but is written by no producer anywhere in the tree, making that branch unreachable.

**Evidence.**

````
`grep -rn 'forkedFromKnown|prizePool|durationDays|scannerAlignment' src/audit_core --include=*.py` yields only the dataclass definitions (models.py:321-325) and two *reads* in effort_estimation (line 189 `if sel.get('forkedFromKnown'): factors.append((0.6, 'forked-from-audited'))`, and the docstring at line 368). run_target_profile is the only producer of target-profile.json and never sets any of them, and the module's closing comment names only competitiveEdge and notes as intentionally-manual. Concretely: auditing a Compound/Aave fork — where audit-core's own fork_delta tool detects the fork base — never applies the intended 0.6x 'forked-from-audited' reduction, so the effort estimate is ~67% higher than the model prescribes, and the branch in effort_estimation is dead code in every real run. scope.json also has engagement.startDate/endDate from which durationDays could be derived but is not, despite the docstring promising 'Pre-fill selection criteria from scope.json data'.

def detect_selection_criteria(repo: Path, scope: dict) -> SelectionCriteria:
    """Pre-fill selection criteria from scope.json data."""
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Either populate the remaining fields (durationDays from engagement.startDate/endDate, forkedFromKnown from p1 fork-delta.json when present) or extend the closing 'intentionally left at their empty defaults' comment to name them as manual-fill too, so effort_estimation's forkedFromKnown branch isn't silently dead.

---

### 130. [P0 target-profile] run_target_profile accepts and documents an output_dir parameter that the function body never references

**File:** `src/audit_core/phases/p0_scoping/target_profile.py:294`

**Claim.** run_target_profile accepts and documents an output_dir parameter that the function body never references.

**Evidence.**

````
Both callers pass it (cli.py:593 `output_dir=output_dir / 'p0_scoping'`, mcp_server.py:366 `output_dir=p0`) and the docstring says 'If set, phase working directory for raw output', but nothing in lines 309-344 reads it — no raw output is ever written there. A reader/maintainer adding raw-output persistence would reasonably assume it already works. Contrast engagement_source.run_engagement_source, whose docstring explicitly states its output_dir exists only for signature parity and 'writes nothing'.

output_dir: Path | None = None,
) -> TargetProfile:
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Mirror engagement_source's wording — state that output_dir is accepted only for signature parity with the sibling p0 run_* entrypoints and that this function writes nothing (the caller persists target-profile.json).

---

### 131. [P0 engagement-source] The ('audits.sherlock.xyz', 'sherlock') entry is unreachable because the shorter 'sherlock.xyz' precedes

**File:** `src/audit_core/phases/p0_scoping/engagement_source.py:45`

**Claim.** The ('audits.sherlock.xyz', 'sherlock') entry is unreachable because the shorter 'sherlock.xyz' precedes it, contradicting the table's stated longest-first ordering.

**Evidence.**

````
'sherlock.xyz' at line 44 is a substring of 'audits.sherlock.xyz' at line 45, and the loop returns on the first containment hit, so line 45 can never be reached. Harmless today because both map to the same slug, but the comment above the table asserts 'Ordered longest-first so a more specific host (codehawks.cyfrin.io) matches before a broader one' — an invariant this pair violates. If someone later adds a genuinely different-slug subdomain (e.g. a 'sherlock.xyz' judging vs 'audits.sherlock.xyz' contest split) after a broader parent, it will silently never fire.

("sherlock.xyz", "sherlock"),
    ("audits.sherlock.xyz", "sherlock"),
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Drop the redundant 'audits.sherlock.xyz' entry (a boundary-anchored suffix match, per the first finding, covers it), or sort the table by descending needle length so the stated invariant is actually enforced.

---

### 132. [P0 render] `scope-conflicts.json` and `scope-signoff.json` are the only two templated Phase-0 artifacts with no entry

**File:** `src/audit_core/render.py:3864`

**Claim.** `scope-conflicts.json` and `scope-signoff.json` are the only two templated Phase-0 artifacts with no entry in `_RENDERERS`, so they never get the `.md` sibling that docs/artifacts.md and CLAUDE.md promise for every artifact.

**Evidence.**

````
Run `scope_recon`, `scope_conflicts` and `scope_signoff` through the MCP server (which always calls `render()` in `_write_and_return`). Reproduced: p0_scoping/ ends up with `['scope-conflicts.json', 'scope-signoff.json', 'scope.json', 'scope.md']` — scope.md exists, scope-conflicts.md and scope-signoff.md do not, because `render()` returns "" for an unregistered name and `_write_and_return` skips the write. docs/artifacts.md "Conventions" states "Every tool writes a `.json` artifact ... (plus a rendered `.md` from `render.py`)" and "a `.md` sibling is rendered alongside each `.json`"; both are false here. The omission is currently *asserted* by tests/test_render.py::test_all_artifacts_have_renderers, whose expected-set equality locks the two out, so no test will ever catch it. The CLI is consistent only by accident: the `scope-conflicts`/`scope-signoff` subparsers also lack the `--markdown` flag its sibling p0 subcommands carry.

_RENDERERS: dict[str, Callable[[dict], str]] = {
    # Phase 0
    "scope.json": _render_scope,
    "provenance.json": _render_provenance,
    "target-profile.json": _render_target_profile,
    "effort-estimate.json": _render_effort_estimate,
    "deployment-set.json": _render_deployment_set,
    "targets.json": _render_targets,
    "sbom.json": _render_sbom,
    "engagement-terms.json": _render_engagement_terms,
    "intake.json": _render_intake,
    # <-- no scope-conflicts.json, no scope-signoff.json
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Add `_render_scope_conflicts` / `_render_scope_signoff` (semi_automated_scoping.py already has `_render_summary`, which is the digest to lift) and register them, add the two names to the test_render.py expected set, and add `--markdown` to the `scope-conflicts` / `scope-signoff` subparsers for CLI parity.

---

### 133. [P0 models] Four of the six `SelectionCriteria` fields are never populated by any producer

**File:** `src/audit_core/models.py:319`

**Claim.** Four of the six `SelectionCriteria` fields are never populated by any producer, and `_render_target_profile` emits an empty "## Selection Criteria" section whenever the two that are populated happen to be false.

**Evidence.**

````
`detect_selection_criteria` sets only `previousAuditsAvailable` and `zkOrMathHeavy`; `prizePool`, `durationDays`, `forkedFromKnown` and `scannerAlignment` are dead — no producer, CLI flag or MCP parameter ever writes them, so target-profile.json always ships `prizePool: 0, durationDays: 0, forkedFromKnown: "", scannerAlignment: ""`. `durationDays` in particular is derivable from `scope.engagement.startDate/endDate`, which effort_estimation already parses into `windowDays`, so the function's own docstring ("Pre-fill selection criteria from scope.json data") over-promises. Downstream, `_kv` suppresses every falsy value, so on the common non-zk target with no previous audits all six fields are suppressed and the render is `'# Target Profile\n\n**Protocol Type:** vault\n\n## Priority Objectives\n\n- 1\n\n\n## Selection Criteria\n\n'` — a heading with no body. Reproduced verbatim.

@dataclass
class SelectionCriteria:
    zkOrMathHeavy: bool = False
    prizePool: int = 0            # never written by any producer
    durationDays: int = 0         # never written; derivable from engagement dates
    previousAuditsAvailable: bool = False
    forkedFromKnown: str = ""     # never written
    scannerAlignment: str = ""    # never written

# render.py _render_target_profile
    crit = d.get("selection", d.get("selectionCriteria", {}))
    if crit:
        parts.append(_h2("Selection Criteria"))
        for k, v in crit.items():
            kv = _kv(k, v)          # _kv returns "" for False / 0 / ""
            if kv:
                parts.append(kv)
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Either populate `durationDays` from `scope.engagement.startDate/endDate` (reuse effort_estimation's window parser) and document the remaining three as agent-filled — the way `competitiveEdge`/`notes` are already documented at target_profile.py line 338 — or drop the unused fields from the model and template. Separately, only emit the "Selection Criteria" heading when at least one `_kv` is non-empty, and render booleans explicitly (`Yes`/`No`) so `zkOrMathHeavy: false` reads as "evaluated, false" rather than vanishing.

---

### 134. [P0 MCP] The `scope_recon` MCP tool exposes no equivalent of the CLI's `--since` / `--until` / `--with-dependents`

**File:** `src/audit_core/mcp_server.py:313`

**Claim.** The `scope_recon` MCP tool exposes no equivalent of the CLI's `--since` / `--until` / `--with-dependents`, so diff-aware scoping ("the bug lives in the diff") is unreachable from the MCP-driven pipeline.

**Evidence.**

````
An agent asked to re-audit only what changed since tag `v2.0` calls `scope_recon(repo, output_dir)`; the tool signature is `(repo, output_dir, skip_tools, ctx)` and never invokes `apply_diff_scope`, so `scope.inScope` is the full tree and `scope.diffScope` is absent. Every later phase (which reads `p0_scoping/scope.json`) then works over the whole repo. The CLI path produces a narrowed scope plus a `diffScope` block recording base/head refs, changed files and dependents — two entrypoints, two different scope.json artefacts for the same operation.

mcp_server.py:313-327
async def scope_recon(repo: str, output_dir: str | None = None, skip_tools: bool = False, ctx: Context | None = None) -> dict:
    result = run_scope_recon(r, output_dir=p0, skip_tools=skip_tools)

cli.py:486-495
    since = getattr(args, "since", None)
    if since:
        from audit_core.gitdiff import apply_diff_scope
        apply_diff_scope(scope, repo, since, getattr(args, "until", None), include_dependents=getattr(args, "with_dependents", False))
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add `since: str | None = None, until: str | None = None, include_dependents: bool = False` to the `scope_recon` MCP tool and apply `apply_diff_scope` exactly as the CLI does, then add a parity test asserting both entrypoints call it.

---

### 135. [P0 render] `scope-conflicts.json` and `scope-signoff.json` have no entry in `_RENDERERS`

**File:** `src/audit_core/render.py:3864`

**Claim.** `scope-conflicts.json` and `scope-signoff.json` have no entry in `_RENDERERS`, so they are the only two Phase-0 artifacts that never get a Markdown sibling.

**Evidence.**

````
Running the p0 tools on a scratch repo leaves `audit-output/p0_scoping/` containing `deployment-set.md`, `effort-estimate.md`, `engagement-terms.md`, `intake.md`, `sbom.md` — but `scope-conflicts.json` with no `.md`. `render()` returns `""` for an unregistered name and both `_emit` (CLI, with `--markdown`) and `_write_and_return` (MCP, always) skip the write on an empty string. The Phase-0C sign-off record — the artefact most likely to be shown to a client — is the one with no human-readable rendering.

_RENDERERS: dict[str, Callable[[dict], str]] = {
    # Phase 0
    "scope.json": _render_scope,
    "provenance.json": _render_provenance,
    "target-profile.json": _render_target_profile,
    "effort-estimate.json": _render_effort_estimate,
    "deployment-set.json": _render_deployment_set,
    "targets.json": _render_targets,
    "sbom.json": _render_sbom,
    "engagement-terms.json": _render_engagement_terms,
    "intake.json": _render_intake,
    # Phase 1  ← scope-conflicts.json / scope-signoff.json never registered
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Add `_render_scope_conflicts` and `_render_scope_signoff` and register them, so every artefact with a validate template also has a rendered Markdown view.

---

### 136. [P0 tests] `assert groups[_A_SEED].likelyCreate2 is True` asserts a dataclass default, not behaviour

**File:** `tests/test_deployment_enumeration.py:443`

**Claim.** `assert groups[_A_SEED].likelyCreate2 is True` asserts a dataclass default, not behaviour — nothing in `run_deployment_set` ever sets `likelyCreate2`.

**Evidence.**

````
`SameAddressGroup()` constructs with `likelyCreate2=True` (models.py, verified: `SameAddressGroup(address='', chains=[], kind='unknown', likelyCreate2=True)`), and `run_deployment_set` builds the group at deployment_enumeration.py:615-619 passing only `address`, `chains`, `kind`. The assertion therefore passes unconditionally for every group, including a same-address pair that is demonstrably NOT a CREATE2 deployment (e.g. two independent nonce-0 deployments from the same EOA on two chains). If real detection logic is added later and gets it backwards, the test still passes.

test_deployment_enumeration.py:443 — `assert groups[_A_SEED].likelyCreate2 is True`
deployment_enumeration.py:615-619 —
        dset.sameAddressMap.append(SameAddressGroup(
            address=addr,
            chains=sorted(chains),
            kind=next(iter(kinds)) if len(kinds) == 1 else "unknown",
        ))
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Either drop the assertion, or make it meaningful by having `run_deployment_set` actually derive `likelyCreate2` (e.g. False when the address's deployment tx nonce/creator differ, or when only one chain is involved) and then assert both the True and False cases.

---

### 137. [P0 docs] The generated "External binaries this phase invokes (3)" omits `forge`

**File:** `.claude/skills/p0-scope/checklist.md:21`

**Claim.** The generated "External binaries this phase invokes (3)" omits `forge`, which Phase 0.2 `provenance_check` actually shells out to, because `tools_report.TOOLS` tags Foundry as p1/p3/p5/p6 only.

**Evidence.**

````
Target is a Foundry repo on a container without Foundry installed. The agent runs the documented p0 pre-flight, gets `tools_report` grouped under Phases 1/3/5/6 for Foundry, then reconciles the p0 checklist — which lists only `cargo`, `cast`, `stellar` — and concludes Phase 0's binary surface is satisfied. It then runs `provenance_check`, which hits `if framework == "foundry" and which("forge")` = False, falls through with `compiled = False`, and writes `buildReproducible: false`. Per docs/phases/p0-scoping.md:228 ("unreproducible builds … belong in the report") the agent reports an unreproducible build as a provenance red flag when the real cause is a missing binary the p0 pre-flight was supposed to surface and install. The same omission applies to the hardhat branch (`npx`), which has no ToolSpec at all.

.claude/skills/p0-scope/checklist.md:21-27 "## External binaries this phase invokes (3)" → only `cargo`, `cast`, `stellar`.  vs  src/audit_core/phases/p0_scoping/provenance_check.py:281-284 "if framework == \"foundry\" and which(\"forge\"):\n        _log(\"verifying build compiles with forge build\")\n        result = _run([\"forge\", \"build\"], cwd=repo, timeout=120)" and :285 "elif framework == \"hardhat\" and which(\"npx\"):".  Registry: src/audit_core/tools_report.py:99 `ToolSpec("Foundry (forge)", "forge", "Dynamic", ("p1", "p3", "p5", "p6"), …)` — no "p0". Generator source: .claude/skills/_generate_phase_checklists.py:137 `out = [(t.name, t.binary, t.install) for t in TOOLS if phase in t.phases]`.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from medium

**Suggested fix.** Add `"p0"` to the Foundry ToolSpec's `phases` tuple in src/audit_core/tools_report.py:99 (and add a Hardhat/`npx` ToolSpec tagged p0/p1), then re-run `.claude/skills/_generate_phase_checklists.py` and commit. The checklist is generated, so the fix belongs in the registry, not the markdown.

---

### 138. [P0 docs] The p0 section heading states 10 tools, but the table beneath it has 11 rows and the live `p0` gating group

**File:** `docs/mcp-reference.md:123`

**Claim.** The p0 section heading states 10 tools, but the table beneath it has 11 rows and the live `p0` gating group has 11 tools.

**Evidence.**

````
An agent (or reviewer) closing Phase 0 by the completeness contract counts against the heading — "p0 — Scoping (10)" — and treats an 11-item run as over-counted, or trusts the header and stops enumerating at 10, dropping one of the 11 (most likely the last-listed `scope_signoff`, the sign-off gate). The heading and its own table disagree in the same file.

docs/mcp-reference.md:123 "### `p0` — Scoping (10)" followed by 11 `| \`tool\` |` rows (programmatically counted: 11 — engagement_source, scope_recon, provenance_check, target_profile, effort_estimate, deployment_set, sbom, engagement_terms, intake, scope_conflicts, scope_signoff).  vs live: `len(mcp_phases.groups_summary(mcp_server._GROUP_MAP)['p0'])` == 11, and the sync-references extract emits "## `p0` (11)".
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Change to "### `p0` — Scoping (11)". The same regeneration also fixes p1 (30→31), p2 (18→21), p3 (9+63→8+66) and p4 (11→12); consider extending the sync-references drift checker to pin the per-group heading counts, which it currently does not check.

---

### 139. [P0 docs] Five Phase-0 prose surfaces describe `tools_report` as returning a ✓/✗ table "grouped by the phase

**File:** `docs/phases/p0-scoping.md:118`

**Claim.** Five Phase-0 prose surfaces describe `tools_report` as returning a ✓/✗ table "grouped by the phase that invokes each"; it is grouped by category, with only an aggregate per-phase count appended.

**Evidence.**

````
The agent runs the p0 pre-flight over MCP and calls `tools_report()`. It gets `{"tools": [ {name, binary, category, phases, available, install}, … ], "phaseSummary": [{phase, label, available, total}, …], …}` — a flat 66-element list plus counts, no phase grouping — and is then told by .claude/commands/scope.md:12 to "Present it grouped by phase" and to "call out load-bearing gaps" per phase. It must regroup by the per-row `phases` list itself; an agent that instead takes the documented shape at face value and prints `phaseSummary` reports only "Phase 3: 4/24 available" with no names, losing exactly the load-bearing-gap call-out the pre-flight exists for. The CLI twin (`audit-core tools`) prints category-grouped sections, not phase-grouped ones.

docs/phases/p0-scoping.md:118 "✓/✗ table of the ~60 optional external binaries, grouped by the phase that invokes each" (also :17, docs/phases.md:114 and :594, .claude/commands/scope.md:12, .claude/commands/audit.md:27, .claude/agents/scope-analyst.md:16).  vs  src/audit_core/tools_report.py:239-240 "def format_report(...): \"\"\"Human-readable ✓/✗ table grouped by **category**, with per-phase summary.\"\"\"" and :244-252 "# Detailed table, grouped by category (each tool listed once).\n    for cat in categories: … lines.append(f\"{cat}  ({avail}/{len(rows)})\")"; the MCP path returns `report_dict()` (tools_report.py:222-236) = `{"tools": results, "phaseSummary": _phase_summary(results), …}` where `_phase_summary` (:203-219) yields only `{phase, label, available, total}` counts.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Reword to "a ✓/✗ list of the ~60 optional external binaries, each tagged with the phases that invoke it, plus a per-phase availability summary and a `→ install:` hint for every missing tool" — or make it true by adding a phase-grouped view to `report_dict`/`format_report`. Fix all five prose sites together so they stay consistent.

---

### 140. [P0 docs] The generated p0 checklist instructs the agent to route Phase-0 tool selection "by what p1 fingerprinting

**File:** `.claude/skills/p0-scope/checklist.md:5`

**Claim.** The generated p0 checklist instructs the agent to route Phase-0 tool selection "by what p1 fingerprinting and the p2 threat model found" — phases that run after p0.

**Evidence.**

````
On a fresh engagement the agent invokes the `p0-scope` skill (per .claude/commands/scope.md:10) and reads the checklist preamble telling it to decide which p0 tools apply based on p1/p2 output. `audit-output/p1_fingerprinting/` and `p2_threat_modeling/` do not exist yet — p0 is the pipeline entry point (docs/phases/p0-scoping.md:42 "Phase 0 is the pipeline entry point, so its inputs are almost entirely external"). The agent either stalls looking for artifacts that cannot exist, or silently ignores the only routing guidance it was given and falls back to hand-picking — the exact failure the completeness contract targets. The preamble is emitted unconditionally for all 14 skills.

.claude/skills/p0-scope/checklist.md:5 "**Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage)."  Generator: .claude/skills/_generate_phase_checklists.py:187-196 appends that sentence for every `spec` with no phase test — "route by what p1 fingerprinting and the " "p2 threat model found …" is inside the single unconditional `L.append(...)`.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X) · downgraded from low

**Suggested fix.** Make the routing clause phase-aware in `render_checklist` — for p0/p1/p2 substitute something like "route by what the repo itself shows (framework, upgrade model, engagement type, whether an RPC / client scope is available)" and keep the p1/p2-derived wording for p3+. Then regenerate all checklists.

---

### 141. [P0 docs] The `effort-estimate.json` field table says "(+9 more)" when 10 of 16 fields are shown

**File:** `docs/artifacts.md:82`

**Claim.** The `effort-estimate.json` field table says "(+9 more)" when 10 of 16 fields are shown, so only 6 remain.

**Evidence.**

````
A reader budgeting a formal engagement counts on 19 documented+undocumented fields for `EffortEstimate` and goes to models.py expecting 9 unlisted ones; there are 6 (`baselineNslocPerDay`, `overheadFraction`, `windowDays`, `windowBusinessDays`, `usableCapacityDays`, `notes`). Minor, but it is the only explicit arithmetic claim in the p0 section of artifacts.md and it is wrong.

docs/artifacts.md:71-82 lists `nslocTotal`/`nslocSource`, `segments`, `reviewDaysTotal`/`auditorDaysTotal`/`calendarDaysNeeded`, `auditors`/`parallelEfficiency`, `coverageGate`, `levers` = 10 field names, then ":82 *(+9 more; see `models.py`)*".  vs `dataclasses.fields(models.EffortEstimate)` = 16: ['nslocTotal', 'nslocSource', 'segments', 'baselineNslocPerDay', 'reviewDaysTotal', 'overheadFraction', 'auditors', 'parallelEfficiency', 'auditorDaysTotal', 'calendarDaysNeeded', 'windowDays', 'windowBusinessDays', 'usableCapacityDays', 'coverageGate', 'levers', 'notes'] → 16 − 10 = 6.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Change to "*(+6 more; see `models.py`)*", or list the six remaining fields (the window/capacity trio is load-bearing for `coverageGate`).

---

### 142. [P0 docs] CLAUDE.md claims each subagent is scoped to "its phase's audit-core tools … and nothing else"

**File:** `CLAUDE.md:148`

**Claim.** CLAUDE.md claims each subagent is scoped to "its phase's audit-core tools … and nothing else", but `scope-analyst` (and every other lead) is granted the whole `mcp__audit-core` server.

**Evidence.**

````
A reader auditing the least-privilege story — or an agent adding a new lead and copying the stated rule — believes `scope-analyst` can only reach the 11 p0 tools. In fact `tools: … mcp__audit-core` is a whole-server grant covering all 212 tools, including p6 `exploit_validation`, p8 `report_write` and p9 `remediation_finalize`. docs/subagents.md records this accurately (`mcp__audit-core`), so CLAUDE.md is the drifting statement, not the agent file.

CLAUDE.md:147-150 "Each subagent is **scoped to least-privilege `tools:`** — its phase's audit-core\n  tools plus read/search, and nothing else: no external MCP servers, no `Edit`/\n  `Write` unless it authors code…"  vs  .claude/agents/scope-analyst.md:6 "tools: Read, Grep, Glob, Bash, Agent, mcp__audit-core" (identical whole-server grant on fingerprint-analyst, threat-modeler, triage-analyst, manual-reviewer, dynamic-analyst, exploit-dev, severity-analyst, report-writer, remediation-verifier, monitoring-engineer) and docs/subagents.md:44 "| ★ `scope-analyst` | … | `Agent`, `mcp__audit-core`, `Bash` |".
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Either qualify CLAUDE.md:148 ("the *leads* hold the whole `mcp__audit-core` server; the domain specialists are narrowed to named tools") or narrow the leads' front-matter to their phase's tools plus the control tools (`set_phase`, `set_verbosity`, `tools_report`, `check_external_server_env`, `list_artifacts`, `validate`).

---

### 143. [P0 docs] The "CLI aliases" line covering the Tools table omits `es`, the alias for `engagement-source`

**File:** `docs/phases/p0-scoping.md:133`

**Claim.** The "CLI aliases" line covering the Tools table omits `es`, the alias for `engagement-source` — the first tool in that table and the one Phase 0 says to run first.

**Evidence.**

````
A CLI user working through the p0 table types the short forms and finds one for every tool except the entry point; the alias `es` does exist (`audit-core es ./target --repo-url …`) but is undiscoverable from this page. Purely a completeness gap in the alias list.

docs/phases/p0-scoping.md:133-134 "CLI aliases: `s0`, `pc`, `tpr`, `ee`, `dset`, `sb`, `roe`, `ik`, `scc`, `sso`; `multi-target`\n(`targets`) rolls up a multi-target engagement." — starts at `s0` (scope-recon), skipping engagement-source.  vs  src/audit_core/cli.py:6064-6066 `p_es = sub.add_parser(\n        "engagement-source",\n        aliases=["es"], …)`.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 2R/0X)

**Suggested fix.** Prepend `es` to the alias list at docs/phases/p0-scoping.md:133 (docs/cli-reference.md:88 already documents it correctly).

---

### 144. [P0 sbom] run_sbom accepts a `provenance` argument that is never read anywhere in the function body

**File:** `src/audit_core/phases/p0_scoping/sbom_ingestion.py:565`

**Claim.** run_sbom accepts a `provenance` argument that is never read anywhere in the function body — dead parameter, yet both the CLI and the MCP tool load and parse provenance.json to supply it.

**Evidence.**

````
`audit-core sbom --repo X` (cli.py:647-650) calls _p0_load(args, args.provenance, 'provenance.json', 'provenance.json') and mcp_server.py:445 calls _upstream(o, 'p0_scoping', 'provenance.json'), then both pass the parsed dict into run_sbom, which never references the name — grep for 'provenance' in the module returns only the signature at line 565 and an unrelated docstring word at line 299. The disk read and JSON parse are pure waste, and the signature advertises a provenance-aware SBOM (e.g. recording the audited commit alongside the pins, or checking lockfile integrity against the provenance record) that does not exist. Unlike the sibling deployment_enumeration.run_deployment_set, which documents its unused output_dir as deliberate signature parity, nothing here marks the parameter as intentionally inert.

def run_sbom(
    repo: Path,
    scope: dict | None = None,
    provenance: dict | None = None,   # never referenced in the body
    *,
    output_dir: Path | None = None,
) -> Sbom:
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Either consume it (e.g. stamp the provenance commit/tag into sbom.notes so the pin set is attributable to a revision) or document it as deliberate signature parity in the docstring the way deployment_enumeration.run_deployment_set does, so a future reader does not assume it is wired.

---

### 145. [P0 effort-estimate] run_effort_estimate accepts an output_dir parameter it never reads and never documents, unlike every other

**File:** `src/audit_core/phases/p0_scoping/effort_estimation.py:345`

**Claim.** run_effort_estimate accepts an output_dir parameter it never reads and never documents, unlike every other parameter in its docstring.

**Evidence.**

````
Both wrappers pass output_dir=p0 (cli.py:637, mcp_server.py:400) and the function ignores it — it writes no raw digest and the caller does all the writing. A maintainer adding a save_raw() digest here, or reading the docstring's Parameters block (which lists repo/scope/fingerprint/auditors/overhead/target_profile but not output_dir), gets no signal that the argument is deliberately inert. Other phase runners in this package mark inert signature-parity arguments explicitly, e.g. semi_automated_scoping.py does `del skip_tools` with a comment.

line 345:      output_dir: Path | None = None,
(no reference to `output_dir` anywhere in lines 346-473)

semi_automated_scoping.py:534-536 (the convention):
    # ... so ``skip_tools`` (accepted for signature parity with
    # the other phase runners) is a deliberate no-op here.
    del skip_tools
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Either document it in the Parameters block as accepted-for-parity and add `del output_dir` with a one-line comment, or use it to save_raw() a human-readable segment digest as the sibling 0.B runner does.

---

### 146. [P0 scope-signoff] The sign-off completeness gate only requires a client and an auditor name

**File:** `src/audit_core/phases/p0_scoping/manual_scoping.py:97`

**Claim.** The sign-off completeness gate only requires a client and an auditor name — it ignores the audited commit, the date, and the agreed in-scope set, so an empty, undated, commit-less record is emitted as `signed: true`.

**Evidence.**

````
`audit-core scope-signoff <repo> --auditor alice` against a scope.json of {"engagement": {"client": "Acme"}} (--date and --commit both default to None -> "") writes scope-signoff.json = {"client": "Acme", "auditor": "alice", "date": "", "commit": "", "agreedInScope": [], "outOfScopeAcknowledgements": [], "assumptions": [], "signed": true} — verified. docs/artifacts.md describes `signed` as "Gate satisfied" and the artefact as "The client/auditor sign-off gate on the agreed scope", but the record asserts a sign-off on an empty scope at an unspecified revision on an unspecified date. The commit is the field that makes a scope sign-off meaningful (it is what freezes the reviewed surface), and it is not part of the gate.

signed=bool(auditor and resolved_client),
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 1R/1X) · downgraded from medium

**Suggested fix.** Gate on the fields that make the record meaningful: `signed=bool(auditor and resolved_client and resolved_commit and date and agreed)`. If a looser gate is intentional, emit a `notes`/warning listing which required fields are blank so the incompleteness is visible rather than encoded as `signed: true`.

---

### 147. [P0 render] The intake renderer omits bountyCompetitionUrl / githubRepoUrl from intake.md

**File:** `src/audit_core/render.py:508`

**Claim.** The intake renderer omits bountyCompetitionUrl / githubRepoUrl from intake.md, so the engagement provenance CLAUDE.md says must travel with the audit is absent from the human-facing artefact.

**Evidence.**

````
Run engagement_source with a Cantina competition link + repo link, then intake, then read audit-output/p0_scoping/intake.md. The questionnaire block renders only client, commit, protocolTypes, deploymentTargets, coreInvariants, specAvailable, natspecCoverage — the two URLs build_questionnaire deliberately seeds (intake_readiness.py:129-131) never appear, so a reviewer reading the rendered intake cannot see which competition the target came from. CLAUDE.md states "intake surfaces both URLs in its questionnaire, so the provenance of how the target was found travels with the audit".

for key in ("client", "commit", "protocolTypes", "deploymentTargets",
                    "coreInvariants", "specAvailable", "natspecCoverage"):
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 1R/1X)

**Suggested fix.** Add "bountyCompetitionUrl", "githubRepoUrl" and "platform" to the rendered key list (first, since they are the engagement entry point).

---

### 148. [P0 tests] No test covers a repo containing two different upgrade patterns

**File:** `tests/test_scope_recon.py:386`

**Claim.** No test covers a repo containing two different upgrade patterns, so `_detect_upgrade_model`'s first-file-wins behaviour is unpinned: the reported `upgradeModel` is decided by which source directory a pattern happens to live in.

**Evidence.**

````
Executed on a repo with `src/S.sol` containing `function diamondCut() external {}` and `contracts/C.sol` containing `contract P is UUPSUpgradeable {}` → returns `"Diamond"`. Swap the two file bodies (UUPS in src/, Diamond in contracts/) → returns `"UUPS"`. `_SOURCE_DIRS` order (`src` before `contracts`) alone decides which upgrade surface is reported, and the loop `return`s on the first matching file, so the second pattern is dropped entirely. Downstream, Phase 2 trust-boundary and Phase 4 `upgradeability-reviewer` lane routing key off `scope.upgradeModel`, so the UUPS `_authorizeUpgrade` surface of a mixed Hardhat+Foundry repo never gets a review lane. Additionally `src.rglob("*.sol")` at line 651 is unsorted (unlike `detect_solidity_files`, which sorts at line 104), so within one directory the winner is filesystem-iteration-order dependent. Every existing upgrade test — including `test_detect_upgrade_model_scans_all_source_dirs`, which was written for exactly this mixed-layout scenario — plants exactly ONE matching pattern.

scope_recon.py:647-668 —
    for d in source_dirs:
        src = repo / d
        …
        for sol in src.rglob("*.sol"):
            …
            for model_name, pat in patterns.items():
                if pat.search(text):
                    return model_name
(compare scope_recon.py:104 `for sol in sorted(src.rglob("*.sol")):` in `detect_solidity_files`)
test_scope_recon.py:386-393 plants a UUPS marker in contracts/ and a *non-matching* `contract Plain {}` in src/.
````

**Severity:** nit · **Verification:** reproduced (adversarially verified, 1R/1X) · downgraded from low

**Suggested fix.** Add `test_detect_upgrade_model_multiple_patterns_is_deterministic`: plant a Diamond marker in `src/` and a UUPS marker in `contracts/`, and assert a stable, documented outcome. Fix the module by sorting the rglob for determinism and collecting all matched models (returning the highest-precedence one, or widening the field to a list) rather than returning on the first file.

---

---

## Issue tracker mapping

Each finding above is filed as a GitHub issue. 135 distinct issues cover 148 findings — the difference is findings that two review units reported independently, mapped to a single issue.

| § | Area | Issue |
|---|---|---|
| 1 | provenance | [#2573](https://github.com/KrasForge/audit-core/issues/2573) |
| 2 | provenance | [#2574](https://github.com/KrasForge/audit-core/issues/2574) |
| 3 | sbom | [#2576](https://github.com/KrasForge/audit-core/issues/2576) |
| 4 | deployment-set | [#2579](https://github.com/KrasForge/audit-core/issues/2579) |
| 5 | deployment-set | [#2582](https://github.com/KrasForge/audit-core/issues/2582) |
| 6 | deployment-set | [#2586](https://github.com/KrasForge/audit-core/issues/2586) |
| 7 | deployment-set | [#2588](https://github.com/KrasForge/audit-core/issues/2588) |
| 8 | deployment-set | [#2590](https://github.com/KrasForge/audit-core/issues/2590) |
| 9 | deployment-set | [#2593](https://github.com/KrasForge/audit-core/issues/2593) |
| 10 | effort-estimate | [#2609](https://github.com/KrasForge/audit-core/issues/2609) |
| 11 | effort-estimate | [#2612](https://github.com/KrasForge/audit-core/issues/2612) |
| 12 | effort-estimate | [#2615](https://github.com/KrasForge/audit-core/issues/2615) |
| 13 | CLI | [#2616](https://github.com/KrasForge/audit-core/issues/2616) |
| 14 | scope-conflicts | [#2619](https://github.com/KrasForge/audit-core/issues/2619) |
| 15 | scope-conflicts | [#2622](https://github.com/KrasForge/audit-core/issues/2622) |
| 16 | roe | [#2626](https://github.com/KrasForge/audit-core/issues/2626) |
| 17 | roe | [#2629](https://github.com/KrasForge/audit-core/issues/2629) |
| 18 | intake | [#2632](https://github.com/KrasForge/audit-core/issues/2632) |
| 19 | roe | [#2635](https://github.com/KrasForge/audit-core/issues/2635) |
| 20 | MCP | [#2638](https://github.com/KrasForge/audit-core/issues/2638) |
| 21 | MCP | [#2642](https://github.com/KrasForge/audit-core/issues/2642) |
| 22 | tests | [#2648](https://github.com/KrasForge/audit-core/issues/2648) |
| 23 | tests | [#2654](https://github.com/KrasForge/audit-core/issues/2654) |
| 24 | tests | [#2659](https://github.com/KrasForge/audit-core/issues/2659) |
| 25 | tests | [#2666](https://github.com/KrasForge/audit-core/issues/2666) |
| 26 | docs | [#2670](https://github.com/KrasForge/audit-core/issues/2670) |
| 27 | docs | [#2675](https://github.com/KrasForge/audit-core/issues/2675) |
| 28 | scope-recon | [#2681](https://github.com/KrasForge/audit-core/issues/2681) |
| 29 | scope-recon | [#2687](https://github.com/KrasForge/audit-core/issues/2687) |
| 30 | scope-recon | [#2692](https://github.com/KrasForge/audit-core/issues/2692) |
| 31 | MCP | [#2697](https://github.com/KrasForge/audit-core/issues/2697) |
| 32 | scope-recon | [#2702](https://github.com/KrasForge/audit-core/issues/2702) |
| 33 | scope-recon | [#2707](https://github.com/KrasForge/audit-core/issues/2707) |
| 34 | provenance | [#2714](https://github.com/KrasForge/audit-core/issues/2714) |
| 35 | provenance | [#2719](https://github.com/KrasForge/audit-core/issues/2719) |
| 36 | sbom | [#2724](https://github.com/KrasForge/audit-core/issues/2724) |
| 37 | sbom | [#2730](https://github.com/KrasForge/audit-core/issues/2730) |
| 38 | sbom | [#2734](https://github.com/KrasForge/audit-core/issues/2734) |
| 39 | sbom | [#2740](https://github.com/KrasForge/audit-core/issues/2740) |
| 40 | sbom | [#2744](https://github.com/KrasForge/audit-core/issues/2744) |
| 41 | sbom | [#2749](https://github.com/KrasForge/audit-core/issues/2749) |
| 42 | sbom | [#2754](https://github.com/KrasForge/audit-core/issues/2754) |
| 43 | deployment-set | [#2759](https://github.com/KrasForge/audit-core/issues/2759) |
| 44 | deployment-set | [#2762](https://github.com/KrasForge/audit-core/issues/2762) |
| 45 | deployment-set | [#2769](https://github.com/KrasForge/audit-core/issues/2769) |
| 46 | deployment-set | [#2776](https://github.com/KrasForge/audit-core/issues/2776) |
| 47 | deployment-set | [#2781](https://github.com/KrasForge/audit-core/issues/2781) |
| 48 | effort-estimate | [#2786](https://github.com/KrasForge/audit-core/issues/2786) |
| 49 | effort-estimate | [#2794](https://github.com/KrasForge/audit-core/issues/2794) |
| 50 | effort-estimate | [#2799](https://github.com/KrasForge/audit-core/issues/2799) |
| 51 | effort-estimate | [#2807](https://github.com/KrasForge/audit-core/issues/2807) |
| 52 | effort-estimate | [#2813](https://github.com/KrasForge/audit-core/issues/2813) |
| 53 | effort-estimate | [#2819](https://github.com/KrasForge/audit-core/issues/2819) |
| 54 | effort-estimate | [#2825](https://github.com/KrasForge/audit-core/issues/2825) |
| 55 | CLI | [#2829](https://github.com/KrasForge/audit-core/issues/2829) |
| 56 | multi-target | [#2832](https://github.com/KrasForge/audit-core/issues/2832) |
| 57 | scope-conflicts | [#2835](https://github.com/KrasForge/audit-core/issues/2835) |
| 58 | scope-signoff | [#2838](https://github.com/KrasForge/audit-core/issues/2838) |
| 59 | scope-signoff | [#2841](https://github.com/KrasForge/audit-core/issues/2841) |
| 60 | scope-signoff | [#2844](https://github.com/KrasForge/audit-core/issues/2844) |
| 61 | scope-conflicts | [#2848](https://github.com/KrasForge/audit-core/issues/2848) |
| 62 | intake | [#2850](https://github.com/KrasForge/audit-core/issues/2850) |
| 63 | MCP | [#2853](https://github.com/KrasForge/audit-core/issues/2853) |
| 64 | intake | [#2856](https://github.com/KrasForge/audit-core/issues/2856) |
| 65 | intake | [#2859](https://github.com/KrasForge/audit-core/issues/2859) |
| 66 | intake | [#2862](https://github.com/KrasForge/audit-core/issues/2862) |
| 67 | engagement-source | [#2866](https://github.com/KrasForge/audit-core/issues/2866) |
| 68 | engagement-source | [#2869](https://github.com/KrasForge/audit-core/issues/2869) |
| 69 | target-profile | [#2872](https://github.com/KrasForge/audit-core/issues/2872) |
| 70 | target-profile | [#2877](https://github.com/KrasForge/audit-core/issues/2877) |
| 71 | validate | [#2881](https://github.com/KrasForge/audit-core/issues/2881) |
| 72 | render | [#2885](https://github.com/KrasForge/audit-core/issues/2885) |
| 73 | roe | [#2626](https://github.com/KrasForge/audit-core/issues/2626) _(dup of §16)_ |
| 74 | MCP | [#2853](https://github.com/KrasForge/audit-core/issues/2853) _(dup of §63)_ |
| 75 | CLI | [#2901](https://github.com/KrasForge/audit-core/issues/2901) |
| 76 | CLI | [#2904](https://github.com/KrasForge/audit-core/issues/2904) |
| 77 | MCP | [#2853](https://github.com/KrasForge/audit-core/issues/2853) _(dup of §63)_ |
| 78 | CLI | [#2616](https://github.com/KrasForge/audit-core/issues/2616) _(dup of §13)_ |
| 79 | validate | [#2881](https://github.com/KrasForge/audit-core/issues/2881) _(dup of §71)_ |
| 80 | CLI | [#2915](https://github.com/KrasForge/audit-core/issues/2915) |
| 81 | sbom | [#2918](https://github.com/KrasForge/audit-core/issues/2918) |
| 82 | CLI | [#2829](https://github.com/KrasForge/audit-core/issues/2829) _(dup of §55)_ |
| 83 | MCP | [#2923](https://github.com/KrasForge/audit-core/issues/2923) |
| 84 | tests | [#2926](https://github.com/KrasForge/audit-core/issues/2926) |
| 85 | tests | [#2930](https://github.com/KrasForge/audit-core/issues/2930) |
| 86 | tests | [#2934](https://github.com/KrasForge/audit-core/issues/2934) |
| 87 | docs | [#2937](https://github.com/KrasForge/audit-core/issues/2937) |
| 88 | docs | [#2941](https://github.com/KrasForge/audit-core/issues/2941) |
| 89 | docs | [#2945](https://github.com/KrasForge/audit-core/issues/2945) |
| 90 | docs | [#2947](https://github.com/KrasForge/audit-core/issues/2947) |
| 91 | docs | [#2952](https://github.com/KrasForge/audit-core/issues/2952) |
| 92 | docs | [#2954](https://github.com/KrasForge/audit-core/issues/2954) |
| 93 | docs | [#2958](https://github.com/KrasForge/audit-core/issues/2958) |
| 94 | scope-recon | [#2961](https://github.com/KrasForge/audit-core/issues/2961) |
| 95 | scope-recon | [#2964](https://github.com/KrasForge/audit-core/issues/2964) |
| 96 | scope-conflicts | [#2967](https://github.com/KrasForge/audit-core/issues/2967) |
| 97 | CLI | [#2972](https://github.com/KrasForge/audit-core/issues/2972) |
| 98 | intake | [#2975](https://github.com/KrasForge/audit-core/issues/2975) |
| 99 | intake | [#2978](https://github.com/KrasForge/audit-core/issues/2978) |
| 100 | render | [#2983](https://github.com/KrasForge/audit-core/issues/2983) |
| 101 | models | [#2985](https://github.com/KrasForge/audit-core/issues/2985) |
| 102 | run-pipeline | [#2988](https://github.com/KrasForge/audit-core/issues/2988) |
| 103 | tests | [#2994](https://github.com/KrasForge/audit-core/issues/2994) |
| 104 | scope-recon | [#2997](https://github.com/KrasForge/audit-core/issues/2997) |
| 105 | scope-recon | [#3001](https://github.com/KrasForge/audit-core/issues/3001) |
| 106 | scope-recon | [#3005](https://github.com/KrasForge/audit-core/issues/3005) |
| 107 | scope-recon | [#3008](https://github.com/KrasForge/audit-core/issues/3008) |
| 108 | scope-recon | [#3011](https://github.com/KrasForge/audit-core/issues/3011) |
| 109 | provenance | [#3016](https://github.com/KrasForge/audit-core/issues/3016) |
| 110 | provenance | [#3019](https://github.com/KrasForge/audit-core/issues/3019) |
| 111 | sbom | [#3022](https://github.com/KrasForge/audit-core/issues/3022) |
| 112 | deployment-set | [#3026](https://github.com/KrasForge/audit-core/issues/3026) |
| 113 | render | [#3029](https://github.com/KrasForge/audit-core/issues/3029) |
| 114 | effort-estimate | [#3032](https://github.com/KrasForge/audit-core/issues/3032) |
| 115 | effort-estimate | [#3037](https://github.com/KrasForge/audit-core/issues/3037) |
| 116 | CLI | [#3040](https://github.com/KrasForge/audit-core/issues/3040) |
| 117 | multi-target | [#3043](https://github.com/KrasForge/audit-core/issues/3043) |
| 118 | multi-target | [#3047](https://github.com/KrasForge/audit-core/issues/3047) |
| 119 | multi-target | [#3049](https://github.com/KrasForge/audit-core/issues/3049) |
| 120 | multi-target | [#3052](https://github.com/KrasForge/audit-core/issues/3052) |
| 121 | scope-signoff | [#3057](https://github.com/KrasForge/audit-core/issues/3057) |
| 122 | scope-conflicts | [#3078](https://github.com/KrasForge/audit-core/issues/3078) |
| 123 | scope-signoff | [#3081](https://github.com/KrasForge/audit-core/issues/3081) |
| 124 | scope-conflicts | [#3084](https://github.com/KrasForge/audit-core/issues/3084) |
| 125 | validate | [#2881](https://github.com/KrasForge/audit-core/issues/2881) _(dup of §71)_ |
| 126 | engagement-source | [#3086](https://github.com/KrasForge/audit-core/issues/3086) |
| 127 | target-profile | [#3089](https://github.com/KrasForge/audit-core/issues/3089) |
| 128 | engagement-source | [#3092](https://github.com/KrasForge/audit-core/issues/3092) |
| 129 | target-profile | [#3095](https://github.com/KrasForge/audit-core/issues/3095) |
| 130 | target-profile | [#3097](https://github.com/KrasForge/audit-core/issues/3097) |
| 131 | engagement-source | [#3100](https://github.com/KrasForge/audit-core/issues/3100) |
| 132 | render | [#3078](https://github.com/KrasForge/audit-core/issues/3078) _(dup of §122)_ |
| 133 | models | [#3095](https://github.com/KrasForge/audit-core/issues/3095) _(dup of §129)_ |
| 134 | MCP | [#2697](https://github.com/KrasForge/audit-core/issues/2697) _(dup of §31)_ |
| 135 | render | [#3078](https://github.com/KrasForge/audit-core/issues/3078) _(dup of §122)_ |
| 136 | tests | [#3102](https://github.com/KrasForge/audit-core/issues/3102) |
| 137 | docs | [#3104](https://github.com/KrasForge/audit-core/issues/3104) |
| 138 | docs | [#3105](https://github.com/KrasForge/audit-core/issues/3105) |
| 139 | docs | [#3106](https://github.com/KrasForge/audit-core/issues/3106) |
| 140 | docs | [#3107](https://github.com/KrasForge/audit-core/issues/3107) |
| 141 | docs | [#3110](https://github.com/KrasForge/audit-core/issues/3110) |
| 142 | docs | [#3115](https://github.com/KrasForge/audit-core/issues/3115) |
| 143 | docs | [#3118](https://github.com/KrasForge/audit-core/issues/3118) |
| 144 | sbom | [#2918](https://github.com/KrasForge/audit-core/issues/2918) _(dup of §81)_ |
| 145 | effort-estimate | [#3122](https://github.com/KrasForge/audit-core/issues/3122) |
| 146 | scope-signoff | [#3123](https://github.com/KrasForge/audit-core/issues/3123) |
| 147 | render | [#2983](https://github.com/KrasForge/audit-core/issues/2983) _(dup of §100)_ |
| 148 | tests | [#3126](https://github.com/KrasForge/audit-core/issues/3126) |
