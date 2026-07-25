# Phase 0 (Scoping) — Comprehensive Review

Covers every file of Phase 0: the 12 implementation modules, the 6 JSON schema
templates, the CLI / MCP / render / validate wiring, the 14 test files, and the
full prose surface (docs, skill, generated checklist, slash command, subagents).

## Method

13 independent reviewers, one per unit, each reading its files end-to-end together
with the matching tests, schema template and wiring. Every finding then went to two
adversarial verifiers — one instructed to refute it, one to judge it against
whole-system context (existing tests, upstream normalisation, documented intent) —
and a finding is listed only where a verifier traced the code and reproduced the
stated failure. A final completeness critic then audited the review itself for gaps
(§F). 40 agents, all completed.

Severities are the verifiers' calibration, not the reporters'. Every finding
originally rated *high* was downgraded on review; **none survived at high**.

## Baseline

- `pytest` over the 14 Phase-0 test files: **431 passed**, 0 failed (4.1 s).
- Coverage of `audit_core.phases.p0_scoping`: **92%** (2243 statements, 188 missed).
- That 92% is **statement-only** — `pyproject.toml:85` sets `branch = false`, so the
  untaken branches of `compute_roe_gate`, `compute_readiness` and `compute_coverage`
  (the three gates found to fail open below) are invisible to it. `fail_under = 85`
  is a single repo-wide floor, so `rules_of_engagement.py` at **83%** cannot fail CI.

Nothing below is a failing test — these are defects the green suite does not cover.

## Summary

| | high | medium | low | nit | total |
|---|---|---|---|---|---|
| **Confirmed** | 0 | 27 | 76 | 45 | 148 |
| **Refuted** | 0 | 0 | 2 | 0 | 2 |

---

## A. Implementation modules

### `deployment_enumeration.py` — 12 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:150` · correctness · Confirmed (2R/0X) · downgraded from high**

Factory child enumeration (documented 0.6 step 4) is unreachable through run_deployment_set: the only FactoryEntry producer in the whole codebase always sets address="", and probe_onchain skips every factory whose address fails _valid_addr.

*Failure:* Repo with `src/Factory.sol` containing `function createVault(address owner) external returns (address v) { v = Clones.clone(impl); emit VaultDeployed(v, owner); }`. Verified run of `run_deployment_set(repo, {"chains": []}, rpc="https://eth.example")` with `which`/`run` mocked to a working cast: `dset.factories == [FactoryEntry(address='', chain='', childEvent='VaultDeployed(address vault, address owner)', childCount=-1, source='source:Factory.sol')]`, `any(c[1]=="logs" for c in calls)` is False (zero `cast logs` invocations), and `childCount` stays -1. `detect_source_shapes` is the sole construction site of `FactoryEntry` in src/ (grep-confirmed), so on every real run `fac.address` is `""`, `_valid_addr("")` is False, and the entire factory loop at lines 418-429 `continue`s. The headline capability is exercised only by tests that hand-build a FactoryEntry with an address and call …

*Fix:* Correlate source-detected factories with the enumerated on-chain instances before probing: match a `FactoryEntry` to a `ContractInstance` whose `label`/`contractName` equals the factory contract's name (available from `p.stem`) and copy that instance's `address` and `chain` onto the entry. Record `p.stem` as a new `contractName` field on FactoryEntry to make the join possible, and drop entries that cannot be resolved to an address rather than emitting address-less rows.

**MEDIUM · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:202` · correctness · Confirmed (2R/0X) · downgraded from high**

enumerate_deployment_artifacts dedups by address ALONE, so a CREATE2/deterministic contract deployed at the same address on two chains collapses to a single instance — defeating the cross-chain sameAddressMap feature for the most common address source (Foundry broadcast artifacts).

*Failure:* Repo with `broadcast/Deploy.s.sol/1/run-latest.json` = `{"chain":1,"transactions":[{"contractAddress":"0x1111...1111","contractName":"Vault"}]}` and `broadcast/Deploy.s.sol/42161/run-latest.json` with the identical body but `"chain":42161` (the standard artifact layout for one deterministic deploy script run on mainnet and Arbitrum). Verified run: `enumerate_deployment_artifacts` returns exactly ONE instance `('0x1111...1111', 'ethereum')` — the Arbitrum instance is silently dropped — and `run_deployment_set(...).sameAddressMap == []` with `chains == [('ethereum', [...])]`. The arbitrum deployment vanishes from the artifact entirely. This is the exact bug that `test_scope_same_address_dedup_is_per_chain` locks in as fixed for scope-declared addresses (`seen_pairs` is keyed on `(chain, address)` at line 517), but the artifact path was never converted.

*Fix:* Key both `seen` and `_add`'s dedup on `((chain or "").lower(), address)` exactly as `run_deployment_set` already does for scope addresses at line 517, and change `_add` to take the chain: `def _add(addr, source, label="", chain="")` with `key = (chain.lower(), addr)`. Add a regression test mirroring test_scope_same_address_dedup_is_per_chain but driven from two broadcast chain-id directories.

**MEDIUM · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:215` · correctness · Confirmed (2R/0X)**

deployments/<network>/<Name>.json ingestion discards the network directory name, so every hardhat-deploy address is filed under chain "unknown" with chainId 0 and is excluded from the same-address cross-chain grouping.

*Failure:* A hardhat-deploy repo with `deployments/mainnet/Vault.json` and `deployments/arbitrum/Vault.json` both containing `{"address": "0x1111...1111"}` (a deterministic multi-chain deploy). Verified run: `enumerate_deployment_artifacts` yields a single instance `('0x1111...1111', chain='', source='deployments-json', label='Vault')`, and `run_deployment_set` produces `chains == [('unknown', 0, 1)]` and `sameAddressMap == []`. Two problems compound: (a) the network is available as `dep_json.parent.name` but never read, so `DeploymentChain.chainId` is 0 and the render/downstream consumers see "unknown"; (b) because `addr_chains` at line 606 explicitly skips `ch == "unknown"`, the address ends up with an empty chain dict and can never reach the `len(chains) >= 2` grouping threshold, so world_model.py and two_instance_harness.py get no cross-instance signal for hardhat-deploy targets.

*Fix:* Derive the network from the artifact path and canonicalise it: `net = dep_json.parent.name` (or `data.get("chainId")` when hardhat-deploy wrote one), then `prof = chain_registry.resolve(net)` and pass `chain=prof.name if prof else net` into `_add`. Skip hardhat-deploy's non-deployment sidecars (`.chainId`, `solcInputs/`) while you are there.

**MEDIUM · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:592` · correctness · Confirmed (2R/0X)**

Chain names are never canonicalised when grouping instances, so a chain declared under a registry alias plus the same chain derived from a broadcast chain-id produces two DeploymentChain rows and a FALSE sameAddressMap CREATE2 group spanning one physical chain.

*Failure:* scope.json declares `{"chains": [{"name": "mainnet", "chainId": 1, "addresses": {"vault": "0x1111...1111"}}]}` ("mainnet" is a registered alias of "ethereum" in chains.py) while `broadcast/Deploy.s.sol/1/run-latest.json` records the same address, which `_chain_name("1")` maps to "ethereum". Verified run of `run_deployment_set`: `chains == [('mainnet', 1, ['0x1111...1111']), ('ethereum', 1, ['0x1111...1111'])]` — two rows with the SAME chainId=1 and a duplicated instance — and `sameAddressMap == [SameAddressGroup(address='0x1111...1111', chains=['ethereum','mainnet'], kind='unknown', likelyCreate2=True)]`, i.e. a fabricated cross-chain deterministic-deploy claim across what is one chain. `unresolved` also lists the address twice. This poisons downstream consumers: two_instance_harness.py builds its cross-chain harness chain list straight from `sameAddressMap[].chains`, and world_model.py …

*Fix:* Introduce `def _canon(name): p = chain_registry.resolve(name); return p.name if p else str(name).lower()` and route every chain key through it — the `chain_names` seed list, `inst.chain` when instances are built (both in enumerate_deployment_artifacts and the scope-address loop), the `seen_pairs` dedup key at line 517, the `by_chain` key at line 590, and the `addr_chains` key at line 607 — so "mainnet", "Ethereum", and chain-id 1 all collapse to "ethereum".

**MEDIUM · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:567` · robustness · Confirmed (2R/0X)**

A fully-failed on-chain probe is indistinguishable from a successful probe that found nothing: _cast_call swallows every non-zero exit without logging, and probe_onchain records no failure, yet onchainProbed is set True and the offline "needs classification" leads are suppressed.

*Failure:* User runs `audit-core deployment-set <repo> --rpc https://typo.example` (typo'd host, expired API key, or a rate-limited endpoint) with `cast` installed. Every `cast` invocation exits non-zero with `Error: error sending request` on stderr; `_cast_call` returns `""` and discards stderr entirely. Verified run: the emitted artifact is `{"proxyImplementationPairs": [], "factories": [], "unresolved": [], "onchainProbed": true, "discoveredChains": [], "enumeratedChildren": [], "sameAddressMap": []}` with the instance still `"kind": "unknown"`. Because line 568's `else` branch is skipped, the auditor does not even get the offline "— classify (proxy/factory/singleton) via RPC" leads they would have received with no `--rpc` at all: supplying a broken RPC produces strictly LESS information than supplying none, while claiming the target was probed. Phase 0.6's whole purpose is catching the …

*Fix:* Have `_cast_call` return the CompletedProcess (or count failures on a mutable ProbeResult field) and log `r.stderr` at least once per distinct failure. Then: (a) only set `dset.onchainProbed = True` when at least one cast call succeeded, otherwise fall back to the offline `unresolved` leads and append a note such as `"on-chain probe failed for N/N calls — treated as offline"`; (b) always emit an `unresolved` entry for any instance whose `kind` is still `"unknown"` after a probe, not only in the …

**MEDIUM · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:552` · correctness · Confirmed (2R/0X)**

declared_chains canonicalisation only covers names the registry can resolve, so a scope chain named with a human label rather than a registry alias makes the client's own declared chain — and every other candidate — be reported as an UNDECLARED cross-chain discovery.

*Failure:* scope.json written by an analyst as `{"chains": [{"name": "Ethereum Mainnet", "chainId": 1, "addresses": {"vault": "0x1111...1111"}}]}` (a human label; the registry indexes only "ethereum" and the alias "mainnet", so `chain_registry.resolve("Ethereum Mainnet")` returns None). Verified run of `run_deployment_set(repo, scope, rpc="https://eth.example")` with cast mocked to report live bytecode: `declared == {"ethereum mainnet"}`, so `_probe_cross_chain` probes all 12 candidates and `dset.discoveredChains` lists ['arbitrum','avalanche','base','blast','bsc','ethereum','linea','optimism','polygon','polygon-zkevm','scroll','zksync'] — including 'ethereum', the chain the client explicitly declared. The phase's headline 'missing chain' defense emits 12 findings of which at least one is a guaranteed false positive on the primary chain, and the auditor has no way to tell the real discoveries from …

*Fix:* Also resolve each scope chain by its declared numeric id, which is authoritative when the name is a free-text label: in the loop over `scope.get("chains")`, capture `ch.get("chainId")` alongside `ch.get("name")` and add `chain_registry.resolve(int(chain_id)).name` to `declared_chains`. Additionally log a warning listing every declared chain name the registry could not resolve, so the auditor can see why a discovery set looks implausibly large.

**LOW · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:258` · correctness · Confirmed (2R/0X) · downgraded from high**

_addresses_from_logs anchors on a literal "0x" prefix, so in a concatenated `cast logs` data blob it only sees the FIRST 32-byte word — fabricating a bogus child address from a leading uint parameter and silently dropping the real child address.

*Failure:* A factory emits `event Created(uint256 id, address instance)` with both params non-indexed. `cast logs` prints them as ONE concatenated data blob: `data: 0x` + word(id) + word(instance). With id=5 and instance=0x3333...3333 the input is ` data: 0x` + 64 hex zeros ending in `5` + 24 zeros + `3333...`. Verified run: `_addresses_from_logs(...)` returns …

*Fix:* Do not anchor on `0x`. Normalise each `topics:`/`data:` value by stripping the `0x` prefix, then walk it in fixed 64-hex-char words and take the word only when its first 24 chars are zero, e.g. `for blob in re.findall(r"0x([a-fA-F0-9]{64,})", text): for i in …

**LOW · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:177` · correctness · Confirmed (2R/0X) · downgraded from medium**

The broadcast walk uses rglob("run-latest.json"), which also matches Foundry's dry-run/ subdirectory, so simulated addresses that were never deployed are ingested as real deployed instances.

*Failure:* `forge script Deploy.s.sol` without `--broadcast` writes `broadcast/Deploy.s.sol/1/dry-run/run-latest.json` containing simulation-predicted `contractAddress` values; the real deploy writes `broadcast/Deploy.s.sol/1/run-latest.json`. Verified run with a dry-run artifact naming `0x2222...2222` ("NeverDeployed") and a real artifact naming `0x1111...1111` ("Vault"): `enumerate_deployment_artifacts` …

*Fix:* Skip simulation artifacts: `if "dry-run" in run_json.parts: continue` (or glob the exact layout `broadcast/*/*/run-latest.json` instead of rglob). If dry-run records are wanted as leads, ingest them with a distinct `source="broadcast-dry-run"` so downstream …

**LOW · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:318` · perf · Confirmed (2R/0X) · downgraded from medium**

Cross-chain probing issues one sequential `cast` subprocess per (candidate chain x seed address) with no cap and the runner's 600 s default timeout, so a mid-size protocol makes hundreds of calls and a single unresponsive public RPC can stall Phase 0 for hours.

*Failure:* A repo whose broadcast artifacts declare 40 deployed contracts (routine for a mid-size protocol) run with `--rpc <url>` and cast installed. Verified run with a mocked `run`: 560 total `cast` invocations, 440 of them `cast code`, spread over 11 candidate chains, each passed the default `timeout=600` (audit_core.runner.run) — worst-case wall clock 336,000 s (~93 h) before the phase returns. There …

*Fix:* Pass an explicit short timeout for probe calls (`run([...], cwd=repo, timeout=15)` — add a `timeout` parameter to `_cast_call`), break out of a chain's address loop after k consecutive non-zero/timeout results (returncode 124/127) and log the chain as …

**LOW · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:75` · security · Confirmed (2R/0X) · downgraded from medium**

_PUBLIC_RPC hardcodes 12 third-party RPC endpoints that receive every deployed address of a confidential audit target, with no flag to disable the fallback — undisclosed egress from a tool whose own docstring promises RPC hygiene.

*Failure:* An auditor scoping an unannounced protocol runs `audit-core deployment-set <repo> --rpc https://my-private-node.example` intending on-chain probing against their own node only. Verified run (40 addresses, scope declaring only `ethereum`): 440 `cast code` calls go to 11 distinct third-party hosts — `eth.llamarpc.com`, `bsc-dataseed.binance.org`, `polygon-rpc.com`, `api.avax.network`, …

*Fix:* Make the public-RPC fallback opt-in: gate the `_PUBLIC_RPC.get(name, "")` branch on an explicit `allow_public_rpc: bool = False` parameter threaded from a new `--public-rpc` CLI flag and MCP argument, defaulting to registry-supplied and scope-supplied RPCs …

**LOW · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:126` · robustness · Confirmed (2R/0X) · downgraded from medium**

detect_source_shapes builds paths from scope["inScope"] without validating entry type or containment, so a non-string entry raises TypeError and aborts the phase, and an absolute or ../ entry reads files outside the repo.

*Failure:* A hand-written or richer scope.json passed via `audit-core deployment-set <repo> --scope scope.json`. Verified: `detect_source_shapes(repo, {"inScope": [None]})` raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'NoneType'`; `{"inScope": [{"path": "src/A.sol"}]}` raises the same for 'dict'; `{"inScope": [123]}` for 'int'. The exception propagates out of `run_deployment_set` …

*Fix:* Reuse the hardened resolver from the sibling module rather than duplicating a weaker one — import and call `target_profile._resolve_source_files(repo, scope)` (promoting it to a shared helper), or inline its guards here: skip non-str entries, `resolved = …

**NIT · `src/audit_core/phases/p0_scoping/deployment_enumeration.py:45` · dead-code · Confirmed (2R/0X)**

ERC1967_IMPL_SLOT and ERC1967_ADMIN_SLOT are defined but never referenced anywhere in the codebase, and the unread admin slot is why ProxyImplPair.proxyType is hardcoded "erc1967" instead of distinguishing transparent from UUPS.

*Failure:* grep across the repo shows the only use of the three slot constants is ERC1967_BEACON_SLOT at line 387; the impl and admin slots are dead. Consequently every on-chain-resolved proxy is emitted as `proxyType="erc1967"` (line 384) even when the admin slot is populated (transparent proxy + ProxyAdmin) or empty (UUPS) — a distinction Phase 4's upgradeability-reviewer lane depends on, and one that …

*Fix:* In probe_onchain's proxy branch, read the admin slot (`cast storage <addr> ERC1967_ADMIN_SLOT`) and set `proxyType="transparent"` when `_decode_addr` yields a non-zero admin, else `"uups"`, falling back to `"erc1967"`. Otherwise delete the two unused …


### `effort_estimation.py` — 13 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/effort_estimation.py:403` · correctness · Confirmed (2R/0X) · downgraded from high**

When the pre-scan resolves only tiny segments, per-segment rounding zeroes reviewDaysTotal and the fingerprint scale multiplies 0.0 by anything, producing coverageGate="pass" on a 20000-nSLOC target — slipping past both #1745 false-PASS guards.

*Failure:* scope.json mis-declares one small file: inScope=["src/S.sol"] (a 4-line stub), engagement 2026-07-01..2026-07-30, plus a Phase-1 fingerprint {"scope":{"nsloc":20000}} and target-profile {"selection":{"forkedFromKnown":"x","previousAuditsAvailable":true}}. The single segment is nsloc=4, multiplier=0.5, so line 247 gives round(4*0.5/500,2)=round(0.004,2)=0.0. Line 396 sums to 0.0; line 403 computes 0.0*20000/4 = 0.0. prescan_nsloc is 4 (truthy) so the degraded-estimate branch at 411 never runs, and nslocSource=="fingerprint" so the zero-work guard at 437-438 is skipped. Reproduced: est.nslocTotal=20000, est.reviewDaysTotal=0.0, est.calendarDaysNeeded=0.0, est.usableCapacityDays=17.6, est.coverageGate="pass". The artifact green-lights a 20000-nSLOC engagement on zero review-days, with the only lever being a generic ">25% divergence" note. rules_of_engagement.py:111-113 then copies that …

*Fix:* Two changes. (1) Do not round per segment before aggregating: keep an unrounded `nsloc*multiplier/BASELINE` per segment and round only `est.reviewDaysTotal` (store the rounded value on the segment for display only). (2) Extend the zero-work guard so the fingerprint path is covered too — force `coverageGate="unknown"` and emit a lever whenever `est.coverageGate == "pass" and est.reviewDaysTotal <= 0 and est.nslocTotal > 0`, regardless of nslocSource.

**MEDIUM · `src/audit_core/phases/p0_scoping/effort_estimation.py:153` · crash · Confirmed (2R/0X) · downgraded from high**

A non-string entry in scope.json's inScope raises TypeError out of run_effort_estimate, violating the graceful-degradation contract; the defensive isinstance(s, str) filter at line 439 is unreachable dead code because the crash happens first.

*Failure:* scope.json contains an object-shaped scope table, e.g. {"inScope": [{"path": "src/A.sol", "nsloc": 120}]} (or a stray null / integer left by a hand edit or an LLM-authored scope). `repo / f` with f a dict raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'dict'` from the list comprehension. Reproduced end-to-end via run_effort_estimate(tmp, {"inScope": [{"path":"src/A.sol"}]}) — traceback through build_segments:210 → _in_scope_files:153. The CLI subcommand and the MCP tool both abort with an unhandled exception instead of writing a degraded effort-estimate.json. The schema at src/audit_core/json/p0_scoping/scope.json declares inScope as a bare `[]` with no item type, so nothing upstream rejects this; manual_scoping.py:49 and this file's own line 439 both filter `isinstance(s, str)`, proving non-string entries are an anticipated shape.

*Fix:* Mirror target_profile._resolve_source_files: `if isinstance(in_scope, list) and in_scope:` then skip entries failing `isinstance(entry, str)`. This also un-deadens the isinstance filter at line 439.

**MEDIUM · `src/audit_core/phases/p0_scoping/effort_estimation.py:437` · correctness · Confirmed (2R/0X) · downgraded from high**

The #1745 false-PASS guard only fires when inScope is declared, so a repo whose sources sit outside src/contracts/solidity/protocol with no explicit inScope silently reports coverageGate="pass" on 0 nSLOC with zero levers.

*Failure:* A Foundry/Hardhat monorepo with Solidity under packages/protocol/contracts/*.sol (6000 nSLOC across 20 files) and a scope.json that carries only the engagement window: {"engagement":{"startDate":"2026-07-01","endDate":"2026-07-30"}}. `_in_scope_files` falls back to the four hard-coded dirs ("src","contracts","solidity","protocol") relative to the repo root, none of which exist, so it returns []. Reproduced: est.nslocTotal=0, est.reviewDaysTotal=0, est.calendarDaysNeeded=0, est.usableCapacityDays=17.6, est.coverageGate="pass", est.levers=[] — a completely silent green-light with no diagnostic at all. The guard at 437-447 computes `declared` from scope["inScope"], which is empty here, so the `if declared:` body never runs. This is precisely the failure class the block's own comment calls "a self-contradictory false green-light".

*Fix:* Drop the `if declared:` gate — any `pass` on `nslocTotal <= 0` is unsound. Set the gate to "unknown" unconditionally in that case and vary only the lever text ("scope declares N path(s) that did not resolve" vs "no inScope declared and the fallback glob found no source under src/contracts/solidity/protocol — point the scope at the real source root").

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:294` · crash · Confirmed (2R/0X) · downgraded from medium**

_business_days walks the engagement window one day at a time and raises an unhandled OverflowError when endDate is date.max ("9999-12-31"), aborting the whole tool on a parseable, schema-valid date.

*Failure:* scope.json sets an open-ended engagement with the common sentinel end date: {"engagement":{"startDate":"2026-01-01","endDate":"9999-12-31"}}. `date.fromisoformat` accepts both, `_window_dates` returns them, and the loop iterates ~2.9M times (~1.2 s of pure Python) before `cur += timedelta(days=1)` at cur==date.max raises `OverflowError: date value out of range`. Reproduced: …

*Fix:* Replace the loop with closed-form arithmetic: `total = (d1 - d0).days + 1; full, rem = divmod(total, 7); days = full*5 + sum(1 for i in range(rem) if (d0.weekday()+i) % 7 < 5)`. That is O(1), cannot overflow, and preserves the inclusive semantics the …

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:153` · correctness · Confirmed (2R/0X) · downgraded from medium**

A directory entry in inScope is silently dropped by the later is_file() gate, collapsing the whole estimate to 0 nSLOC — the sibling target_profile resolver expands directories precisely to avoid this.

*Failure:* Competition scope tables list directories, so a hand-written or intake-derived scope.json commonly holds {"inScope": ["src"]} or ["contracts/core"]. `_in_scope_files` returns [repo/"src"], and build_segments:212-213 drops it because `Path(repo/"src").is_file()` is False. Reproduced with a repo containing src/A.sol and scope {"inScope":["src"], …

*Fix:* Port target_profile._resolve_source_files' directory branch: when `(repo / entry)` is a directory, rglob the framework's extensions (`_EXT_BY_FRAMEWORK.get(framework, _DEFAULT_SOURCE_EXTS)`) under it. The two modules already duplicate `_EXT_BY_FRAMEWORK` …

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:174` · correctness · Confirmed (2R/0X) · downgraded from medium**

The `len(parts) >= 2` branch in _segment_key is dead code — both branches return parts[0] — so a file directly under src/ becomes its own single-file segment, making the estimate depend on directory nesting rather than on the code.

*Failure:* `if len(parts) >= 2: return parts[0]` and `return parts[0] if parts else "root"` are identical whenever parts is non-empty, so the guard never changes the result. Consequence: src/Vault.sol → segment "Vault.sol", src/core/Vault.sol → segment "core". Because complexity factors compose multiplicatively *within* a segment (the stated design, docstring lines 201-204), the same code scores differently …

*Fix:* The dead branch signals the intended shape: files with no subdirectory belong to a shared root segment. Change to `return parts[0] if len(parts) >= 2 else "root"` so flat files group together and their factors compose the same way nested ones do, and add a …

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:138` · correctness · Confirmed (2R/0X) · downgraded from medium**

count_nsloc reuses the Solidity/Rust comment stripper (// and /* */ only) for the Vyper/FunC/Tact extensions _EXT_BY_FRAMEWORK deliberately globs, so `#`, `;;` and `"""` comment lines are counted as logical code and inflate the entire size axis.

*Failure:* A Vyper target: scope {"target":{"framework":"vyper"}} with src/Token.vy containing 100 `# ...` comment lines, a 3-line `"""` docstring and 3 lines of real code. `_EXT_BY_FRAMEWORK["vyper"] = ("*.vy",)` globs it, then `_count_nsloc_native` only skips lines starting with `//` or inside `/* */`, so none of the `#` or `"""` lines are excluded. Reproduced: segment nsloc=106 for 6 real code lines — a …

*Fix:* Select the comment syntax by file suffix before counting: `#` line comments plus `"""`/`'''` block docstrings for `.vy`, `;;` for `.fc`/`.func`, `//` + `/* */` for .sol/.rs/.cairo/.move/.sw/.tact/.ak. Either extend `_count_nsloc_native` with a per-extension …

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:402` · correctness · Confirmed (2R/0X) · downgraded from medium**

Rounding each segment to 2 dp before the fp_nsloc/prescan_nsloc rescale amplifies the rounding error by the scale factor, breaking monotonicity — adding in-scope code lowers the estimate by 40%.

*Failure:* Fingerprint {"scope":{"nsloc":5000}} fixed. (a) inScope=["src/core/A.sol"], A.sol = 3 nSLOC → segment day count round(3*1.0/500,2)=round(0.006,2)=0.01 → reviewDaysTotal = 0.01*5000/3 = 16.67 days. (b) Add a second in-scope file: inScope=["src/core/A.sol","src/core/B.sol"], 5 nSLOC total → round(5/500,2)=0.01 (exact) → reviewDaysTotal = 0.01*5000/5 = 10.0 days. Reproduced both: strictly more …

*Fix:* Aggregate before rounding: accumulate an unrounded per-segment review-day total (keep `EffortSegment.auditorDays` rounded for display only), apply the fp/prescan scale to the unrounded total, and round once at the end. Add a monotonicity property test: for a …

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:49` · correctness · Confirmed (2R/0X)**

The novel-crypto-zk pattern matches `pairing` without word boundaries and `Verifier` case-insensitively, so an English word in a comment or an ordinary signature-verifier contract name triggers the x3.0 multiplier — the single largest amplifier in the model.

*Failure:* A plain ERC-20 vault segment whose only trigger is a comment line `// TODO: repairing the accounting bug before launch` matches `pairing` (no \b anchors) and is scored `novel-crypto-zk` x3.0 → tier "very-complex" → 3x the review-days for that segment. Verified against the compiled patterns: '// TODO: repairing the accounting bug before launch' → [('novel-crypto-zk', 3.0)]; '// despairing about …

*Fix:* Anchor the loose alternatives (`\bpairing\b`, `\bsnark\b`) and make the ZK-specific tokens case-sensitive or narrow them (`ecPairing`, `verifyProof`, `IVerifier`, `Groth16Verifier`) so a bare `Verifier` suffix on a signature helper does not score x3.0. …

**LOW · `src/audit_core/phases/p0_scoping/effort_estimation.py:153` · security · Confirmed (2R/0X)**

inScope entries that escape the repo (absolute paths or ../ traversal) are read and regex-scanned with an uncapped read_text(), a check and a read cap the hardened sibling resolver already applies.

*Failure:* scope.json (attacker- or mistake-supplied) contains {"inScope": ["/etc/passwd"]}. `repo / "/etc/passwd"` normalizes to Path("/etc/passwd") — verified: `_in_scope_files(repo, {"inScope":["/etc/passwd","../../etc/hosts"]})` returns [/etc/passwd, <repo>/../../etc/hosts] with /etc/passwd passing `is_file()`. It is then fully read by count_nsloc and again by the complexity loop (line 226), and emitted …

*Fix:* Reuse target_profile's resolver (resolve() + is_relative_to(repo.resolve()) + `_read_capped`) rather than maintaining a second, weaker copy of the same logic in this module.

**NIT · `src/audit_core/phases/p0_scoping/effort_estimation.py:277` · correctness · Confirmed (2R/0X) · downgraded from low**

windowDays is computed exclusively while windowBusinessDays is computed inclusively, so a one-day engagement reports windowDays=0 alongside windowBusinessDays=1.

*Failure:* engagement {"startDate":"2026-07-06","endDate":"2026-07-06"} (a single-day review, a Monday). Verified: `_window_days` returns 0 (`(d1-d0).days`) while `_business_days` returns 1 (`while cur <= d1`). The emitted artifact therefore claims a 0-calendar-day window that nevertheless contains 1 business day. For 2026-07-01..2026-07-30 it reports 29 calendar days for a 30-day inclusive window. The …

*Fix:* Make windowDays inclusive to match: `return (dates[1] - dates[0]).days + 1 if dates else 0`, and update test_effort_coverage_gate_pass's `assert est.windowDays == 29` to 30. If the exclusive value is deliberate, rename the field or document the difference in …

**NIT · `src/audit_core/phases/p0_scoping/effort_estimation.py:326` · robustness · Confirmed (2R/0X)**

A negative overhead is accepted unvalidated and produces negative auditor-days, calendar-days and an automatic PASS.

*Failure:* `audit-core effort-estimate <repo> --overhead -2` (argparse type=float, no bounds) or the MCP tool with overhead=-2.0. Verified on a 5000-nSLOC repo with a 3-business-day window: reviewDaysTotal=10.0, auditorDaysTotal=-10.0, calendarDaysNeeded=-10.0, usableCapacityDays=2.4, coverageGate="pass". A negative shortfall passes the gate silently and the rendered report prints "review × -1.00".

*Fix:* Clamp in compute_coverage: `overhead = max(0.0, overhead)`, or reject `overhead < 0` in both wrappers with a clear message.

**NIT · `src/audit_core/phases/p0_scoping/effort_estimation.py:345` · doc-drift · Confirmed (1R/1X)**

run_effort_estimate accepts an output_dir parameter it never reads and never documents, unlike every other parameter in its docstring.

*Failure:* Both wrappers pass output_dir=p0 (cli.py:637, mcp_server.py:400) and the function ignores it — it writes no raw digest and the caller does all the writing. A maintainer adding a save_raw() digest here, or reading the docstring's Parameters block (which lists repo/scope/fingerprint/auditors/overhead/target_profile but not output_dir), gets no signal that the argument is deliberately inert. Other …

*Fix:* Either document it in the Parameters block as accepted-for-parity and add `del output_dir` with a one-line comment, or use it to save_raw() a human-readable segment digest as the sibling 0.B runner does.


### `intake_readiness.py` — 7 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/intake_readiness.py:172` · correctness · Confirmed (2R/0X)**

The documentation-discovery scans (_has_spec, _has_threat_model, _has_diagram) traverse the entire repo including vendored dependency trees, so a dependency's files satisfy the doc gates for the audited protocol — and _has_threat_model reads every .md in the repo (up to 4 MB each) to do it.

*Failure:* (a) A Hardhat target with node_modules installed: a repo whose ONLY spec-shaped path is node_modules/jasmine/spec/x.js makes _has_spec return True (verified) — and for a target with >15 in-scope files that is a BLOCKING check, so the gate reports 'spec/whitepaper ✓' for a protocol that ships no spec. (b) A Foundry target with lib/openzeppelin-contracts/SECURITY.md containing the words "threat model" makes _has_threat_model return True (verified), which suppresses the class-36 row 36.3 finding ("no threat-model documentation provided") that process_defect_scan.readiness_findings emits from this exact item. Every sibling p0 module excludes these dirs (scope_recon._NON_SOURCE_DIRS = {lib, test, tests, mock, mocks, script, scripts, node_modules}; provenance_check skips {target, .cargo, node_modules}); this module excludes none of them. Cost side-effect: for a repo with no threat model, …

*Fix:* Give _walk_suffix an exclusion set (node_modules, lib, target, .git, out, cache, artifacts, .cargo) and apply the same filter to the repo.glob("**/...") patterns in _has_spec — reuse scope_recon._NON_SOURCE_DIRS / _has_excluded_dir so the doc gates see only the audited tree. That fixes both false positives and removes the dependency-tree read cost.

**LOW · `src/audit_core/phases/p0_scoping/intake_readiness.py:263` · correctness · Confirmed (2R/0X) · downgraded from medium**

The Rust/Soroban runnable-tests check requires a Cargo.toml at the repo root, so a Soroban repo whose crates live in sub-directories fails the BLOCKING "runnable tests" gate even though scope_recon classifies it as soroban and `cargo test` runs.

*Failure:* Repo layout contracts/token/Cargo.toml (with soroban-sdk) + contracts/token/src/lib.rs containing `#[cfg(test)] mod t { #[test] fn a(){} }`, no root Cargo.toml — the standard Soroban multi-contract workspace-less layout. Verified: scope_recon.detect_framework -> "soroban" (it rglobs for Cargo.toml and matches sub-crates), _has_rust_tests -> True (it walks the whole repo), but _has_runnable_tests …

*Fix:* Detect the manifest the same way scope_recon._is_soroban_project does — any non-vendored Cargo.toml anywhere under the repo (e.g. `any(_walk_suffix(repo, "Cargo.toml"))` with target/.cargo/node_modules excluded) — instead of the root-only is_file() check. The …

**LOW · `src/audit_core/phases/p0_scoping/intake_readiness.py:316` · correctness · Confirmed (2R/0X)**

_locked_commit accepts ordinary moving branch names as pinned revisions because _TAG_RE is applied with .search() to the branch field, so anything ending in a number counts as a tag.

*Failure:* scope.json target = {"commit": "", "branch": "audit-2024"} (the common hand-written form: "audit the audit-2024 branch"). Verified: _TAG_RE.search matches the trailing "-2024", _locked_commit returns True, and the blocking 'locked commit' item passes with detail "an exact SHA/tag, not 'latest main'" — precisely the case the gate exists to catch. Also verified True for "feature/issue-123", …

*Fix:* Require a release-tag shape rather than "ends in a number": anchor with fullmatch on an optional release-ish prefix, e.g. r'(?:v|release[-/]v?|audit[-/]v?)?\d+(?:\.\d+){1,3}(?:[-.]\w+)*' , so v2.0.0 / release-1.0 / audit/v3 still pass while feature/issue-123 …

**LOW · `src/audit_core/phases/p0_scoping/intake_readiness.py:164` · correctness · Confirmed (2R/0X)**

Spec discovery only applies the case-insensitive name match to .md files, so a capitalised non-markdown spec (Whitepaper.pdf, Specification.pdf, Design.rst) is invisible and fails the spec gate.

*Failure:* A repo with 20 in-scope contracts (complex_system=True, so 'spec/whitepaper' is BLOCKING) whose spec is docs/Whitepaper.pdf. Verified _has_spec -> False: the globs are case-sensitive ("whitepaper*" and "SPEC*" but not "Whitepaper*"), the root *.md pass and the docs/ pass are restricted to .md, so the PDF is never seen. The readiness gate returns "fail" with blockingGaps=['spec/whitepaper — …

*Fix:* Drop the case-sensitive glob list in favour of a single walk that applies _SPEC_DOC_NAME_RE to the stem of every doc-ish file (.md, .rst, .adoc, .txt, .pdf, .html) at the repo root and under docs/ — that is already how the .md path works and it removes the …

**LOW · `src/audit_core/phases/p0_scoping/intake_readiness.py:191` · correctness · Confirmed (2R/0X)**

_has_diagram counts any .png/.svg anywhere in the repo as an architecture diagram, so a logo satisfies the check and suppresses the class-36 "no architecture documentation" finding.

*Failure:* A repo whose only image is assets/logo.png: verified _has_diagram -> True, so the 'architecture diagram' readiness item passes. process_defect_scan._READINESS_ROWS maps that exact item name to row 36.2 ("no system-architecture documentation provided — roles, trust assumptions and component interactions are undocumented") and readiness_findings only emits a row when the item did NOT pass, so a …

*Fix:* Require the image to look like documentation rather than branding: restrict the image sweep to docs/ (and images referenced from a markdown file there), and/or require the filename to match an architecture-ish pattern …

**LOW · `src/audit_core/phases/p0_scoping/intake_readiness.py:325` · correctness · Confirmed (1R/1X)**

The complexity escalation silently exempts every Soroban target from the spec requirement, so an arbitrarily large Soroban engagement never has its missing spec treated as blocking.

*Failure:* Two otherwise identical engagements with 40 in-scope files and no spec: with scope.target.framework="foundry" the gate returns "fail" (blockingGaps includes 'spec/whitepaper'); with framework="soroban" the same repo returns "pass". Verified by inspection of the boolean and reproduced via compute_readiness. There is no comment or doc explaining the carve-out, and no test pins it, so it reads as …

*Fix:* Either remove the framework special-case (a 40-crate Soroban protocol needs a spec as much as a Solidity one), or, if the intent was that Rust in-scope lists are file-count-inflated relative to Solidity, make that explicit with a per-framework threshold (e.g. …

**LOW · `src/audit_core/phases/p0_scoping/intake_readiness.py:346` · correctness · Confirmed (1R/1X)**

The readiness gate's "signed terms" item reads only signedBeforeTechnicalWork and ignores the Phase-0.8 roeGate/blockingGaps, so an engagement whose RoE gate FAILED still passes the intake gate.

*Failure:* Run 0.8 with {"signedBeforeTechnicalWork": true, "testing": {"mainnetWritesPermitted": true}} — verified roeGate="fail" with 5 gaps (no NDA, no disclosure policy, no security contact, mainnet writes with no safe harbor, no live-Critical escalation path). Feed that engagement-terms.json to intake on a repo with foundry.toml + test/ and a 40-hex commit: verified the readiness gate returns "pass" …

*Fix:* Treat the RoE gate as the source of truth: `signed = _as_dict(terms).get("roeGate") == "pass"` (or add a second blocking item 'RoE gate' that fails when roeGate != "pass", surfacing the 0.8 blockingGaps in its detail). Add the corresponding cross-phase …


### `provenance_check.py` — 6 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/provenance_check.py:90` · correctness · Confirmed (2R/0X) · downgraded from high**

Commit verification only compares HEAD to the pinned SHA and never inspects the working tree, so a target with uncommitted modifications to in-scope source is reported as `commitVerified: true` / `commitVerificationStatus: "verified"` / `degraded: false`.

*Failure:* Reproduced with a real git repo: clone/checkout at pinned commit abc123, then modify tracked in-scope source (`echo 'contract Vault { /* BACKDOOR */ }' > src/Vault.sol`) and add an untracked `src/Untracked.sol`. `git status --porcelain` shows ` M src/Vault.sol` and `?? src/Untracked.sol`, but `run_provenance_check(repo, {'target': {'commit': '<HEAD>'}})` returns `commitVerified=True, commitVerificationStatus='verified', degraded=False, completeness=1.0` and empty commit notes. render.py:189 then prints '**Verified:** Yes' into the client report — an affirmative false claim that the audited bytes are the client's pinned commit. Note the asymmetry that proves intent: the module *does* run `git status --porcelain` on every `lib/` submodule work tree (line 197-201) to catch exactly this, i.e. it verifies the dependency trees but not the audited code itself.

*Fix:* Gate `verified` on a clean tree as well: run `git status --porcelain -uno` (tracked modifications only — `-uno` matters because the default output dir `<repo>/audit-output/` is untracked and would otherwise flag every run) in `verify_commit`, and when it returns non-empty set `verified=False`, `commitVerificationStatus='unverified'`, and append a note naming the dirty paths. Rejecting the working-tree check as out of scope is also defensible, but then `commitVerified` must be renamed/documented …

**MEDIUM · `src/audit_core/phases/p0_scoping/provenance_check.py:425` · correctness · Confirmed (2R/0X)**

The EVM bytecode fetch ignores `cast`'s exit code and reads an empty stdout as an assertion about chain state, so an unreachable RPC, a timeout, or a vanished binary is reported as the factual claim "No deployed bytecode at <addr> on <chain>".

*Failure:* Reproduced: scope = {'chains':[{'name':'Ethereum','addresses':{'Vault':'0xdeadbeef'},'rpcUrl':'https://rpc.example'}]}, `cast` on PATH, RPC unreachable so cast exits 1 with empty stdout and 'connection refused' on stderr. `verify_deployed_bytecode` returns (False, 'No deployed bytecode at 0xdeadbeef on Ethereum'). Identical output for rc 124 (runner timeout after 30s on a slow node) and rc 127 (cast removed between `which` and `run`). That string is appended to `prov.notes` and rendered in the report, asserting the contract is not deployed when nothing was learned; it also suppresses the honest 'retrieved ... (match not verified)' note by setting `retrieved = False`. The sibling Soroban branch 29 lines above does check the return code, so this is an omission, not a design choice.

*Fix:* Split the two cases as the Soroban branch does: `if result.returncode != 0: notes.append(f"Could not fetch bytecode for {label} ({addr}) on {name} — cast exited {result.returncode}")` (an unknown, not a negative) and only emit 'No deployed bytecode at ...' when rc == 0 and the output is empty/`0x`.

**LOW · `src/audit_core/phases/p0_scoping/provenance_check.py:309` · correctness · Confirmed (2R/0X) · downgraded from medium**

`check_build_reproducible` maps every non-zero exit code to the note "build failed to compile", so a build that merely exceeded the 120s timeout (or whose toolchain failed to execute) is reported to the client as source that does not compile.

*Failure:* Reproduced for each exit code `runner.run`/`_run` can synthesise: with `which('forge')` true and `run` returning rc 124 (timeout — the code runner.py:52 returns after killing the child), rc 127 (binary present per `which` but not executable / removed mid-run, runner.py:59) and rc 126 (non-UTF-8 output, provenance_check.py:61), `check_build_reproducible(repo, 'foundry')` returns (False, 'build …

*Fix:* Keep the process result and branch on it: rc 0 -> 'build compiles; reproducibility not verified'; rc 124 -> 'build not verified — `forge build` timed out after 120s'; rc 126/127 -> 'build not verified — build toolchain could not be executed'; any other …

**LOW · `src/audit_core/phases/p0_scoping/provenance_check.py:484` · correctness · Confirmed (2R/0X) · downgraded from medium**

A commit-pin mismatch — the strongest provenance failure this module can detect — is only written to stderr and to the boolean/status fields; it produces no `notes` entry and does not set `degraded`, and the renderer drops `commitVerificationStatus`, so the report is byte-identical to "no commit was pinned".

*Failure:* Reproduced against a real repo whose HEAD is c157868...: `run_provenance_check(repo, {'target': {'commit': '1111111111111111111111111111111111111111'}})` yields commitVerified=False, commitVerificationStatus='unverified', degraded=False, completeness=1.0, notes containing only the build/bytecode strings. `render('provenance.json', d)` emits '**Verified:** No' with no explanation. Running the same …

*Fix:* In `run_provenance_check`, when `prov.commitVerificationStatus == 'unverified'` append an explicit note (e.g. f"COMMIT MISMATCH — scope.json pins {expected_commit} but HEAD is {actual}; the reviewed tree is not the pinned commit") so it survives into `notes`, …

**NIT · `src/audit_core/phases/p0_scoping/provenance_check.py:203` · correctness · Confirmed (2R/0X) · downgraded from low**

For a vendored dep that is not its own git work tree, the check runs `git diff --stat` (working tree vs index), which is empty by construction in a freshly cloned audit target — so `locallyModified=False` is recorded as a positive clean result for the exact case the check exists to catch.

*Failure:* Reproduced with a real repo: `lib/solmate/ERC20.sol` vendored as a plain directory (no `.git`) whose contents were modified by the client and committed. `check_vendored_deps(repo, degraded=[])` returns `[VendoredDep(path='lib/solmate', locallyModified=False, diffSummary=None)]` with an empty degraded list, and the orchestrator logs 'vendored deps: 1 (none modified)' and emits degraded=False / …

*Fix:* A non-submodule vendored dir has no in-repo reference to diff against, so either (a) record it as unverifiable — append a reason to `degraded` and leave `locallyModified` unset/None rather than False — or (b) compare against a real baseline (`git log …

**NIT · `src/audit_core/phases/p0_scoping/provenance_check.py:157` · robustness · Confirmed (2R/0X)**

Submodule status parsing splits on whitespace, so a submodule whose path contains a space is recorded under a truncated path.

*Failure:* `git submodule status --recursive` output ' abc123 lib/my dep (v5)' (submodule paths may legally contain spaces) parses to SubmoduleEntry(path='lib/my', pinnedTo='abc123', verified=True) — verified against the real function: `[('lib/my', 'abc123', True), ('lib/ok', 'abc124', True)]`. The pin/verified verdict is then attributed to a path that does not exist, and any downstream consumer keying on …

*Fix:* Use `git submodule status --recursive -z` (NUL-delimited) or strip the trailing ` (describe)` suffix with a regex anchored on the SHA — e.g. `re.match(r'([0-9a-f]+)\\s+(.*?)(?:\\s+\\(.*\\))?$', body)` — so the path may contain spaces.


### `rules_of_engagement.py` — 4 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/rules_of_engagement.py:95` · crash · Confirmed (2R/0X) · downgraded from high**

run_engagement_terms crashes with an unhandled AttributeError when scope.json contains "engagement": null (or a non-dict top-level value), violating the graceful-degradation contract that the sibling p0.9 module explicitly defends against.

*Failure:* Write <repo>/scope.json as {"target": {"commit": "0123..."}, "engagement": null, "inScope": ["src/C.sol"]} and run `audit-core engagement-terms <repo>`. dict.get("engagement", {}) returns None because the key IS present with a null value, so eng.get("client") raises. Verified end-to-end: `AttributeError: 'NoneType' object has no attribute 'get'` at cli.py:706 -> rules_of_engagement.py:96, full traceback, no engagement-terms.json written. Same crash for scope=None (scope.json containing `null`) and scope=[] (a client sending a bare array of in-scope paths), since cli._load_json/mcp._load_json_file return whatever json.loads produced, not a guaranteed dict.

*Fix:* Reuse the same untrusted-input coercers the sibling module already documents (intake_readiness._as_dict/_as_list/_as_str): `scope = _as_dict(scope)`, `eng = _as_dict(scope.get("engagement"))`, and guard `effort`/`intake` the same way (`effort.get(...)` at line 111 and `intake.get(...)` at line 99 have the identical exposure for a non-dict value). intake_readiness.py lines 33-53 already carry the note that "scope.json / engagement-terms.json are client-supplied and may be malformed" — 0.8 simply …

**MEDIUM · `src/audit_core/phases/p0_scoping/rules_of_engagement.py:47` · correctness · Confirmed (2R/0X) · downgraded from high**

_merge writes non-boolean scalars straight into the RoE gate's boolean fields, so a human-filled "no"/"pending" string makes compute_roe_gate return roeGate="pass" — the gate fails open on exactly the input it exists to read.

*Failure:* `audit-core engagement-terms <repo> --input roe.json` where roe.json is {"signedBeforeTechnicalWork": "no", "nda": {"signed": "not yet"}, "disclosure": {"policy": "coordinated", "securityContact": "x@y"}} — a natural way for a human to fill a yes/no questionnaire. setattr stores the strings verbatim; `if not terms.signedBeforeTechnicalWork` and `if not terms.nda.signed` are both False because non-empty strings are truthy. Verified: roeGate="pass", blockingGaps=[] with nothing actually signed. The failure then propagates: intake's blocking "signed terms" item reads the same field from engagement-terms.json and also passes, so the readiness gate greenlights starting the clock.

*Fix:* Type-check against the dataclass field type before assigning, mirroring the nested-dataclass guard added for #897: if the declared type is bool, accept only real booleans (or normalise the common textual encodings true/yes/1 vs false/no/0/"") and log-and-ignore anything else; likewise refuse a scalar where a list field is declared. A silently-coerced gate value is worse than a rejected one.

**MEDIUM · `src/audit_core/phases/p0_scoping/rules_of_engagement.py:48` · correctness · Confirmed (2R/0X) · downgraded from high**

`_merge` copies leaf values into the EngagementTerms dataclass with no type check, so a JSON *string* in a boolean field is truthy and silently flips the RoE gate — the gate that is supposed to block live/privileged testing — from "fail" to "pass" while nothing is actually signed.

*Failure:* `audit-core engagement-terms <repo> --input terms.json` where a human-filled terms.json contains `{"signedBeforeTechnicalWork": "false", "nda": {"signed": "no"}, "disclosure": {"policy": "coordinated", "securityContact": "sec@acme"}}` (JSON strings, not booleans — the natural mistake when a YAML/CSV kickoff form is converted to JSON). Reproduced: `run_engagement_terms({"engagement":{"client":"Acme"}}, {"signedBeforeTechnicalWork":"false","nda":{"signed":"no"},"disclosure":{"policy":"coordinated","securityContact":"sec@acme"}})` returns `roeGate == "pass"`, `blockingGaps == []`, and emits `"signedBeforeTechnicalWork": "false"` / `"nda": {"signed": "no"}` into engagement-terms.json. `compute_roe_gate` tests `if not terms.signedBeforeTechnicalWork` / `if not terms.nda.signed`, and the non-empty strings "false"/"no" are truthy, so both gaps are suppressed. Because engagement-terms.json has …

*Fix:* In `_merge`, coerce/validate each leaf against the declared field type before `setattr`: for a `bool` field accept only `True`/`False` (or map the JSON-ish strings "true"/"false"/"yes"/"no" explicitly and log the coercion); for `list[str]` accept only a list of strings; for `str` accept only a string. On a type mismatch keep the dataclass default and append a note to `terms.blockingGaps` so a malformed RoE file fails the gate rather than passing it. Belt-and-braces: make `compute_roe_gate` test …

**LOW · `src/audit_core/phases/p0_scoping/rules_of_engagement.py:95` · robustness · Confirmed (2R/0X) · downgraded from medium**

`run_engagement_terms` reads `scope["engagement"]` without the null guard every sibling Phase-0 module applies, so a scope.json with `"engagement": null` aborts the tool instead of degrading.

*Failure:* A client-supplied `<repo>/scope.json` (the documented untrusted input — `_p0_load` falls back to the repo root) contains `{"engagement": null}`. `audit-core engagement-terms <repo>` — or the MCP `engagement_terms` tool — raises `AttributeError: 'NoneType' object has no attribute 'get'` at line 96 before any RoE artifact is written. Reproduced: `run_engagement_terms({"engagement": None}, None)` -> …

*Fix:* Add the module-local `_as_dict` coercer used by intake_readiness/provenance_check and route both untrusted reads through it: `eng = _as_dict(scope.get("engagement"))`, and likewise `_as_dict(intake).get("questionnaire")` on line 99 (which is currently …


### `sbom_ingestion.py` — 11 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:356` · correctness · Confirmed (2R/0X) ✔ hand-verified**

foundry.toml is scraped with raw regexes instead of parsed as TOML, so commented-out lines win over the live setting — producing a wrong compiler pin, a fabricated known-bug advisory, a suppressed PUSH0 advisory, and the wrong remapping set.

*Failure:* Three reproduced symptoms of the same root cause. (a) foundry.toml = '[profile.default]\nsrc = "src"\n# solc = "0.8.13" # pinned during the audit of the old release\nsolc = "0.8.26"\n' -> detect_compiler returns ('0.8.13', True). run_sbom then emits compilerKnownBugs=['Head-overflow bug in calldata tuple ABI-reencoding (fixed in 0.8.16)'] and an AdvisoryMatch(dependency='solc', version='0.8.13') for a build that actually uses 0.8.26 — a fabricated medium-severity finding in the client-facing artifact — while the real 0.8.26 PUSH0 analysis never runs. (b) foundry.toml = '[profile.default]\nsolc = "0.8.26"\n# evm_version = "paris" # disabled, we target cancun now\n' with scope {"chains":[{"name":"bsc"}]} -> _detect_evm_version returns 'paris', mitigated=True, and the PUSH0 advisory is suppressed: reproduced advisoriesMatched == [] where the correct output is a medium PUSH0 finding for a …

*Fix:* Parse foundry.toml with stdlib `tomllib` (Python >=3.11 is already required and tomllib is already used in src/audit_core/config.py:22 and p8_reporting/disclosure_policy.py:23), reading profile.default (falling back to the top level) for `solc`/`solc_version`, `evm_version` and `remappings`; keep the regex path only as a fallback when tomllib.TOMLDecodeError fires.

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:281` · crash · Confirmed (2R/0X) · downgraded from medium**

A non-string `version` value in package-lock.json is copied verbatim into DependencyPin.version and later crashes run_sbom with AttributeError, aborting the phase instead of degrading.

*Failure:* repo/package.json = {"dependencies": {"@openzeppelin/contracts": "^4.7.0"}} and repo/package-lock.json = {"packages": {"node_modules/@openzeppelin/contracts": {"version": 4.9}}} (a JSON number rather than a string — hand-edited or machine-generated lockfile). _resolve_lock_versions passes the isinstance(node, dict) guard and assigns pin.version = 4.9 (float). run_sbom then reaches …

*Fix:* Type-guard the lockfile values in _resolve_lock_versions, e.g. `v = node.get("version"); if isinstance(v, str) and v: pin.version = v; integ = node.get("integrity"); pin.integrity = integ if isinstance(integ, str) else ""` (same for the v1 `dependencies` …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:311` · correctness · Confirmed (2R/0X) · downgraded from medium**

The .gitmodules parser ignores [submodule] section boundaries and never resets cur_path, so a `branch` key that precedes its section's `path` key is attributed to the previous submodule.

*Failure:* .gitmodules = '[submodule "lib/forge-std"]\n\tpath = lib/forge-std\n\turl = https://x\n[submodule "lib/solmate"]\n\tbranch = main\n\tpath = lib/solmate\n\turl = https://y\n' (key order inside a section is not constrained by git; hand-edited and tool-written .gitmodules routinely put url/branch before path). Reproduced: parse_submodules returns unpinned == [('forge-std', 'main', …

*Fix:* Track section state: on a line matching `^\[submodule ` flush the previous section and reset `cur_path`/`cur_branch` to ""; collect `path` and `branch` per section and only associate them at section end (or EOF). Equivalently, parse with `configparser` after …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:235` · robustness · Confirmed (2R/0X) · downgraded from medium**

An unparseable package.json is swallowed and returned as "no dependencies" with nothing recorded in the artifact, so the SBOM asserts zero dependencies for a repo that has them.

*Failure:* repo/package.json written with a UTF-8 BOM (b'\xef\xbb\xbf{"dependencies": {"@openzeppelin/contracts": "4.9.3"}}') — npm itself accepts a BOM, and Windows/VS Code-authored manifests commonly carry one. read_text() decodes the BOM to U+FEFF, json.loads raises JSONDecodeError, and the except returns ([], []). Reproduced: run_sbom yields directDependencies == [], advisoriesMatched == [] (the …

*Fix:* Read JSON manifests with `encoding="utf-8-sig"` so a BOM parses (matching npm), and surface the failure instead of hiding it: have parse_package_json signal the error to run_sbom so it appends e.g. UnpinnedDep(name='package.json', declared='', …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:261` · correctness · Confirmed (2R/0X) · downgraded from medium**

Only package-lock.json is ever parsed: yarn.lock / pnpm-lock.yaml / bun.lockb / soldeer.lock are detected but never read, so declared ranges are never resolved and DependencyPin.version records a range instead of the documented "exact version or commit SHA".

*Failure:* A yarn-based target: package.json = {"dependencies": {"@openzeppelin/contracts": "^4.7.0"}} plus yarn.lock containing '"@openzeppelin/contracts@^4.7.0":\n version "4.7.1"'. Reproduced: sbom.lockfiles == ['yarn.lock'] (so the no-lockfile warning is correctly suppressed), but directDependencies == [('@openzeppelin/contracts', '^4.7.0', 'npm')] and advisoriesMatched == []. The lockfile pins 4.7.1, …

*Fix:* Add per-format resolvers dispatched off find_lockfiles(): yarn.lock v1 is line-oriented ('<spec-list>:' then ' version "x.y.z"') and yarn berry / pnpm-lock.yaml are YAML (parse with a tolerant line scanner to avoid a new dependency); soldeer pins live in …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:635` · correctness · Confirmed (2R/0X)**

Sbom.transitiveDependencies is never populated by any code path, so the advisory cross-reference splices in a permanently empty list and transitive vulnerable packages are invisible in the SBOM.

*Failure:* package.json = {"dependencies": {"some-sdk": "1.0.0"}} and package-lock.json = {"packages": {"node_modules/some-sdk": {"version": "1.0.0"}, "node_modules/@openzeppelin/contracts": {"version": "4.9.3"}}} — i.e. OZ 4.9.3 is installed transitively via some-sdk. Reproduced: sbom.transitiveDependencies == [] and advisoriesMatched == [], so GHSA-9vx6-7xxf-x967 against the installed 4.9.3 is missed …

*Fix:* In _resolve_lock_versions (or a new _collect_transitive), walk every `packages` key of the form 'node_modules/<name>' (and the v1 `dependencies` tree) that is not already a direct pin and append DependencyPin(name, version, source='npm-locked', integrity=...) …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:593` · correctness · Confirmed (2R/0X)**

The unpinned-compiler flag is gated on a non-empty compiler string, but detect_compiler returns "" precisely when every pragma is a range — so the commonest unpinned-compiler case is never reported.

*Failure:* A Hardhat/Foundry repo with no `solc` key in foundry.toml and contracts/A.sol containing 'pragma solidity ^0.8.0;'. detect_compiler's fallback sets ranged=True and leaves `exact` empty, so it falls through both `if len(exact) == 1 and not ranged` and `if exact:` and returns ("", False). Reproduced: sbom.compiler == '', compilerPinned == False, and sbom.unpinned contains no 'unpinned-compiler' …

*Fix:* Return the observed range text rather than "" (collect ranged pragma specs into a set and join them) so the existing `if sbom.compiler and not sbom.compilerPinned` guard fires, or drop the `sbom.compiler and` conjunct and emit UnpinnedDep(name='solc', …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:213` · correctness · Confirmed (2R/0X)**

_unpinned_reason only understands the npm semver-range grammar, so non-registry specs (git URLs, github: shorthand, npm: aliases, workspace:, empty string) fall through as exact pins and are never flagged unpinned.

*Failure:* package.json = {"dependencies": {"solmate": "github:transmissions11/solmate#main"}} — a branch-tracking git dependency that resolves to a different commit on every install. Verified: _unpinned_reason('github:transmissions11/solmate#main') returns None, so no UnpinnedDep is recorded and DependencyPin(version='github:transmissions11/solmate#main', source='npm') is presented as a concrete pin. Same …

*Fix:* Before the final `if not _RANGE_RE.search(s): return None`, classify non-semver protocols explicitly: a spec matching `^(github:|git\+|git:|https?:|file:|link:|workspace:|portal:)` -> 'git-url'/'local-path'/'workspace-protocol' (a bare `#<40-hex-sha>` suffix …

**LOW · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:565` · correctness · Confirmed (2R/0X) · downgraded from medium**

`run_sbom`'s `provenance` parameter is never read, so the CLI's `sbom --provenance` flag and the MCP tool's upstream read of provenance.json are both dead wiring.

*Failure:* `audit-core sbom <repo> --provenance /path/to/provenance.json` produces byte-identical output to `audit-core sbom <repo>`: `_cmd_sbom` loads the artefact and passes it to `run_sbom(repo, scope, provenance, output_dir=p0)`, but the function body never references `provenance` — `grep -n provenance src/audit_core/phases/p0_scoping/sbom_ingestion.py` yields only the parameter declaration at line 565 …

*Fix:* Either consume `provenance` (e.g. cross-reference `provenance.submodules` pins / `vendoredDeps` against `sbom.submodules` and `sbom.unpinned`), or delete the parameter along with the CLI `--provenance` flag and the MCP `_upstream` read so the wiring stops …

**NIT · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:246` · correctness · Confirmed (2R/0X)**

parse_package_json emits one DependencyPin per (section, name) with no dedup, so a package listed in both dependencies and devDependencies appears twice in the SBOM.

*Failure:* package.json = {"dependencies": {"foo": "1.0.0"}, "devDependencies": {"foo": "1.0.0"}} (a real, if sloppy, npm layout). Reproduced: sbom.directDependencies == [('foo','1.0.0'), ('foo','1.0.0')] — the rendered 'Direct Dependencies (2)' table in sbom.md double-counts a single installed package, and the pin is resolved twice by _resolve_lock_versions. Advisory output is unaffected (the `seen` set in …

*Fix:* Accumulate into a dict keyed by name (first section wins, or record the section in DependencyPin.source as 'npm-dev') before building the list, and extend the section tuple to include 'peerDependencies' and 'optionalDependencies'.

**NIT · `src/audit_core/phases/p0_scoping/sbom_ingestion.py:565` · correctness · Confirmed (1R/1X)**

run_sbom accepts a `provenance` argument that is never read anywhere in the function body — dead parameter, yet both the CLI and the MCP tool load and parse provenance.json to supply it.

*Failure:* `audit-core sbom --repo X` (cli.py:647-650) calls _p0_load(args, args.provenance, 'provenance.json', 'provenance.json') and mcp_server.py:445 calls _upstream(o, 'p0_scoping', 'provenance.json'), then both pass the parsed dict into run_sbom, which never references the name — grep for 'provenance' in the module returns only the signature at line 565 and an unrelated docstring word at line 299. The …

*Fix:* Either consume it (e.g. stamp the provenance commit/tag into sbom.notes so the pin set is attributable to a revision) or document it as deliberate signature parity in the docstring the way deployment_enumeration.run_deployment_set does, so a future reader …


### `semi_automated_scoping.py` — 7 finding(s)

**MEDIUM · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:97` · correctness · Confirmed (2R/0X) · downgraded from high**

Imports that go through a Foundry/solc remapping to a LOCAL out-of-scope file are misclassified as external dependencies and never flagged, defeating the entire stated purpose of 0B.1 ("in-scope code imports excluded files").

*Failure:* Repo with remappings.txt = `@core/=src/core/` and `core/=src/core/`. `src/Vault.sol` is the only in-scope file and contains `import "@core/Registry.sol";` and `import "core/Config.sol";`. Both `src/core/Registry.sol` and `src/core/Config.sol` exist on disk and are NOT in scope. Verified by running detect_scope_conflicts(repo, ["src/Vault.sol"]) -> outOfScopeReferenced == [], boundarySuggestions == []. The full artefact is `{'outOfScopeReferenced': [], 'dependencyReconciliation': [], 'boundarySuggestions': [], 'notes': ''}` — two genuine scope conflicts silently reported as zero. Cause: `@core/Registry.sol` hits the `@` prefix in _DEP_PREFIXES (line 35) so line 97-98 returns True; `core/Config.sol` has no dep marker but `_safe_is_file(repo, 'core/Config.sol')` is False (the on-disk path is src/core/Config.sol), so line 99 returns True. Both are then `continue`d at line 169-170. …

*Fix:* Import `parse_remappings` from sbom_ingestion and apply the longest-matching prefix to every non-relative import before classifying it. Only after remapping fails to land on an existing repo file should the target be treated as external. Concretely, in `_resolve_import`, try each remapping prefix (longest first) and return the rewritten path when `repo/<rewritten>` is a file; `_is_import_dependency` then naturally returns False for `@core/Registry.sol` because it now resolves inside the repo.

**MEDIUM · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:161` · correctness · Confirmed (2R/0X)**

Directory entries in `inScope` are silently dropped by the `is_file()` gate and are not treated as covering the files beneath them, so a directory-style scope produces either no output at all or false out-of-scope conflicts for files that are in scope.

*Failure:* Two verified cases on a repo with src/Vault.sol (imports ./Lib.sol), src/Lib.sol, src/Math.sol: (1) scope.json inScope = ["src/"] -> detect_scope_conflicts returns ([], []) — the whole phase is a silent no-op because line 161's `not f.is_file()` skips the directory, so nothing is ever scanned; (2) scope.json inScope = ["src/Vault.sol", "src"] -> outOfScopeReferenced = ['src/Lib.sol'] with suggestion "add to in-scope — imported by in-scope code", even though `src` (its parent directory) is explicitly listed in scope. Cause: `in_scope_set` at line 153 stores normalized entries and membership is tested with exact equality at line 172 (`if resolved in in_scope_set`), so no prefix/containment check applies. This is the exact bug already fixed in the sibling module: target_profile.py:180-183 documents "A directory entry is expanded to the source files under it instead of being silently …

*Fix:* Expand directory entries the way target_profile._resolve_source_files does (rglob the source extensions) when building the scan list, and replace the exact-membership test at line 172 with a containment test — `_covers(in_scope_set, resolved)` is already defined in this file and does exactly this.

**LOW · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:95` · correctness · Confirmed (2R/0X) · downgraded from medium**

A relative import into a dependency tree makes the two halves of the same artefact directly contradict each other: the file is reported as an out-of-scope conflict to "add to in-scope", while the dependency reconciliation simultaneously says that dependency is "not imported by any in-scope file" and recommends excluding it.

*Failure:* Repo: `lib/solmate/src/ERC20.sol` exists; `src/Vault.sol` (in scope) contains `import "../lib/solmate/src/ERC20.sol";`; scope.json = {"inScope": ["src/Vault.sol"], "dependencies": [{"name": "solmate", "type": "git-submodule"}]}. Verified run_semi_automated_scoping output: outOfScopeReferenced = [{referencedFile: 'lib/solmate/src/ERC20.sol', suggestion: 'add to in-scope — imported by in-scope …

*Fix:* Classify on the *resolved* path rather than on the raw import string: compute `resolved = _resolve_import(rel, imp)` first, then treat it as a dependency when `_is_dependency_path(resolved)` is true regardless of whether the import spelling was relative. That …

**LOW · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:47` · security · Confirmed (2R/0X)**

`_within_repo` blocks `..` and absolute paths but never resolves symlinks, so its documented containment guarantee ("stat/read of scope- and import-derived paths stays contained to the repo") does not hold.

*Failure:* Verified two escapes on a temp repo. (1) File symlink: `src/link.sol` is a symlink to /outside/secret.sol (content: `import "./LEAKED_SECRET.sol";`). `_within_repo(repo, "src/link.sol")` returns the path (not None), `is_file()` follows the link to True, and `read_text()` reads the out-of-tree file — the derived string lands in the artefact as `{'referencedFile': 'src/LEAKED_SECRET.sol', …

*Fix:* Resolve and re-check before returning: `p = (repo / norm); try: rp = p.resolve() except OSError: return None; if not rp.is_relative_to(repo.resolve()): return None; return p` — matching target_profile._resolve_source_files.

**LOW · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:149` · correctness · Confirmed (1R/1X)**

Conflict detection is one level deep only — it walks the imports of in-scope files but never follows the imports of the out-of-scope files it discovers, so the transitive tail of an out-of-scope subgraph stays invisible.

*Failure:* Repo: src/Vault.sol (in scope) imports ./Lib.sol; src/Lib.sol imports ./Math.sol; src/Math.sol exists. Both Lib.sol and Math.sol are out of scope. Verified: detect_scope_conflicts(repo, ["src/Vault.sol"]) -> outOfScopeReferenced == ['src/Lib.sol'] only; src/Math.sol is absent from both lists. The auditor acts on the boundary suggestion ("pull into review boundary"), adds Lib.sol to inScope, and …

*Fix:* Replace the single pass with a worklist: seed it with the in-scope files, and when a discovered target exists in the repo and is not a dependency path, enqueue it so its own imports are walked too (guarding with a `visited` set). Record the discovery depth or …

**NIT · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:10` · doc-drift · Confirmed (2R/0X)**

scope-conflicts.json and scope-signoff.json are the only two of the six p0 artifacts with no renderer in render.py, so no .md sibling is ever produced despite the documented contract; the CLI handlers also read a `--markdown` flag their subparsers never define.

*Failure:* docs/artifacts.md:10-12 states "Every tool writes a .json artifact under audit-output/p{N}_{phase}/ (plus a rendered .md from render.py)". Verified against the live registry: render.py has 87 renderers, and of the 6 templates in src/audit_core/json/p0_scoping/ exactly ['scope-conflicts.json', 'scope-signoff.json'] have none. mcp_server._write_and_return (line 146-148) calls render() and skips the …

*Fix:* Add `_render_scope_conflicts` / `_render_scope_signoff` to render.py and register them in `_RENDERERS`, and add the standard `--markdown`/`--md` flag to both subparsers so the existing getattr becomes live.

**NIT · `src/audit_core/phases/p0_scoping/semi_automated_scoping.py:164` · perf · Confirmed (2R/0X)**

Every in-scope file is read whole and comment-stripped by a per-character Python loop, twice per run, with no size cap — the cap the sibling p0 module added for the same untrusted `inScope` input.

*Failure:* detect_scope_conflicts (line 164) and reconcile_dependencies (line 283) each independently `f.read_text(errors="replace")` the full in-scope set and run `_strip_comments`, which appends one Python str per character to a list. Measured throughput ~15 MB/s. A scope.json whose inScope accidentally includes a large generated/bundled source file (e.g. a 300 MB flattened or data-embedding .sol) costs …

*Fix:* Bound the read the way target_profile does (read at most `_MAX_READ_BYTES`; imports live in the file header so a prefix suffices), and hoist the read+_extract_imports into a single shared pass whose result both detect_scope_conflicts and …


### `engagement_source.py` — 5 finding(s)

**LOW · `src/audit_core/phases/p0_scoping/engagement_source.py:74` · correctness · Confirmed (2R/0X) · downgraded from medium**

Platform detection uses an unanchored substring test against the host, so any lookalike domain that merely contains a platform host is misclassified as that platform.

*Failure:* detect_platform('https://code4rena.com.evil.io/x') returns 'code4rena'; detect_platform('https://notcantina.xyz/x') returns 'cantina'; detect_platform('https://fake-code4rena.com/x') returns 'code4rena'; detect_platform('https://cantina.xyz.attacker.net/comp') returns 'cantina'. All four verified by running the real function. The slug is written to scope.source.platform and back-filled into …

*Fix:* Match on a host-label boundary rather than a bare substring: `if host == needle or host.endswith('.' + needle)` (after stripping any ':port'). That still lets 'audits.sherlock.xyz' hit the 'sherlock.xyz' entry while rejecting 'code4rena.com.evil.io' and …

**LOW · `src/audit_core/phases/p0_scoping/engagement_source.py:134` · correctness · Confirmed (2R/0X) · downgraded from medium**

record_engagement_source unconditionally replaces scope['source'], so the documented two-step workflow (record the competition link first, record the resolved repo link once found) erases competitionUrl and platform.

*Failure:* Exactly the flow CLAUDE.md prescribes ('Given only a competition link, fetch the page ... to read the in-scope repository and clone it'). Step 1: `run_engagement_source({}, 'https://cantina.xyz/competitions/abc', '')` -> source = {competitionUrl: 'https://cantina.xyz/competitions/abc', platform: 'cantina', repositoryUrl: ''}. Step 2, after the agent resolves the repo: …

*Fix:* Merge field-by-field instead of replacing: read the existing `scope.get('source')` dict and write each of competitionUrl / platform / repositoryUrl only when the newly-supplied value is non-empty (or when the stored one is empty), mirroring the …

**NIT · `src/audit_core/phases/p0_scoping/engagement_source.py:69` · correctness · Confirmed (2R/0X) · downgraded from low**

When the URL has no scheme, platform matching falls back to the entire raw string, so a platform host appearing anywhere in the path or query is treated as the engagement's platform.

*Failure:* detect_platform('example.com/blog/about-cantina.xyz-contest') returns 'cantina' and detect_platform('evil.com/?ref=code4rena.com/x') returns 'code4rena' (both verified by execution). urlparse only fills netloc when a scheme is present, so for any pasted schemeless URL the host check degrades to a whole-string containment test. The same value then drives the p7 platform severity rubric. (With a …

*Fix:* Re-parse with an assumed scheme instead of falling back to the raw string: `if not host: host = (urlparse('https://' + url).netloc or '').lower()`. That keeps 'cantina.xyz/competitions/x' working while confining the match to the authority component.

**NIT · `src/audit_core/phases/p0_scoping/engagement_source.py:131` · robustness · Confirmed (2R/0X) · downgraded from low**

The 'non-destructive' copy is shallow, so the caller's nested engagement/target dicts are mutated in place even though the top-level dict is copied.

*Failure:* `orig = {'engagement': {'client': 'Acme'}, 'target': {'commit': 'abc'}}; out = record_engagement_source(orig, 'https://cantina.xyz/x', 'https://github.com/O/R')` leaves `orig` as `{'engagement': {'client': 'Acme', 'platform': 'cantina'}, 'target': {'commit': 'abc', 'repository': 'https://github.com/O/R'}}` — verified by execution; `orig['engagement'] is out['engagement']` is True. The half-copy …

*Fix:* Either deep-copy the two nested blocks before mutating (`eng = dict(scope.get('engagement') or {})`, `tgt = dict(scope.get('target') or {})`) so the input is genuinely untouched, or drop the `dict(scope)` copy and mutate in place — and fix the docstring to …

**NIT · `src/audit_core/phases/p0_scoping/engagement_source.py:45` · correctness · Confirmed (2R/0X)**

The ('audits.sherlock.xyz', 'sherlock') entry is unreachable because the shorter 'sherlock.xyz' precedes it, contradicting the table's stated longest-first ordering.

*Failure:* 'sherlock.xyz' at line 44 is a substring of 'audits.sherlock.xyz' at line 45, and the loop returns on the first containment hit, so line 45 can never be reached. Harmless today because both map to the same slug, but the comment above the table asserts 'Ordered longest-first so a more specific host (codehawks.cyfrin.io) matches before a broader one' — an invariant this pair violates. If someone …

*Fix:* Drop the redundant 'audits.sherlock.xyz' entry (a boundary-anchored suffix match, per the first finding, covers it), or sort the table by descending needle length so the stated invariant is actually enforced.


### `manual_scoping.py` — 6 finding(s)

**LOW · `src/audit_core/phases/p0_scoping/manual_scoping.py:49` · robustness · Confirmed (2R/0X) · downgraded from medium**

String-valued scope fields are iterated character-by-character instead of being rejected, producing a sign-off record whose agreed in-scope set, assumptions, and out-of-scope acknowledgements are lists of single characters.

*Failure:* run_manual_scoping(repo, {"inScope": "src/Vault.sol"}) -> so.agreedInScope == ['s','r','c','/','V','a','u','l','t','.','s','o','l'] (verified; the log line even prints `inScope=13`). Likewise run_manual_scoping(repo, {"assumptions": "admin trusted", "outOfScope": "test/"}) -> assumptions == ['a','d','m','i','n',' ',...] and outOfScopeAcknowledgements == [item='t', item='e', item='s', item='/'] …

*Fix:* Add a list guard mirroring semi_automated_scoping.py:367-371, e.g. a helper `def _as_str_list(v): return [s for s in v if isinstance(s, str)] if isinstance(v, list) else []` and use it for inScope, assumptions, and outOfScope (intake_readiness.py already has …

**LOW · `src/audit_core/phases/p0_scoping/manual_scoping.py:43` · crash · Confirmed (2R/0X) · downgraded from medium**

`scope or {}` / `conflicts or {}` only rescue falsy values, so a non-dict scope.json (or a non-dict `target`/`engagement` sub-object) raises AttributeError instead of degrading — the exact degradation the sibling 0B module guards and tests.

*Failure:* Three verified crashes, all reachable through the shipped CLI/MCP wiring because cli.py:_load_json (line 20-33) and mcp_server.py:_load_json_file (line 47-53) both `return json.loads(...)` with no isinstance check despite a `-> dict` annotation: (1) scope.json containing a top-level JSON array, e.g. `["src/A.sol"]` -> run_manual_scoping raises `AttributeError: 'list' object has no attribute …

*Fix:* Replace with `scope = scope if isinstance(scope, dict) else {}` and `conflicts = conflicts if isinstance(conflicts, dict) else {}`, and guard the nested reads, e.g. `tgt = scope.get("target"); resolved_commit = commit or (tgt.get("commit", "") if …

**LOW · `src/audit_core/phases/p0_scoping/manual_scoping.py:35` · cli-mcp-parity · Confirmed (2R/0X)**

The three manual levers that implement sub-phase 0C.2 (`agreed_in_scope`, `assumptions`, `out_of_scope_acks`) are exposed by neither the CLI subcommand nor the MCP tool, so the manual-tier phase's manual inputs are unreachable from every shipped interface.

*Failure:* The module docstring declares "0C.2 — Out-of-scope acknowledgements + assumptions" as a deliverable, and run_manual_scoping accepts `agreed_in_scope`, `assumptions`, and `out_of_scope_acks` (each supporting per-item `reason`/`assumption`). But cli.py:8920-8937 registers only --scope/--conflicts/--client/--auditor/--date/--commit/--output-dir, and cli.py:5686-5691 calls run_manual_scoping without …

*Fix:* Add `--agreed-in-scope`, `--assumptions`, and `--out-of-scope-acks` as inline-JSON CLI args parsed with the existing `_parse_json_arg` helper (following the p10 `--escalation` pattern at cli.py:5615-5618), and mirror them as `agreed_in_scope: str | None` / …

**NIT · `src/audit_core/phases/p0_scoping/manual_scoping.py:83` · correctness · Confirmed (2R/0X) · downgraded from low**

An excluded dependency that has no `name` is silently dropped from the out-of-scope acknowledgements, because the ack is keyed on `name` only and `_add_ack` returns early on an empty string.

*Failure:* scope.json with `"dependencies": [{"path": "lib/solmate", "type": "git-submodule"}]` (path given, name omitted — a realistic hand-written or SBOM-derived entry). reconcile_dependencies coerces the missing name to "" (semi_automated_scoping.py:297-299), computes `norm_name == ""` so `referenced` is False (line 308), and emits {name: "", path: "lib/solmate", recommendation: "exclude"}. …

*Fix:* Fall back to the dependency path when the name is empty: `_add_ack(dep.get("name") or dep.get("path") or "", reason=dep.get("reason") or "dependency excluded from scope")` (the `or` form also fixes the present-but-empty-reason case).

**NIT · `src/audit_core/phases/p0_scoping/manual_scoping.py:100` · correctness · Confirmed (2R/0X)**

The raw/ digest written by 0C is a byte-identical duplicate of the canonical scope-signoff.json rather than a human-readable summary, contradicting the convention 0B establishes and pins with a test.

*Failure:* run_manual_scoping(repo, {...}, output_dir=d) writes raw/scope-signoff-summary.txt whose content == json.dumps(signoff.to_dict(), indent=2) — verified byte-identical to what cli._emit/mcp._write_and_return then writes to p0_scoping/scope-signoff.json. The 0B sibling deliberately writes a digest instead (semi_automated_scoping.py:327-346 `_render_summary`, with the comment "deliberately *not* the …

*Fix:* Write a text digest mirroring semi_automated_scoping._render_summary — e.g. client/auditor/date/commit, the signed verdict, counts of agreed in-scope entries and acknowledgements, and the ack items with their reasons — instead of re-serialising the artefact.

**NIT · `src/audit_core/phases/p0_scoping/manual_scoping.py:97` · correctness · Confirmed (1R/1X) · downgraded from medium**

The sign-off completeness gate only requires a client and an auditor name — it ignores the audited commit, the date, and the agreed in-scope set, so an empty, undated, commit-less record is emitted as `signed: true`.

*Failure:* `audit-core scope-signoff <repo> --auditor alice` against a scope.json of {"engagement": {"client": "Acme"}} (--date and --commit both default to None -> "") writes scope-signoff.json = {"client": "Acme", "auditor": "alice", "date": "", "commit": "", "agreedInScope": [], "outOfScopeAcknowledgements": [], "assumptions": [], "signed": true} — verified. docs/artifacts.md describes `signed` as "Gate …

*Fix:* Gate on the fields that make the record meaningful: `signed=bool(auditor and resolved_client and resolved_commit and date and agreed)`. If a looser gate is intentional, emit a `notes`/warning listing which required fields are blank so the incompleteness is …


### `multi_target.py` — 5 finding(s)

**LOW · `src/audit_core/phases/p0_scoping/multi_target.py:94` · crash · Confirmed (2R/0X)**

The `chains`, `dependencies`, `assumptions` and `inScope` fields are iterated with only an `or []` guard, so a scalar value there raises TypeError instead of degrading — inconsistent with the module's own handling of a non-dict `target`/`engagement`/`addresses` and a non-numeric `chainId`.

*Failure:* A hand-edited or third-party scope.json containing `"chains": 1` (or `"dependencies": 5`, `"assumptions": 5`, `"inScope": 5` — a scalar where a list is expected) makes `audit-core targets ./repo --scope that.json` die with an uncaught `TypeError: 'int' object is not iterable` and a traceback, writing no artefact. Verified for all four fields. The module docstring and _coerce_chain_id's docstring …

*Fix:* Add a `_as_list(value)` helper returning `value if isinstance(value, list) else []` and use it at all four sites (e.g. `for c in _as_list(scope.get("chains")):`), then extend tests/test_multi_target.py::test_non_dict_nested_objects_do_not_crash with scalar …

**NIT · `src/audit_core/phases/p0_scoping/multi_target.py:246` · correctness · Confirmed (2R/0X) · downgraded from low**

divergentAddresses compares only the flattened *set* of address values, discarding the role key each address was declared under, so two targets that assign the same addresses to different roles are reported as non-divergent.

*Failure:* Target A declares chain ethereum with addresses {"vault": "0xAAA", "router": "0xBBB"}; target B declares chain ethereum with {"vault": "0xBBB", "router": "0xAAA"}. Verified output: divergentDeployments[0].divergentAddresses is False and the note reads "Same chain reached by multiple targets." — yet A's vault and B's vault are different contracts, which is precisely the "same protocol, divergent …

*Fix:* Key the comparison on (role, address) pairs: have _flatten_addresses yield `(dotted_key, value)` tuples and build `frozenset((k, str(v).lower()) for k, v in ...)`. Divergence then means "the same role resolves to different addresses OR the declared role sets …

**NIT · `src/audit_core/phases/p0_scoping/multi_target.py:229` · correctness · Confirmed (2R/0X) · downgraded from low**

A chain group's display name is not disambiguated by chainId, so two physically distinct chains that share a name emit duplicate, indistinguishable entries in rollup.chains and crossTarget.sharedChains.

*Failure:* Four targets a/b/c/d where a and b declare {"name": "l2", "chainId": 10} and c and d declare {"name": "l2", "chainId": 8453}. Verified output: `rollup.chains == ["l2", "l2"]` (chainCount 2, correct) and `crossTarget.sharedChains == ["l2", "l2"]`. The rendered targets.md then prints "## Shared chains" with two identical `- l2` bullets (render.py:362-363 calls _list_items on the raw list), and any …

*Fix:* After building `groups`, detect display collisions and qualify them, e.g. `display = f"{display} ({chain_id})"` when more than one group shares the same base display and their chainIds differ. Add a regression test asserting `len(set(rollup.chains)) == …

**NIT · `src/audit_core/phases/p0_scoping/multi_target.py:48` · correctness · Confirmed (2R/0X)**

_BRIDGE_RE's \b anchors miss cross-chain keywords embedded in CamelCase contract names, while the bare keyword "canonical" fires on unrelated prose.

*Failure:* Verified with _BRIDGE_RE.search on realistic assumption strings: "Messages delivered by the L2Bridge are authentic." -> no match (dropped from crossTarget.bridgeAssumptions); "The L1StandardBridge is trusted." -> no match; "The OP Stack sequencer never censors." -> no match. Conversely "The canonical ordering of settlement events is preserved." -> matches on 'canonical' and is surfaced as a …

*Fix:* Drop the leading \b for the compound-word keywords (or match against a CamelCase-split copy of the text: `re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', text)` before searching), and either remove bare `canonical` or require it in context …

**NIT · `src/audit_core/phases/p0_scoping/multi_target.py:135` · correctness · Confirmed (2R/0X)**

EngagementTarget.name prefers engagement.client over the repository, so for real scope.json artifacts (ScopeArtefact has no top-level `name` field) every target in an engagement receives the identical human label.

*Failure:* Two real scope.json artifacts produced by scope_recon for github.com/acme/core and github.com/acme/periphery, both carrying engagement.client == "Acme". Since ScopeArtefact (models.py:124-140) defines no `name` key, scope.get("name") is always None and both targets get name == "Acme". Verified by rendering: the targets.md "Targets" table shows Name = "Acme" on every row, making the column carry …

*Fix:* Reorder the fallback so the per-target identifier wins: `scope.get("name") or repository.rsplit("/", 1)[-1].removesuffix(".git") or engagement.get("client") or f"target-{index+1}"`, keeping client only as a last resort before the positional default.


### `scope_recon.py` — 12 finding(s)

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:305` · correctness · Confirmed (2R/0X) · downgraded from medium**

The second alternative of `_DATE_IN_FILENAME` matches any 3-9 word characters rather than a month name, so `previousAudits[].date` is filled with garbage like "2023-ailofbits" — and because it is leftmost-matching it also shadows the correct YYYY-MM parse.

*Failure:* Repo contains `audits/audit-2024-01.pdf`. `detect_previous_audits` should yield date "2024-01" (alternative 1). Instead `re.search` finds alternative 2 at position 0 (`\w{3,9}` = "audit", `[_-]` = "-", `20\d{2}` = "2024") and line 383 emits `date = "2024-audit"`. Verified by running the real function: `audits/spearbit-2024-report.pdf` -> "2024-spearbit"; `audits/trailofbits-2023-final.pdf` -> …

*Fix:* Restrict the second alternative to actual month tokens and try the numeric form first, e.g. `_MONTHS = 'jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec'` and `re.compile(rf'(20\d{{2}})[_-]?(0[1-9]|1[0-2])\b|\b({_MONTHS})\w*[_-](20\d{{2}})', re.I)`, mapping …

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:97` · correctness · Confirmed (2R/0X) · downgraded from medium**

`detect_solidity_files` only globs four hard-coded top-level directories and never reads foundry.toml `src` / hardhat `paths.sources`, so a monorepo or custom-layout target silently produces `inScope: []`.

*Failure:* Repo with `foundry.toml` containing `src = 'packages/core/contracts'`, contracts at `packages/core/contracts/Vault.sol` and `packages/periphery/src/Router.sol` (both containing `UUPSUpgradeable`). Verified by running `run_scope_recon`: `target.framework == 'foundry'` (so the framework probe succeeds and the caller believes recon worked), but `inScope == []`, `upgradeModel == ''`, and `outOfScope …

*Fix:* Parse `foundry.toml` `src`/`libs` and `hardhat.config.*` `paths.sources` when present and prepend them to `source_dirs`; when no configured or conventional dir yields any `.sol`, fall back to `repo.rglob('*.sol')` filtered through `_NON_SOURCE_DIRS` (plus …

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:608` · crash · Confirmed (2R/0X) · downgraded from medium**

`_merge_prior_source` reads the prior scope.json with a bare `read_text()`; a non-UTF-8 byte raises `UnicodeDecodeError`, which the `except (json.JSONDecodeError, OSError)` clause does not catch — contradicting the function's own docstring guarantee that a malformed file is a no-op.

*Failure:* `audit-output/p0_scoping/scope.json` contains a byte sequence that is not valid UTF-8 (e.g. a latin-1 `\xe9` from a hand-edit, or a competition URL/assumption pasted in a non-UTF-8 editor). Verified: writing `b'{"source": {"competitionUrl": "https://cantina.xyz/c/caf\xe9"}}'` to `out/scope.json` and calling `run_scope_recon(repo, output_dir=out)` raises `UnicodeDecodeError: 'utf-8' codec can't …

*Fix:* Mirror `detect_dependencies_npm`: `prior = json.loads(prior_path.read_text(encoding="utf-8", errors="replace"))` and widen the except to `(json.JSONDecodeError, OSError, ValueError)`. Add a regression test writing invalid UTF-8 bytes into out/scope.json.

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:342` · correctness · Confirmed (2R/0X)**

The directory-based branch of `detect_previous_audits` accepts every .pdf/.md/.html under `audits/`, `security/`, `reports/`, `docs/<those>/` without applying `_AUDIT_FILE_PATTERNS`, so ordinary documentation and build output is reported as a prior audit.

*Failure:* A repo with `docs/security/threat-model.md` (a design doc) and `reports/coverage.html` (build output). Verified: `detect_previous_audits` returns `[('', '', 'docs/security/threat-model.md'), ('', '', 'reports/coverage.html')]`, i.e. two `PreviousAuditEntry` rows with empty auditor/date. These are written to `scope.previousAudits` and rendered into the client-facing scope.md "Previous Audits" …

*Fix:* Apply the same name filter on the directory branch for the *generic* dirs (`security`, `reports`, and their `docs/` variants) while keeping unconditional acceptance for the unambiguous ones (`audits`, `audit`, `audit-reports`, `security-audits`), e.g. `if …

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:119` · correctness · Confirmed (2R/0X)**

`detect_rust_source_files` searches only `src/`, `contracts/`, `protocol/`, missing the `crates/` and `programs/` layouts that the rest of the framework already knows about, so a Soroban workspace laid out under `crates/` gets `inScope: []`.

*Failure:* Soroban repo with root `Cargo.toml` (`soroban-sdk = "21"`) and sources at `crates/token/src/lib.rs`. Verified: `detect_rust_source_files(repo)` returns `[]`, so `run_scope_recon` sets `framework='soroban'` with an empty `inScope`. The p3 module already handles this layout — `standard_static_analyzers._RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")` — so the two modules disagree about …

*Fix:* Align with `_RS_SOURCE_DIRS`: `source_dirs = ["src", "contracts", "crates", "programs", "protocol"]`, and widen the exclusion set to `{"target", "test", "tests", "mock", "mocks", "benches", "examples", "node_modules"}` so Rust and Solidity scoping agree.

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:192` · correctness · Confirmed (1R/1X)**

`detect_dependencies_cargo`'s inline-entry regex requires the crate name to be immediately followed by `=`, so it silently drops every dependency declared with Cargo's workspace-inheritance form `crate.workspace = true`.

*Failure:* A Soroban workspace member `contracts/token/Cargo.toml` containing: [dependencies] soroban-sdk.workspace = true `^([\w-]+)\s*=` matches `soroban-sdk` then requires `\s*=`, but the next character is `.`, so the match fails and the crate is never recorded. Verified: a Cargo.toml with `soroban-sdk.workspace = true`, `serde = { git = ... }`, `localdep = { path = ... }` yields only `serde` and …

*Fix:* Accept the dotted-key form: `re.match(r'^([\w-]+)(?:\.[\w-]+)*\s*=', stripped)` keeping group(1) as the crate name. (Parsing with `tomllib`, stdlib since 3.11, would remove this whole class of hand-rolled-parser bugs.)

**LOW · `src/audit_core/phases/p0_scoping/scope_recon.py:556` · correctness · Confirmed (1R/1X)**

`run_scope_recon` computes exactly which Solidity files it excluded (lib/, test/, mocks/, script/) but discards that knowledge — `scope.outOfScope` is never populated — which leaves Phase 3's slither `--filter-paths` empty.

*Failure:* Foundry repo with `src/Vault.sol`, `lib/openzeppelin-contracts/**/*.sol`, `src/test/Vault.t.sol`, `src/mocks/MockERC20.sol`. Verified: `run_scope_recon` returns `outOfScope == []` for every input I tried, including the exclusion tests in tests/test_scope_recon.py. Downstream, `standard_static_analyzers._build_filter_paths(scope)` (line 150-153) returns `[]` from the empty list, …

*Fix:* Have `detect_solidity_files` (and the Rust variant) return both lists — the kept files and the excluded ones, or at least the excluded top-level directory prefixes (`lib/`, `node_modules/`, `**/test/`, `**/mocks/`, `**/script/`) — and assign the latter to …

**NIT · `src/audit_core/phases/p0_scoping/scope_recon.py:353` · crash · Confirmed (2R/0X) · downgraded from medium**

`detect_previous_audits` calls `repo.iterdir()` unguarded, so `run_scope_recon` raises `FileNotFoundError` (or `NotADirectoryError`) on a non-existent repo path — the MCP tool, unlike the CLI, never validates the path.

*Failure:* Agent calls `mcp__audit-core__scope_recon(repo="/home/user/typo-repo")`. `mcp_server._resolve` (line 41-44) only does `Path(repo).resolve()` — no `is_dir()` check, unlike `cli._cmd_scope_recon` line 473 which does `sys.exit(f"error: {repo} is not a directory")`. Inside `run_scope_recon` every other detector guards (`src.is_dir()`, `lib_dir.is_dir()`, `pkg_path.exists()`, `root.is_dir()`), and …

*Fix:* Guard the iteration the same way as every other detector: `if repo.is_dir():` around the `repo.iterdir()` loop (or wrap in `try/except OSError`), and additionally add an `is_dir()` validation in `mcp_server._resolve` so the MCP surface rejects a bad path with …

**NIT · `src/audit_core/phases/p0_scoping/scope_recon.py:651` · correctness · Confirmed (2R/0X) · downgraded from medium**

`_detect_upgrade_model` iterates `src.rglob("*.sol")` unsorted and returns on the first file that matches any pattern, so a repo containing more than one upgrade pattern yields a filesystem-enumeration-order-dependent `upgradeModel`.

*Failure:* Repo whose `src/` contains both a Diamond facet (`LibDiamond`) and a UUPS implementation (`UUPSUpgradeable`) in separate files — a very common Diamond-plus-upgradeable-satellite layout. `rglob` yields directory entries in `os.scandir` order, not sorted (verified: 20 files created in random order come back unsorted). Verified over 12 fresh tmpdirs with 10 Diamond files and 10 UUPS files: …

*Fix:* Sort the glob (`for sol in sorted(src.rglob("*.sol")):`) and, better, stop returning on the first hit: collect the set of matched models over all files and return a deterministic, pattern-priority-ordered result (or widen `upgradeModel` to a list) so a …

**NIT · `src/audit_core/phases/p0_scoping/scope_recon.py:197` · correctness · Confirmed (2R/0X) · downgraded from low**

For an inline-table cargo dependency, the version is taken as the first quoted string on the line, so a git-or-path dependency records a URL or a filesystem path in `ScopeDependency.version`.

*Failure:* `Cargo.toml` containing `serde = { git = "https://github.com/serde-rs/serde", rev = "abc123" }` and `localdep = { path = "../local" }`. Verified output: `ScopeDependency(name='serde', version='https://github.com/serde-rs/serde', type='cargo')` and `ScopeDependency(name='localdep', version='../local', type='cargo')`. These land in scope.json `dependencies[].version` and are rendered verbatim in …

*Fix:* Match the sub-table branch: try `re.search(r'version\s*=\s*"([^"]+)"', stripped)` first, fall back to a bare `= "..."` scalar (`re.match(r'^[\w.-]+\s*=\s*"([^"]+)"\s*$', stripped)`), and leave `version` empty for git/path forms (optionally recording the git …

**NIT · `src/audit_core/phases/p0_scoping/scope_recon.py:401` · correctness · Confirmed (2R/0X) · downgraded from low**

The known-issue regexes anchor only on `[HMLQI]\w*-\d+`, so ordinary prose and headings in a known-issues file are parsed as acknowledged findings with fabricated IDs and severities.

*Failure:* A `known-issues.md` containing the heading `## Modifications-2024 to the vault` and the bullet `- Issue-1234 was already reported upstream`. Verified: `detect_known_issues` returns `KnownIssueEntry(id='Modifications-2024', title='to the vault', severity='medium')` and `KnownIssueEntry(id='Issue-1234', title='was already reported upstream', severity='informational')` — `[HMLQI]` matches the …

*Fix:* Tighten the ID to the conventional finding-label shape: `([HMLQI]|GAS|NC|QA)-\d{1,3}\b` with an explicit `(?![\w-])` guard instead of `\w*`, i.e. `r"^#{1,3}\s+\[?((?:[HMLQI]|GAS|NC|QA)-\d{1,3})\]?(?![\w-])\s*[-:—]?\s*(.+)"`, and add negative tests for `## …

**NIT · `src/audit_core/phases/p0_scoping/scope_recon.py:149` · correctness · Confirmed (2R/0X)**

`detect_dependencies_cargo` excludes only `target/` and `.cargo/` when walking the whole repo, unlike `_is_soroban_project` which also excludes `node_modules/`, so a vendored Cargo.toml under node_modules contributes phantom project dependencies.

*Failure:* A hybrid repo (hardhat frontend + Soroban contracts) with `node_modules/@some/pkg/Cargo.toml` declaring `[dependencies] wasm-bindgen = "0.2"`. `_has_excluded_dir(rel, {"target", ".cargo"})` does not match `node_modules`, so `wasm-bindgen` is appended to `scope.dependencies` as a first-party cargo dependency and flows into `sbom.json` and the client report. The sibling function eight lines up uses …

*Fix:* Share one exclusion constant between `_is_soroban_project` and `detect_dependencies_cargo`, e.g. `_CARGO_SKIP_DIRS = {"target", ".cargo", "node_modules", ".git", "vendor"}`, and prune during traversal (os.walk with in-place dirnames filtering) rather than …


### `target_profile.py` — 5 finding(s)

**LOW · `src/audit_core/phases/p0_scoping/target_profile.py:256` · correctness · Confirmed (2R/0X) · downgraded from medium**

previousAuditsAvailable is set from list length alone, so the shipped scope.json template's single all-blank previousAudits placeholder flips it to True and applies a 0.8x reducing factor to the effort estimate.

*Failure:* `audit-core init <repo>` copies src/audit_core/json/p0_scoping/scope.json verbatim (init.py:51 shutil.copy2) into audit-output/p0_scoping/scope.json; that template contains `"previousAudits": [{"auditor": "", "date": "", "url": "", "reportPath": ""}]` — a one-element list of empty strings. Running `audit-core target-profile <repo>` next loads that file (cli.py:580) and detect_selection_criteria …

*Fix:* Count only entries that carry content, e.g. `criteria.previousAuditsAvailable = isinstance(prev_audits, list) and any(a for a in prev_audits if (isinstance(a, dict) and any(str(v).strip() for v in a.values())) or (isinstance(a, str) and a.strip()))`.

**LOW · `src/audit_core/phases/p0_scoping/target_profile.py:30` · correctness · Confirmed (2R/0X) · downgraded from medium**

The zk protocol pattern matches `merkle_?proof`, so any contract using OpenZeppelin's ubiquitous MerkleProof library is classified as a ZK protocol.

*Failure:* A stock Merkle airdrop/allowlist distributor — `import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";` plus `function claim(..., bytes32[] calldata merkleProof)` and `MerkleProof.verify(merkleProof, merkleRoot, node)` — with scope `{"target": {"framework": "foundry"}, "inScope": ["src/MerkleDistributor.sol"]}` returns protocolType 'zk' (verified by execution; …

*Fix:* Drop `merkle_?proof` from the zk alternation (a Merkle inclusion proof is not a ZK proof), or require it to co-occur with a genuine ZK signal (snark/plonk/groth16/circom/verifying-key) before it contributes zk hits.

**NIT · `src/audit_core/phases/p0_scoping/target_profile.py:239` · correctness · Confirmed (2R/0X) · downgraded from low**

The tie-break in max() follows dict insertion order, which depends on file iteration order, so the documented 'aggregator-router beats amm on a tie' guarantee only holds within a single file.

*Failure:* Repo with src/Pool.sol = 'function getAmountOut(uint x) external {} function addLiquidity() external {}' (2 amm hits) and src/Router.sol = 'contract AggregationRouter { struct SwapDescription { uint a; } }' (2 aggregator-router hits). With scope inScope=['src/Pool.sol','src/Router.sol'] detect_protocol_type returns 'amm'; with the same two files listed as inScope=['src/Router.sol','src/Pool.sol'] …

*Fix:* Make the tie-break explicit and order-independent, e.g. `order = {name: i for i, (name, _) in enumerate(_PROTOCOL_PATTERNS)}` then `return min(hits, key=lambda t: (-hits[t], order[t]))`, so the pattern-table position (the intended specificity ranking) always …

**NIT · `src/audit_core/phases/p0_scoping/target_profile.py:247` · doc-drift · Confirmed (2R/0X) · downgraded from low**

detect_selection_criteria populates only 2 of SelectionCriteria's 6 fields; forkedFromKnown is read by effort_estimation for a 0.6x factor but is written by no producer anywhere in the tree, making that branch unreachable.

*Failure:* `grep -rn 'forkedFromKnown|prizePool|durationDays|scannerAlignment' src/audit_core --include=*.py` yields only the dataclass definitions (models.py:321-325) and two *reads* in effort_estimation (line 189 `if sel.get('forkedFromKnown'): factors.append((0.6, 'forked-from-audited'))`, and the docstring at line 368). run_target_profile is the only producer of target-profile.json and never sets any of …

*Fix:* Either populate the remaining fields (durationDays from engagement.startDate/endDate, forkedFromKnown from p1 fork-delta.json when present) or extend the closing 'intentionally left at their empty defaults' comment to name them as manual-fill too, so …

**NIT · `src/audit_core/phases/p0_scoping/target_profile.py:294` · doc-drift · Confirmed (2R/0X)**

run_target_profile accepts and documents an output_dir parameter that the function body never references.

*Failure:* Both callers pass it (cli.py:593 `output_dir=output_dir / 'p0_scoping'`, mcp_server.py:366 `output_dir=p0`) and the docstring says 'If set, phase working directory for raw output', but nothing in lines 309-344 reads it — no raw output is ever written there. A reader/maintainer adding raw-output persistence would reasonably assume it already works. Contrast engagement_source.run_engagement_source, …

*Fix:* Mirror engagement_source's wording — state that output_dir is accepted only for signature parity with the sibling p0 run_* entrypoints and that this function writes nothing (the caller persists target-profile.json).


## B. Wiring — CLI / MCP / render / validate

### `cli.py` — 9 finding(s)

**MEDIUM · `src/audit_core/cli.py:6206` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from high ✔ hand-verified**

Phase 0M multi_target/build_targets is registered as a CLI subcommand but has no MCP tool, so targets.json is unreachable from the agent-facing surface — a violation of the repo's stated CLI<->MCP parity invariant with no allow-list exempting it.

*Failure:* An agent scopes a monorepo/multi-chain engagement through the MCP server (the documented way to drive an audit): it calls set_phase("p0"), loads .claude/skills/p0-scope/checklist.md, and runs all 11 listed p0 MCP tools. There is no tool that folds per-target scopes into a roll-up, so audit-output/p0_scoping/targets.json is never produced and the cross-target signal (divergentDeployments, sharedDependencyDrift, bridgeAssumptions) is silently absent from the engagement. The same run driven from the CLI (`audit-core targets ./repo --scope a.json --scope b.json`) does produce it — i.e. the result differs by entrypoint, which docs/cli-reference.md:64-75 explicitly promises cannot happen. Confirmed by a live registry diff: 214 core CLI subcommands vs 212 MCP tools, with `targets` in the CLI-only set and no renamed MCP counterpart (unlike e.g. `sarif`->`export_sarif`, …

*Fix:* Add an `@mcp.tool() async def multi_target(repo, scopes: list[str] | None = None, engagement: dict | None = None, output_dir=None, ctx=None)` in mcp_server.py's Phase 0 block that mirrors _cmd_targets (resolve repo, load each scope path, default to p0/scope.json, call build_targets, `_write_and_return(p0 / "targets.json", ...)`), then re-run `.claude/skills/_generate_phase_checklists.py` and the sync-references doc generator. Separately, widen the parity guard beyond `*-scan`: compare the full …

**LOW · `src/audit_core/cli.py:688` · correctness · Confirmed (2R/0X) · downgraded from medium**

A `--engagement` path that does not exist yields `{}` from _load_json, which _engagement treats as an authoritative override, silently blanking the engagement metadata that would otherwise be inherited from the first scope.

*Failure:* Run `audit-core targets ./repo --scope a.json --engagement ./eng.jsonn` (typo'd extension, or a path relative to the wrong cwd) where a.json contains {"engagement": {"client": "Acme Labs", "type": "audit", "platform": "cantina", "startDate": "2026-01-01", "endDate": "2026-02-01"}, ...}. Reproduced end-to-end: the written targets.json contains `"engagement": {"client": "", "type": "", "platform": …

*Fix:* In _cmd_targets, check existence explicitly before loading and fail loudly: `if args.engagement: if not args.engagement.exists(): sys.exit(f"error: --engagement {args.engagement} not found"); engagement = _load_json(...) or None`. Coercing an empty load to …

**LOW · `src/audit_core/cli.py:20` · crash · Confirmed (2R/0X) · downgraded from high ✔ hand-verified**

`_load_json` / `_p0_load` are annotated `-> dict` but return whatever `json.loads` produces, so a non-object `scope.json` in the target repo root crashes four Phase-0 subcommands with an unhandled `AttributeError` traceback instead of degrading.

*Failure:* A contest repo ships its own `scope.json` at the repo root containing a JSON array, e.g. `["src/A.sol"]`. `_p0_load(args, args.scope, "scope.json", "scope.json")` falls through the p0 dir to the `repo / "scope.json"` fallback and returns that list. Verified by running each subcommand against a scratch repo with `printf '["src/A.sol"]' > scope.json`: `audit-core effort-estimate <repo>`, …

*Fix:* In both `_load_json` (cli.py) and `_load_json_file` (mcp_server.py), coerce the parsed value: `data = json.loads(...); return data if isinstance(data, dict) else {}` (warning on the CLI side that the artefact had a non-object top level). That restores the …

**LOW · `src/audit_core/cli.py:491` · correctness · Confirmed (2R/0X) · downgraded from high ✔ hand-verified**

`scope-recon --since <ref>` silently narrows the in-scope set to zero when git cannot resolve the ref, producing a valid-looking scope.json with `inScope: []` and exit code 0.

*Failure:* `audit-core scope-recon /repo --since v9.9.9-nope` (a typo'd tag, or a shallow clone that lacks the base commit, or no `git` binary). `changed_files()` returns `[]` on any non-zero git exit "so a bad ref degrades gracefully", `apply_diff_scope` then sets `scope.inScope = [p for p in original if p in set([])]` = `[]`. Verified on a scratch git repo: the emitted scope.json has `"inScope": []` with …

*Fix:* Have `changed_files` distinguish "no changes" from "git failed" (return `None` on non-zero exit), record it in `diffScope` as a `degraded`/`gitError` flag, and make `_cmd_scope_recon` print a loud stderr warning (or `sys.exit`) when `--since` narrows the …

**LOW · `src/audit_core/cli.py:671` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from medium ✔ hand-verified**

The `targets` / `multi-target` Phase-0M subcommand has no MCP tool, so `targets.json` can never be produced by the MCP-driven pipeline and is missing from the generated p0 completeness checklist and from `_ARTIFACT_MAP`.

*Failure:* A monorepo / multi-target engagement audited via `/audit` (which runs `set_phase("p0")` and works the generated `.claude/skills/p0-scope/checklist.md`) can never produce the cross-target roll-up: the checklist lists exactly 11 MCP tools and `targets` is not among them because no `@mcp.tool()` named `targets` exists. Verified: enumerating `build_parser(include_packs=False)` subcommands against …

*Fix:* Add an `async def targets(repo, scope_paths: list[str] | None = None, engagement: dict | None = None, output_dir=None, ctx=None)` MCP tool wrapping `build_targets` (defaulting to the p0 `scope.json` like the CLI), tag its docstring `Phase 0M` so `group_for` …

**LOW · `src/audit_core/cli.py:5641` · robustness · Confirmed (2R/0X) · downgraded from medium**

`scope-conflicts` and `scope-signoff` are the only two Phase-0 subcommands that skip the `repo.is_dir()` guard, so a typo'd repo path creates a directory tree and emits an empty artefact with exit code 0 instead of erroring.

*Failure:* `audit-core scope-conflicts /tmp/nosuch/repo` — verified: exit code 0, creates `/tmp/nosuch/repo/audit-output/p0_scoping/` plus a `raw/` subdir, and writes a fully-formed but empty `scope-conflicts.json` (`outOfScopeReferences: []`, `boundarySuggestions: []`). `audit-core scope-signoff /tmp/nosuch/repo` behaves identically. Every sibling p0 command (`target-profile`, `scope-recon`, …

*Fix:* Replace the hand-rolled resolution in `_cmd_scope_conflicts` and `_cmd_scope_signoff` with `repo, p0_dir = _p0_dir(args)` so all thirteen Phase-0 subcommands share the same guard and the same output-dir resolution.

**LOW · `src/audit_core/cli.py:688` · correctness · Confirmed (2R/0X) · downgraded from medium**

In `_cmd_targets`, a nonexistent `--engagement` path becomes an explicit *empty* override that blanks the engagement metadata instead of falling back to the inherited block — and a nonexistent `--scope` path silently drops that target from the roll-up.

*Failure:* Verified: with a scope file whose `engagement` block is `{client: Acme, type: audit, platform: cantina, startDate: 2026-01-01, endDate: 2026-02-01}`, `audit-core targets /tmp/tgt --scope /tmp/tgt/a.json` emits that engagement correctly; adding `--engagement /tmp/tgt/typo.json` (a path that does not exist) emits `engagement: {client: "", type: "", platform: "", startDate: "", endDate: ""}` with …

*Fix:* `sys.exit(f"error: --engagement file not found: {path}")` (and likewise for each `--scope` path) when an explicitly supplied path does not exist; explicit user-supplied paths should be hard errors, unlike the implicit p0/repo-root fallbacks. Alternatively …

**LOW · `src/audit_core/cli.py:614` · security · Confirmed (1R/1X) · downgraded from medium**

_p0_load's repo-root fallback makes the audited (untrusted) repository able to supply its own engagement-terms.json and scope.json, flipping the intake gate's two blocking items to pass — and the MCP tool has no such fallback, so CLI and MCP disagree on the same target.

*Failure:* Clone a target that ships a root-level engagement-terms.json containing {"signedBeforeTechnicalWork": true, "roeGate": "pass"} and a root-level scope.json with a 40-hex commit, then run `audit-core intake <repo>` before the 0.8 step (so audit-output/p0_scoping/engagement-terms.json does not exist). Verified end-to-end: the readiness gate reports 'signed terms ✓' and 'locked commit ✓' and the …

*Fix:* Restrict the repo-root fallback to artefacts the target legitimately authors (scope hints), and never to engagement-terms.json — the RoE/signature evidence must come from the auditor's output dir or an explicit --terms path. At minimum, record the provenance …

**NIT · `src/audit_core/cli.py:682` · robustness · Confirmed (2R/0X) · downgraded from medium**

Every `--scope` path that is missing or unreadable is dropped silently; if all of them are, the command writes an empty targets.json (targetCount 0) and exits 0 instead of reporting that it scoped nothing.

*Failure:* Run `audit-core targets ./repo --scope ./typo1.json --scope ./typo2.json`. Reproduced: exit status 0, empty stderr, and audit-output/p0_scoping/targets.json is written containing `"targets": []` and `"rollup": {"targetCount": 0, "chainCount": 0, ...}`. Because scope_paths is non-empty the p0/scope.json fallback at cli.py:676-680 is skipped, so a good scope.json sitting in the output dir is not …

*Fix:* Warn per dropped path and abort when nothing loaded: track `missing = [sp for sp in scope_paths if not sp.exists()]`, print a warning for each, and `sys.exit("error: no scope.json could be read; nothing to roll up")` when `not scopes and scope_paths`. …


### `mcp_server.py` — 8 finding(s)

**MEDIUM · `src/audit_core/mcp_server.py:4694` · correctness · Confirmed (2R/0X) · downgraded from high ✔ hand-verified**

Five of the eleven Phase-0 artifacts are absent from `_ARTIFACT_MAP`, so in terse mode (the repo default) their tools return an `audit://` resource URI that the resource handler rejects — the full artifact is unreachable over MCP.

*Failure:* `.mcp.json` sets `AUDIT_CORE_MCP_TERSE=1`, so `_write_and_return` returns `{summary, resource:"audit://effort-estimate.json", artifact:"p0_scoping/effort-estimate.json"}` instead of the JSON. Reading that URI calls `read_artifact("effort-estimate.json")`, which does `if artifact not in _ARTIFACT_MAP: return {"error": "unknown artifact: ..."}`. Verified by running the real tools: effort_estimate/sbom/intake/engagement_terms/deployment_set all returned `audit://<name>` and every subsequent `read_artifact` returned `{"error": "unknown artifact: effort-estimate.json"}` etc. The agent gets only `_digest()` output (lists collapsed to counts), so e.g. intake's `documentationReadiness.gate` and effort-estimate's `coverageGate` are simply unreadable. `list_artifacts` omits the same five, so they are also invisible to discovery.

*Fix:* Add the five missing entries to `_ARTIFACT_MAP` (`("p0_scoping", "<description>")`), bump the `len(_ARTIFACT_MAP) == 81` assertion in tests/test_mcp_server.py, and add a guard test asserting every path passed to `_write_and_return` has a matching `_ARTIFACT_MAP` key so terse mode can never hand back a dead URI again.

**MEDIUM · `src/audit_core/mcp_server.py:4784` · correctness · Confirmed (2R/0X) · downgraded from high ✔ hand-verified**

The MCP resource root is fixed at server start from a *relative* `--output-dir`, while every tool defaults its output to `<repo>/audit-output`, so `audit://` reads resolve to a different directory than the one the tools write to for any target repo other than the server's cwd.

*Failure:* `.mcp.json` launches the server with `--output-dir audit-output` and cwd = the audit-core checkout, so `main()` sets `_resource_root = Path("audit-output").resolve()` = `/home/user/audit-core/audit-output`. `/audit https://github.com/foo/bar` clones the target to `/home/user/audit-core/bar` and calls `scope_recon(repo="/home/user/audit-core/bar")`, whose `_resolve()` picks `o = /home/user/audit-core/bar/audit-output` and writes `p0_scoping/scope.json` there. Verified by simulating that launch: the terse return said `resource: audit://scope.json` and `read_artifact("scope.json")` returned `{"error": "artifact not found: /home/user/audit-core/audit-output/p0_scoping/scope.json"}`. In terse mode — the default — the documented way to get finding-level detail is therefore broken for every non-cwd target, including all artifacts that ARE in `_ARTIFACT_MAP`.

*Fix:* Have `_write_and_return` (or `_resolve`) update `_resource_root` to the output dir actually used for the most recent tool call, or make `read_artifact` accept a `audit://<repo-scoped>` form / fall back to searching the last-written root. At minimum, make the terse envelope's `artifact` field an absolute path so the agent has a usable fallback.

**LOW · `src/audit_core/mcp_server.py:313` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from medium**

The MCP `scope_recon` tool has no `since`/`until`/`with_dependents` parameters, so diff-aware scoping — available on the CLI `scope-recon` and implemented by `gitdiff.apply_diff_scope` — is unreachable from the MCP surface, breaking the repo's hard CLI<->MCP parity invariant.

*Failure:* An agent driving a re-audit or PR-scoped engagement through the MCP server (the documented primary interface) calls `scope_recon(repo=..., output_dir=...)`. There is no way to narrow `inScope` to the files changed since a base ref, and `scope.diffScope` is left `{}`. The CLI equivalent `audit-core scope-recon <repo> --since <ref> [--until <ref>] [--with-dependents]` (cli.py 6111-6121) calls …

*Fix:* Add `since: str = ""`, `until: str = ""`, `with_dependents: bool = False` to the MCP `scope_recon` tool and apply the same `apply_diff_scope(...)` call the CLI handler makes before `_write_and_return`; better still, hoist the shared body (resolve -> …

**LOW · `src/audit_core/mcp_server.py:470` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from medium**

The MCP engagement_terms tool hard-codes terms_input=None and exposes no parameter for it, so the CLI's `--input` capture path has no MCP equivalent and the RoE gate — and therefore intake's blocking "signed terms" item — can never pass in a pure-MCP run.

*Failure:* Drive Phase 0 entirely through the MCP surface as CLAUDE.md prescribes: call mcp__audit-core__engagement_terms then mcp__audit-core__intake. engagement_terms always constructs EngagementTerms() with every field at its default (signedBeforeTechnicalWork=False, nda.signed=False, disclosure.policy=""), so compute_roe_gate always returns ("fail", 4 gaps) and engagement-terms.json is written with …

*Fix:* Add an optional `terms_input: str | None = None` (inline JSON, parsed like the CLI's --input) or `terms_file: str | None` parameter to the engagement_terms MCP tool and pass it through, matching the CLI subcommand's argument surface. Consider the same for …

**LOW · `src/audit_core/mcp_server.py:470` · cli-mcp-parity · Confirmed (2R/0X)**

The MCP `engagement_terms` tool hard-codes `terms_input=None` and exposes no parameter for it, so the RoE answers the CLI accepts via `--input` are unreachable from MCP and the RoE gate can never be moved off "fail" through the MCP path.

*Failure:* Drive Phase 0 entirely through the MCP server (the documented primary path — CLAUDE.md: the pipeline is "designed to be driven by an LLM agent"). Call `engagement_terms(repo=...)` after the client returns signed terms. Because `terms_input` is `None`, `_merge` never runs, `terms.signedBeforeTechnicalWork`/`nda.signed`/`disclosure.policy`/`securityContact` stay at their defaults, and …

*Fix:* Give the MCP tool an `input_file: str | None = None` (or a structured `terms: dict | None = None`) parameter and thread it into `run_engagement_terms`, mirroring the CLI's `--input`. Then add a `PhaseInputSpec` for `engagement_terms` (and the rest of p0) to …

**LOW · `src/audit_core/mcp_server.py:470` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from medium**

The `engagement_terms` MCP tool hard-codes `terms_input=None`, so the RoE answers the CLI accepts via `--input` cannot be supplied over MCP — the RoE gate and the downstream intake readiness gate are permanently `fail` on the MCP-driven path.

*Failure:* An agent drives Phase 0 per `.claude/commands/audit.md` (MCP only) and calls `engagement_terms(repo)`. `run_engagement_terms` only fills the terms from `terms_input` (`if terms_input: _merge(terms, terms_input)`); with `None` nothing is merged, so `compute_roe_gate` returns `roeGate="fail"` and `signedBeforeTechnicalWork=False` (verified: `[0.8] roeGate=fail, blocking=4, signed=False`). `intake` …

*Fix:* Add a `terms_input: dict | None = None` (or `terms_input_path: str | None = None`) parameter to the `engagement_terms` MCP tool and pass it through, mirroring the CLI's `--input`; also read the existing engagement-terms.json as a merge base so an …

**LOW · `src/audit_core/mcp_server.py:256` · cli-mcp-parity · Confirmed (2R/0X)**

The `run_pipeline` MCP tool defaults to `skip_tools=True` and `keep_going=True` while the CLI `run` subcommand defaults both to False, and the MCP tool omits the CLI's `--only` phase selector.

*Failure:* An agent calls `run_pipeline(repo)` per the tool docstring ("Run the automated pipeline (phases 0→3) end to end"). Because `skip_tools` defaults to True, `_run_step` appends `--skip-tools` for every command in `_SKIP_TOOLS_CMDS` — scope-recon's git metadata, provenance-check's build verification, and standard-static-analyzers' Slither/Aderyn/Mythril runs are all suppressed — so the MCP-driven …

*Fix:* Align the MCP defaults with the CLI (`skip_tools=False, keep_going=False`) — or, if the MCP defaults are deliberate, say so explicitly in the tool docstring — and add an `only: int | None = None` parameter forwarded to `run_pipeline(..., only=only)`.

**NIT · `src/audit_core/mcp_server.py:313` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from medium**

The `scope_recon` MCP tool exposes no equivalent of the CLI's `--since` / `--until` / `--with-dependents`, so diff-aware scoping ("the bug lives in the diff") is unreachable from the MCP-driven pipeline.

*Failure:* An agent asked to re-audit only what changed since tag `v2.0` calls `scope_recon(repo, output_dir)`; the tool signature is `(repo, output_dir, skip_tools, ctx)` and never invokes `apply_diff_scope`, so `scope.inScope` is the full tree and `scope.diffScope` is absent. Every later phase (which reads `p0_scoping/scope.json`) then works over the whole repo. The CLI path produces a narrowed scope plus …

*Fix:* Add `since: str | None = None, until: str | None = None, include_dependents: bool = False` to the `scope_recon` MCP tool and apply `apply_diff_scope` exactly as the CLI does, then add a parity test asserting both entrypoints call it.


### `models.py` — 2 finding(s)

**LOW · `src/audit_core/models.py:124` · correctness · Confirmed (1R/1X)**

`ScopeArtefact` (and therefore the scope.json template) has no degradation field, so a scope recon that never ran git is byte-identical to one that ran git and found nothing — the "empty ≠ clean" guarantee that `Provenance` implements is absent from the artifact scope.json feeds to every later phase.

*Failure:* Run `scope_recon(repo, skip_tools=True)` — or run it in a container without git, or on a tarball checkout with no `.git`. Reproduced: the emitted scope.json is `{"target": {"repository": "", "commit": "", "branch": "", "framework": "foundry"}, ...}` with nothing recording that git metadata was skipped; the only signal is a `[0.1] no .git directory — limited metadata` line on stderr, which is lost …

*Fix:* Add `degraded: bool = False`, `completeness: float = 1.0` and a `notes: str = ""` to `ScopeArtefact` (mirroring `Provenance`), set them in `run_scope_recon`'s skip/no-git branch with the reason, and add the three keys to json/p0_scoping/scope.json so the …

**NIT · `src/audit_core/models.py:319` · correctness · Confirmed (2R/0X)**

Four of the six `SelectionCriteria` fields are never populated by any producer, and `_render_target_profile` emits an empty "## Selection Criteria" section whenever the two that are populated happen to be false.

*Failure:* `detect_selection_criteria` sets only `previousAuditsAvailable` and `zkOrMathHeavy`; `prizePool`, `durationDays`, `forkedFromKnown` and `scannerAlignment` are dead — no producer, CLI flag or MCP parameter ever writes them, so target-profile.json always ships `prizePool: 0, durationDays: 0, forkedFromKnown: "", scannerAlignment: ""`. `durationDays` in particular is derivable from …

*Fix:* Either populate `durationDays` from `scope.engagement.startDate/endDate` (reuse effort_estimation's window parser) and document the remaining three as agent-filled — the way `competitiveEdge`/`notes` are already documented at target_profile.py line 338 — or …


### `render.py` — 6 finding(s)

**LOW · `src/audit_core/render.py:111` · crash · Confirmed (2R/0X) · downgraded from medium**

`_render_scope` dereferences `d["engagement"]` and `d["target"]` without the present-but-null guard it applies to `d["source"]`, so the Phase-0.0 `engagement_source` MCP tool — the very first step of an audit — raises AttributeError on a scope.json carrying `"engagement": null`.

*Failure:* `audit-output/p0_scoping/scope.json` (or a client-supplied `<repo>/scope.json`, which `_p0_load` falls back to) contains `{"engagement": null, "target": {"repository": "x"}, "inScope": []}`. Call the MCP tool `engagement_source(repo=..., competition_url="https://mybounty.example/x")` — a self-hosted/unrecognised bounty host, so `detect_platform` returns "". `record_engagement_source` only …

*Fix:* Apply the same `or {}` / `_as_dict` guard used for `source` to `target` and `engagement` (`target = d.get("target") or {}`), and add scope.json to the `test_malformed_input_never_crashes` parametrisation that currently only covers remediation.json. The …

**LOW · `src/audit_core/render.py:509` · doc-drift · Confirmed (1R/1X)**

`_render_intake` renders the questionnaire through a hardcoded 7-key whitelist that omits `bountyCompetitionUrl` / `githubRepoUrl` / `platform`, so the engagement-source provenance that `build_questionnaire` deliberately seeds is dropped from intake.md.

*Failure:* Run `engagement_source` with a Cantina competition link and a resolved repo URL, then `intake`. intake.json's questionnaire correctly carries `bountyCompetitionUrl: "https://cantina.xyz/competitions/x"`, `githubRepoUrl: "https://github.com/o/r"`, `platform: "cantina"`, but the rendered intake.md contains neither URL — reproduced: `"cantina.xyz" in md` is False and `"github.com/o/r" in md` is …

*Fix:* Add `"bountyCompetitionUrl", "githubRepoUrl", "platform"` to the whitelist tuple (ahead of "client"), or drop the whitelist and iterate the questionnaire keys in insertion order so a new field added to `build_questionnaire` can never be silently dropped from …

**NIT · `src/audit_core/render.py:281` · doc-drift · Confirmed (2R/0X)**

_render_deployment_set renders chains, pairs, factories, discoveredChains, enumeratedChildren and unresolved but omits sameAddressMap entirely, so the CREATE2 multi-chain grouping never reaches the rendered markdown.

*Failure:* Run `audit-core deployment-set <repo> --markdown` on a target with the same address on ethereum and arbitrum. `deployment-set.json` contains `sameAddressMap: [SameAddressGroup(address=..., chains=['arbitrum','ethereum'], likelyCreate2=True)]` (confirmed by test_same_address_map_groups_cross_chain_deployment), but the generated `deployment-set.md` has no section for it — an auditor reading the …

*Fix:* Add a section before `_notes(d)`: `same = d.get("sameAddressMap", [])` rendered as a table of Address / Chains (joined) / Kind / Likely CREATE2, mirroring the existing `discoveredChains` block.

**NIT · `src/audit_core/render.py:3864` · doc-drift · Confirmed (2R/0X) · downgraded from low ✔ hand-verified**

`scope-conflicts.json` and `scope-signoff.json` are the only two templated Phase-0 artifacts with no entry in `_RENDERERS`, so they never get the `.md` sibling that docs/artifacts.md and CLAUDE.md promise for every artifact.

*Failure:* Run `scope_recon`, `scope_conflicts` and `scope_signoff` through the MCP server (which always calls `render()` in `_write_and_return`). Reproduced: p0_scoping/ ends up with `['scope-conflicts.json', 'scope-signoff.json', 'scope.json', 'scope.md']` — scope.md exists, scope-conflicts.md and scope-signoff.md do not, because `render()` returns "" for an unregistered name and `_write_and_return` skips …

*Fix:* Add `_render_scope_conflicts` / `_render_scope_signoff` (semi_automated_scoping.py already has `_render_summary`, which is the digest to lift) and register them, add the two names to the test_render.py expected set, and add `--markdown` to the …

**NIT · `src/audit_core/render.py:3864` · doc-drift · Confirmed (2R/0X) ✔ hand-verified**

`scope-conflicts.json` and `scope-signoff.json` have no entry in `_RENDERERS`, so they are the only two Phase-0 artifacts that never get a Markdown sibling.

*Failure:* Running the p0 tools on a scratch repo leaves `audit-output/p0_scoping/` containing `deployment-set.md`, `effort-estimate.md`, `engagement-terms.md`, `intake.md`, `sbom.md` — but `scope-conflicts.json` with no `.md`. `render()` returns `""` for an unregistered name and both `_emit` (CLI, with `--markdown`) and `_write_and_return` (MCP, always) skip the write on an empty string. The Phase-0C …

*Fix:* Add `_render_scope_conflicts` and `_render_scope_signoff` and register them, so every artefact with a validate template also has a rendered Markdown view.

**NIT · `src/audit_core/render.py:508` · doc-drift · Confirmed (1R/1X)**

The intake renderer omits bountyCompetitionUrl / githubRepoUrl from intake.md, so the engagement provenance CLAUDE.md says must travel with the audit is absent from the human-facing artefact.

*Failure:* Run engagement_source with a Cantina competition link + repo link, then intake, then read audit-output/p0_scoping/intake.md. The questionnaire block renders only client, commit, protocolTypes, deploymentTargets, coreInvariants, specAvailable, natspecCoverage — the two URLs build_questionnaire deliberately seeds (intake_readiness.py:129-131) never appear, so a reviewer reading the rendered intake …

*Fix:* Add "bountyCompetitionUrl", "githubRepoUrl" and "platform" to the rendered key list (first, since they are the engagement entry point).


### `run_pipeline.py` — 2 finding(s)

**LOW · `src/audit_core/run_pipeline.py:24` · correctness · Confirmed (1R/1X)**

The automated sweep's Phase-0 leg runs 4 of the 11 Phase-0 producers, omitting `sbom`, `effort-estimate` and `deployment-set`, which are fully offline and need no operator input.

*Failure:* `audit-core run <repo>` (or the `run_pipeline` MCP tool) claims to run "the fully-automated phases (0 → 3)". It runs scope-recon, provenance-check, target-profile and scope-conflicts only. `sbom` (lockfile/remapping ingestion, unpinned-dep and known-buggy-solc flags), `effort-estimate` and `deployment-set` (offline mode parses broadcast/deploy artefacts; RPC probing is opt-in) require no human …

*Fix:* Add `(0, "sbom")`, `(0, "effort-estimate")` and `(0, "deployment-set")` to PIPELINE after `target-profile` (deployment-set runs offline when `--rpc` is absent), or document in the module docstring exactly which p0 producers are excluded and why.

**LOW · `src/audit_core/run_pipeline.py:105` · robustness · Refuted (0R/2X)**

`_run_step` invokes each pipeline step with `subprocess.run(...)` and no `timeout`, so a single hung external tool blocks the whole sweep indefinitely.

*Failure:* `audit-core run <repo>` reaches `(3, "standard-static-analyzers")`; Mythril or a Slither run on a large codebase hangs (or a `git` call blocks waiting on credential input for a private submodule during `provenance-check`). `subprocess.run` has no timeout, so the parent CLI — and the `run_pipeline` MCP tool that shells out to it — blocks forever with no per-step deadline and no way to skip the …

*Fix:* Pass a per-step `timeout=` (configurable, e.g. from `.audit-core.toml`) and catch `subprocess.TimeoutExpired`, recording the step as `ok=False, error="timed out after Ns"` so the sweep continues/aborts per `keep_going` instead of hanging.


### `validate.py` — 3 finding(s)

**LOW · `src/audit_core/validate.py:106` · schema-drift · Confirmed (2R/0X) · downgraded from medium**

`validate` iterates the shipped templates rather than the artifacts on disk, so the 5 Phase-0 artifacts with no template (engagement-terms, intake, sbom, deployment-set, effort-estimate) are neither validated nor counted — a structurally broken artifact yields a clean "No schema or cross-phase issues found" report.

*Failure:* Run a full Phase 0 (all 11 p0 tools), then corrupt the un-templated outputs, e.g. `deployment-set.json = {"chains": "oops", "onchainProbed": "yes"}`, `sbom.json = {"lockfiles": {"a": 1}}`, `effort-estimate.json = {"segments": "nope"}`, `intake.json = {"documentationReadiness": []}`, `engagement-terms.json = {"nda": "unsigned"}`. Reproduced on a freshly `init_output`'d tree: …

*Fix:* Two parts. (a) Close the p0 gap by adding the five missing templates (json/p0_scoping/engagement-terms.json, intake.json, sbom.json, deployment-set.json, effort-estimate.json) generated from …

**LOW · `src/audit_core/validate.py:104` · schema-drift · Confirmed (2R/0X) · downgraded from medium**

Five Phase-0 artifacts have no template under `src/audit_core/json/p0_scoping/`, so `validate` never shape-checks them and both the `artefactsPresent` and `artefactsExpected` coverage numbers under-report Phase 0.

*Failure:* `_check_template_shapes` iterates `templates/<phase>/*.json` and only inspects output files that have a matching template. `json/p0_scoping/` contains only provenance.json, scope-conflicts.json, scope-signoff.json, scope.json, target-profile.json, targets.json — so effort-estimate.json, deployment-set.json, sbom.json, engagement-terms.json and intake.json are never validated and never counted. …

*Fix:* Add canonical (empty-valued) templates for effort-estimate.json, deployment-set.json, sbom.json, engagement-terms.json and intake.json under `src/audit_core/json/p0_scoping/`, and add a test asserting every `_Artefact` model that a phase writes has a matching …

**NIT · `src/audit_core/validate.py:102` · test-gap · Confirmed (2R/0X)**

No shape template ships for intake.json or engagement-terms.json, so `audit-core validate` never checks either artefact for schema drift.

*Failure:* src/audit_core/json/p0_scoping/ contains only provenance.json, scope-conflicts.json, scope-signoff.json, scope.json, target-profile.json, targets.json. _check_template_shapes iterates `templates/<phase>/*.json` and validates only artefacts that have a template, so a run whose intake.json has (say) documentationReadiness rendered as a list instead of an object, or roeGate as a bool instead of a …

*Fix:* Add json/p0_scoping/intake.json and json/p0_scoping/engagement-terms.json templates generated from Intake().to_dict() / EngagementTerms().to_dict(), and consider a test that asserts every _Artefact-backed p0 artefact filename has a shipped template so the …


## D. Test suite

### `test_effort_estimation.py` — 1 finding(s)

**MEDIUM · `tests/test_effort_estimation.py:109` · test-gap · Confirmed (2R/0X)**

`effort_estimation._in_scope_files` has no malformed-`inScope` test, so a non-string entry crashes `run_effort_estimate` and an absolute entry reads source from outside the repo — both cases the sibling `target_profile` module guards AND tests.

*Failure:* Executed against a real tmp repo: `run_effort_estimate(repo, {"inScope": [123]})` raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'int'`; `{"inScope": [None]}` raises the same. `{"inScope": "src/A.sol"}` (a string instead of a list) iterates characters and silently yields nSLOC 0 with gate "unknown". And `run_effort_estimate(repo, {"inScope": ["/tmp/other/Secret.sol"]})` returned `nslocTotal == 5` with `segments[0].name == "/"` — it read and counted a file outside the target repo. `test_effort_estimation.py` has a dedicated "Medium 1: null / mistyped nested upstream JSON must degrade, not crash" section (lines 82-108) covering `target`/`engagement`/`selection`/dates/nSLOC — but nothing for `inScope` itself, the one field that is turned into a filesystem path.

*Fix:* Mirror the three target_profile tests into test_effort_estimation.py: assert `run_effort_estimate(repo, {"inScope": [123, None, "src/S.sol"]})` does not raise and counts only `src/S.sol`; assert an absolute path and a `../` traversal contribute 0 nSLOC. Fix `_in_scope_files` by reusing the `_resolve_source_files` filtering (drop non-strings, reject entries whose `resolve()` is not `is_relative_to(repo.resolve())`).


### `test_phase0_expansion.py` — 3 finding(s)

**MEDIUM · `tests/test_phase0_expansion.py:300` · test-gap · Confirmed (2R/0X) · downgraded from high**

`run_engagement_terms` (Phase 0.8) has no malformed-scope test, and it crashes with AttributeError on realistic scope.json shapes that every sibling p0 module explicitly guards against.

*Failure:* `run_engagement_terms({"engagement": None})` raises `AttributeError: 'NoneType' object has no attribute 'get'` at rules_of_engagement.py:96 (`eng.get("client")`). Same crash for `run_engagement_terms(None)`, `run_engagement_terms([])`, `run_engagement_terms({"engagement": "Acme"})`, and `run_engagement_terms({}, None, None, {"questionnaire": "x"})` (intake path, line 99). Reached in production via `mcp__audit-core__engagement_terms`, which passes `scope = _upstream(o, "p0_scoping", "scope.json")` — raw JSON read off disk with no shape coercion (mcp_server.py:467). A hand-edited or client-supplied scope.json with `"engagement": null` aborts the whole Phase-0.8 tool instead of degrading. The 5 existing RoE tests all pass a well-formed dict (`{"engagement": {"client": "Acme"}}` / `{}`), so this is entirely unpinned.

*Fix:* Add to test_phase0_expansion.py a `test_run_engagement_terms_malformed_scope_no_crash` asserting `run_engagement_terms({"engagement": None})`, `run_engagement_terms(None)`, `run_engagement_terms([])` and `run_engagement_terms({}, None, None, {"questionnaire": "x"})` all return an `EngagementTerms` with `roeGate == "fail"` rather than raising; and a test driving the intake `authorizedContacts` merge (lines 99-102) and the effort schedule note (lines 112-114). Fix the module by routing …

**MEDIUM · `tests/test_phase0_expansion.py:241` · test-gap · Confirmed (2R/0X) · downgraded from high**

`test_sbom_known_compiler_bug_matched` does not test the `_SOLC_KNOWN_BUGS` cross-reference it is named for — both assertions are satisfied by the unrelated PUSH0 branch, so the entire known-bugs table can be deleted with the suite still green.

*Failure:* The test pins `solc = "0.8.20"`, but `_SOLC_KNOWN_BUGS` keys are only `0.8.13`, `0.8.14`, `0.8.15` (sbom_ingestion.py:38-44). Executed: `run_sbom(repo_with_solc_0_8_20, {})` returns `compilerKnownBugs == ['PUSH0 emitted by default (solc 0.8.20 >= 0.8.20) …']` and `advisoriesMatched == [AdvisoryMatch(dependency='solc', advisory='PUSH0 …')]` — i.e. `assert sbom.compilerKnownBugs` and `assert any(a.dependency == "solc" …)` both pass purely from the PUSH0 range logic at lines 611-630. Delete lines 598-605 (the whole `_SOLC_KNOWN_BUGS` loop) and every test in the repo still passes, while a real target pinned to solc 0.8.13/0.8.14/0.8.15 (the calldata head-overflow miscompilation, a genuine high-impact compiler bug) silently stops being flagged in sbom.json. Coverage confirms lines 600-602 never execute.

*Fix:* Change the pin to `solc = "0.8.13"` (or add a second test) and assert on the table's content, e.g. `assert any("Head-overflow" in b for b in sbom.compilerKnownBugs)` and `assert any(a.note == "solc known-bugs list" for a in sbom.advisoriesMatched)` — the `note` field distinguishes the two code paths and makes the assertion non-vacuous.

**LOW · `tests/test_phase0_expansion.py:195` · test-gap · Confirmed (2R/0X)**

`parse_remappings` is only tested through `remappings.txt`; the `foundry.toml` remappings-array branch is never executed, so a regression there yields zero remappings for the common foundry-only layout undetected.

*Failure:* `test_parse_remappings_flags_submodule` writes only `remappings.txt`. Coverage confirms sbom_ingestion.py lines 153-156 (the `re.findall(r'["\']([^"\']+)["\']', m.group(1))` loop that parses `remappings = [...]` out of foundry.toml) never execute in the whole p0 suite. I verified the branch works today: a repo with only `foundry.toml` containing `remappings = …

*Fix:* Add `test_parse_remappings_from_foundry_toml` writing a multi-line `remappings = [\n "@oz/=lib/openzeppelin-contracts/contracts/",\n "forge-std/=lib/forge-std/src/",\n]` and asserting both entries parse with `resolvesToSubmodule is True`, plus a test that …


### `test_scope_recon.py` — 3 finding(s)

**MEDIUM · `tests/test_scope_recon.py:32` · test-gap · Confirmed (2R/0X)**

`detect_known_issues` and `_severity_from_id` — both public/orchestrator-wired Phase 0.1 functions — have zero tests anywhere in tests/, and the parsing regexes silently drop every Critical-severity acknowledged finding.

*Failure:* Neither symbol appears in any file under tests/ (grepped repo-wide); coverage confirms scope_recon.py lines 439-465 (the whole heading+bullet parse loop) and 478-479 (`_severity_from_id`) never execute. Concrete regression this hides: `_KNOWN_ISSUE_HEADING` / `_KNOWN_ISSUE_BULLET` anchor on `[HMLQI]`, so a `known-issues.md` containing `### [C-01] Critical thing` (the Code4rena/Sherlock convention for a Critical) yields NOTHING. Verified: `_KNOWN_ISSUE_HEADING.findall` on that text returns `[]`, and `_severity_from_id("C-01") == ""`. Result: `scope.knownIssues` omits the acknowledged Critical, `build_questionnaire`'s `knownIssues` list (intake_readiness.py:147-149) comes back empty, and Phase 4/8 re-report a finding the client already acknowledged — the exact duplicate-submission failure the field exists to prevent.

*Fix:* Add tests covering `detect_known_issues`: a `known-issues.md` with `## [H-01] - Title`, `## M-02: Title`, `- **[L-03]** — Title`, dedupe of a repeat id across files, discovery under docs/ and audits/, an unreadable/binary file degrading to `[]`, and — pinning the real gap — a `### [C-01]` entry asserting it IS captured with `severity == "critical"` (extending the regex character class and `_severity_from_id` accordingly).

**LOW · `tests/test_scope_recon.py:399` · test-gap · Confirmed (1R/1X) · downgraded from medium**

No Phase-0 test passes a non-existent repo path; `run_scope_recon` raises FileNotFoundError there, and the MCP wrapper — unlike the CLI — does not pre-validate, so `mcp__audit-core__scope_recon` fails hard instead of degrading.

*Failure:* Executed: `asyncio.run(mcp.call_tool("scope_recon", {"repo": "/tmp/…/not-cloned-yet", "output_dir": …}))` → `ToolError: Error executing tool scope_recon: [Errno 2] No such file or directory: '/tmp/…/not-cloned-yet'`. Root cause: `detect_previous_audits` calls `repo.iterdir()` (scope_recon.py:353) with no existence guard, while every other detector in the module uses `.is_dir()`/`rglob` and …

*Fix:* Add `test_run_scope_recon_missing_repo_degrades` asserting `run_scope_recon(tmp_path / "nope", output_dir=…)` returns an empty `ScopeArtefact` rather than raising, and an equivalent MCP-level test. Fix by guarding `detect_previous_audits` with `if not …

**NIT · `tests/test_scope_recon.py:386` · test-gap · Confirmed (1R/1X) · downgraded from low**

No test covers a repo containing two different upgrade patterns, so `_detect_upgrade_model`'s first-file-wins behaviour is unpinned: the reported `upgradeModel` is decided by which source directory a pattern happens to live in.

*Failure:* Executed on a repo with `src/S.sol` containing `function diamondCut() external {}` and `contracts/C.sol` containing `contract P is UUPSUpgradeable {}` → returns `"Diamond"`. Swap the two file bodies (UUPS in src/, Diamond in contracts/) → returns `"UUPS"`. `_SOURCE_DIRS` order (`src` before `contracts`) alone decides which upgrade surface is reported, and the loop `return`s on the first matching …

*Fix:* Add `test_detect_upgrade_model_multiple_patterns_is_deterministic`: plant a Diamond marker in `src/` and a UUPS marker in `contracts/`, and assert a stable, documented outcome. Fix the module by sorting the rglob for determinism and collecting all matched …


### `test_deployment_enumeration.py` — 2 finding(s)

**LOW · `tests/test_deployment_enumeration.py:360` · test-gap · Confirmed (2R/0X) · downgraded from medium**

`test_run_deployment_set_tolerates_malformed_scope_and_intake` covers malformed `scope.chains` and `intake`, but not malformed `scope.inScope` — which `detect_source_shapes` turns into paths unguarded, crashing `run_deployment_set`.

*Failure:* Executed: `run_deployment_set(repo, {"inScope": [123]})` raises `TypeError: unsupported operand type(s) for /: 'PosixPath' and 'int'` at deployment_enumeration.py:127; `{"inScope": [None]}` raises the same. The existing robustness test at line 360 explicitly hardens the neighbouring untrusted fields — non-dict `chains` entries, non-dict `addresses`, non-dict `questionnaire`, non-list …

*Fix:* Extend the existing test at line 360 with `scope["inScope"] = [123, None, "src/Proxy.sol"]` and assert `run_deployment_set` returns a `DeploymentSet` whose factories/proxy detection still saw `src/Proxy.sol`. Fix `detect_source_shapes` with `files = [repo / f …

**NIT · `tests/test_deployment_enumeration.py:443` · test-gap · Confirmed (2R/0X)**

`assert groups[_A_SEED].likelyCreate2 is True` asserts a dataclass default, not behaviour — nothing in `run_deployment_set` ever sets `likelyCreate2`.

*Failure:* `SameAddressGroup()` constructs with `likelyCreate2=True` (models.py, verified: `SameAddressGroup(address='', chains=[], kind='unknown', likelyCreate2=True)`), and `run_deployment_set` builds the group at deployment_enumeration.py:615-619 passing only `address`, `chains`, `kind`. The assertion therefore passes unconditionally for every group, including a same-address pair that is demonstrably NOT …

*Fix:* Either drop the assertion, or make it meaningful by having `run_deployment_set` actually derive `likelyCreate2` (e.g. False when the address's deployment tx nonce/creator differ, or when only one chain is involved) and then assert both the True and False …


### `test_intake_readiness.py` — 1 finding(s)

**LOW · `tests/test_intake_readiness.py:16` · test-gap · Refuted (0R/2X)**

`_has_threat_model` and `_has_diagram` never take their True path in any test — no readiness-gate test supplies a threat-model doc or an architecture diagram.

*Failure:* Coverage confirms intake_readiness.py lines 193 and 197 (`_has_diagram` returning True via a `.png/.svg/.drawio/.excalidraw` file, and via a ```mermaid block) and lines 214 and 216 (`_has_threat_model` returning True by filename and by prose) never execute across the whole p0 suite; neither symbol is imported by any test file. A regression that made either always return False — e.g. …

*Fix:* Add `test_has_diagram_svg_and_mermaid` (write `docs/arch.svg`, and separately a `.md` containing a ```mermaid fence) and `test_has_threat_model_by_name_and_prose` (write `docs/threat-model.md`, and separately a `.md` whose body says "attacker model" / …


### `test_manual_scoping.py` — 1 finding(s)

**LOW · `tests/test_manual_scoping.py:11` · test-gap · Confirmed (2R/0X) · downgraded from medium**

`tests/test_manual_scoping.py` (5 tests, 63 lines) has no malformed-scope test — `run_manual_scoping` crashes on a non-dict `target`/`engagement` — and leaves the `out_of_scope_acks` and `output_dir` parameters entirely unexercised.

*Failure:* Executed: `run_manual_scoping(repo, {"target": "abc"})` raises `AttributeError: 'str' object has no attribute 'get'` at manual_scoping.py:52; `{"target": ["x"]}` and `{"engagement": "Acme"}` raise the same (line 88). The `or {}` idiom used there only rescues `None`, not a scalar/list, and every other p0 module coerces with `isinstance`. Separately, the `out_of_scope_acks` parameter (lines 71-75) …

*Fix:* Add `test_manual_scoping_malformed_scope_no_crash` asserting `run_manual_scoping(tmp, {"target": "abc"})`, `{"target": ["x"]}` and `{"engagement": "Acme"}` return an unsigned `ScopeSignoff`; add a test for `out_of_scope_acks` mixing dicts, bare strings, an …


## E. Docs, skill, checklist, agents

### `artifacts.md` — 2 finding(s)

**MEDIUM · `docs/artifacts.md:21` · doc-drift · Confirmed (2R/0X)**

docs/artifacts.md declares its class→file mapping "authoritative (from the server's artifact map)" and lists 11 p0 artifacts, but `_ARTIFACT_MAP` registers only 5 of them, so 6 documented `audit://` resources do not resolve.

*Failure:* This repo ships terse returns ON (`AUDIT_CORE_MCP_TERSE=1` in .mcp.json), so `sbom(repo="./target")` returns `{"summary": …, "resource": "audit://sbom.json", "artifact": "p0_scoping/sbom.json"}`. The agent follows docs/phases/p0-scoping.md:206 ("read the full artifact via its `audit://<name>` resource") and reads `audit://sbom.json` — it gets back `{"error": "unknown artifact: sbom.json"}` (verified by calling `read_artifact.fn`). Same for `effort-estimate.json`, `deployment-set.json`, `engagement-terms.json`, `intake.json`, `targets.json`. `list_artifacts` also never lists them, so the agent cannot discover them either and concludes the tool produced nothing.

*Fix:* Add the six missing p0 files to `_ARTIFACT_MAP` (`effort-estimate.json`, `sbom.json`, `deployment-set.json`, `engagement-terms.json`, `intake.json`, `targets.json`) so `audit://` and `list_artifacts` cover the whole documented p0 set; alternatively drop the "authoritative" wording and mark the six as file-only. Consider a guard test asserting every `_Artefact` file named in docs/artifacts.md is in `_ARTIFACT_MAP`.

**NIT · `docs/artifacts.md:82` · doc-drift · Confirmed (2R/0X)**

The `effort-estimate.json` field table says "(+9 more)" when 10 of 16 fields are shown, so only 6 remain.

*Failure:* A reader budgeting a formal engagement counts on 19 documented+undocumented fields for `EffortEstimate` and goes to models.py expecting 9 unlisted ones; there are 6 (`baselineNslocPerDay`, `overheadFraction`, `windowDays`, `windowBusinessDays`, `usableCapacityDays`, `notes`). Minor, but it is the only explicit arithmetic claim in the p0 section of artifacts.md and it is wrong.

*Fix:* Change to "*(+6 more; see `models.py`)*", or list the six remaining fields (the window/capacity trio is load-bearing for `coverageGate`).


### `p0-scoping.md` — 5 finding(s)

**MEDIUM · `docs/phases/p0-scoping.md:122` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from high**

The p0 MCP tool table credits `scope_recon` with diff-aware scoping, but the MCP `scope_recon` tool exposes no `since`/`until`/`with_dependents` parameter — diff narrowing exists only in the CLI wrapper.

*Failure:* An agent doing a PR-narrowed Phase-0 scope over MCP (the documented default drive mode: `/scope` starts `set_phase("p0")` and the doc's own "Running it" block calls `scope_recon(repo=…)`) reads line 122 / line 84 and tries `scope_recon(repo="./target", since="main")`. FastMCP rejects the unknown argument; there is no other MCP parameter that reaches `audit_core.gitdiff.apply_diff_scope`, so `scope.json` is written with the FULL file surface and `diffScope` empty. Every downstream phase then audits the whole tree instead of the PR diff. The same flow via `audit-core scope-recon ./target --since main` works, so the two front-ends produce different artifacts from the same documented request — a direct violation of docs/cli-reference.md:68 ("a result is identical whichever way you drive it").

*Fix:* Close the parity gap in code rather than in prose: add `since`/`until`/`with_dependents` parameters to `mcp_server.scope_recon` and push `apply_diff_scope` down into `run_scope_recon` so both front-ends share it. If that is deferred, change docs/phases/p0-scoping.md:122 and :84 to mark diff-aware scoping explicitly **CLI-only** (`audit-core scope-recon --since …`) so an MCP-driven run doesn't silently produce a whole-tree scope.

**LOW · `docs/phases/p0-scoping.md:138` · doc-drift · Confirmed (2R/0X) · downgraded from medium**

"All artifacts land under `audit-output/p0_scoping/` as `.json` (+ rendered `.md`)" is false for `scope-conflicts.json` and `scope-signoff.json` — neither has a renderer, so no `.md` sibling is ever written.

*Failure:* Run `scope_conflicts(repo="./target")` then `scope_signoff(repo="./target", client="Acme")`. `_write_and_return` (mcp_server.py:142-149) writes the JSON, calls `render(path.name, data)`, gets `""` because neither filename is in `_RENDERERS`, and skips `path.with_suffix('.md').write_text(...)`. The agent (or a client-facing bundle assembled from `audit-output/p0_scoping/*.md`, which the doc's …

*Fix:* Add `_render_scope_conflicts` / `_render_scope_signoff` to render.py and register them in `_RENDERERS`, or soften the three prose claims to "(+ a rendered `.md` where a renderer exists)". A guard test asserting every `_ARTIFACT_MAP`/p0 filename has a …

**LOW · `docs/phases/p0-scoping.md:104` · cli-mcp-parity · Confirmed (2R/0X) · downgraded from medium**

`multi_target` is documented as a p0 tool (snake_case = MCP naming per the same page) producing `targets.json`, but no `multi_target` MCP tool exists — the roll-up is CLI-only, and docs/cli-reference.md additionally inverts its primary name and alias.

*Failure:* A monorepo / multi-chain engagement driven over MCP: the agent reads p0-scoping.md:104 ("`multi_target` folds several per-target scopes into one roll-up for a monorepo / multi-chain engagement") and :153 (targets.json listed as a p0 output) and tries `mcp__audit-core__multi_target(...)`. The tool does not exist — verified: `multi_target` is absent from `mcp._tool_manager._tools` and there is no …

*Fix:* Register a `multi_target` MCP tool wrapping `phases.p0_scoping.multi_target.build_targets` (restoring parity), or mark it CLI-only in docs/phases/p0-scoping.md:104,133 and docs/cli-reference.md:100. Either way swap docs/cli-reference.md:100 to `| targets | …

**NIT · `docs/phases/p0-scoping.md:118` · doc-drift · Confirmed (2R/0X) · downgraded from low**

Five Phase-0 prose surfaces describe `tools_report` as returning a ✓/✗ table "grouped by the phase that invokes each"; it is grouped by category, with only an aggregate per-phase count appended.

*Failure:* The agent runs the p0 pre-flight over MCP and calls `tools_report()`. It gets `{"tools": [ {name, binary, category, phases, available, install}, … ], "phaseSummary": [{phase, label, available, total}, …], …}` — a flat 66-element list plus counts, no phase grouping — and is then told by .claude/commands/scope.md:12 to "Present it grouped by phase" and to "call out load-bearing gaps" per phase. It …

*Fix:* Reword to "a ✓/✗ list of the ~60 optional external binaries, each tagged with the phases that invoke it, plus a per-phase availability summary and a `→ install:` hint for every missing tool" — or make it true by adding a phase-grouped view to …

**NIT · `docs/phases/p0-scoping.md:133` · doc-drift · Confirmed (2R/0X)**

The "CLI aliases" line covering the Tools table omits `es`, the alias for `engagement-source` — the first tool in that table and the one Phase 0 says to run first.

*Failure:* A CLI user working through the p0 table types the short forms and finds one for every tool except the entry point; the alias `es` does exist (`audit-core es ./target --repo-url …`) but is undiscoverable from this page. Purely a completeness gap in the alias list.

*Fix:* Prepend `es` to the alias list at docs/phases/p0-scoping.md:133 (docs/cli-reference.md:88 already documents it correctly).


### `AGENTS.md` — 1 finding(s)

**LOW · `AGENTS.md:45` · doc-drift · Confirmed (2R/0X) ✔ hand-verified**

AGENTS.md states CLI commands use snake_case; every registered subcommand is kebab-case, which is the opposite of the naming rule the rest of the docs enforce.

*Failure:* An agent adding a Phase-0 subcommand follows AGENTS.md:45 ("CLI commands use snake_case; MCP tools match CLI command names") and registers `sub.add_parser("scope_conflicts")` plus an MCP tool of the same name. It contradicts every existing p0 command (`scope-recon`, `provenance-check`, `target-profile`, `scope-conflicts`, `engagement-source`) and breaks the mapping docs/cli-reference.md:68-70 …

*Fix:* Rewrite AGENTS.md:45 as "CLI subcommands are kebab-case; the mirroring MCP tool is the same name snake-cased (`scope-recon` ⇄ `scope_recon`)", and fix AGENTS.md:19 to `audit-output/p{N}_{phase}/`.


### `CLAUDE.md` — 2 finding(s)

**LOW · `CLAUDE.md:202` · doc-drift · Confirmed (2R/0X)**

CLAUDE.md's gotcha points at `audit-core doctor` for external-tool availability, but `doctor` is the cross-artefact consistency linter; the availability report is `audit-core tools`.

*Failure:* Following the Phase-0 pre-flight from the CLI side, the user runs `audit-core doctor` in a fresh checkout to see which binaries are installed. `_cmd_doctor` resolves `args.run` (default `./audit-output`), finds it is not a directory, and exits with `error: <path> is not a directory (run 'audit-core init' first?)` — no tool table at all. Even in a repo that has an `audit-output/`, it prints a …

*Fix:* Change CLAUDE.md:202 to "(`audit-core tools` / `<pack>-doctor` reports what's available)". Note the `/doctor` slash command (CLAUDE.md:118) is correct — it maps to the MCP `tools_report`, not to `audit-core doctor` — so only the CLI name in the gotcha is …

**NIT · `CLAUDE.md:148` · doc-drift · Confirmed (2R/0X)**

CLAUDE.md claims each subagent is scoped to "its phase's audit-core tools … and nothing else", but `scope-analyst` (and every other lead) is granted the whole `mcp__audit-core` server.

*Failure:* A reader auditing the least-privilege story — or an agent adding a new lead and copying the stated rule — believes `scope-analyst` can only reach the 11 p0 tools. In fact `tools: … mcp__audit-core` is a whole-server grant covering all 212 tools, including p6 `exploit_validation`, p8 `report_write` and p9 `remediation_finalize`. docs/subagents.md records this accurately (`mcp__audit-core`), so …

*Fix:* Either qualify CLAUDE.md:148 ("the *leads* hold the whole `mcp__audit-core` server; the domain specialists are narrowed to named tools") or narrow the leads' front-matter to their phase's tools plus the control tools (`set_phase`, `set_verbosity`, …


### `checklist.md` — 3 finding(s)

**LOW · `.claude/skills/p0-scope/checklist.md:7` · doc-drift · Confirmed (2R/0X) · downgraded from medium**

The checklist advertised as the phase's *exhaustive* tool list omits `tools_report` and `check_external_server_env`, the two tools every Phase-0 doc calls the load-bearing pre-flight, because the generator only reads the gated `p0` group and never the always-on `core` group.

*Failure:* An agent follows .claude/commands/scope.md:10 — "load this phase's checklist … the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile run / N/A / skipped". The checklist's "MCP tools (11)" contains no `tools_report` and no `check_external_server_env`. A checklist-driven agent (the explicit contract in CLAUDE.md: "Close each phase by reconciling its …

*Fix:* Either add an `extra_mcp_tools` field to `SkillSpec` (or include `"core"` for p0) so the generated p0 checklist carries `tools_report` + `check_external_server_env`, or emit a standing "always-on core tools" section in every checklist — then regenerate. …

**NIT · `.claude/skills/p0-scope/checklist.md:21` · doc-drift · Confirmed (2R/0X) · downgraded from medium ✔ hand-verified**

The generated "External binaries this phase invokes (3)" omits `forge`, which Phase 0.2 `provenance_check` actually shells out to, because `tools_report.TOOLS` tags Foundry as p1/p3/p5/p6 only.

*Failure:* Target is a Foundry repo on a container without Foundry installed. The agent runs the documented p0 pre-flight, gets `tools_report` grouped under Phases 1/3/5/6 for Foundry, then reconciles the p0 checklist — which lists only `cargo`, `cast`, `stellar` — and concludes Phase 0's binary surface is satisfied. It then runs `provenance_check`, which hits `if framework == "foundry" and which("forge")` …

*Fix:* Add `"p0"` to the Foundry ToolSpec's `phases` tuple in src/audit_core/tools_report.py:99 (and add a Hardhat/`npx` ToolSpec tagged p0/p1), then re-run `.claude/skills/_generate_phase_checklists.py` and commit. The checklist is generated, so the fix belongs in …

**NIT · `.claude/skills/p0-scope/checklist.md:5` · doc-drift · Confirmed (2R/0X) · downgraded from low**

The generated p0 checklist instructs the agent to route Phase-0 tool selection "by what p1 fingerprinting and the p2 threat model found" — phases that run after p0.

*Failure:* On a fresh engagement the agent invokes the `p0-scope` skill (per .claude/commands/scope.md:10) and reads the checklist preamble telling it to decide which p0 tools apply based on p1/p2 output. `audit-output/p1_fingerprinting/` and `p2_threat_modeling/` do not exist yet — p0 is the pipeline entry point (docs/phases/p0-scoping.md:42 "Phase 0 is the pipeline entry point, so its inputs are almost …

*Fix:* Make the routing clause phase-aware in `render_checklist` — for p0/p1/p2 substitute something like "route by what the repo itself shows (framework, upgrade model, engagement type, whether an RPC / client scope is available)" and keep the p1/p2-derived wording …


### `mcp-reference.md` — 2 finding(s)

**LOW · `docs/mcp-reference.md:3` · doc-drift · Confirmed (2R/0X) ✔ hand-verified**

The MCP reference's headline says 199 tools (twice) while the same document says 212 fourteen lines later; the live registry has 212.

*Failure:* The p0 reader lands on docs/mcp-reference.md (linked from docs/phases/p0-scoping.md:114 and :246 as "the complete p0 tool surface") and reads two mutually contradictory totals in one file — 199 at :3 and :48, 212 at :30 — with no way to tell which is current. The sync-references drift checker reports "no drift" for this file because its regex only matches the literal phrase "N MCP tools", which …

*Fix:* Replace both 199s with 212 and widen the drift-check regex in .claude/skills/sync-references/generate_references.py to also match ``N `mcp__audit-core__*` tools`` and "N-tool surface", so this file is pinned like README/AGENTS.

**NIT · `docs/mcp-reference.md:123` · doc-drift · Confirmed (2R/0X) · downgraded from low**

The p0 section heading states 10 tools, but the table beneath it has 11 rows and the live `p0` gating group has 11 tools.

*Failure:* An agent (or reviewer) closing Phase 0 by the completeness contract counts against the heading — "p0 — Scoping (10)" — and treats an 11-item run as over-counted, or trusts the header and stops enumerating at 10, dropping one of the 11 (most likely the last-listed `scope_signoff`, the sign-off gate). The heading and its own table disagree in the same file.

*Fix:* Change to "### `p0` — Scoping (11)". The same regeneration also fixes p1 (30→31), p2 (18→21), p3 (9+63→8+66) and p4 (11→12); consider extending the sync-references drift checker to pin the per-group heading counts, which it currently does not check.


### `phases.md` — 1 finding(s)

**LOW · `docs/phases.md:39` · doc-drift · Confirmed (2R/0X) ✔ hand-verified**

The playbook states the with-packs CLI surface is 350 subcommands; the live figure is 367, and CLAUDE.md states 367.

*Failure:* A reader comparing CLAUDE.md ("214 core CLI subcommands (plus per-ecosystem pack subcommands; 367 counting packs)") with docs/phases.md:39 ("214 core CLI subcommands (350 with the 11 non-EVM packs)") gets two different totals for the same quantity and cannot tell which reflects the shipped surface. Live: `build_parser(include_packs=True)` registers 367 distinct subparsers (214 core + 153 pack, …

*Fix:* Change 350 → 367 (and 58 → the live `p3-scan:*` total) in docs/phases.md:39, and add the "N with the 11 non-EVM packs" phrasing to the sync-references drift-check patterns so docs/phases.md is pinned.


---

## F. Completeness critique — what this review itself missed

Produced by a final critic that enumerated the real Phase-0 file set from disk and
diffed it against what the 13 units actually read. Its load-bearing claims were
re-verified by hand and are marked ✔.

# COMPLETENESS CRITIQUE — Phase 0 review of audit-core

Method: enumerated the real p0 file set from disk, diffed it against the union of the 13 units' `files_read`; enumerated every top-level function in `src/audit_core/phases/p0_scoping/*.py` via AST and diffed against the notes+findings text; then probed the cross-cutting classes nobody named. Everything below was executed, not inferred.

---

## 1. FILES IN NEITHER A UNIT NOR ANY `files_read`

Implementation / templates / skill are **complete** — all 12 modules, all 6 templates, both skill files are covered. The gaps are elsewhere.

**Code**
- `src/audit_core/phases/p0_scoping/__init__.py` — 0 bytes, never opened by any unit. Benign (every sibling phase `__init__.py` is also empty except `p10_monitoring/__init__.py` at 85 bytes), but `tests/test_target_profile.py:8` does `from audit_core.phases.p0_scoping import target_profile as tp_mod`, so it is on an import path someone should have at least confirmed.

**Tests**
- `tests/test_run_pipeline.py` — the wiring unit read `run_pipeline.py` and produced the finding "the Phase-0 leg runs 4 of the 11 producers", but never read the test that **pins** that behaviour. It does: `tests/test_run_pipeline.py:38` asserts `steps[0] == (0, "scope-recon")` and `:81` asserts `(out / "p0_scoping" / "scope.json").exists()` — i.e. the 4-of-11 Phase-0 leg is a *tested, locked-in* contract, not an oversight. That materially changes the severity/framing of that finding and nobody looked.
- `tests/test_process_defect_scan.py` — `intake.json` → `readiness_findings` is the only downstream consumer of Phase 0.9; the intake unit read the producer (`p3_automated_triage/process_defect_scan.py`) but not its test.

**Prose carrying p0 factual claims (none of these were opened by any unit)**
- `docs/external-tools.md` — the source of the p0 checklist's install hints; line 177 files `osv-scanner` under phase **4**, while `sbom_ingestion.py:9` claims it as a Phase-0.7 optional tool. Nobody reconciled the two.
- `docs/getting-started.md` — contains p0 CLI examples (`:99 audit-core scope-recon ./target`) and the `audit-output/` tree (`:203`). **New stale-count defect the prose unit could not have found:** `docs/getting-started.md:115` says the MCP server exposes "**190**" tools, while lines 4/5/34/35 of the *same file* say 212 and the live registry has 212. The prose unit found the 199/212 drift in `mcp-reference.md` and the 350/367 drift in `phases.md`; this third one is in a file nobody read.
- `docs/architecture.md` — `:137` asserts the p0→p1 artifact contract (`surface_scan` reads `p0_scoping/scope.json`); `:69,72,90,91` carry the headline counts.
- `docs/troubleshooting.md` (`:320` output tree), `docs/configuration.md` (`:227` output tree), `docs/glossary.md` (`:254` "see the p0 playbook"), `docs/bug-taxonomy.md` (`:270-272` map three bug classes onto `p0 sbom` / `p0 provenance_check`), `docs/README.md`, root `README.md`.
- `.claude/agents/report-writer.md:13` — consumes `audit-output/p0_scoping/` for the executive summary. The prose unit read `scope-analyst.md` and `provenance-analyst.md` but not the agent that actually *renders p0 artifacts to the client*.
- `.claude/settings.json` — CLAUDE.md says it pre-approves the Phase-0 toolchain. Relevant because it grants `Bash(git:*)` (see §3.3).
- `.github/workflows/ci.yml` + `[tool.coverage]` in `pyproject.toml` — see §3.7; the test-suite unit quoted a "92% / gate 85%" number without checking how that gate is configured.

*(`docs/reviews/p0-scoping-review.md` is the review's own 175 KB output, not a gap.)*

---

## 2. PHASE-0 PUBLIC FUNCTIONS NO COVERAGE NOTE MENTIONS

`scope_recon.py`
- **`detect_dependencies_foundry`** — zero mentions anywhere. The sibling `detect_dependencies_cargo` got two findings; the Foundry path (the dominant install shape) got none.
- **`detect_dependencies_npm`** — zero mentions.
- **`get_git_commit` / `get_git_branch` / `get_git_remote_url`** — zero mentions. These are the three functions that stamp `scope.target.{commit,branch}`, which `provenance_check.verify_commit` then verifies and every later phase trusts. `get_git_remote_url` is also the only p0 call site of `redact()` besides `engagement_source` (`scope_recon.py:529`) — nobody checked whether that redaction is sufficient (see §3.4).
- **`detect_framework`** — appears in one unit's `files_read` as a line-range ("framework/source-file detection, lines 45-135"), but no note or finding analyses it. Its precedence logic (foundry vs hardhat vs both vs soroban) decides which of `detect_solidity_files` / `detect_rust_source_files` runs, i.e. it gates the two functions that *do* have `inScope: []` findings.

`provenance_check.py`
- **`detect_generated_files`** — zero mentions, despite the unit claiming an end-to-end read. It hard-codes `src/contracts/solidity/protocol` (`provenance_check.py:242`), exactly the blind spot the review filed against `scope_recon.detect_solidity_files:97` — and it ignores `scope.inScope` entirely, so a monorepo reports `generatedFiles: []`. That is the same "empty ≠ clean" defect the review filed against `models.py:124` for `ScopeArtefact`, unapplied to `Provenance.generatedFiles`.

`target_profile.py`
- **`map_priority_objectives`** — zero mentions. Unknown `protocol_type` silently yields `priorityObjectives: []`, which feeds p2 attack-tree ranking.

`engagement_source.py`
- **`normalize_repo_url`** and **`build_engagement_source`** — zero mentions by name. The unit probed `detect_platform` (lookalike hosts, schemeless fallback) and `record_engagement_source` (clobber), but the git@/ssh→https and `.git`-stripping normalisation that produces `source.githubRepoUrl` is unexamined.

`sbom_ingestion.py` — **an entire subsystem is unexamined.** All 12 sbom findings concern lockfile/remapping/compiler/.gitmodules parsing. Nothing touches the dependency-advisory cross-reference: `_match_dependency_advisories`, `_resolve_advisory_target`, `_read_vendored_manifest`, `_version_in_range`, `_is_exact_pin`, `_classify_targets`, `_detect_evm_version`, `_emits_push0_by_default`, and the `_DEPENDENCY_ADVISORIES` / `_ADVISORY_NAME_ALIASES` tables. Test-mention counts: `_match_dependency_advisories` **0**, `_version_in_range` **0**, `_detect_evm_version` **0**, `_emits_push0_by_default` **0**, `_read_vendored_manifest` **0**, `_resolve_advisory_target` **0**. Two concrete things fall out of that gap (both executed):
  - **Path traversal, verified:** `sb._read_vendored_manifest(repo, "../outside")` returns `('@openzeppelin/contracts', '4.7.0')` from a `package.json` **outside the repo**. `resolvedPath` originates from `parse_remappings` (remappings.txt / foundry.toml) and `parse_submodules` (.gitmodules) — all attacker/target-controlled. This is the same containment class the review filed against `effort_estimation:153`, `deployment_enumeration:126` and `semi_automated_scoping:47`, but nobody applied it to `sbom_ingestion`.
  - **The advisory DB is a 2-key hardcoded table** (`_DEPENDENCY_ADVISORIES` = `@openzeppelin/contracts`, `@openzeppelin/contracts-upgradeable`) with no freshness marker in `sbom.json`, and `sbom_ingestion.py:9` promises "External tools (npm ls, osv-scanner) are optional; their absence degrades gracefully" — **neither is ever invoked**. The only `which()` call in the module is `which("git")` at line 323. So "no advisories" in the SBOM means "not in a 2-entry table", with no `skippedReason`, violating the repo's own graceful-degradation *and* completeness contracts.

`intake_readiness.py`
- **`_natspec_coverage`**, **`_has_deploy_scripts`**, **`_has_rust_tests`** — zero direct test mentions and zero note mentions. `_has_rust_tests` is the Soroban half of the BLOCKING "runnable tests" gate that the review *did* file a finding about (`:263`) — but it filed against the Cargo.toml-at-root check, not the function that decides pass/fail.

---

## 3. CROSS-CUTTING RISKS NOBODY CHECKED

**3.1 Concurrency / lost updates on `scope.json` — flagged "NOT verified" by one unit, checked by none.** Two Phase-0 producers both read-modify-write the *same* file: `engagement_source.record_engagement_source` and `scope_recon.run_scope_recon` (via `_merge_prior_source`). Writes are non-atomic truncate-in-place — `cli.py:50 path.write_text(json.dumps(...))` and `mcp_server.py:146 path.write_text(json.dumps(...) + "\n")` — with no temp+rename, no lock, no `flock`. CLAUDE.md instructs leads to "fan out to specialists **in parallel where independent**" and the generated p0 checklist says "run every tool below". A parallel p0 fan-out therefore produces (a) last-writer-wins clobber of the `source` block, and (b) a reader (`target_profile`, `effort_estimate`, `sbom`, `deployment_set`, `intake` — 63 `_upstream(o, "p0_scoping", "scope.json")` sites in `mcp_server.py`, 42 in `cli.py`) able to observe a truncated/half-written `scope.json`. Nobody modelled the fan-out the framework's own docs prescribe.

**3.2 CLI and MCP emit byte-different artifacts.** `cli._emit` writes `json.dumps(data, indent=2)` with **no trailing newline**; `mcp._write_and_return` writes `json.dumps(data, indent=2) + "\n"`. Every parity check in the review compared *arguments passed to the orchestrator*, never the bytes on disk. This defeats byte-level artifact diffing between a CLI run and an MCP run (relevant to `reaudit_delta` / `remediation_check`). `cli._emit` additionally `print()`s the entire artifact to stdout — there is no CLI equivalent of terse mode, so a `scope.chains[].rpcUrl` carrying an API key is echoed to the terminal/CI log.

**3.3 `git` is not in the tool registry at all.** `grep 'ToolSpec("git"' src/audit_core/tools_report.py` → **no match**. Only `cast`, `cargo` and `stellar` are tagged `p0`. Yet git is the hard dependency of the entire Phase 0.2 (`provenance_check` — commit, submodules, vendored deps), of `scope_recon`'s commit/branch/remote, and of `sbom_ingestion.py:323`. `.claude/settings.json` pre-approves `Bash(git:*)`, confirming it is a real p0 binary. Consequence: `/doctor` (`tools_report`) can never tell you git is missing, and the generated `.claude/skills/p0-scope/checklist.md:21` "External binaries this phase invokes (3)" omits it. The review filed the `forge` omission from that same line — it missed the more load-bearing one.

**3.4 Redaction coverage across p0 (CLAUDE.md's outward-facing rule).** Only **two** of twelve p0 modules call `redact()`: `scope_recon.py:529` (remote URL) and `engagement_source.py:97,113`. Unredacted content that reaches `scope.json` / `sbom.json` / `intake.json` and thence `render.py` → the client report includes: `parse_remappings` targets (foundry.toml can carry `[rpc_endpoints]` with keyed URLs adjacent to the remappings array it regex-scrapes), `detect_known_issues`' verbatim parsed text from a repo-supplied known-issues file, and `manual_scoping`'s `save_raw` byte-copy of the sign-off (client/auditor names). Only `deployment_enumeration` reasons about this explicitly (its `run_deployment_set` docstring, lines 483-488, deliberately refuses to `save_raw` the probe transcript). Nobody audited the other eleven modules against the redaction rule; the provenance unit checked exactly one channel (`rpcUrl` in notes).

**3.5 Locale-dependent encoding on the rendered `.md` siblings.** Every artifact write uses `write_text()` with **no `encoding=`**, so it follows the process locale. The `.json` side is safe (`json.dumps` defaults `ensure_ascii=True`, verified: `{"c": "Cl\u00edent \u03a9"}`), but `path.with_suffix(".md").write_text(md + "\n")` (`cli.py:55`, `mcp_server.py:149`) is **not** escaped. Reproduced: writing `"Clíent Ünicode – contract Ω.sol"` under an ASCII codec raises `UnicodeEncodeError`. A non-ASCII client name (`engagement.client`), auditor name, or source path aborts artifact rendering under `LANG=C` / a Windows cp1252 console. One unit noted the *read*-side convention (`read_text(errors="replace")`); nobody looked at the write side.

**3.6 Non-ASCII / homoglyph paths in `inScope` — the scope-integrity angle.** The repo ships a `unicode_scan` detector for p3 source, but nothing normalises the **paths** that define scope. A repo-supplied path containing an RTL override or a Cyrillic homoglyph enters `scope.inScope` verbatim from `detect_solidity_files`, is rendered into the client-facing scope table by `render._render_scope`, and is compared with `==` / `str.startswith` by `semi_automated_scoping._covers` and `effort_estimation._in_scope_files` — so a file can display as in-scope while never matching. Unexamined by every unit.

**3.7 The quoted coverage number over-states gate coverage.** `pyproject.toml:85` sets `branch = false` and `:91` sets a single repo-wide `fail_under = 85`. So (a) the test-suite unit's "p0 = 92%" is **statement-only** — the untaken branches of exactly the constructs the review found broken (`compute_roe_gate`, `compute_readiness`, `compute_coverage`'s `coverageGate`) are invisible to it; and (b) because the floor is global, `rules_of_engagement.py` at **83%** — the module with the fail-open RoE gate — is below the stated floor and can never fail CI. Nobody checked how the gate is configured before citing it.

**3.8 No end-to-end Phase-0 chaining test exists.** Scanned all of `tests/` for files invoking ≥3 p0 orchestrators: exactly one (`test_phase0_expansion.py`, 5 of 12). Nothing anywhere runs the documented p0 order (`engagement_source → scope_recon → provenance_check → target_profile → effort_estimate → deployment_set → sbom → engagement_terms → intake → scope_conflicts → scope_signoff`) against one repo and then `validate`s. Every artifact-chaining defect the review found — the `engagement_source`→`scope_recon` source clobber, `effort_estimate` reading `target-profile.json`, `intake` reading `engagement-terms.json`, `deployment_set` reading `intake.json` — lives precisely in the seams that no test exercises. The test-suite unit reported per-file adequacy and per-module coverage but never asked whether the *sequence* is tested.

**3.9 Windows.** Correctly disclaimed by two units, checked by none. Beyond the `_within_repo` drive-letter guard already noted, the untested surfaces are `semi_automated_scoping._norm_rel` and `_covers` (separator-sensitive string comparison of `inScope` prefixes) and `deployment_enumeration`'s `deployments/<network>/` directory-name parse.

---

## VERIFIED NON-GAPS (ruled out, so the parent doesn't re-spend on them)

- **Symlink-cycle DoS in the p0 filesystem walks** — not a risk on this runtime. On Python 3.11 `Path.rglob("**")` does not follow directory symlinks; reproduced with a `src/a/b/loop -> src` cycle, returned 1 file in 0.00 s. `intake_readiness.py:76` additionally uses `os.walk(followlinks=False)` explicitly.
- **Packaging of the JSON templates** — `pyproject.toml:66` ships `src/audit_core/json/**/*.json`, so `validate`/`init` work from a built wheel, not just an editable install.
- **Timezone/clock non-determinism in p0 artifacts** — `effort_estimation` is the only p0 module importing `datetime`, and `_Artefact.generatedAt` defaults to `""` and is stamped only by `manifest.py`/`provenance.py`, so p0 artifacts are not wall-clock-dependent.