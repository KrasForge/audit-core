# Glossary

Definitions of the terms audit-core uses: both the **framework** vocabulary, meaning
how the pipeline is built and driven, and the **smart-contract security** concepts the
pipeline reasons about. Terms are defined *as this project uses them*, and each links to
the doc that treats it in depth. Alphabetical.

---

### Access control / privilege escalation

Who is authorized to call a privileged function, and the bugs that let an
unauthorized caller reach one: a missing or incorrect check, an unprotected initializer,
`tx.origin` auth, or role confusion. `access_scan` catches the mechanical shapes, and
`access-control-reviewer` is the hand-review lane. See
[detectors](detectors.md) and the p4 lane in [phases](phases.md).

### Account abstraction (ERC-4337) / paymaster

Smart-contract wallets whose `UserOperation`s are validated on-chain via an
`EntryPoint` rather than by an EOA signature. A **paymaster** is the contract that
sponsors a UserOp's gas. audit-core's `aa_scan` suite flags entry points not
restricted to the `EntryPoint`, paymasters sponsoring with no spend limit, and
validation reading banned env state. See [detectors](detectors.md).

### Actor

A distinct role/principal that interacts with the protocol (user, admin, keeper,
oracle, bridge, attacker), mapped in Phase 1 to `actors.json`. The set of actors the
system *must* trust for correctness is its **trusted computing base (TCB)**. Sizing
it is the `access-model-analyst` specialist's job. See the p1 map in
[phases](phases.md).

### Address aliasing

See **L2 / address aliasing / sequencer**.

### Artifact / `_Artefact`

A typed JSON file a phase writes under `audit-output/p{N}_{phase}/`, plus an
optional rendered `.md`. Later phases consume earlier artifacts, which makes the pipeline
a data chain. Every top-level artifact is a `models.py` dataclass inheriting the
`_Artefact` mixin (British spelling in code: `ScopeArtefact`, `_Artefact.to_dict()`),
schema-checked through `artifact_io.py`. See [artifacts](artifacts.md) and
[architecture](architecture.md).

### Attack tree

A decomposition of a high-value attacker objective into sub-goals and leaf
preconditions, ranked by plausibility × impact, built in Phase 2 by
`threat_tooling` / the `attack-tree-builder` specialist. See the p2 playbook in
[phases](phases.md).

### `audit://` resource

The MCP resource URI a tool returns, such as `audit://static-analysis.json`, instead of
echoing an artifact's full JSON. Read the resource only when you need finding-level
detail. `_ARTIFACT_MAP` maps each name to its phase directory and file, and
`list_artifacts` enumerates them. See [tool-surface](tool-surface.md) and
[artifacts](artifacts.md).

### Bridge / cross-chain replay / trusted remote

A contract that receives cross-chain messages; the core bug is failing to verify the
message came from a **trusted remote/peer** (any chain forges one) or letting a valid
message be **replayed**. `bridge_scan` covers the generic receiver plus LayerZero,
CCIP, Wormhole (VAA emitter + replay), and Hyperlane. See [detectors](detectors.md).

### CLI and MCP parity

The guarantee that every MCP tool (`mcp__audit-core__<name>`) and its matching CLI
subcommand (`audit-core <name>`) call the *same* phase orchestrator and produce the
*same* JSON. They are parallel skins, not two implementations. Held by
`test_cli_mcp_scan_parity.py` and `test_readme_counts.py`. See
[tool-surface](tool-surface.md) and [architecture](architecture.md).

### Confidence (vs severity)

A **separate axis** from severity: how sure we are the finding is *real* (not how bad
it is), computed by `audit_core.confidence` as a weighted geometric mean over the
detection / validation / economic evidence actually observed. It is a *prior* for
severity, never a substitute. See [severity model](severity-model.md).

### Cross-chain replay

See **Bridge / cross-chain replay / trusted remote**.

### Deadline

See **MEV / front-running / sandwich**.

### Delegatecall

See **Proxy / upgradeability / storage-layout collision / delegatecall**.

### Detector / `*_scan`

An offline, source-level pass (a `*_scan.py` module) that reads the target with regex
+ light structural parsing (**no compiler**) and emits `StaticAnalysisFinding`s that
fold into `p3_automated_triage/static-analysis.json`. Each is sink-anchored and
zero-false-positive by design, exposed as a CLI `<name>-scan`, an MCP `<name>_scan`,
and (curated ones) a pass inside `scan_all`. Phase 3 ships 58. See
[detectors](detectors.md).

### Donation attack

See **Share inflation / donation attack**.

### Duplicate-likelihood

A Phase 7 (7A.5) score of a finding's chance of being a known duplicate, against the
historical-findings corpus, the other in-scope findings, and the cross-engagement
known-issue store (bands high/medium/low/none). It frames dispute material for the
report; it does not move severity. See [severity model](severity-model.md).

### Ecosystem pack

A self-contained non-EVM domain layer from the `audit-packs` repository that supplies the
language-specific front half of an audit (fingerprint, threat-model, detect,
exploit-gen, dynamic/prove) via `<pack>-*` CLI subcommands, then bridges into
the reused p7–p10 pipeline. There are 12 (Solana, Cairo, Move, Circom,
CosmWasm, Soroban, Stylus, TON, Sway, ink!, Cardano, plus generic `rust_wasm`). See
[ecosystem packs](ecosystem-packs.md).

### EIP-2612

See **Permit / EIP-2612 / Permit2**.

### Engine + packs split

The architectural separation between the ecosystem-agnostic **phase engine** (the
11-phase methodology, artifact schemas, triage/severity/report machinery, validation,
rendering) and the per-ecosystem **domain packs** (fingerprinting, tool integrations,
taxonomy, detectors). The methodology is reused; only the domain layer changes per
chain. See [architecture](architecture.md).

### Flash loan

Uncollateralized capital borrowed and repaid within one transaction, which turns many
"needs capital" attacks into permissionless ones: spot-price oracle manipulation,
live-`balanceOf` governance votes, and share-inflation setups. The pipeline treats
flash-loan availability as a likelihood/economics input in Phase 6. See
[detectors](detectors.md) and the p6 economics in [phases](phases.md).

### Fork-delta

The "the bug lives in the diff" analysis: detect a codebase's canonical upstream
(Uniswap/Compound/Aave/Solmate/OZ/…), diff comment/whitespace-insensitively, classify
each changed hunk, and rank by risk into a `reviewOrder` queue. Exposed as `fork_delta`
/ `/fork-delta` (backed by `lineage.py`). See [phases](phases.md).

### Front-running

See **MEV / front-running / sandwich**.

### Graceful degradation / `skippedReason`

The contract that every tool wrapping an external binary **no-ops with a
`skippedReason`** (via `runner.tool_envelope`) when that binary is absent or under
`--skip-tools`, instead of failing the phase. A skipped tool is normal. Surface it
and keep going; `doctor`/`tools_report` and `run-manifest.json` keep "empty" distinct
from "clean." See [tool-surface](tool-surface.md).

### Invariant

A concrete, checkable property the protocol must always hold (something a fuzzer or
human can test, not aspirational prose), derived in Phase 2 into `invariants.json` and
tagged stated / inferred / broken / **untested**. Untested invariants become the seed
for the Phase 5 runnable harness (`gen_invariants`). See the p2 playbook in
[phases](phases.md).

### L2 / address aliasing / sequencer

Rollup execution-layer semantics generic detectors miss: on Arbitrum an L1 sender's
address is **aliased** when it arrives on L2 (authenticating against raw `msg.sender`
is wrong); an oracle read on an L2 should check the **sequencer**-uptime feed. Covered
by `l2_scan` (and `oracle_guard_scan`'s sequencer shape). See [detectors](detectors.md).

### Meta-transaction (ERC-2771)

A gasless pattern where a trusted forwarder relays a user's call and appends the real
sender to calldata, recovered via `_msgSender()`. The bug class is context spoofing
(mixing `_msgSender()` with raw `msg.sender`, a mutable forwarder, or a missing
calldata-length guard), caught by `erc2771_scan`. See [detectors](detectors.md).

### MEV / front-running / sandwich

Value a block proposer/searcher extracts by ordering transactions: **front-running**
(inserting a tx ahead), **sandwiching** (a buy before and sell after a victim swap).
The defenses audit-core checks are a **slippage** bound (minimum-out) and a real
**deadline**. `mev_scan` catches the missing/literal cases and `slippage_scan` the
spoofable on-chain-computed bound. See [detectors](detectors.md).

### Oracle manipulation / TWAP / staleness

Attacks on how a protocol reads price: **manipulation** of a spot source (AMM reserves
movable by a flash loan), or consuming a feed that is **stale** (no freshness/validity
check). A **TWAP** (time-weighted average price) is the manipulation-resistant read and
is deliberately *not* flagged. `oracle_scan` / `oracle_guard_scan` cover push, pull,
and optimistic feeds. See [detectors](detectors.md).

### `pack_bridge`

The pure, pack-agnostic normaliser that reads a pack's flat `<pack>/findings.json` and
folds it into `p6_exploit_development/validated-findings.json` (mapping each pack
finding to an engine `classification` within the same severity tier and preserving the
original pack fields as provenance), so non-EVM findings flow through the shared p7–p10
tail unchanged. See [ecosystem packs](ecosystem-packs.md).

### Paymaster

See **Account abstraction (ERC-4337) / paymaster**.

### Permit / EIP-2612 / Permit2

Signature-based token approvals (relayable bearer authorizations): **EIP-2612**
`permit` on a token, and Uniswap's **Permit2** router (`ISignatureTransfer` /
`IAllowanceTransfer`). The bug class is unconsumed nonces (replay), unbound witnesses,
ignored expiration, and front-run griefing, caught by `permit_scan` / `permit2_scan`.
See [detectors](detectors.md).

### Phase (p0–p10)

One of the 11 stages of the pipeline: p0 scoping, p1 fingerprinting, p2 threat
modeling, p3 automated triage, p4 manual review, p5 dynamic analysis, p6 exploit
development, p7 severity triage, p8 reporting, p9 remediation, p10 monitoring. Each
writes typed artifacts that later phases consume. See [phases](phases.md).

### Phase gating

The MCP control that narrows the visible tool set to the phase you are in.
`set_phase("p3")` drops the 276-tool surface to 45 and hides the 74 individual scanners into
opt-in `p3-scan:{core,erc,aa,crypto}` sub-groups. Nothing is deleted; a hidden tool is
one `set_phase` away, and `core` is always on. See [tool-surface](tool-surface.md).

### PoC (proof of concept)

A compiling, running exploit (typically a Foundry test) that demonstrates a finding's
exploit condition actually holds, authored in Phase 6. A finding is **not validated**
until its PoC compiles and the exploit assertion passes; a lone detector hit with no
PoC is not High. See the p6 playbook in [phases](phases.md) and
[severity model](severity-model.md).

### Privilege escalation

See **Access control / privilege escalation**.

### Provenance

Whether the audited source can be trusted as ground truth: commit integrity,
submodule/dependency pinning, build reproducibility, and deployed-bytecode match,
checked in Phase 0 (`provenance_check` writes `provenance.json`). A provenance red
flag is a finding in its own right and caps how far the rest of the audit can trust
the source.
See the p0 playbook in [phases](phases.md).

### Proxy / upgradeability / storage-layout collision / delegatecall

An upgradeable contract runs a proxy's storage against a swappable implementation's
logic via **`delegatecall`**; the hazards are an uninitialized implementation, an
unprotected upgrade authorization, an arbitrary `delegatecall` target, and a
**storage-layout collision** where a new implementation's slot map diverges from the
old. Caught by `proxy_scan` (+ p9 upgrade-safety review). See [detectors](detectors.md).

### Reasoning-layer boundary

The deliberate separation whereby **the framework makes no generative-model calls**.
It runs analyzers and writes typed artifacts, while the LLM agent (Claude Code) is
the reasoning layer that sequences tools and interprets output. A non-generative
model (a classifier or typed-decision model) sits on the tool side of the boundary,
as an opt-in external tool whose output ranks and pre-scores but never decides. Model-owned decisions are
staged as `prepare → apply` pairs so the framework scaffolds the decision and records
the answer without ever guessing it. See [architecture](architecture.md).

### Redaction guard

`audit_core.redact`: the fail-closed, conservative secrets/PII scrubber every
outward-facing path (report Markdown/HTML, SARIF, disclosure) runs through, so private
RPC URLs, API keys, or seed mnemonics pulled from artifacts never leak. A false
positive is a redacted non-secret; a false negative is a leak. See
[architecture](architecture.md).

### Reentrancy (classic / read-only / cross-function / cross-contract)

A contract re-entered during an external call before its state settles. **Classic** is
a direct callback re-invoking the same drain path; **read-only** reads a stale view
value mid-call; **cross-function / cross-contract** re-enters a *different* function or
contract sharing the same state, defeating a naive per-function lock. Covered by the p3
`reentrancy` pass and the p1 `read_only_reentrancy` map. See [detectors](detectors.md).

### Review lane

A risk-prioritised slice of the Phase 4 manual review (access-control, accounting,
oracle-pricing, reentrancy-composition, upgradeability, cross-chain, mev-ordering,
business-logic), planned in Phase 2 by `review_planning` and executed by the matching
specialist subagent. See the p4 playbook in [phases](phases.md).

### Rounding direction

Which way a division/conversion rounds (floor / ceil / unknown) and whether the
direction favors the caller at the protocol's expense, the analysis `rounding_scan`
performs, flagging div-before-mul, unchecked-sub-after-div, first-depositor inflation,
and lossy round-trips. See [detectors](detectors.md).

### Sandwich

See **MEV / front-running / sandwich**.

### SARIF export

Rendering findings as **SARIF 2.1.0** (`ruleId` = detector/DASP category, `level` =
severity, `locations` = file+region) for GitHub code scanning / CI, via `export_sarif`
/ `/sarif` (`sarif.py`), run after triage or severity. See [tool-surface](tool-surface.md).

### `scan_all`

The one-shot MCP tool / `scan-all` subcommand that runs the curated
zero-false-positive detector modules together as a single sweep: 64 of the 74
gated `*_scan` detectors. The 10 standalone passes (`pragma-scan`, `vyper-scan`,
`code-hygiene-scan`, `process-defect-scan`, `pause-coverage-scan`,
`spec-conformance-scan`, `taint-scan`, `interval-scan`, `conservation-scan`,
`effect-scan`) are kept out so the aggregate stays
high-signal; run them explicitly. See [detectors](detectors.md).

### Sequencer

See **L2 / address aliasing / sequencer**.

### Severity (impact × likelihood)

The calibrated grade of a confirmed finding, computed in Phase 7 as **impact**
(what an exploit costs: funds, solvency, governance, liveness) × **likelihood**
(preconditions, attacker capital, net-profitability, whether a PoC exists), then framed
into the target platform's rubric. The ladder is Critical/High/Medium/Low/Informational.
See [severity model](severity-model.md).

### Share inflation / donation attack

An ERC-4626-style vault bug where the first depositor mints 1 wei of shares, then
**donates** assets directly to the vault to inflate the share price, so a later
depositor's rounded-down share count is stolen. Caught by `vault_scan` /
`rounding_scan`'s `first-depositor-inflation` (and the pack restaking equivalents). See
[detectors](detectors.md).

### Skeleton

The Phase 1 `skeleton` tool's output (`skeleton.md`): every contract/module, its
declarations, and every function/modifier **signature with the body elided** to
`{ /* N lines */ }`, the whole control surface at ~10–20% of raw-source tokens. Read
it to orient before opening a full function body. Covers Solidity plus the brace-based
packs. See [tool-surface](tool-surface.md).

### `skippedReason`

See **Graceful degradation / `skippedReason`**.

### Slash command

A Claude Code command (`/audit`, `/scope`, `/triage`, `/pack-audit`, `/doctor`, …) that
drives a phase or cross-cutting task; each per-phase command starts with `set_phase`
and delegates to that phase's lead subagent. See [phases](phases.md).

### Slippage

See **MEV / front-running / sandwich**.

### Staleness

See **Oracle manipulation / TWAP / staleness**.

### Storage-layout collision

See **Proxy / upgradeability / storage-layout collision / delegatecall**.

### Subagent (lead vs specialist)

An isolated-context agent that does reading-heavy work and returns a concise synthesis.
Each phase has a **lead** (e.g. `manual-reviewer`) that fans out (in parallel where
independent) to several **domain specialists** (e.g. the eight p4 review-lane
reviewers) and consolidates their output. Each is scoped to least-privilege tools. See
[phases](phases.md).

### Terse returns

The MCP mode (ON by default here via `AUDIT_CORE_MCP_TERSE=1`) where a tool writes its
artifact to disk and returns a compact digest (counts + the `audit://<name>` URI)
instead of the full JSON, a big context saving over a multi-phase run.
`set_verbosity("full")` switches to inline JSON. See [tool-surface](tool-surface.md).

### Tool group

The phase tag every MCP tool carries (`p0`..`p10`, `core`, or a `p3-scan:*` sub-group),
computed by `mcp_phases.group_for` and used by `set_phase` to select the visible set;
`list_tool_groups` prints them. See [tool-surface](tool-surface.md).

### Trust boundary

Any point where control or data crosses from one trust domain to another (an external
call, a privilege-escalation path, an oracle dependency, inline assembly) and the
assumption that boundary rests on, enumerated in Phase 2 by `trust_boundaries` /
`boundary_analysis`. See the p2 playbook in [phases](phases.md).

### Trusted computing base

See **Actor**: the set of components the protocol must trust for correctness.

### Trusted remote

See **Bridge / cross-chain replay / trusted remote**.

### TWAP

See **Oracle manipulation / TWAP / staleness**.

### Upgradeability

See **Proxy / upgradeability / storage-layout collision / delegatecall**.

### Value flow

The map of where value enters, rests, and leaves the system (custody, token handling,
fees, and the MEV/slippage surface), built in Phase 1 (`value_flow_scan` writes
`value-flow.json`, the `value-flow-analyst` specialist). It is used downstream to size
a finding's impact concretely. See the p1 playbook in [phases](phases.md).
</content>
</invoke>
