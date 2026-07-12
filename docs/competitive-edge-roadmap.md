# Competitive-Edge Feature Roadmap

A plan for features that help an auditor **place in contests** (Code4rena,
Sherlock, Cantina, CodeHawks) — not developer-experience polish. The edge in a
contest comes from three things:

1. **Find the high/criticals others miss** (logic, economic, and invariant bugs
   that Slither/Aderyn never report).
2. **Cover the codebase faster** so time is spent on the hard bugs, not the
   boilerplate.
3. **Don't waste time where bugs aren't** — go straight to the modified,
   value-moving, under-tested code.

Everything here is designed to be **offline-first** (no paid APIs, no new hard
dependencies) and to **compose with the existing 10-phase pipeline** rather than
replace it. Each feature slots into a phase and reuses existing artefacts.

This roadmap has two parts: the **contest-edge features** below, and a
**Supporting Roadmap** (UX, integration, robustness) at the end.

## Status: ✅ delivered

Everything in this roadmap has shipped. The sections below are kept as design
rationale; the "effort / testing / sequence" notes are historical. Where each
feature landed:

| # | Feature | Shipped as |
|---|---------|-----------|
| 1 | Fork-delta analysis | `fork-delta` CLI / `fork_delta` MCP, rendered review queue (`render.py`) |
| 2 | Rounding / precision-direction | `rounding-scan` → `p3_automated_triage/rounding_scan.py` |
| 3 | Historical-findings corpus → checklist | `checklist` CLI/MCP + `json/findings-corpus/*.json` |
| 4 | Runnable invariant fuzz harness | `gen-invariants` + `p5_dynamic_analysis/invariant_library.py` |
| 5 | Read-only / cross-function reentrancy | `p3_automated_triage/reentrancy_pass.py` |
| 6 | Token-assumption & signature-replay | `token_signature_scan.py` / `permit_scan.py` |
| — | `run` one-command pipeline | `run` CLI / `run_pipeline` MCP (`manifest.py`) |
| — | `tools` / `doctor` report | `doctor` CLI |
| — | SARIF export | `custom_pattern_matching.py` SARIF emitter |
| — | HTML report | `render.py` HTML renderer |
| — | Diff-aware / incremental audit | `--since` / `--until` on `scope` / `run` (`cli.py`) |
| — | Richer Keccak fingerprinting | event topics + error selectors in `abi_fingerprint` |
| — | Config file | `.audit-core.toml` via `config.py` |
| — | Robustness fixes (medusa/echidna, Sourcify shapes) | `manual_dynamic_analysis.py`, `metadata_fingerprint.py` |

## Priority ranking

| # | Feature | Edge | Effort | Builds on |
|---|---------|------|--------|-----------|
| 1 | Fork-delta analysis | ★★★★★ | M–L | `similarity_fingerprint`, `keccak` |
| 2 | Rounding / precision-direction analyzer | ★★★★☆ | M | `value_flow_scan` |
| 3 | Historical-findings corpus → checklist | ★★★★☆ | M | `fingerprint`, `boundary_analysis` |
| 4 | Runnable per-protocol invariant fuzz harness | ★★★★☆ | L | p2 invariants, p5 handlers |
| 5 | Read-only / cross-function reentrancy pass | ★★★☆☆ | M | `graph_analysis` |
| 6 | Token-assumption & signature-replay passes | ★★★☆☆ | S–M | `value_flow_scan`, `review_prep` |

Recommended sequence: **1 → 2 → 3 → 5 → 4 → 6** (highest edge first; save the
heaviest, #4, until the cheaper bug-finders are in).

---

## 1. Fork-delta analysis — "the bug lives in the diff"

**Why it wins.** Contest codebases are overwhelmingly forks of battle-tested
protocols (Uniswap V2/V3, Compound, Aave, Solmate/OpenZeppelin, Solidly, Morpho,
…) with custom modifications. The audited-to-death base is rarely where the bug
is — **~80% of real findings live in the modifications**. Auditors who diff
against the canonical upstream and review the delta first win on time; those who
read top-to-bottom lose.

**How it fits.** Phase 1.3.5 (`similarity_fingerprint`) already detects clones
by bytecode/selector overlap (now working via `keccak.function_selector`). This
feature adds the *semantic diff* step on top of a detected fork base.

**Design.**
- **Base identification.** Extend `similarity_fingerprint` with a curated,
  offline registry of canonical upstreams (normalised source hashes +
  selector sets per version, e.g. `uniswap-v2-core@1.0.0`,
  `openzeppelin-contracts@4.9`, `solmate`). Match in-scope contracts by
  source-hash / selector Jaccard, emitting `{contract, forkBase, version,
  confidence}`.
- **Delta extraction.** For a matched base, fetch the canonical source from a
  vendored snapshot (shipped under `json/forkbases/` or resolved from `lib/`
  submodules already in the repo) and run a normalised, comment/whitespace-
  insensitive diff (reuse `normalise_source`). Classify each hunk: `added`,
  `removed`, `modified-logic`, `modified-constant`.
- **Ranking.** Score hunks by risk: changes touching value transfer, access
  control, math, or external calls rank highest (reuse `value_flow` and
  `actors` artefacts to tag hunks).

**Output.** New artefact `p1_fingerprinting/fork-delta.json`:
```
{ "forks": [ { "contract", "forkBase", "version", "confidence",
              "changedHunks": [ { "file","startLine","endLine","kind",
                                  "riskTags":["value","auth"],"snippet" } ] } ],
  "reviewOrder": [ "src/CustomPair.sol:118-142", ... ] }
```
Rendered to Markdown as a **prioritised review queue** — the single most useful
artefact of the run.

**CLI / MCP.** `audit-core fork-delta <repo>` (alias `fd`), MCP tool
`fork_delta`. Feeds Phase 2 review planning and Phase 4 manual review.

**Effort.** Medium–Large. The diff/ranking engine is small; the value is in the
curated base registry — start with the 6–8 most-forked protocols and grow it.

**Testing.** Golden fixtures: a known fork (e.g. a Uniswap V2 pair with a
deliberately injected modification) → assert the injected hunk is in
`reviewOrder`. Unit-test hunk classification and risk tagging.

---

## 2. Rounding & precision-direction analyzer

**Why it wins.** A large share of C4/Sherlock highs are *"rounds in the wrong
direction → attacker skims dust repeatedly"*, *"precision loss lets you mint
shares for free"*, or first-depositor inflation. Slither does not report these.

**How it fits.** New detector under Phase 3.1.2 style custom pattern matching,
with a hook into `value_flow_scan` (which already reasons about rounding).

**Design.** Static pass over Solidity (regex + light structural parse; no full
compiler needed, consistent with the rest of the codebase):
- Find every division, `mulDiv`, and share/asset conversion.
- Infer **rounding direction** (floor by default in Solidity; explicit
  `Math.Rounding`, `+ denominator - 1`, `ceilDiv`, `mulDivUp/Down`).
- Determine **who benefits**: does the rounded result credit the *caller*
  (mint/withdraw/redeem/quote-out) or the *protocol* (fee/debt/collateral)?
- **Flag caller-favorable rounding** and these known-bad shapes:
  - `a / b * c` (precision loss — division before multiplication),
  - unchecked subtraction after a rounded division,
  - `totalSupply == 0` deposit paths (first-depositor inflation),
  - conversions where round-trip `assets→shares→assets` can gain.

**Output.** Findings appended to `static-analysis.json` with DASP tag,
confidence, and a one-line "why this favors the attacker" rationale, so they
flow through the existing triage/severity pipeline.

**CLI / MCP.** Runs inside `standard-static-analyzers` / `custom-pattern-matching`
or standalone `audit-core rounding-scan <repo>`.

**Effort.** Medium. High signal-to-noise if the who-benefits heuristic is tuned;
ship with a confidence score so noisy hits are demoted, not dropped.

**Testing.** Fixture contracts with known-good and known-bad rounding
(ERC4626-style share math, fee math) → assert only the bad ones flag.

---

## 3. Historical-findings corpus → protocol-specific checklist

**Why it wins.** Encodes senior-auditor pattern recognition: "what has broken in
*this kind* of protocol before." Given the detected category + ERCs + patterns,
surface the most relevant past findings as a targeted checklist mapped to
concrete code sites, so nothing well-known is missed.

**How it fits.** Extends Phase 1 fingerprinting → Phase 2 review planning. The
repo already references DeFiHackLabs and the SWC registry in
`boundary_analysis`; this makes them actionable and category-aware.

**Design.**
- Ship an **offline corpus** (`json/findings-corpus/*.json`) of distilled bug
  patterns keyed by `{category, erc, pattern}`: title, preconditions, the code
  smell to grep for, severity prior, and a canonical example link. Seed from
  public sources (Solodit taxonomy, DeFiHackLabs, SWC, well-known C4 reports) —
  distilled patterns, not copied text.
- **Match** against the fingerprint (`category`, `ercsDetected`,
  `unusualPatterns`) + cheap greps for each pattern's smell.
- Emit a **ranked checklist** with the specific files/functions to inspect.

**Output.** `p2_threat_modeling/checklist.json` and a Markdown checklist:
```
[ ] first-depositor inflation — Vault.deposit() (totalSupply==0 path)     HIGH
[ ] fee-on-transfer mishandling — Router.swap() uses balanceBefore? …     MED
[ ] cross-chain sig replay — Bridge.claim() missing chainid in digest     HIGH
```

**CLI / MCP.** `audit-core checklist <repo>` (alias `cl`), MCP `checklist`.

**Effort.** Medium — mostly curating a high-quality seed corpus; the matcher is
small. Grows in value over time as the corpus expands.

**Testing.** Assert category→pattern selection for known fingerprints; assert
the smell-grep localises to the right sites in fixtures.

---

## 4. Runnable per-protocol invariant fuzz harness

**Why it wins.** Fuzzing finds accounting/state-machine bugs manual review
misses, and most contestants skip per-protocol invariant setup because it's
tedious. A ready-to-run harness is differentiating.

**How it fits.** Phase 2 already discovers invariants (`invariants.json`) and
Phase 5 scaffolds handlers (`test-workspace.json`) — but they're templates. This
makes them **compile and run**.

**Design.**
- Generate a Foundry invariant test suite seeded with the protocol's real
  functions, actors, and tokens (from `actors.json`, `value-flow.json`,
  `attack-surface.json`).
- Emit `Handler.sol` (bounded actors calling in-scope entry points) and
  `Invariants.t.sol` asserting the discovered accounting/auth/lifecycle
  invariants (e.g. `sum(balances) == totalSupply`, `totalAssets >= totalDebt`).
- Wire realistic setup: `deal`/`prank`/`bound`, adversarial mocks
  (already in `test-workspace`), and `targetContract`/`targetSelector`.
- Optionally run it (`forge test`) when Foundry is present and fold violations
  back into `test-results.json` (the p5 pipeline already ingests these).

**Output.** Written test files under `<repo>/test/audit-core/` plus a manifest
in `test-workspace.json`; violations flow to `test-results.json` → findings.

**CLI / MCP.** Extends `test-workspace` / `test-results`; standalone
`audit-core gen-invariants <repo>`.

**Effort.** Large — Solidity codegen that actually compiles is the hard part.
Start with ERC4626 vaults and ERC20 accounting (highest fork frequency).

**Testing.** Generate against a fixture protocol, assert the emitted suite
compiles (`forge build`) and that a seeded invariant violation is caught.

---

## 5. Read-only & cross-function reentrancy pass

**Why it wins.** The classic blind spot Slither misses: view functions read
mid-callback by *other* protocols (read-only reentrancy), and cross-function
reentrancy via shared state. This bug class reliably scores high.

**How it fits.** Phase 1.7.5 `graph_analysis` already extracts call-graph facts,
external-call edges, and CFG metrics — the substrate is there.

**Design.**
- **Read-only reentrancy:** flag view/pure getters that expose state which is
  updated *after* an external call in a sibling function (stale mid-update
  reads an integrating protocol could consume).
- **Cross-function reentrancy:** find `external-call → state-write` where the
  written state is also mutated by another externally-reachable function with no
  shared lock (`nonReentrant` on one but not the pair).
- Reuse the call graph's sinks, cycles, and value-transfer flags.

**Output.** Findings in `static-analysis.json` / `triage.json` with the reentry
path and the state variable at risk.

**CLI / MCP.** Inside `graph-analysis` or standalone `audit-core reentrancy <repo>`.

**Effort.** Medium. Precision matters — gate on "state write after external
call" + "same state read/written elsewhere unguarded" to avoid Slither-style
noise.

**Testing.** Fixtures for read-only reentrancy (Curve-style getter) and
guarded/unguarded cross-function pairs.

---

## 6. Token-assumption & signature-replay passes (smaller)

**Why it wins.** Cheap, high-frequency contest bugs.

- **Unsafe token assumptions:** `transfer`/`transferFrom` return not checked,
  fee-on-transfer / rebasing tokens breaking `balanceBefore/After` accounting,
  missing-return tokens (USDT) with raw `IERC20.transfer`. Hook into
  `value_flow_scan`'s token surface.
- **Signature / permit replay:** EIP-712 digests missing `nonce`, `deadline`, or
  `chainid`; `permit` front-running; cross-chain replay. Extends `review_prep`'s
  auth surface. (The MEV `deadline` logic was already corrected in the sweep.)

**Effort.** Small–Medium; both are targeted grep+structural passes that emit
findings into the existing triage flow.

---

## Cross-cutting notes

- **Offline-first, no new deps.** Corpora and fork bases ship as JSON/source
  snapshots under `src/audit_core/json/`; `keccak.py` already removed the last
  reason to reach for a crypto dependency.
- **Everything is a finding or a review queue.** New detectors emit into
  `static-analysis.json` → the existing triage/severity/report pipeline, so
  DASP tagging, confidence scoring, correlation grouping, and reporting come for
  free.
- **`validate` guards the new artefacts.** Add each new artefact
  (`fork-delta.json`, `checklist.json`) to the template set so the `validate`
  command covers them.
- **Test every detector against known-good/known-bad fixtures.** Precision is
  the product — a noisy detector costs contest time.
- **Grow the corpora over time.** #1 and #3 get better with every added fork
  base and distilled finding; treat the seed sets as a starting point.

---

# Supporting Roadmap — UX, Integration & Robustness

Not contest-edge features, but they remove friction, integrate output with the
ecosystem, and close known robustness gaps. Same conventions apply:
offline-first, no new hard deps, everything slots into the existing pipeline.

| Feature | Category | Value | Effort | Builds on |
|---------|----------|-------|--------|-----------|
| `run` — one-command pipeline | UX | ★★★★★ | M | all phase orchestrators, `validate` |
| `tools` / `doctor` report | UX | ★★★★☆ | S–M | `runner.which`, README tool list |
| SARIF export | Integration | ★★★★☆ | M | `triage`, `static-analysis` |
| HTML report | Integration | ★★★☆☆ | M | `render.py`, `report.json` |
| Diff-aware / incremental audit | Integration | ★★★★☆ | M | provenance (commit tracking) |
| Richer Keccak fingerprinting | Depth | ★★★☆☆ | S | `keccak.py`, `abi_fingerprint` |
| Config file (`.audit-core.toml`) | UX | ★★★☆☆ | S–M | `cli.py` arg parsing |
| Robustness fixes (loose ends) | Robustness | ★★★☆☆ | S | `manual_dynamic_analysis`, `metadata_fingerprint` |

## `run` — one-command pipeline

**Why.** A user currently chains ~15 subcommands in dependency order by hand.
`audit-core run <repo>` executes the automated phases (0→3) in sequence,
threading each artefact into the next and calling `validate` between phase
groups — the single biggest usability win. The MCP server exposes every phase
but has no "run the whole sweep" entry point.

**Design.**
- Encode the phase DAG (the ordered subcommand list already in the README) and
  invoke each phase's orchestrator function in order, writing its artefact to
  the right `p<n>_*/` dir (the CLI handlers already know these paths).
- **Stop at phase 3 by default** — phases 4–9 are manual/semi-automated
  (LLM/human input), so `run` covers the fully automated sweep. Flags:
  `--from`/`--to`/`--only` for phase selection, `--skip-tools` passthrough,
  `--keep-going` to continue past a failed phase.
- Run `validate` after each phase group; abort (or warn with `--keep-going`) on
  schema/cross-phase errors so a bad artefact can't silently poison downstream.
- Emit a run summary: phases run, artefacts written, tools used vs skipped,
  validation status, wall-clock.

**Output.** All standard artefacts under `audit-output/`, plus a `run-summary`
printed to stdout (and optionally `audit-output/run-summary.json`).

**CLI / MCP.** `audit-core run <repo>` (alias `all`); MCP tool `run_pipeline`.

**Effort.** Medium — mostly ordered wiring of existing orchestrators plus
progress/summary reporting.

**Testing.** Run with `--skip-tools` against a fixture repo; assert every
expected artefact is produced, in order, and that a `validate` failure aborts
the run (unless `--keep-going`).

## `tools` / `doctor` — external-tool availability report

**Why.** The framework orchestrates ~40 *optional* tools (Slither, Aderyn,
Mythril, Foundry, Echidna, Medusa, Heimdall, sol2uml, …) that degrade
gracefully when missing — but a user has no way to see *what's actually
installed*, which silently determines how much of each phase runs. Pairs
naturally with `validate`.

**Design.**
- Centralise a `TOOLS` registry: `{name, binary, phases[], category}` (source of
  truth is the README "External Tools" list + the per-phase `which(...)` calls).
- Probe with `runner.which`; optionally capture `--version` when cheap.
- Print a ✓/✗ table grouped by phase (and by category), with a summary line
  ("Phase 3 static analysis: 4/6 tools available").

**Output.** Human table to stdout; `--json` for machine/MCP consumption.

**CLI / MCP.** `audit-core tools` (alias `doctor`); MCP tool `tools_report`
(distinct from the existing MCP-server env check).

**Effort.** Small–Medium — the work is curating an accurate registry.

**Testing.** Monkeypatch `which`; assert per-phase grouping and ✓/✗ status.

## SARIF export

**Why.** Emitting findings as SARIF 2.1.0 lights them up in GitHub code
scanning, VS Code, and CI annotations — table stakes for security tooling, and
the triage data model already has everything needed.

**Design.** Map `triaged-findings.json` / `static-analysis.json` → SARIF:
`ruleId` = detector/DASP category, `level` = severity (error/warning/note),
`locations` = file + line/region, `message` = finding title/description.

**Output.** `audit-output/findings.sarif`.

**CLI / MCP.** `audit-core sarif` (reads existing artefacts); MCP `export_sarif`.

**Effort.** Medium (pure format mapping, well-specified schema).

**Testing.** Golden SARIF fixture; validate against the SARIF JSON schema.

## HTML report

**Why.** `render.py` produces Markdown today; a self-contained HTML report turns
the pipeline's output into a client-ready deliverable.

**Design.** Render `report.json` → a single inline-CSS HTML file: executive
summary, severity-colored finding cards, and a coverage/severity chart. Offline,
no external assets. Extends the `render.py` renderer registry.

**Output.** `audit-output/p8_reporting/report.html`.

**CLI / MCP.** `--html` flag on `report-write` (mirrors the existing `--markdown`).

**Effort.** Medium.

**Testing.** Assert the HTML contains each finding's ID/severity and is
valid, self-contained (no external `src`/`href`).

## Diff-aware / incremental audit

**Why.** Scope a run to only the files changed between two commits — huge for
re-audits and for auditing a PR's diff in CI. The provenance phase already
tracks commits, so half the plumbing exists.

**Design.** `--since <ref>` (and optional `--until <ref>`) on `run`/scan
commands: compute `git diff --name-only` and filter `inScope` to changed
Solidity files. Emit a `changedFiles` set into scope so every downstream phase
narrows automatically.

**Output.** Narrowed `scope.json` (`inScope` = changed files); a `diffScope`
note recording the base/head refs.

**CLI / MCP.** `--since`/`--until` flags; surfaced in `scope-recon` and `run`.

**Effort.** Medium.

**Testing.** Fixture git repo with a two-commit delta; assert scope narrows to
the changed files.

## Richer Keccak fingerprinting

**Why.** Now that `keccak.py` provides a verified `keccak256`, event and error
identifiers are free — deeper interface fingerprinting that also helps identify
events/errors in decompiled bytecode.

**Design.** In `abi_fingerprint`, for each ABI entry:
- `type == "event"` → **topic0** = `keccak256(eventSignature)` (full 32 bytes,
  accounting for `indexed` params in the canonical signature).
- `type == "error"` → **4-byte selector** = `keccak256(errorSignature)[:4]`
  (same derivation as functions).
Store these on `AbiFingerprint` (extend `recoveredABI` entries or add
`eventTopics` / `errorSelectors`).

**Output.** Enriched `fingerprint.json` (event topics + error selectors),
usable by bytecode-side viz and similarity.

**CLI / MCP.** No new command — enriches `abi-fingerprint`.

**Effort.** Small — the hashing primitive already exists and is tested.

**Testing.** Known vectors, e.g. `Transfer(address,address,uint256)` →
`0xddf252ad...`; a couple of custom-error selectors.

## Config file (`.audit-core.toml`)

**Why.** Removes repetitive flags for per-project defaults.

**Design.** Load `.audit-core.toml` from the repo root with stdlib `tomllib`
(3.11+, no new dep). Merge precedence: CLI flag > config file > built-in
default. Keys: `output-dir`, coverage thresholds (e.g. low-branch %), and tool
allow/deny lists (feeds the `which`-gated tool selection).

**Output.** None — influences every command's defaults.

**CLI / MCP.** Implicit; `--config <path>` to override location.

**Effort.** Small–Medium.

**Testing.** Assert config values apply and that CLI flags override them.

## Robustness fixes (loose ends)

Small, `validate`-style shape fixes noted during the review sweep:

- **medusa-vs-echidna list detection** — `manual_dynamic_analysis._detect_format`
  classifies any top-level JSON array of `{name, status}` as echidna before the
  medusa check, so a medusa run emitting a list is mislabeled. Disambiguate by
  checking medusa indicators first (or a distinguishing field) in the list
  branch. *(This is the one medium finding deferred from the sweep.)*
- **Sourcify `chainIds` shape** — `metadata_fingerprint._sourcify_match_status`
  assumes `chainIds` is a list of objects, but the real Sourcify API returns a
  list of strings, which would `AttributeError`. Accept both shapes.
- Add matching invariants to `validate` so these shapes are checked at rest, not
  just handled at runtime.

**Effort.** Small; each is a targeted fix plus a regression test.

