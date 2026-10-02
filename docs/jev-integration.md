# Jev integration: the per-phase decision map

Status: **in progress**. Tier 0 (the client, the decision record, the state helper, the doctor and validate checks, the bugbench sweep and the cache) is built: `audit_core/jev.py`, `audit_core/jev_state.py`. Tracking: #3710
(epic), with one group issue per section below (#3711 Tier 0, #3712 to #3722
Phases 0 to 10, #3723 the defects in §5) and one sub-issue per table row. This document is the
result of reading every phase module for the places where the framework makes a
judgement today, and asking which of those a non-generative typed-decision model
could answer better. It is the design input for the integration, and the list a
reviewer should check the eventual implementation against.

Jev, from TypeSafe, is the concrete model in view, but every point below holds
for any model of that class. The model takes a state (text or JSON) and a set of
typed questions, evaluates all of them in one parallel pass, and returns a typed
answer with a probability. Three primitives:

| Primitive | Returns | Used here for |
|---|---|---|
| **Noul** | probability in [0, 1] that a proposition holds | every yes/no judgement: is this hit a true positive, is this function guarded, does this diff touch the root cause |
| **Choice** | one of up to 255 labelled options, a probability per option, a confidence | every classification over a closed vocabulary: protocol type, impact category, review lane, fix category |
| **Score** | one level on an ordered 2 to 10 scale, a distribution over levels | every ranking or ordered grade: review priority, leaf feasibility, severity tier, complexity tier |

The model does not generate text and does not chain reasoning. Its own
documentation lists content generation, multi-step reasoning and research as
anti-patterns. That boundary is the one the survey applies: a decision fits when
the answer is a label, a probability or a level over state the framework
already has. A decision does not fit when the answer is prose, an expression,
Solidity, or a number to be extracted.

## 1. Headline result

The survey found about **240 decision points** across the eleven phases. They
sort into four kinds, and the framework's own docstrings and issue references
say which kind each one is:

| Kind | Count (approx.) | What the framework does today | What changes |
|---|---|---|---|
| (a) heuristic classifier | ~150 | a regex, a keyword table, a token-overlap test, a fixed ratio | the same decision, answered from the code text with a calibrated probability |
| (b) blank left for the agent | ~30 | an empty field, a `""` trust level, an `unknown` status, a `notes` slot | pre-filled with a typed answer and a probability, for the agent to confirm |
| (c) ranking | ~35 | an additive integer boost stack, a bucket sort, a fixed prior, insertion order | a Score per item so the order is target-specific |
| (d) prepare task list | 9 pairs plus the P6 scaffolds | a task per item with no pre-score | each task carries a probability, so the agent opens the uncertain ones first |

Three findings shape the design more than any single decision point:

1. **The judgement inputs are load-bearing and admitted to be weak.** The
   Phase 2 review queue priority is a substring match on the function name, and
   Phase 4 runs that queue verbatim. The Phase 7 access level drives every
   platform cap, and is inferred from a keyword list. The Phase 3 promotion
   matcher's own docstring says every term is "a FILE-level or TEXT-level
   match. None says anything about whether THIS finding is a bug." These are the
   places where a real judgement changes the audit's output, not its decoration.
2. **Function bodies are not in the artifacts.** Almost every producer from p2
   onward reads only the p1 JSON. Phase 4 artifacts carry names and `file:line`,
   not code. A typed model needs the code as state, so the integration's first
   job is a shared state-assembly helper that returns a function's body, its
   contract context and the relevant upstream facts, from a `file:line` or a
   function name. The extraction already exists in memory in three places
   (`surface_sweep._func_bodies`, `lane_briefing._brace_block`,
   `business_logic_review._function_body`) and in the p1 `skeleton` tool.
3. **Two calibration benches already exist.** `bugbench.py` scores a run
   against the Web3Bugs ground truth (480 bugs, 102 protocols) and reported that
   1132 of 1142 findings on its first measurement matched no bug.
   `detector_benchmark.py` runs the 56-case golden corpus. A Jev true-positive
   filter can be measured on both before it is trusted anywhere, and the
   framework's own critic already calls the second bench a tautology, so
   bugbench is the one that matters.

## 2. Cross-cutting design

### 2.1 One client, one record

- `audit_core/jev.py`: the client. Key from `TYPESAFE_API_KEY`. No key means
  every caller gets `None` and records `skippedReason`, the same contract as
  every other external tool. Batches questions per request. Caches on a hash of
  (state, questions, model version) under the output dir, so a re-run costs one
  request, which is what jevscan does.
- A `JevDecision` artefact model: `question`, `primitive`, `options` or `levels`,
  `answer`, `probability` (or the distribution), `confidence`, `modelVersion`,
  `stateDigest`, `consumer` (the artifact field the answer fed). Every answer is
  written to `audit-output/jev-decisions.json` and the consuming artifact field
  carries the decision id. That is the provenance rule from
  [architecture.md](architecture.md): the answer is on the record, and
  `validate` can check that every field claiming a model origin has one.
- A `ToolSpec("Jev", ...)` entry with `module="typesafe"` so `tools_report` and
  `/doctor` show it, and a `coverageLimitations` note in Phase 8 whenever a run
  used it.

### 2.2 State assembly

A helper `jev_state.function_state(repo, file, line_or_name, *, context=...)`
that returns a dict with `function` (the body), `contract_context` (the
contract's declarations and modifiers, from the skeleton), and any upstream
facts the caller names (the invariant text, the finding record, the diff
hunk). jevscan measured that per-file state works to about 30k tokens and
per-function state with contract context is the shape that located functions
correctly. Two limits to hold: cap the state per request, and never send the
same body twice in a phase when a single request can carry all the questions.

### 2.3 Probabilities are ranking signals, never verdicts

Every consumer reads the probability as one more observed signal. Concretely:

- A Noul feeds a queue order, a pre-score on a task, a "review this first"
  flag, or one more term in `confidence.py`'s geometric mean (see §3.7). It
  never sets `status`, `verified`, `poc.verified`, `matchesRiskCluster` or
  `recordKind` on its own.
- A Choice fills a field that is blank, or overrides a keyword guess only when
  its confidence clears a threshold that was set on the bench, and the
  keyword answer is kept beside it as `heuristicValue`.
- A Score replaces an additive boost stack only for ordering. The knapsack, the
  ASP enumerations, the platform rubric and the severity ladders stay
  deterministic and consume the score as an input.
- The `apply_*` never-clobber rule holds. A model answer never overwrites an
  auditor's or the agent's value.

### 2.4 The claim fields that must be respected

The framework's rule is "empty ≠ clean": an unmeasured value never reads as a
negative. A model answer must land in the same three-state shape wherever one
exists, and a low-confidence answer is recorded as `unknown`, not as the more
probable option. The fields: `scope.upgradeSurface`, `scope.degraded` and
`completeness`, `targetProfile.coverageLimitation`,
`provenance.{commitVerificationStatus, buildStatus, deployedBytecodeStatus}`,
`fingerprint.{coverageLimitation, categoryDisagreement}`,
`actors.coverageLimitation`, `TokenCompatibilityCheck.status` (four states),
`ErcComplianceCheck.status`, `forkMatch.confidence`, `intake.priorAuditStatus`,
and the p3 `degraded` / `degradedTools` rows.

### 2.5 What the model must never override

These are measured or proved, not judged. A model answer may sit beside them as
advisory, never replace them:

- P5/P6 hard evidence: `pocRuns[].status`, `poc.verified`, `measuredDeltas`,
  executed chain transitions (`verified` / `refuted`), z3 `tautology` and
  `contradiction` verdicts, the profitability ledger's `determined` and
  `flagged`, `degraded` and undecided rows, the stub and sentinel filters.
- P9: the compiler storage-layout diff, the regression suite's pass/fail, a PoC
  return code of 0 or 124.
- P0: the git-status vendored-dep state, commit signature verification,
  deployed-bytecode match.
- Anything the redaction guard touches. Sending a suspected secret to an
  external API to ask whether it is a secret is itself the leak. The model may
  see already-masked context only.

### 2.6 Cost and latency

Jev is priced per input token with output free, and jevscan measured about one
cent per source file for file-level plus function-level questions. audit-core
asks many more questions per function than jevscan, but a single request
carries them all. A rough bound for a 40-file, 500-function target: 500
functions × 1.5k tokens of state × 6 phases that touch each function ≈ 4.5M
input tokens, well under a dollar, and with 8 concurrent requests at 0.3s each
about two minutes of wall clock across the whole run. Cost is not a constraint.
Confidentiality is: the tool sends target source to a third party, stays off
until the key is set, and the run records that it was used.

### 2.7 Calibration before trust

Nothing in this document gets a weight in a downstream formula until it has
been run on `bugbench` (Web3Bugs) and the threshold τ that trades recall
against the FP budget has been measured. The first three things to measure:

1. The p3 true-positive Noul over `static-analysis.json` hits: recall of
   labelled bugs and FP budget at τ ∈ {0.3, 0.5, 0.7}.
2. The p2 review-queue Score against where the labelled bugs actually sit.
3. The p7 impact-category Choice and access-level Choice against the platform's
   judged severities on the contest corpora.

### 2.8 The consumer pattern (as built)

Every consumer follows the same five steps, so a reviewer can check one shape:

```python
from audit_core import jev
from audit_core.jev import Noul, Choice, Score
from audit_core.jev_state import function_state, window_state

if jev.enabled():                                   # 1. gate: off = today's code path, unchanged
    state = function_state(repo, file, fn, context={"finding": f})   # 2. code as state
    if "skippedReason" not in state:
        r = jev.ask(state, {                        # 3. every question about this state, one request
            "accessLevel": Choice.of("Who can call ...?", ACCESS_LEVELS),
            "guarded": Noul("Can an unprivileged caller reach ...?"),
        }, output_dir=out_dir, phase="p7",
           consumer="p7_severity_triage/severity-prep.json#findings[3]")
        a = r.get("accessLevel")
        if a is not None:                           # 4. a low-confidence answer is "unknown"
            label = jev.choice_label(a)
            if not row.accessLevel and label != "unknown":   # never clobber a value
                row.accessLevel = label
            row.jev = {"accessLevel": a.record(heuristicValue=old)}  # 5. provenance beside the value
```

- **Off is unchanged.** With no key, `jev.enabled()` is false and nothing is
  asked, written or added. A `jev` key is only ever written beside an answer;
  `_Artefact.to_dict` drops an empty one, so a dataclass may declare
  `jev: dict = field(default_factory=dict)` without changing keyless bytes.
- **Many states, one pass.** `jev.ask_many([(state, questions, consumer), ...])`
  runs them concurrently. `jev.Session(output_dir, phase)` collects the skip
  reasons so a producer can record one `skippedReason`.
- **Reading answers.** `noul_state(a)` gives `yes` / `no` / `unknown` with the
  `NOUL_YES` / `NOUL_NO` thresholds; `choice_label(a)` gives the label or
  `unknown` below `CHOICE_MIN_CONFIDENCE`; a Score's `a.value` is the expected
  level (a float, ideal as a sort key) and `a.level` the most likely level.
- **What a consumer may write:** a sort key, a pre-score on a task, a
  `flaggedForReview`-style flag, a blank field (never a filled one), a
  three-state claim at `unknown` when unsure, or the record beside a heuristic
  value. Never `status`, `verified`, `poc.verified`, `matchesRiskCluster` or
  `recordKind`, and never anything in §2.5.

## 3. The per-phase map

Each table lists the decision, where it is made, its shape, what it does today
(with the issue that admits the weakness), and the question a typed model would
answer. **Priority** is the survey's ranking within the phase: 1 is load-bearing
and cheap, 3 is nice-to-have.

### 3.0 Phase 0: scoping

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 0.1 | upgrade families present | `scope_recon.scan_upgrade_patterns` :1332 | multi-Noul over 9 families | per-file substring regex over text incl. comments; result once depended on walk order (#3001); a clone factory read as not-upgradeable (#3412) | per family: "does this contract implement or depend on X?" Answer lands in the existing `detected / none-found / unknown` claim | 1 |
| 0.2 | in-scope vs out-of-scope per file | `select_solidity_files` :343 | Noul per file | directory-name list; audited source under `test/` gave empty scope (#2687, #3498) | "is this file audited target code rather than test, mock, vendored or generated?" | 1 |
| 0.3 | is this file a prior audit, which firm, what date | `detect_previous_audits` :741 | Noul + Choice over ~40 firms | filename regex; design docs counted (#2702); `c4` matched inside `erc4626` | "is this an audit report?" then Choice of firm from the first page | 2 |
| 0.4 | README link is a prior-audit report | `prior_audits.detect_linked_audits` :103 | Noul | heading and href regex | same question over the link text plus 600-char heading window | 3 |
| 0.5 | prior-report row: severity, status | `parse_report_findings` :238 | Choice ×2 | assumes an `Id Title Risk Fixed` table layout | Choice over severity, Choice over {fixed, mitigated, acknowledged} per row; feeds incomplete-fix detection (#3493) | 2 |
| 0.6 | bullet is a sponsor-declared known issue | `detect_known_issues` :906 | Noul | heading gate plus length; IDs were invented (#3008) | "does this sentence declare a known, accepted issue?" Keep `severity=""` for prose items | 2 |
| 0.7 | protocol type | `target_profile.detect_protocol_type` :611 | Choice over 36 | regex hit count, ties by list order (#3089); basket protocol smuggled in as vault (#3410) | Choice with per-label probabilities; drives `priorityObjectives`; p1 cross-checks it | 1 |
| 0.8 | zk / math-heavy flag | `detect_selection_criteria` :664 | Noul | regex; doubles the effort estimate (#1749) | "does this code implement non-trivial cryptography or fixed-point math?" | 2 |
| 0.9 | segment complexity tier | `effort_estimation.build_segments` :369 | Score, 4 levels | keyword multipliers; "pairing" matched English, tripling review-days off prose (#2819) | Score per segment from its source | 1 |
| 0.10 | vendored-dep diff is security-relevant | `provenance_check.check_vendored_deps` :245 | Noul | git status only, no judgement | "does this diff change a security property of the library?" Advisory beside the three-state | 2 |
| 0.11 | address kind (proxy / factory / singleton) | `deployment_enumeration` :946 | Choice | every address starts `unknown`, a lead asks the agent to classify via RPC | offline pre-classification from deploy-script context | 3 |
| 0.12 | dependency include / exclude / review | `semi_automated_scoping.reconcile_dependencies` :435 | Choice | substring of import; `review` is the fallback | Choice with reason label | 3 |
| 0.13 | readiness: has spec, diagram, threat model | `intake_readiness` :225-288 | Noul ×3 | file names or a prose regex; a logo counted as a diagram (#2862) | Noul per doc: "is this a specification / architecture diagram / threat model?" | 2 |
| 0.14 | questionnaire pre-fill | `build_questionnaire` :153 | Choice / Noul | left blank for the client | `protocolTypes`, `specAvailable`, `nonStandardTokens` pre-filled for confirmation | 3 |
| 0.15 | `scope.actors[].trustLevel`, `scope.assumptions` | no producer | Choice | blank | see 1.7 | 2 |

### 3.1 Phase 1: fingerprinting

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 1.1 | source / test / dependency per file | `surface_scan._classify_sol_files` :239 | Choice | path segment; 25 contracts under `test/` gave empty fingerprint (#3499) | same as 0.2; one answer shared by p0 and p1 | 1 |
| 1.2 | protocol category (11 buckets) | `_resolve_categories` :899 | multi-Noul | ≥2 tokens plus discriminator; a Cosmos bridge read as governance-timelock from comments (#3311) | Noul per bucket; resolves `categoryDisagreement` with 0.7 | 1 |
| 1.3 | ERC set | `ERC_PATTERNS` :110 and three other detectors | multi-Noul | regex over raw text; SafeERC20 read as 721 (#2920), `_msgSender` as 2771 (#2922), permit missed (#3257) | per ERC: "does this contract implement (not merely call) X?" One answer arbitrates the four detectors | 1 |
| 1.4 | upgrade model | `UPGRADE_PATTERNS` :171 | as 0.1 | different rules from p0, no claim field, counts bare `Initializable` | share 0.1's answer and claim shape | 1 |
| 1.5 | composition model: primary class + mix-ins | `_derive_system_class` :773 | Choice + multi-Noul | keyword; SECP256K1 read as passkey (#3193) | Choice over 4 primaries, Noul per mix-in | 2 |
| 1.6 | actor from modifier / role | `control_plane_scan._build_actors` :787 | Choice over 7 actor types | modifier table; rescue power goes to the first non-scope actor or `_rescuer` (#2801, #3631) | "which actor holds this power?" Choice over discovered actors | 2 |
| 1.7 | actor `trustLevel` | same, left `""` | Choice {trusted, semi-trusted, untrusted} | blank for the agent | Choice from the actor's powers and how they are granted. Seeds p2 boundaries and p7 access level | 1 |
| 1.8 | function effectively access-controlled | unprotected-setter pass ~:697, `evm_missing_auth_functions` :515 | Noul | no modifier and no inline `msg.sender` check | "can an unprivileged caller reach the state write in this body?" Shared with 2.9, 4.2 | 1 |
| 1.9 | token-compatibility per value-moving function | `value_flow_scan._scan_token_compatibility` :1109 | Choice {safe, unsafe, notApplicable, unknown} ×7 behaviours | emits `unknown` when value moves through a library it cannot follow | the `unknown` rows are the target: 7 Nouls per function with the library body in state | 1 |
| 1.10 | custody role, accounting model, rounding direction, MEV exposure | `_build_value_custody` :2362, `_detect_accounting_model` :2450, `_build_rounding_strategy` :2734, `_build_mev_exposure` :2590 | Choice / multi-Noul | helper-name heuristics; custody role is "a category guess" (#3323); MEV emits "NOT DETECTED: review needed" | per function: Choice for custody, rounding {up, down, mixed}; Noul per MEV vector | 2 |
| 1.11 | dependency bug families apply at call sites | `dependency_scan._build_dependencies` :674, `integration_version_packs` :298 | Noul per (dependency, family) | every matched dependency gets its whole fixed list; generic `IPool` caused false deps (#2821) | "is guard G for hazard H present at this call site?" | 1 |
| 1.12 | spec drift per claim | `doc_recon` :166, `recon.specDrift[]` never filled | Choice {honoured, violated, n/a} | docs dumped to `raw/collected-docs.txt` for the agent | per (doc claim, implementing function): Choice | 2 |
| 1.13 | fork-base match, hunk class, hunk risk | `fork_delta.match_contract` :527, `_classify_replace` :817, `score_hunk` :993 | Choice / Choice over 5 / Score | selector coverage (sound); hunk class and weights are heuristic (#2682) | keep the match; Choice for hunk class; Score per hunk feeds `reviewOrder` | 2 |
| 1.14 | attack-surface top-5 | `build_attack_surface_summary` :2152 | Score | `lines + 50 * externalCalls` | Score per entrypoint | 2 |
| 1.15 | intentional sink | `value_flow_completeness._intentional_sink_nodes` :343 | Noul | keyword over policy statements; suppresses stuck-value findings (#1979) | "is this sink intended to be non-recoverable?" | 2 |
| 1.16 | test category, untested paths | `test_scan._match_categories` :69, `_determine_untested` :571 | multi-Noul | test names only (#3169) | per test body: which categories does it exercise | 3 |

### 3.2 Phase 2: threat modelling

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 2.1 | actor to boundary template, risk | `trust_boundaries._boundaries_from_actors` :60 | Choice over 12 + Score | longest substring wins (#1005); "none detected" emitted an empty boundary (#3511) | Choice, Score for riskLevel | 2 |
| 2.2 | dependency is a runtime boundary | `_is_runtime_dependency` :432 | Noul | per npm package; 8 boundaries became 53 incl. eslint (#3313) | "is this dependency called at runtime by in-scope code?" | 2 |
| 2.3 | boundary to risk-cluster / bug-class | `boundary_analysis._match_boundary_to_patterns` :529 | multi-Noul over ~35 patterns | substring; a present guard fired the cluster for its absence (#2532) | Noul per class with polarity: "is defence D present or absent here?" | 1 |
| 2.4 | assumption enforced in code | `environment_audit._detect_enforcement` :1287 | Noul + Choice of site | 5 regex probes; bare `nonces` flipped to enforced (#2491); everything else defaults False (#978) | per (assumption, candidate function): "does this body enforce it?" Choice over candidate sites | 1 |
| 2.5 | external read: type, validated, temporal window, risk | `_scan_external_state_dependencies` :1056 | Choice ×2, Noul, Score | ±15-line regex window; bare `block.number` flipped to validated (#1825) | four questions per read site with the body in state | 1 |
| 2.6 | weird-ERC20 assumption applies | `_assumptions_from_*` :594 | Noul ×12 | all 12 emitted whenever ERC-20 is detected | per assumption: "does this token-handling code depend on it?" | 2 |
| 2.7 | STRIDE element per boundary | `threat_tooling.run_stride_matrix` :623 | Noul ×6 | tampering fires on "state", "value", "data", "token" | 6 Nouls per boundary | 1 |
| 2.8 | protocol-type detection for tree templates | `_detect_protocol_types` :1235 | multi-Noul | keywords; a governance-proposal boundary instantiated a takeover tree for a Cosmos bridge (#3313, #3292) | shares 0.7 / 1.2 | 1 |
| 2.9 | leaf feasibility | template leaves :1066, `_build_boundary_tree` :1384, `_rollup_feasibility` :1032 | Score | a template prior about the protocol class, not this code | Score per leaf with goal + relevant function bodies; keep min/max rollup | 1 |
| 2.10 | leaf mitigated, by which boundary | `_annotate_defenses` :1343 | Noul + Choice | bag-of-words overlap against boundary text; never reads code | "does this code mitigate this leaf?" Drives what the ASP enumeration and hypotheses drop | 1 |
| 2.11 | leaf test strategy, weakest actor, profitability | `_leaf_test_strategy` :1459, `_weakest_actor` :1508, `_leaf_profitability` :1587 | Choice ×3 + Noul | keyword ladders; the #999 flash-loan case patched by a "twap" keyword | three Choices and Noul "flash-loanable?" per leaf | 2 |
| 2.12 | guard closes finding (p9 join) | `mitigation_cutset._joins` :468 | Noul per pair | ≥2 shared tokens; "not a verified causal link" (#3685); hardened an upgrade path a clone factory lacks (#3464) | "does fixing guard G close finding F?" | 1 |
| 2.13 | adversary plausibility, estProfit | `adversary_hypotheses` :211-387 | Noul ×3 per lens | hardcoded formulas over marker-substring signals, "never empty" | 3 Nouls per lens precondition; maps straight onto the 0-1 plausibility | 1 |
| 2.14 | **entry-point priority tier** | `review_planning._classify_entry_point` :113 | Score | substring on the function name only; previews queued as critical (#2552); selector hex spelling "fee" (#3221) | Score per function from signature + body + category. **p4 runs this queue verbatim** | 1 |
| 2.15 | untested / DoS / complexity boosts | `_build_review_queue` :247, `_boost_by_complexity` :459 | Score | additive keyword stack | one Score over (entry + drivers) replaces the stack | 1 |
| 2.16 | **lane routing per locus** | `review_allocation.lanes_for` :183 | multi-Noul over 10 lanes | substring table; reentrancy, spec-conformance and AA were unreachable (#3413) | Noul per lane, primary lane as Choice | 1 |
| 2.17 | locus risk and hours | `score_locus` :274 | Score ×2 | 4 of 7 terms read fields never filled; "every funded locus scored 6, arbitrary tie-breaking" (#3570) | Score for risk and for effort; knapsack stays | 1 |
| 2.18 | invariant template applies | `spec_reconstruction._extract_invariants` :1168 | Noul per template | category substring admitted an index protocol into 4626 boilerplate (#3410) | "does this target have the property this template assumes?" | 2 |
| 2.19 | actor corroborated, power is a member, power risk | `actor_is_corroborated` :981, `power_is_member_reference` :968, `power_risk_rank` :917 | Noul ×2 + Score | negation regex and length caps; invented `_rescuer` (#3631) | three questions; the Score decides which powers survive the 25-cap (#3568) | 2 |
| 2.20 | expression matches description | `_lifecycle_expression_mismatch` :1058 | Noul | token overlap | validator only: "does this expression state this description?" Also before `apply_invariant_expressions` | 2 |
| 2.21 | sentence is a policy; category; value-affecting; **implementing function** | `expected_policies` :91-366 | Noul, Choice over 5, Noul, Choice over functions | truncated stems rejected the reward sentences (#2503); doc policies get `locus=""` so spec-conformance can never route them | four questions per sentence; the function Choice fills a field blank today and unblocks the spec-conformance lane | 1 |
| 2.22 | corpus pattern relevance and precondition per site | `findings_corpus._is_relevant` :185, `match_corpus` :227 | Noul ×2 | category substring, ERC gate; `preconditions[]` carried but never evaluated | per (pattern, site): "does the precondition hold here?" | 1 |
| 2.23 | privilege danger flags | `threat_outputs._build_privilege_matrix` :174 | Noul ×3 per power | keyword; `changeCSSR` swapping the price feed came back all-false (#3569) | canSteal, canFreeze, canBrick per power body. Cascades into privilege minimisation and escalation hypotheses | 1 |
| 2.24 | hypothesis applicability and test strategy | `_generate_hypotheses` :220 | Noul + Choice | template restatements (#3313) | applicability Noul; text stays templated | 3 |
| 2.25 | post-triage matching | `find_violated_environment_assumptions` :710 and siblings | Noul per pair | token grading; returned [] on every real artifact once (#2501) | "does this lead evidence a violation of X?" | 2 |
| 2.26 | message delivery semantics | `world_model.run_message_catalog` :131 | Noul per edge per property | protocol-wide flags applied to every edge; `failable` hard True (#2556); "load-bearing: get it wrong and a replay bug becomes a miss" | ordered, replayProtected, peerAuthenticated, failable per edge; handler pairing as Choice | 1 |
| 2.27 | ledger and backing binding | `run_cross_instance_invariants` :365 | Choice ×2 | `ledgers[0]` | "which state var is the ledger?" | 2 |
| 2.28 | backward transition intended, dead end terminal, access-controlled | `state_machine_analysis` :836-910 | Noul ×3 | the terminal signal is deliberately withheld (#2549) | unblocks a signal the code declines to guess | 2 |
| 2.29 | assumption-ledger classifiers | `assumption_liveness_analysis` :117-248 | Choice ×6 | six keyword ladders (#982, #1834, #2521, #2522) | six Choices in one request per assumption | 1 |
| 2.30 | invariant expression triage | `invariant_expressions.prepare` :196 | Noul + Choice | one task per blank expression; authoring is generative | pre-pass: "encodable as a single-contract predicate / needs a scenario / not encodable"; Choice of contract and members | 2 |

### 3.3 Phase 3: automated triage

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 3.1 | severity normalisation across tools | `standard_static_analyzers._normalize_severity` :98, SARIF map | Choice over 5 | lookup; semgrep ERROR becomes High; unknown labels default Medium, then can never be dismissed | Choice per finding from description + snippet; keep the tool's own label as `rawSeverity` | 2 |
| 3.2 | rule-category activation | `custom_pattern_matching.select_rule_categories` :391 | Noul per category | token-set intersection; the whole routing axis was dead (#2939) | shares 1.2 | 2 |
| 3.3 | finding is about target code | `_sa_merge.drop_out_of_scope_findings` :189 | Noul | path heuristics; 34% of raw findings about non-target code (#3478), 85 in-scope dropped as "test" (#3514) | shares 0.2 | 1 |
| 3.4 | DASP category | `triage_workflow.classify_dasp10` :39 | Choice over 14 | first keyword in the detector name; feeds dedup and correlation | Choice from description + snippet | 2 |
| 3.5 | two hits are the same bug | `deduplicate_findings` :222, `collapse_cross_source_duplicates` :260, `assign_correlation_groups` :137 | Noul per pair | exact line, ±3 lines with a hand-kept shape table (#1935), 50-line buckets that split at edges (#1051) | "same defect?" for pairs within a window; one request holds all pairs in a file | 1 |
| 3.6 | test/mock dismissal, known-FP rule | `_is_test_file` :344, `_FP_RULES` :324 | Noul | path segments once dismissed 1732 of 1732 (#3514); the blanket `unused-return` rule has no safe-signal guard here | "known benign pattern?" with the snippet | 2 |
| 3.7 | style/gas vs security | `_is_informational` :414, `is_style_or_gas` | Noul | ~35 name substrings; 847 of 2322 confirmed leads were style/gas (#3583) | Noul per finding | 1 |
| 3.8 | **bucket: confirmed / suspicious / dismissed** | `triage_workflow` :646-748 | Choice | risk-cluster substring OR critical-file AND severity; neither checks whether the finding is a bug; "promotion is the one decision nothing downstream can undo" (#2595) | **the true-positive Noul** with `file:line` ± N lines and the detector's rationale in state. Feeds the bucket as one signal | 1 |
| 3.9 | suspicious confidence | :797 | Noul | additive constants; the tool's own `confidence` ignored | replaced by 3.8's probability | 1 |
| 3.10 | nine-way promotion matcher | `cross_referencing` :338-761 | Noul per (finding, threat item) | token overlap; 1823 rows promoted in one pass; docstring admits none says whether THIS finding is a bug | "does this finding threaten invariant X / hypothesis Y / leaf Z?" All pairs in one request | 1 |
| 3.11 | promotion confidence weights | `confidence_score` :835 | Score | "calibrated" weights nothing measures; `max(upstream, xref)` (#1042) | replaced by 3.8 + 3.10 probabilities, weighted on bugbench | 1 |
| 3.12 | context FP rules | `fp_classification.classify_context_fp` :380 | Noul | keyword presence in the reason text; runs on confirmed leads too | "is this access finding guarded / this reentrancy covered by the transient lock?" with the body in state; finally a reader for `reentrancyLockScope` | 1 |
| 3.13 | flow-spec accepted behaviour | `classify_flow_spec_fp` :513 | Noul | ≥3 shared tokens; dismissed a real overflow (#1850); the full description never reaches `SuspiciousItem` | "is this behaviour explicitly accepted by spec X?" | 2 |
| 3.14 | declarative promotion | `correlation_rules.correlate` :158 | Choice over 3 | purely file-level; every finding in a review-lane file is promoted | feed 3.8 as a fact into the Datalog rule instead of the file-stem test | 2 |
| 3.15 | review-queue additions priority | `triage_output.build_review_queue_additions` :294 | Score | binary 1 / 2 | Score per file from the confirmed leads' probabilities | 2 |
| 3.16 | synthesis rankers | `synthesize_review_priority_queue` :1566 and siblings | Score, Noul per (invariant, lead), Noul per leaf | integer boosts; whole-word and any-token tests | Score for the queue; Nouls for threatened invariants and leaf coverage | 1 |
| 3.17 | coverage blind-spot priority | `coverage_analysis` :142-324 | Choice {critical, high} | filename substring like "fee" | Score from the uncovered function's body | 3 |
| 3.18 | known-exploit match | `known_exploit_matcher` :226 | Noul + Score | regex hit count = confidence (#1052) | "does this target exhibit the precondition of exploit E?" | 2 |
| 3.19 | `llmReasoning` and the TP verdict | `ConfirmedLead`, `SuspiciousItem`, `DismissedItem` | Noul | field exists, nothing writes it; the `triage-analyst` verdict is prose only | the natural home for 3.8's decision id and probability | 1 |

### 3.4 Phase 4: manual review

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 4.1 | lane selection per target | `review_routing.signals_from_fingerprint` :52, `review_lanes.dl` | Noul ×10 | `"fee" in text`; JSON key names once selected lanes (#2363) | 10 Nouls over the fingerprint | 2 |
| 4.2 | function guarded, by what | `automated_review_prep._guarded_functions` :1169 | Noul + Choice | any identifier in the tail counts; pause read as auth (#2456, #2457) | shares 1.8; Choice {none, owner/role, pause-only, initializer, per-record} | 1 |
| 4.3 | work-queue order | `_sequence_review_leads` :2150, `leads_from_static_analysis` :2228 | Score | lexicographic sort; "target-specific but unranked" (#3524) | Score per lead | 1 |
| 4.4 | attack-checklist relevance (contract × 12) | `semi_automated_review._infer_relevant_objectives` :1354 | Noul ×12 | keyword map; flips to all-True when nothing fires, flooding proposals | 12 Nouls per contract, the textbook parallel-question shape | 1 |
| 4.5 | risk cluster covered by a finding | `_findings_cover_cluster` :1031 | Noul per pair | exact name or shared DASP keyword (#1103) | "does this finding address this cluster?" | 2 |
| 4.6 | MEV surface, missing protection | `detect_mev_surfaces` :916 | Noul + Choice over 4 | verbs in the name, selector list, `"deadline" in window`; five FP fixes on record | shares 1.10 | 2 |
| 4.7 | accounting-variable role | `_classify_accounting_role` :497 | Choice over 7 | exact-name dictionary; unlisted maps to `""` and gets no property stub | Choice from declaration + uses | 2 |
| 4.8 | cross-contract accounting passes | :1992-2340 | Choice + Score per pass | conservation "suspicious" if any contract lacks transfers; callback hazard fires on `var in text` anywhere | Choice for status, Score for risk, Noul "is var read in the callback window?" | 2 |
| 4.9 | **spec item enforced per layer** | `business_logic_review._item_found` :398 | Noul per (item, layer) | any non-stopword token in guard lines; docstring: presence checks, not a semantic proof | "does this body enforce '<item>'?" This is the policy-vs-implementation question | 1 |
| 4.10 | documented invariant status | `_invariant_items` :82 | Choice + Score | `status="unknown"`, `severity="medium"` for every one | Choice {enforced, violated, unknown} | 2 |
| 4.11 | lifecycle hazard, terminal state, invariant pick | `lifecycle_review` :130-176 | Noul + Choice over 5 + Score + Choice | terminal-stem prefixes (#1106, #2424, #2368); first word-overlap invariant | four questions per state with the transition bodies | 2 |
| 4.12 | async hazard, phase | `async_composition_review._classify` :162 | Choice ×2 + Score | six fixed labels; every bridge target got byte-identical output (#2441) | Choice per hazard and phase | 2 |
| 4.13 | surface-sweep labels | `surface_sweep` :53-538 | Noul ×3 + Choice over 7 kinds | regex sink kinds; a state write counts only if the name looks like owner/fee/balance; access checks (#2459, #2460, #2482) | privileged, attacker-controlled, security-critical write; Choice of sink kind per statement | 1 |
| 4.14 | surface-sweep rank | `_rank` :614 | Score | four buckets, no order inside | Score per entrypoint | 2 |
| 4.15 | structural facts | `lane_briefing.extract_structural_facts` :260 | Noul per (function, kind) | `_receiver_is_caller_chosen` hint words: 13 of 20 FPs (#3755) | Noul per fact kind | 1 |
| 4.16 | fact / lead to lane | `ROUTES` :507, `_CONSEQUENCE_LANE` :1290 and siblings | Choice over 10 | fixed tables, first substring wins, default business-logic | shares 2.16 | 1 |
| 4.17 | lead gating and order inside a lane | :1693, :2155, :883 | Noul + Score | high-confidence gate, value-affecting first, then feed order | Score per lead so each lane gets a read order | 2 |
| 4.18 | **proposal-task pre-score and cap** | `finding_proposals.prepare` :103 | Score | sort by `priority`, cap 40; all checklist tasks are priority 0 and mostly cut | Score per task; Noul "worth an agent pass?" before the generative step | 1 |
| 4.19 | proposal judgement fields | `_SCHEMA_HINT` :55 | Choice ×4, Score, Noul ×3 | left for the agent | `kind`, `lane`, `attackObjective`, `riskCluster`, `severity`, `needsPoc/Fuzz/Formal` pre-filled; `title`/`description`/`hypothesis` stay the agent's | 2 |
| 4.20 | proposal duplicates an existing finding | `_match_proposal_index` :266 | Noul per pair | (file, line) + exact title | "same bug?" | 2 |
| 4.21 | untested-invariant expression triage | `untested_invariant_expressions` :106 | Noul + Choice | one task per blank expression | shares 2.30 | 3 |
| 4.22 | **mechanism tag, same-bug pairing, queue action** | `lane_convergence` :72-537 | Noul ×13 or Choice; Noul per pair; Choice over 3 | 13-term regex vocabulary: `cei` matched "receives", `permission` matched "permissionless" (#3611); greedy 25-line clustering (#3420, #3689, #3756) | mechanism Choice per finding; "same bug?" per pair in a file; action Choice {promote, review, refute} | 1 |

The Phase 4 integration gap is the largest: its artifacts carry names and
`file:line`, not code, and the proposal task carries no function text, no
threat-model refs and no lane. The state helper in §2.2 is the prerequisite for
every row above.

### 3.5 Phase 5: dynamic analysis

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 5.1 | test-worthy verdict | `semi_automated_testing.triage_invariants` :2235 | Noul + Choice | everything not an exact duplicate is test-worthy | "is this a checkable state predicate?"; paraphrase duplicates as Choice | 1 |
| 5.2 | testing lane | `_assign_testing_lane` :2206 | Choice over 4 | category lookup, default 5C.3 | Choice | 3 |
| 5.3 | consolidated ranking, dedup | `invariant_consolidation.consolidate` :575 | Score + Noul | evidence tier then description prefix; cross-source overlap measured zero at Jaccard 0.5 | Score inside a tier; "same property?" | 1 |
| 5.4 | derived-invariant fuzz priority | `invariant_derivation` :498, :737 | Score | Datalog template severity ("a RANKING and nothing else", #3353) | Score | 2 |
| 5.5 | discharge gate order | `invariant_harness.gate_on_discharge` :794 | Score | `contingent` prioritised uniformly | Score orders the contingent pool; never touches tautology / contradiction | 2 |
| 5.6 | **counterexample triage** | `_to_violations` :1378, `halmos_harness` :399, `smtchecker` :1009, `two_instance_harness` :672 | Choice over 5 | every non-stub `[FAIL]` becomes a High violation; the p5 doc requires "confirmed a real breach, not a harness artifact" and nothing does it; `ghost_invariants` admits a fee sink trips it | Choice {real-breach, harness-setup, unrealistic-precondition, assertion-bug, fee/donation-sink} with property, failure reason, shrunk sequence and handler in state | 1 |
| 5.7 | forge result parsing | `manual_dynamic_analysis.parse_forge_test_results` :154 | Choice | a setUp revert counts as `fail` | shares 5.6 | 1 |
| 5.8 | SMTChecker may-vs-must, Certora vacuity | `smtchecker.build_run` :1392, `certora_spec.vacuous_rule_names` :623 | Noul ×2 | counterexample string present; `assert true` regex | "reachable or spurious?"; "vacuous for a non-obvious reason?" Advisory | 3 |
| 5.9 | dynamic result dedupe | `dyn_dedupe` :34 | Noul per pair | exact string identity | "same observation?" merge hint | 3 |
| 5.10 | violation to finding join | `update_findings_with_violations` :714 | Choice over ids + none | id, else exact title equality; a miss creates `DYN-NNN` | Choice; stays a proposal because it writes `dynamicallyConfirmed` | 2 |
| 5.11 | invariant to run matching | `_invariant_match_key` :2440 | Choice | alphanumeric equality; inflates `untestedInvariants` | Choice over run names | 2 |
| 5.12 | rounding favours whom | `reference_differential.diff_vectors` :446 via `rounding_scan.classify_function` | Choice {caller, protocol, undetermined} | from the function name; "the name does not settle here" | Choice from body + direction | 2 |
| 5.13 | gas/DoS hotspot severity | `gas_dos_testing._scan_file` :349 | Score | regex kind to fixed High/Medium | "can an attacker grow this past the limit, and can a caller recover?" | 2 |
| 5.14 | kill-rate vs discharge divergence, equivalent mutant | `invariant_kill_rate.cross_check_discharge` :289, `mutation_testing` | Choice + Noul | "flagged, not resolved, left for a human" | which pass is wrong; "equivalent mutant?" | 3 |

Not a fit and unchanged: `degraded` vs `ok`, `record_undecided`, the incentive
strategy's provenance label.

### 3.6 Phase 6: exploit development

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 6.1 | **classification** | `automated_exploit_prep._suggest_classification` :72 | Choice over 17 | first keyword hit ("set" maps to misconfiguration); load-bearing for chain roles, economics factor and triage signals | Choice with confidence | 1 |
| 6.2 | required actor, privilege flag | `_extract_actor` :93, `privilege_pre_screen` :518 | Choice ×2 | word match; `unknown` is the common case (#1157, #1794) | Choice over `actors.json` + anyone; Choice {trusted, untrusted, unknown}; feeds 6.12's factor | 1 |
| 6.3 | candidate order | `_rank_by_convergence` :144 | Score | p4 promotions, then convergence and severity, then everything else | Score for PoC-worthiness | 2 |
| 6.4 | flash-loan availability | `prefill_economics` :1052 | Noul | substring on dependency names | Noul; an operator's `false` vetoes (#3760) | 3 |
| 6.5 | **red-team checklist answers** | `generate_red_team_checklists` :127 | Noul per question | fixed questions, `RedTeamCheck` has no answer field, nothing answers them | Noul per question with finding, PoC and assumptions in state; needs a new field | 1 |
| 6.6 | incentive pre-screen `repeatable` | `prescreen_incentives` :831 | Choice | label plus TVL presence (#1159, #1163) | Choice; `profitable` stays tied to economic evidence | 3 |
| 6.7 | candidate triage verdict | `triage_candidates` :1039 | Choice / Score | additive count over 7 correlated signals (#3605, #3438, #3531) | one input among the signals; never overrides a `passing` or `not-implemented` pocRun | 2 |
| 6.8 | runnable exploit genuinely N/A | `manual_exploit_development._not_applicable_reason` :447 | Noul | substring on classification | "is a runnable exploit N/A (informational, latent, trusted-admin)?" | 2 |
| 6.9 | economics outcome | `_build_economics` :625 | Choice {extraction, destruction, transfer} | often empty | Choice | 3 |
| 6.10 | author fields | `author_proposals` :118 | Choice + multi-Noul | all left for the agent | `invariantViolated` as Choice over invariant ids; `requiresBroken` as multi-Noul (#3695, chain composition depends on it); `preconditions` partly; prose fields stay | 1 |
| 6.11 | refutation candidates and verdict | `refutation_proposals` :59-258 | Noul + Score | `_BENIGN_MARKERS` fire on "documented", "acceptable"; vacuous-green ignores `degraded` | "does this prose argue the finding down?"; `refuted` Noul, `proposedSeverity` Score; `rationale` and `attackPath` stay the agent's, and a typed verdict without a path stays a re-open signal only | 1 |
| 6.12 | chain role, edge, linkage, exclusion | `exploit_chaining.role` :161, `chainable` :346, `chained_exploit._state_progresses` :266, `chain_exclusion` :1012 | Choice + Noul ×3 | role inherits 6.1's guess; edge is a token intersection, "OPEN problem" (#3691), 55 of 55 pairs linked; `_REFUTED_RE` matches "irrefutable" | Choice over enabler/pivot/extractor; "does A's effect enable B?" as a candidate filter only; contradiction Noul that never writes `linkage.verified` (#3696) | 1 |
| 6.13 | chain rank, detectability | :1217, `exploit_frontier.detectability` :93 | Score ×2 | tie-break by count; "loud" regex proxy | Score as tie-break; Score still labelled a proxy | 3 |
| 6.14 | governance token, trusted set, capabilities, param units | `economic_modeling` :870, `profitability_ledger` :87, `economic_paths.extract_capabilities` :236, `protocol_params.normalize` :128 | Noul ×2, Noul per capability, Choice over 5 units | substrings; field-name FPs (#3314, #3657); unit basis by magnitude | per question; the sizing search and ledger margin stay arithmetic | 2 |

### 3.7 Phase 7: severity

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 7.1 | impact category, typical severity | `automated_severity_prep.categorise_impact` :255 | Choice over 13 + Score | exact lookup on classification; 30 of 101 reached 7B blank and became Medium (#3442) | Choice when blank or unmapped; keep the upstream grade as seed | 1 |
| 7.2 | **access level** | `_infer_access_level` :138 | Choice over 4 | keyword list, negation window; drives every platform cap and the trusted-role ceiling | Choice with the finding's function body; the highest-leverage input in the phase | 1 |
| 7.3 | scope | `_infer_scope` :191 | Choice over 3 | substring on `impact`, default multi-user | Choice | 2 |
| 7.4 | triage pre-fill | `prefill_triage` :398 | Noul ×4 | classification-set membership | permanent, directTheft, protocolWide, violatesAssumptions; `realistic` stays objective | 2 |
| 7.5 | threat-model join, impact floor | `threat_context` :61-236 | Noul per pair + Score | one shared token; "lock" fires on block/clock; the floor suppresses two caps | pairs in one request; Score for the floor | 1 |
| 7.6 | chainable, chain edge | `_detect_chainable` :484, `detect_chains` :395 | Noul per pair | shared narrative token (the #3666 degeneracy); `_is_permissionless_loss` contradicts 7A's own fix | "does A supply a capability B needs?"; escalation math stays | 2 |
| 7.7 | coarse confidence signals | `score_confidence` :592 | Noul ×2 | `bool(rootCause)`, a numeric regex (#1190) | "impact quantified?", "root cause names a code path?" | 3 |
| 7.8 | Cantina axes, direct loss | `_cantina_impact_axis` :826, `_cantina_likelihood_axis` :847, `hasFundLoss` :713 | Score ×2 + Noul | label substrings | inputs only; the rubric stays deterministic | 2 |
| 7.9 | duplicate likelihood, known-issue match, cross-tier mechanism merge | `score_duplicate_likelihood` :1253, `known_issues.match` :228, `dedup._mechanisms_compatible` :251 | Choice over top-K + none; Noul; Noul | token Jaccard; an unrelated ERC-20 bug matched a Critical at 0.564 (#3536); 0.4 overlap threshold (#1965) | existing scorers generate candidates, one Choice picks; "same mechanism?" for locus-sharing pairs; locus gate stays | 1 |
| 7.10 | refuted, condition realism, design-vs-impl | `semi_automated_calibration` :123, :586, :704 | Noul, Choice over 3, Noul ×3 | title regex; `_UNLIKELY_RE`; negation table (#2215) | three strong fits, all pure judgement over the finding text | 1 |
| 7.11 | calibration-mistake predicates | `check_calibration_mistakes` :753 | Noul ×9 | substring rules | "rounding loss sub-dust?", "DoS has a recovery path?", "reentrancy extracts value?"; warning strings stay templates | 2 |
| 7.12 | duration, record kind, duplicate marking | `manual_severity_judgment` :548, :354, :644 | Choice ×3 | permanent if class says so; exact locus equality misses reworded duplicates (#3534) | Choice for `duplicateOf` over in-scope ids | 2 |
| 7.13 | assumption contradiction | `validate_assumptions` :719 | Noul per pair | "trusted" vs "untrusted" word contradiction only | "contradicts?" per (finding assumption, threat-model assumption) | 2 |
| 7.14 | **the severity decision task** | `severity_proposals.prepare` :144 | Choice over tiers + verdicts; Choice for `duplicateOf` | task carries prep and calibration signals but no finding text, while its instructions say "grade it from the finding text" | pre-score `finalSeverity` with per-tier probabilities; `justification` stays the agent's, or a template over the probabilities | 1 |
| 7.15 | calibrated confidence | `confidence.compute_confidence` :291 | one more observed phase | geometric mean over detection 0.40, validation 0.40, economic 0.20; unobserved phases dropped | add `(jev_p, JEV_WEIGHT)` only when observed, so absence drops it like the others; it then joins the strong-phase bonus. Must answer "is this a real bug?", not restate detection, or it double-counts. The band drives the low-confidence cap, C4/CodeHawks QA demotion, Sherlock invalid and the Cantina likelihood axis, so the weight is set on bugbench, not guessed | 1 |

### 3.8 Phase 8: reporting

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 8.1 | low-value class, possible duplicate, tier tie-break | `automated_report_prep.presort_submissions` :863, `assign_finding_ids` :287 | Noul, Choice, Score | phrase regex, title similarity ≥ 0.7, alphabetical tie-break (#3613) | Noul "QA class?"; Choice "duplicate of"; Score for within-tier order | 2 |
| 8.2 | hardening and packaging checks | `semi_automated_report_validation` :77-342 | Noul per check | vague root cause = regex AND < 10 words; bundled issues = " and " plus two commas | one Noul per check over the authored prose; strong fit, and the answers are diagnostics, not content | 1 |
| 8.3 | dispute category | `prepare_dispute_material` :752 | Noul ×6 | whole-word triggers | 6 Nouls; counterargument text stays canned | 2 |
| 8.4 | required privilege, escalation, unverified precondition, runnable PoC, complexity | `immunefi_reports` :76-1184 | Choice + Noul ×3 + Choice | 6 of 9 permissionless findings labelled owner/admin (#3290); a Critical labelled owner/admin (#3539) | Choice over roles + none + conditional; three Nouls; Choice for complexity. This is the `requiredPrivilege` field the 8C task also carries | 1 |
| 8.5 | finding class fallback | `cwe_swc.derive_finding_class` :139 | Choice | first substring in a keyword table | Choice over `_CLASS_TO_TAGS` keys | 3 |
| 8.6 | chain escalates | `manual_report_writing._chain_escalates` :700 | Noul | greps the rationale when `escalated` is absent | fallback only | 3 |
| 8.7 | theme ranking in the executive summary | `compose_executive_summary` :293 | Score | alphabetical | Score; the prose itself stays the agent's | 3 |

Not a fit: every prose target field of `ReportWriteupTask`, the partition by
`recordKind`, the disclosure track, the coverage dashboard priority, the
redaction rules (§2.5).

### 3.9 Phase 9: remediation

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 9.1 | **commit fixes finding, diff touches root cause** | `automated_remediation._verify_single_fix` :461 | Noul ×2 per (commit, finding) | commit message must contain the finding id; changed line within 10 lines of the locus (#1221); a finding with no line is always `partial`/`reject` | "does this commit address finding F?"; "does the diff change the causal path?" Removes the message-id dependence | 1 |
| 9.2 | ambiguous PoC result | `reexecute_poc` :261 | Choice over 4 | any non-zero exit not matching a setup signature is `neutralised`; a Solidity panic revert matches `"panic:"` and reads as not-runnable; a setUp drift reads as neutralised | Choice {neutralised-by-fix, failed-unrelated, build/setup-error, still-exploitable-different-assert} on the ambiguous branch only; rc 0 and 124 stay | 1 |
| 9.3 | regression failure caused by this fix | `_run_regression_suite` :545 | Noul per (failing test, finding) | one suite result copied to every finding (#2232, #3542, #3681) | "is this failure caused by fix F?" | 1 |
| 9.4 | operational readiness | `assess_operational_readiness` :862 | Noul ×2 per contract | text presence (#3461); `multisigDistribution` never set | "has an exercisable emergency stop / meaningful key control?" | 3 |
| 9.5 | knowledge capture bug class | `capture_knowledge` :951 | Choice | verbatim title, "a record, not a pattern" (#3465) | Choice over a bug-class taxonomy | 3 |
| 9.6 | fix category, fix vs mitigation | `semi_automated_remediation.classify_fix` :221, `classify_fix_vs_mitigation` :568 | Choice over 5, Choice over 3 | regex order and arbitrary ratios; an incidental pause modifier gives `mitigated` (#2239) | Choice {access-tightened, removal, guard-added, logic-rewrite, unknown}; Choice {root-cause-fix, compensating-control, mixed} | 1 |
| 9.7 | suspicious fix | `detect_suspicious` :281 | Noul ×2 | test deletions, or every touched file differs from the finding's; a correct fix in a base contract is flagged (#2228, #2234); suspicious means automatic reject | "is the changed code on the finding's causal path?"; "does the deleted test weaken coverage of this bug?" | 1 |
| 9.8 | regression scan risk | `scan_regression` :368 | Score per hit | regex extraction | Score "reentrancy exposure of this new call given the guards"; extraction stays regex | 2 |
| 9.9 | storage layout safe | :627 | Choice over 4 | upgradeable AND any new var means unsafe; a safe append blocks sign-off (#3463) | fallback only when the 9A.7 compiler diff is unavailable | 3 |
| 9.10 | **incomplete fix** | `detect_incomplete_fix` :436 | Noul per (finding, candidate site) | same category string outside touched files; every reentrancy lead makes the fix `partial` | "same root cause, still unfixed here?" with the snippet | 1 |
| 9.11 | fix-induced hit is a real new bug | `scan_fix_induced` :476, `diff_scoped_rescan` :495 | Noul per hit | goes into notes only; `derive_statuses` never reads it | Noul; route true hits into a status | 1 |
| 9.12 | **root-cause verdict task** | `fix_verdict_proposals` :72 | Choice over 3 | "approximated by a line-distance proxy"; the verdict only decorates a note | Choice {fixed-root-cause, symptom-only, new-issue} with diff, rootCause and pocResult in state; feed the status ladder; `rootCauseRationale` stays the agent's or holds the distribution | 1 |
| 9.13 | autofix rule triggers | `autofix_patch.rules_for` :133 | Noul per (rule, finding) and per site | substring; docstring admits matches in comments and already-checked sends | "is this match the bug?"; the rewrite stays deterministic | 2 |
| 9.14 | guard closes finding, fix priority | `mitigation_cutset` :378-547 | Noul per pair + Score | shares 2.12 | shares 2.12 | 1 |

**As built (#3721).** The questions and state builders live in
`phases/p9_remediation/jev_p9.py`; the causal-path Noul is one wording shared by
9.1 and 9.7, and 9.4's two questions are in `jev_questions.py` for 10.5 to read
(`readiness_record`). 9.6, 9.7 and 9.9 are one request per fix. Three places
differ from the table: 9.9's compiler path needs no key (a measurement winning
over a regex), so it changes keyless output where a 9A.7 diff exists; 9.11's
premise predates #3906, which already routes every fix-induced hit into
`derive_statuses`, so the Noul's job is the other direction (a "no" keeps a hit
out of the ladder); and 9.12's pre-fill is the ladder input only where the model
ran, so an agent-only verdict stays the note hint #3684 made it. The model may
withdraw a "fix proven" reading in 9.2 but never produce `exploit-still-works`.
9.5's labels are the 21 families of [bug-taxonomy.md](bug-taxonomy.md).

### 3.10 Phase 10: monitoring

| # | Decision | Where | Shape | Today | Model question | Pri |
|---|---|---|---|---|---|---|
| 10.1 | monitor severity per actor / flow | `automated_monitoring` :76-132 | Score | hardcoded per type | Score from powers, value flow and TVL | 2 |
| 10.2 | **which invariants become monitors** | :137-149, `_is_unmonitorable_offchain` :235, `build_invariant_coverage` :264 | Choice over 3 + Score | keyword lists; first 5 by bucket order, all critical | Choice {per-block-state, event-observable, off-chain}; Score to pick the top-N | 1 |
| 10.3 | event is security-relevant | :152 | Noul per event | every `emit` becomes a monitor; ENS resolver events included (#3461) | Noul | 2 |
| 10.4 | known-finding monitor selection | :173 | Noul + Score | first 10 in report order | "observable on-chain?"; live-variant likelihood | 2 |
| 10.5 | pause covers the fund paths | `detect_pause_paths` :402 | Noul per contract | `_PAUSE_RE`, no vendored exclusion, no coverage check | "has an exercisable stop covering the fund-moving functions?" Shares 9.4 | 2 |
| 10.6 | IR escalation class | `_escalation_rank` :436 | Choice over 3 | actor-name substring | Choice from powers | 3 |
| 10.7 | **re-scope decision per change** | `_default_diff_triggers` :666; the docs (p10-monitoring.md :30, :128, :159) describe a classifier that does not exist | Choice over 4 + Choice of phase | a static four-row table, every row `re-scope`; the decision is left to the `reaudit-trigger-analyst` agent in prose | Choice {no-op, diff-aware-audit, full-reaudit, re-scope} plus re-entry phase, per diff hunk or on-chain change. This is the runtime use the model is built for | 1 |
| 10.8 | runbook applicability | `semi_automated_monitoring` :323 | Noul per kind | pause, upgrade and rescue runbooks always emitted, even for an immutable contract | "does the target support pause / upgrade / rescue?" gates emission; text stays the agent's | 2 |
| 10.9 | threshold tier | `manual_monitoring.calibrate_thresholds` :140 | Score | static $50k/tx whatever the TVL | Score over preset tiers; the numbers themselves are not a fit | 3 |
| 10.10 | exploit lowering event name, correlation key | `exploit_monitor._event_name` :35 | Choice ×2 | guessed from the call name, "approximation" | Choice over the contract's events; Choice of correlation arg | 2 |
| 10.11 | monitor covers flow, cost tier | `monitor_placement._covers` :134, `TYPE_COST` :53 | Noul per pair + Score | flow-name substring; cost "not measured" | "does M watch F?" fixes coverage undercount; the budgeted solver stays | 2 |
| 10.12 | re-audit delta pairing | `reaudit_delta.diff_findings` :163 | Noul per pair + Choice | id only; renumbered ids read as new + newlyFixed; a missing id counts as fixed even when not re-scanned | "same issue?"; Choice for a missing id {fixed, out-of-rescanned-scope, merged/renamed} | 1 |
| 10.13 | future bounty dedup | (#1235) | Noul per (submission, finding) | not built | "duplicate?" | 3 |

## 4. Not a fit, and staying with the agent

Every generative field. In order of how often the survey hit them:

- Invariant `expression` authoring (2.30, 4.21, 5.x), and the p10 lowering of
  a prose invariant into a monitor expression.
- PoC and chain scaffolds; `attackPath`; `callSequence`.
- `rootCause`, `impact`, `redTeamReason`, refutation `rationale`, root-cause
  `rationale`, N/A and discard reason text.
- Finding `title`, `description`, `hypothesis`, `reason`; proposal text.
- Boundary assumption and validation prose; hypothesis, strategy and trace-spec
  risk text; the IR runbooks; the fix-review letter; every `ReportWriteupTask`
  prose field; the executive summary.
- Number extraction: funds at risk, thresholds, payout bands.
- Anything that would send a candidate secret outward.

For each of these the model can still pre-score the task (is it worth the
agent's pass, which contract does it concern, which of a closed set of reasons
applies) and that pre-score is where the survey put it.

## 5. Defects found during the survey

These are independent of the integration and worth fixing first, because a
model answer would land on top of them.

| Where | What | Consequence |
|---|---|---|
| `p7_severity_triage/manual_severity_judgment.py:536` | `access = prep.get("accessLevel", "") or "permissionless"` | 7C re-defaults a blank access level to permissionless, undoing the 7A fix that made `unknown` the default. Inflates severity whenever prep is missing |
| `p3_automated_triage/triage_output.py:692` with `models.py:3380` | `_correlation_index` keys on `(detector, file, line)` but `CorrelationEntry` has no `line` field | every correlation verdict is keyed at line 0, so only line-0 triage rows can ever receive one. `correlationApplied.disagreements` (#3315) is measuring against nothing |
| `p3_automated_triage/triage_workflow.py:324, :719` | the blanket `unused-return` `_FP_RULES` entry has no `_unused_return_is_safe` guard; the guard exists only in `fp_classification` | a Low unchecked `transfer` can be dismissed in 3.2.1 before 3.2.3 sees it |
| `p9_remediation/automated_remediation.py:249` | `"panic:"` is a setup-error signature | a fix that makes the exploit revert via checked arithmetic prints `[FAIL: panic: ...]` and reads as `not-runnable`, not `neutralised` |
| `p9_remediation/semi_automated_remediation.py:740` | `fixInducedHits` and `diffScopedFindings` only reach `regressionRiskNotes` | a new bug introduced by a fix never affects the fix's status |
| `docs/phases/p10-monitoring.md:30, :128, :159` vs `automated_monitoring.py:666` | the docs describe a per-change no-op / diff-audit / re-scope classifier | no such classifier exists; the table is static and every row is `re-scope` |
| `p2_threat_modeling/expected_policies.py:308` | doc-derived policies get `locus=""`, `function=""` | `review_allocation.policy_targets` can never route them to the spec-conformance lane, so the lane the CLAUDE.md calls "the hardest bug class" starts empty |
| `p6_exploit_development/manual_exploit_development.py:395` | `status="proven"` whenever the verdict is `prove-worthy` | a finding can read "proven" with `poc.verified=false`; the 4-signal heuristic, not evidence, set it |
| `p7_severity_triage/severity_proposals.py:135` | `_NO_SIGNALS_INSTRUCTIONS` says "grade it from the finding text itself" | the task carries no finding text |

## 6. Roadmap

Ordered by leverage per unit of work, and by what can be measured before it
is trusted. Each tier is a separate PR.

**Tier 0: plumbing.** `jev.py` client, `JevDecision` model and artefact,
`jev_state` helper, `ToolSpec`, the `coverageLimitations` note, the
`validate` check that every model-origin field has a decision record, and a
bugbench harness flag that runs a filter at a given τ. No consumer yet.

**Tier 1: measurable and load-bearing.**
- 3.8 + 3.10 + 3.19: the true-positive Noul over static-analysis hits, and
  the threat-item pairing. Measured on bugbench. Written to `llmReasoning`
  and the suspicious confidence.
- 2.14 + 2.15 + 2.16 + 2.17: review-queue Score, lane routing, locus risk.
  Measured by where bugbench's labelled bugs sit in the queue.
- 7.2 + 7.1 + 7.10 + 7.14: access level, impact category, condition realism,
  design-vs-impl, and the severity pre-score on the existing task file.
  Measured against judged severities on the contest corpora.
- 7.15: the confidence term, with its weight from the Tier 1 measurements.

**Tier 2: the judgement gaps with no mechanism today.**
- 5.6 + 5.7 counterexample triage (required by the p5 doc, absent in code).
- 6.5 red-team answers (needs a field), 6.10 `requiresBroken` and
  `invariantViolated`, 6.11 refutation pre-score.
- 4.22 lane-convergence mechanism tagging and same-bug pairing, 4.4 the
  attack checklist, 4.9 spec-item enforcement, 4.13 surface-sweep labels,
  4.18 proposal pre-score.
- 2.4, 2.5, 2.10, 2.21, 2.23, 2.26: enforcement, external reads, leaf
  mitigation, policy-to-function, privilege flags, message semantics.
- 9.1, 9.7, 9.10, 9.12: fix matching, causal-path check, incomplete fix,
  root-cause verdict into the status ladder.

**Tier 3: classification hygiene and ranking.** Everything at priority 2 and
3 above, mostly Choice replacements for keyword ladders (0.7, 1.2, 1.3, 1.7,
2.29, 3.4, 6.1, 6.2, 9.6) and Scores for bucket sorts. Cheap individually, and
each removes a class of the FP fixes the issue history is full of.

**Tier 4: runtime.** 10.7 the re-scope classifier, 10.2 monitor selection,
10.12 delta pairing, 10.13 bounty dedup. These are the "decision in
production" shape the model is marketed for, and the only tier where latency
matters.
