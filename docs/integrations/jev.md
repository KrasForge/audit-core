---
type: integration
title: The Jev decision model
description: The optional non-generative model that answers typed questions about code, the limits on how its answers may be used, and the numbered map of decisions per phase.
tags: [jev, typesafe, decision-model, privacy, calibration]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:36.673Z
sources:
  - id: openwiki-source-d808d87399771d30a55c7488
    resource: repo://src/audit_core/confidence.py
  - id: openwiki-source-56ca8405ecc832bb7fe12b79
    resource: repo://src/audit_core/jev_questions.py
  - id: openwiki-source-fe3af6ffa1897acfd3565102
    resource: repo://src/audit_core/jev_state.py
  - id: openwiki-source-8b1a77b8992fa843b5f30a1e
    resource: repo://src/audit_core/jev.py
  - id: openwiki-source-397c2d5ff289e34b51ca7fb8
    resource: repo://src/audit_core/validate.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# The Jev decision model

Comments in the source refer to this page by section (§2.5) and by row (4.9). Keep the numbers when you change the text.

## 1. What it is for

audit-core decides many small things with a keyword or a regular expression: is this file a test, who may call this function, are these two hits the same bug? Jev, a model from TypeSafe, can answer such questions by reading the code.

It is **not generative**. It gets a state and typed questions and returns probabilities:

| Type | Answer |
|---|---|
| Noul | The probability that a statement is true |
| Choice | One label from a closed list, with a confidence |
| Score | A level on an ordered scale |

It is **off by default**. It needs the variable `TYPESAFE_API_KEY` and the extra package (`pip install -e ".[jev]"`). Without both, no request is made and the output is byte for byte the same as without this feature.

> **It sends source code of the target to another company.** Check that your engagement allows this before you set the key.

## 2. The design

### 2.1 One client, one record

`jev.py` is the only place that talks to TypeSafe. Each answer is written to `jev-decisions.json` with the question, the probability, the model version, a digest of the state and the field it was used for. That field carries the id of the decision under `jev`. `validate` checks that every id exists.

### 2.2 The state

`jev_state.py` puts together what the model sees: the function's body, the contract's declarations without bodies, and facts that the caller names. The state is redacted first. A state above 120,000 characters is not sent at all. A shortened text would give a confident answer about code that the model never saw.

### 2.3 Signals, not verdicts

A probability may order a list, flag a row, or fill an empty field. A Choice may replace a keyword's guess when it is confident enough, and the old guess stays beside it as `heuristicValue`. What a person or agent wrote is never replaced.

### 2.4 Three states

"Not measured" must not become "no". An uncertain answer is recorded as `unknown`. By default, a Noul is yes from 0.7 and no up to 0.3, and a Choice needs a confidence of 0.7.

### 2.5 What the model must never override

These are measured or proved. An answer can stand beside them but never replace them:

- the result of an exploit run, `poc.verified` and measured balances
- executed steps of an exploit chain, and results of solvers
- the profitability ledger's `determined` and `flagged`
- compiler comparisons of storage layouts, and results of the regression suite
- the state of vendored code, commit signatures, and the match with deployed bytecode
- anything that may be a secret: to ask whether a text is a secret is to leak it

`validate` reports an error when a decision names one of the measured p6 fields as its target.

### 2.6 Cost

All questions about one state go into one request, and up to eight requests run at once. Raw answers are cached in `jev-cache/`, so a second run sends nothing. Confidentiality is the real cost.

### 2.7 Calibration before trust

An answer gets no weight in a formula until it has been measured on known bugs. `bugbench --jev-field` does this. Until then its weight in the [confidence score](../pipeline/severity-model.md#the-confidence-score) is 0.

### 2.8 The consumer pattern (as built)

Every use has the same five steps:

```python
if jev.enabled():                                    # 1. off: nothing changes
    state = function_state(repo, file, name)         # 2. code as state
    if "skippedReason" not in state:
        result = jev.ask(state, questions,           # 3. all questions in one request
                         output_dir=out, phase="p7", consumer="…#findings[3]")
        answer = result.get("accessLevel")
        if answer is not None:
            label = jev.choice_label(answer)         # 4. unsure means "unknown"
            if not row.accessLevel and label != "unknown":
                row.accessLevel = label
            row.jev = {"accessLevel": answer.record(heuristicValue=old)}  # 5. on the record
```

The heuristic always runs first. `jev.ask_many` handles many states at once.

## 3. The per-phase map

This is the numbered list of decisions for which a typed question fits. It is the design. Whether a row is in use, and its exact wording, is in the code: `jev_questions.py` for questions that several phases share, and one module per phase for the rest.

### 3.0 Phase 0: scoping

| Row | Decision | Type |
|---|---|---|
| 0.1 | Which upgrade patterns are present | Noul each |
| 0.2 | Is this file audited target code | Noul |
| 0.3 | Is this file an earlier audit, and whose | Noul, Choice |
| 0.4 | Does a link lead to an earlier audit | Noul |
| 0.5 | Severity and status of an earlier finding | Choice |
| 0.6 | Is this a known issue that the sponsor declared | Noul |
| 0.7 | Type of protocol | Choice |
| 0.8 | Zero-knowledge or heavy mathematics | Noul |
| 0.9 | Complexity of a segment | Score |
| 0.10 | Does a change in vendored code matter for security | Noul |
| 0.11 | Kind of a deployed address | Choice |
| 0.12 | Include, exclude or review a dependency | Choice |
| 0.13 | Are specification, diagram and threat model there | Noul each |
| 0.14 | Suggested answers for the questionnaire | Choice, Noul |
| 0.15 | Trust level of an actor | Choice |

### 3.1 Phase 1: fingerprinting

| Row | Decision | Type |
|---|---|---|
| 1.1 | Source, test or dependency | Choice |
| 1.2 | Category of the protocol | Noul each |
| 1.3 | Which ERC standards apply | Noul each |
| 1.4 | Upgrade model, as in 0.1 | Noul each |
| 1.5 | How the system is composed | Choice, Noul |
| 1.6 | Actor behind a modifier or role | Choice |
| 1.7 | Trust level of the actor | Choice |
| 1.8 | Is a function really protected | Noul |
| 1.9 | Token compatibility of a function | Choice |
| 1.10 | Custody, accounting model, rounding, ordering exposure | Choice, Noul |
| 1.11 | Does a dependency's bug family apply at a call | Noul |
| 1.12 | Does the code keep a documented promise | Choice |
| 1.13 | Matching fork base, kind and risk of a change | Choice, Score |
| 1.14 | Most important entry points | Score |
| 1.15 | Is a value sink intended | Noul |
| 1.16 | Kind of a test, untested paths | Noul |

### 3.2 Phase 2: threat modeling

| Row | Decision | Type |
|---|---|---|
| 2.1 | Boundary template for an actor, and its risk | Choice, Score |
| 2.2 | Is a dependency a boundary at run time | Noul |
| 2.3 | Bug classes for a boundary | Noul each |
| 2.4 | Is an assumption enforced in the code | Noul, Choice |
| 2.5 | Kind, validation and risk of an external read | Choice, Noul, Score |
| 2.6 | Which unusual token behaviours matter | Noul each |
| 2.7 | STRIDE elements of a boundary | Noul each |
| 2.8 | Protocol type for the attack tree | Noul each |
| 2.9 | Feasibility of a leaf | Score |
| 2.10 | Is a leaf blocked, and by what | Noul, Choice |
| 2.11 | Test strategy, weakest actor, profit | Choice, Noul |
| 2.12 | Does a guard close a finding | Noul |
| 2.13 | Is an adversary plausible | Noul |
| 2.14 | Priority of an entry point | Score |
| 2.15 | Boost for untested or complex code | Score |
| 2.16 | Review lanes for a place | Noul each |
| 2.17 | Risk and hours for a place | Score |
| 2.18 | Does an invariant template apply | Noul |
| 2.19 | Is an actor confirmed, and how strong is its power | Noul, Score |
| 2.20 | Does an expression match its description | Noul |
| 2.21 | Is a sentence a rule, and which function implements it | Noul, Choice |
| 2.22 | Is a known pattern relevant here | Noul |
| 2.23 | Dangers of a privilege | Noul |
| 2.24 | Does a hypothesis apply, and how to test it | Noul, Choice |
| 2.25 | Matching after triage | Noul |
| 2.26 | Delivery guarantees of a message | Noul |
| 2.27 | Which ledger backs which asset | Choice |
| 2.28 | Is a state transition intended | Noul |
| 2.29 | Classes in the assumption ledger | Choice |
| 2.30 | Is an invariant worth an expression | Noul, Choice |

### 3.3 Phase 3: automated triage

| Row | Decision | Type |
|---|---|---|
| 3.1 | One severity scale for all tools | Choice |
| 3.2 | Which rule categories to use | Noul each |
| 3.3 | Is a hit in target code, as in 0.2 | Noul |
| 3.4 | DASP category | Choice |
| 3.5 | Are two hits the same bug | Noul |
| 3.6 | Test code or known false alarm | Noul |
| 3.7 | Style or security | Noul |
| 3.8 | Confirmed, suspicious or dismissed | Choice |
| 3.9 | Confidence of a suspicious hit | Noul |
| 3.10 | Which threat supports a hit | Noul |
| 3.11 | Weight of a promotion | Score |
| 3.12 | False alarm because of the context | Noul |
| 3.13 | Accepted behaviour by specification | Noul |
| 3.14 | Promotion by rule | Choice |
| 3.15 | Priority in the review queue | Score |
| 3.16 | Order of the combined queue | Score, Noul |
| 3.17 | Importance of a blind spot | Choice |
| 3.18 | Similarity to a known exploit | Noul, Score |
| 3.19 | Is a hit a true positive | Noul |

### 3.4 Phase 4: manual review

| Row | Decision | Type |
|---|---|---|
| 4.1 | Lanes for this target | Noul each |
| 4.2 | Is a function guarded, and by what | Noul, Choice |
| 4.3 | Order of the leads | Score |
| 4.4 | Which attack goals matter for a contract | Noul each |
| 4.5 | Does a finding cover a risk cluster | Noul |
| 4.6 | Missing protection against ordering attacks | Noul, Choice |
| 4.7 | Role of an accounting variable | Choice |
| 4.8 | Accounting across contracts | Choice, Score |
| 4.9 | Is a point of the specification enforced | Noul |
| 4.10 | Status of a documented invariant | Choice, Score |
| 4.11 | Danger in a life-cycle state | Noul, Choice, Score |
| 4.12 | Danger in an asynchronous flow | Choice, Score |
| 4.13 | Labels of the surface sweep | Noul, Choice |
| 4.14 | Order of the surface sweep | Score |
| 4.15 | Structural facts of a function | Noul |
| 4.16 | Lane for a fact or lead | Choice |
| 4.17 | Order inside a lane | Noul, Score |
| 4.18 | Priority of a proposal task | Score |
| 4.19 | Fields of a proposal that need a judgment | Choice, Score, Noul |
| 4.20 | Does a proposal repeat a finding | Noul |
| 4.21 | Is an untested invariant worth an expression | Noul, Choice |
| 4.22 | Mechanism of a finding, and same-bug pairs | Noul, Choice |

### 3.5 Phase 5: dynamic analysis

| Row | Decision | Type |
|---|---|---|
| 5.1 | Is an invariant worth testing | Noul, Choice |
| 5.2 | Which kind of test | Choice |
| 5.3 | Order and duplicates of invariants | Score, Noul |
| 5.4 | Priority for fuzzing | Score |
| 5.5 | Order of proof attempts | Score |
| 5.6 | Real breach or fault of the test | Choice |
| 5.7 | Meaning of a forge result | Choice |
| 5.8 | Certain or possible violation, empty proof | Noul |
| 5.9 | Same result twice | Noul |
| 5.10 | Which finding a violation belongs to | Choice |
| 5.11 | Which run tested an invariant | Choice |
| 5.12 | Whom a rounding favours | Choice |
| 5.13 | Severity of a gas problem | Score |
| 5.14 | Mutant without effect, disagreement of methods | Choice, Noul |

### 3.6 Phase 6: exploit development

| Row | Decision | Type |
|---|---|---|
| 6.1 | Class of the exploit | Choice |
| 6.2 | Required actor and privilege | Choice |
| 6.3 | Order of candidates | Score |
| 6.4 | Is a flash loan available | Noul |
| 6.5 | Answers to the red-team checklist | Noul each |
| 6.6 | Can the attack be repeated | Choice |
| 6.7 | Is a candidate worth a proof | Choice, Score |
| 6.8 | Is a runnable exploit impossible | Noul |
| 6.9 | Economic outcome | Choice |
| 6.10 | Fields for the author | Choice, Noul |
| 6.11 | Which conclusions to refute | Noul, Score |
| 6.12 | Role and links in a chain | Choice, Noul |
| 6.13 | Order and visibility of a chain | Score |
| 6.14 | Governance token, trusted parties, units | Noul, Choice |

### 3.7 Phase 7: severity

| Row | Decision | Type |
|---|---|---|
| 7.1 | Impact and typical severity | Choice, Score |
| 7.2 | Who can reach the bug | Choice |
| 7.3 | Who is harmed | Choice |
| 7.4 | Suggested triage answers | Noul |
| 7.5 | Link to the threat model | Noul, Score |
| 7.6 | Can two findings be chained | Noul |
| 7.7 | Simple confidence signals | Noul |
| 7.8 | Axes of Cantina's matrix | Score, Noul |
| 7.9 | Duplicate or known issue | Choice, Noul |
| 7.10 | Refuted, realistic, or design against code | Noul, Choice |
| 7.11 | Common calibration mistakes | Noul each |
| 7.12 | Duration, kind of record, duplicates | Choice |
| 7.13 | Conflict with an assumption | Noul |
| 7.14 | Suggested severity | Choice |
| 7.15 | One more signal for the confidence score | see §2.7 |

### 3.8 Phase 8: reporting

| Row | Decision | Type |
|---|---|---|
| 8.1 | Low value, duplicate, order within a tier | Noul, Choice, Score |
| 8.2 | Completeness and packaging | Noul each |
| 8.3 | Likely objection | Noul each |
| 8.4 | Privilege, escalation, unproved condition | Choice, Noul |
| 8.5 | Class of a finding | Choice |
| 8.6 | Does a chain raise the severity | Noul |
| 8.7 | Order of themes in the summary | Score |

### 3.9 Phase 9: remediation

| Row | Decision | Type |
|---|---|---|
| 9.1 | Does a commit repair the cause | Noul |
| 9.2 | Meaning of an unclear exploit run | Choice |
| 9.3 | Did the fix break a test | Noul |
| 9.4 | Readiness for operation | Noul |
| 9.5 | Bug class for the knowledge base | Choice |
| 9.6 | Kind of fix, repair or mitigation | Choice |
| 9.7 | Is a fix suspicious | Noul |
| 9.8 | Risk of a repeated pattern | Score |
| 9.9 | Is a storage layout safe | Choice |
| 9.10 | Is a fix incomplete | Noul |
| 9.11 | Is a new hit a real bug | Noul |
| 9.12 | Judgment on the root cause | Choice |
| 9.13 | Does an automatic fix apply | Noul |
| 9.14 | Which guard closes a finding, in which order | Noul, Score |

### 3.10 Phase 10: monitoring

| Row | Decision | Type |
|---|---|---|
| 10.1 | Severity of a monitor | Score |
| 10.2 | Which invariants become monitors | Choice, Score |
| 10.3 | Is an event relevant for security | Noul |
| 10.4 | Which known findings to watch | Noul, Score |
| 10.5 | Does a pause cover the paths of funds | Noul |
| 10.6 | Escalation level | Choice |
| 10.7 | What a change needs: nothing, review, audit, new scope | Choice |
| 10.8 | Which runbooks apply | Noul |
| 10.9 | Tier of a threshold, never the number | Score |
| 10.10 | Event and key of an exploit pattern | Choice |
| 10.11 | Does a monitor cover a flow | Noul, Score |
| 10.12 | Same finding in two versions | Noul, Choice |
| 10.13 | Does a bounty report repeat a finding | Noul |

## 4. Not a fit

The model cannot write. Expressions of invariants, exploits, causes, impact, report text and runbooks stay with the agent. It also does not extract numbers such as the funds at risk. It can only say which of these tasks deserves attention first.
