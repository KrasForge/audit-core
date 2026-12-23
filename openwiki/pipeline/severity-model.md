---
type: concept
title: Severity and confidence
description: How Phase 7 derives a severity from impact, platform rules and chains, how the confidence score is composed, and how a person or agent makes the final decision.
tags: [severity, confidence, code4rena, sherlock, immunefi]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-d808d87399771d30a55c7488
    resource: repo://src/audit_core/confidence.py
  - id: openwiki-source-86c4d237f6e2e227481e8fae
    resource: repo://src/audit_core/exploit_chaining.py
  - id: openwiki-source-e6c1d988718c8333e81568a8
    resource: repo://src/audit_core/phases/p7_severity_triage/automated_severity_prep.py
  - id: openwiki-source-50e10d1c1aa4128d46651943
    resource: repo://src/audit_core/phases/p7_severity_triage/manual_severity_judgment.py
  - id: openwiki-source-a752557751f772fc089d082c
    resource: repo://src/audit_core/phases/p7_severity_triage/semi_automated_calibration.py
  - id: openwiki-source-4b37e0afdcfa29ad25482ed9
    resource: repo://src/audit_core/phases/p7_severity_triage/severity_proposals.py
  - id: openwiki-source-52ca5077d07864b1497454b9
    resource: repo://src/audit_core/severity_rubrics.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Severity and confidence

Phase 7 answers two separate questions about a finding. **Severity**: how bad is it if it is true? **Confidence**: how sure are we that it is true? Severity follows the rules of the platform. Confidence follows the evidence.

## Four steps

1. **`severity_prep`** maps the classification to an impact and a typical severity, answers the platform's questions from the data, and applies its rules.
2. **`severity_calibration`** suggests a severity, finds chains, and warns about common mistakes.
3. **`severity_triage`** writes the records in `triaged-findings.json`.
4. **`prepare_severity_decisions`** gives an agent the signals for each finding. **`apply_severity_decisions`** merges its `finalSeverity` and `justification`. It never replaces a final severity that a person has set.

Step 3 must run before step 4.

## The starting point

| Classification | Typical severity |
|---|---|
| Theft | Critical |
| Insolvency, permanent freeze, governance capture, replay | High |
| Temporary freeze, dilution, oracle abuse, denial of service, broken trust assumption | Medium |
| Misconfiguration, information leak | Low |

Three general limits then apply on every platform:

- Low confidence limits a High or Critical to Medium. If the threat model itself puts the affected value at High or above, this limit is not used.
- An attack that needs a privileged role is limited to Medium.
- Damage to a single user limits Critical to High.

The word "attacker" does not show that anyone can attack. A finding counts as open to everyone only when the text says so.

## Platform rules

The tables of impact and likelihood are data, in `json/severity_rubrics.json`, with a version. The label sets differ:

| Platform | Difference |
|---|---|
| Code4rena, CodeHawks | No Critical and no Low. Critical becomes High, and everything below Medium goes to QA |
| Sherlock | Only High and Medium count. Anything lower is invalid |
| Cantina, Immunefi, private | The full scale |

Sherlock also demands a minimum loss: by default 0.01 % of the affected funds and 10 dollars for Medium, and 1 % and 10 dollars for High. The limit is used only when the loss is known, and it can be changed through `params["sherlock"]`.

All tools order severities by one ladder: Critical, High, Medium, Low, QA, Gas, Informational, Invalid. Gas is a deliverable of its own on some platforms.

## Chains

Two harmless findings can be one serious attack. `exploit_chaining.py` holds the vocabulary that p6 and p7 share: an *enabler* opens a door, an *extractor* takes something, everything else is a *pivot*. Two findings are linked only if they touch the same code.

The severity of a chain:

- A conditional or privileged problem, combined with a loss that anyone can cause, becomes **Critical**.
- Two or more findings of Medium or above that share state raise the result by one step.
- A chain of Low findings stays Low.
- A finding that the platform put below its reporting limit stays there.

## The confidence score

The score is between 0 and 1 and combines three kinds of evidence:

| Evidence | Weight | High when |
|---|---|---|
| Detection | 0.40 | A person or several detectors reported it |
| Validation | 0.40 | p5 reproduced it, or a real exploit exists |
| Economics | 0.20 | p6 shows that the attack pays |

The parts are combined with a weighted geometric mean, so one weak part pulls the whole down. A kind that was **not observed** is left out and is not counted as zero. If more than one kind is strong (0.70 or above), a small bonus is added, 0.18 at most.

From 0.66 the band is high, from 0.40 medium, below that low. A person's `confidenceOverride` always wins.

A test that p5 ran and that did not reproduce the finding lowers the score. Having some text in the proof field does not raise it.

The answer of the [Jev model](../integrations/jev.md) has a weight of 0 until it has been measured.
