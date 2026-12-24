---
type: workflow
title: Reporting and disclosure
description: How Phase 8 prepares, checks and writes the report, fills in prose through an agent, keeps internal ids and secrets out of submissions, and plans disclosure.
tags: [reporting, disclosure, submissions, sarif, immunefi]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-723fd4aa5aede2d38b642924
    resource: repo://src/audit_core/phase_closure.py
  - id: openwiki-source-bff99d6da6e6d24fb33aa55e
    resource: repo://src/audit_core/phases/p8_reporting/automated_report_prep.py
  - id: openwiki-source-cf5a7f33f6d8dd66e7617683
    resource: repo://src/audit_core/phases/p8_reporting/disclosure_embargo.py
  - id: openwiki-source-90561f7403cd38b90e5a0be2
    resource: repo://src/audit_core/phases/p8_reporting/disclosure_policy.py
  - id: openwiki-source-e5d1a020ab3bb37134eab88e
    resource: repo://src/audit_core/phases/p8_reporting/immunefi_reports.py
  - id: openwiki-source-114a10357a10cf75f9010651
    resource: repo://src/audit_core/phases/p8_reporting/manual_report_writing.py
  - id: openwiki-source-3f7f3bb89593bba8306e007b
    resource: repo://src/audit_core/phases/p8_reporting/poc_prose.py
  - id: openwiki-source-0ae8a60310a30017b71f8b50
    resource: repo://src/audit_core/phases/p8_reporting/report_proposals.py
  - id: openwiki-source-6110ae92f10061ef528f6219
    resource: repo://src/audit_core/phases/p8_reporting/semi_automated_report_validation.py
  - id: openwiki-source-f2bc5ae8adbf60f543ce9942
    resource: repo://src/audit_core/phases/p8_reporting/submission_ids.py
  - id: openwiki-source-634c64dc7a4c5c034c9ac889
    resource: repo://src/audit_core/review_diff.py
  - id: openwiki-source-5430da2ca712b2697ccc1ff9
    resource: repo://src/audit_core/sarif.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Reporting and disclosure

Phase 8 turns rated findings into documents for other people. The rules here protect the reader: no secret, no claim without proof, no reference to something the reader cannot see.

## Building the report

| Step | Tool | Result |
|---|---|---|
| 8A Prepare | `report_prep` | Ids by severity (`H-01`, `M-01`), prefilled fields, template for the platform, order, marks for duplicates |
| 8B Check | `report_validation` | Vague causes, unquantified impact, missing fields, common packaging mistakes, platform rules, prepared answers to disputes |
| 8C Write | `report_write` | `report.json` and the rendered report, with a trace from each finding to its proof, invariant and monitor |

`prepare_report_writeups` and `apply_report_writeups` let an agent draft the text of findings and the summary. Only empty fields are filled. What a person wrote stays, also when the report is built again.

The ledger is part of the report: every tool that did not simply run appears under the limits of coverage. The gates for terms, intake and sign-off from p0 are shown too. They do not block the report, but a missing signature is visible.

## Submissions for one finding

`bug_reports` writes one document per finding in the order that Immunefi asks for: title, description, impact, risk, recommendation, references, proof.

- The exploit's source is **in** the document. A triager does not have to clone anything.
- A finding without a runnable proof, or outside the scope, gets **no** document.
- A finding that needs a privileged attacker, or a condition that the audit could not confirm, is marked "needs argument" and never "ready".

Internal ids such as `F-001` or `CAND-002` mean nothing to a judge. They are replaced by a description when the text is complete, in the prose and in the attached test. The result is then read again to find any that slipped through.

The comments and messages in a proof are part of the argument as well. When a claim was withdrawn but the test still prints it, the tool **reports** that and does not change it. Rewriting the label would hide the contradiction. The test should be run again.

## Disclosure

`disclosure` plans who learns what and when.

- Each finding gets a track: coordinated, embargoed or private. Targets with live funds start private and name the safe-harbor clause.
- The embargo is shorter for more severe findings.
- A release gate stays closed until the embargo is over.
- Dates are inputs. The tool does not read the clock, so the same input gives the same plan.

The rules can be changed in `disclosure-policy.json` or `.toml` in the repository. The order of precedence, from low to high: built-in values, platform preset, policy file, explicit arguments. A broken policy file is ignored and the defaults apply.

## SARIF

`audit-core sarif` exports for GitHub code scanning. It joins the hits of p3 with the rated findings of p7 and removes duplicates. The location of a manual finding comes from p4. `review-diff` is the small version for a pull request: it runs the curated detectors on changed files and their importers and ties each finding to a changed line.

## Secrets

Everything that leaves passes a stricter filter than the artifacts do. See [Secrets](proof-and-sandbox.md#secrets).
