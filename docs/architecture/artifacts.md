---
type: architecture
title: Artifacts and their contracts
description: Where audit-core writes its output, how artifacts are read and written, how missing input is made visible, and how validate, doctor and the run manifest check a finished run.
tags: [artifacts, schema, validation, redaction, reproducibility]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-9daa015daed32a9ff26b12f9
    resource: repo://src/audit_core/artifact_io.py
  - id: openwiki-source-fc71d208ff45e7d222830ef4
    resource: repo://src/audit_core/artifact_redaction.py
  - id: openwiki-source-c31ab1efa948136b0a832724
    resource: repo://src/audit_core/cli.py
  - id: openwiki-source-b08b59ba6c98c686091d493a
    resource: repo://src/audit_core/doctor.py
  - id: openwiki-source-562aa791253f04998e8c73e8
    resource: repo://src/audit_core/manifest.py
  - id: openwiki-source-773e4935b1a687ae96b26af5
    resource: repo://src/audit_core/output_location.py
  - id: openwiki-source-4b763bae1b889fa68fa4571e
    resource: repo://src/audit_core/phase_inputs.py
  - id: openwiki-source-ced26e4f93d2ddfc8de32d44
    resource: repo://src/audit_core/phases/p3_automated_triage/_sa_merge.py
  - id: openwiki-source-2ca2e57ccd6f6e5cf0bd5973
    resource: repo://src/audit_core/prerequisites.py
  - id: openwiki-source-397c2d5ff289e34b51ca7fb8
    resource: repo://src/audit_core/validate.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Artifacts and their contracts

An artifact is a JSON file that one tool writes and later tools read. All state of an audit is in these files.

## Where they are

```
<repo>-audit-output/
  phase-ledger.json          which tool ran, was skipped, degraded or waived
  run-manifest.json          versions, commit, tools present, artifacts written
  p0_scoping/ … p10_monitoring/
```

The folder lies beside the target. It used to lie inside, and tools that walked the target then analysed audit-core's own output and counted contracts twice. `--output-dir` and the `output-dir` key in `.audit-core.toml` override the place. A target whose `audit-output/` already holds a run keeps using it, so an audit in progress does not move.

## Reading

Artifacts have a dataclass in `models.py` and a template under `json/<phase>/`. `load_artifact` reads a file through its dataclass.

- **Lenient** is the default: unknown keys are dropped and missing keys get their default.
- **Strict** raises `ArtifactSchemaError` on an unknown key.
- `schema_report` lists unknown and missing keys as data, for a caller that wants to warn.

## Writing

Every write goes through `artifact_io`. A test fails when package code calls `.write_text` directly. Two things happen there:

1. **Secrets are masked** in data and prose files. Generated source such as `.sol` is left alone, because a change there would change what a test does. The details are in [Proof gates and the sandbox](../pipeline/proof-and-sandbox.md#secrets).
2. **The file is replaced whole.** The text goes to a temporary file in the same folder, is flushed to disk, and then takes the place of the old file. A reader sees the old version or the new one, never half of one.

Several p3 tools share `static-analysis.json`. Each owns the rows with its tool name. A second run replaces its own rows and leaves the others.

## When input is missing

Each consumer declares its inputs in `phase_inputs.py`, together with what to do when a required one is absent:

| Mode | Used for | Effect |
|---|---|---|
| `refuse` | Steps that turn findings into numbers or text that people act on: severity, report | An error that names the command to run |
| `degrade` | Steps that build a map: review preparation, threat lanes | It runs and writes an `incomplete` block into its artifact |
| `none` | Producers without any upstream input | Nothing to check |

The `incomplete` block names what was missing and which command produces it. It is inherited: a step that reads a stamped artifact is stamped too. `validate` fails while a stamp remains. `--allow-incomplete-upstream` turns a refusal into a warning, but the stamp stays.

An `apply_*` step without the artifact it merges into stops with exit status 2, or with a tool error over MCP. Otherwise the agent's answers would match nothing and disappear while the run looks finished.

## Checking a run

| Command | Question |
|---|---|
| `audit-core validate <output>` | Does each artifact have the right shape, and do the known cross-phase rules hold? |
| `audit-core doctor <output>` | Do ids resolve across phases, are findings read downstream, and is an empty file really a clean result? Red problems give a non-zero exit |
| `audit-core manifest` | Which version, commit and tools produced this run? `run` writes it at the end |

The templates fix only the top level of a file. Lists in them are empty on purpose, so that a fresh folder does not look like a finished audit. The shape of the elements is in the dataclasses.
