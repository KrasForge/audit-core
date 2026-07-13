---
description: Validate audit artifact schemas + cross-phase integrity (audit-core validate)
argument-hint: <path-to-target-repo>
---

Validate the `audit-output/` artifacts using the **audit-core** MCP tools.

**Target repo:** $ARGUMENTS (ask if empty). Checks `audit-output/`.

Run `validate`. It checks every phase artifact against its schema and verifies cross-phase integrity (later phases reference earlier findings/IDs consistently). Run it **between phase groups**, or before assembling the report, so a malformed artifact can't silently poison downstream phases.

Report any schema or cross-phase errors with the offending file and field, and confirm which artifacts passed. If clean, proceed; if not, re-run the phase that produced the bad artifact.
