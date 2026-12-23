---
description: Full audit for a non-EVM ecosystem (Solana, Cairo, Move, CosmWasm, ink!, Soroban, Stylus, Sway, TON, Cardano) via the audit-core pack + reused severity/report pipeline
argument-hint: <ecosystem> <path-to-target-repo>
---

Audit a **non-EVM** target using the matching **audit-core ecosystem pack**, then flow its findings through the reused severity → report pipeline.

**Ecosystem + target:** $ARGUMENTS — e.g. `cairo ./my-starknet-repo`. Supported packs: `solana`, `cairo`, `move`, `cosmwasm`, `ink`, `soroban`, `stylus`, `sway`, `ton`, `cardano`. (For EVM/Solidity use `/audit`.) Output: `audit-output/<pack>/`, then `p6_…`/`p7_…`/`p8_…`.

The pack steps are **CLI subcommands** (`<pack>-*`), not MCP tools — run them via Bash: `audit-core <pack>-<verb> <repo>` (if the `audit-core` console script isn't on PATH, use `PYTHONPATH=src python3 -m audit_core.cli <pack>-<verb> <repo>`). The bridge and everything downstream are MCP tools. Every step degrades gracefully when a binary is missing — note skips, don't stop.

The packs come from the `audit-packs` repository. If `audit-core <pack>-doctor` is an unknown command, install it (`pip install -e ../audit-packs`) before anything else.

1. `<pack>-doctor` — which pack tools are installed (sets expectations for what will run vs. degrade).
2. `<pack>-fingerprint` — parse the pack's interface / IDL / modules, program identifiers, entry points.
3. `<pack>-threat-model` — the pack's vuln taxonomy + threat model for this target.
4. `<pack>-detect` — run the pack's detectors → writes `audit-output/<pack>/findings.json`.
5. `<pack>-exploit-gen` — PoC scaffolds for the flagged findings. Also run `<pack>-dynamic` / `<pack>-prove` / `<pack>-fuzz-gen` where the pack supports them (check `<pack>-doctor`).
6. **`pack_bridge(pack="<pack>", repo=…)`** (MCP) — turn `<pack>/findings.json` into p4 findings and p6 **candidates**. A detector hit is never a validated finding.
   Then, for each candidate worth proving, write a PoC and run **`pack_verify`**: it executes the test itself and issues the receipt that puts the finding into `validated-findings.json`. What has no receipt stays unproven.
7. Continue on the shared pipeline via MCP: `/severity` (p7 calibration, `severity-analyst`) → `/report` (p8, `report-writer`). `/remediate` and `/monitor` also apply.

Read `audit-output/<pack>/findings.json` and the bridged `validated-findings.json`. Report the pack-detected findings by category/severity, then the calibrated severities and the report path. Call out any pack step that degraded due to missing tooling.
