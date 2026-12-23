---
type: architecture
title: CLI and MCP tool surfaces
description: How the command line and the MCP server expose the same analysis, how set_phase narrows the tool list per session, what terse mode returns, and how the HTTP server decides who may call.
tags: [cli, mcp, set-phase, terse, http]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-c31ab1efa948136b0a832724
    resource: repo://src/audit_core/cli.py
  - id: openwiki-source-a5962eff2393ca9d633663fa
    resource: repo://src/audit_core/mcp_http.py
  - id: openwiki-source-89a25ac9c18e298db435c102
    resource: repo://src/audit_core/mcp_phases.py
  - id: openwiki-source-5584e76405097ba433b40153
    resource: repo://src/audit_core/mcp_server.py
  - id: openwiki-source-9ba79d12d892733f01c268a8
    resource: repo://src/audit_core/mcp_worker.py
  - id: openwiki-source-ffe4739273bfb42b797454cc
    resource: repo://src/audit_core/phase_surface.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# CLI and MCP tool surfaces

audit-core has 275 core CLI subcommands and 276 MCP tools. Installed [ecosystem packs](../integrations/ecosystem-packs.md) add their own subcommands. The two surfaces run the same code. A subcommand is written with dashes (`scope-recon`) and its tool with underscores (`scope_recon`).

To see the lists, use `audit-core --help` and the MCP tool `list_tool_groups`. They come from the running program and cannot be out of date.

## One table row per detector

The uniform detectors are not written out as functions. Each has one row in `_SCAN_SPECS` for the CLI and one in `_SCAN_TOOL_SPECS` for the server. Both entry points generate the handler from the row. A test fails when one of the rows is missing.

## Phase gating

An agent does not need every tool at once. `set_phase("p4")` narrows the list to that phase and the `core` utilities.

- **Groups.** A tool's group comes from the words "Phase N" at the start of its description. Without them it is `core`, which is always visible. The detectors of p3 have groups of their own by subject: `p3-scan:core`, `p3-scan:erc`, `p3-scan:aa` and `p3-scan:crypto`.
- **Wrong names are refused.** An unknown selector returns an error and changes nothing. Earlier it hid almost every tool and looked like a phase without work.
- **Per session.** A call is judged against the phase of its own session. The advertised list is shared by all sessions, so it shows the union of their phases.
- **Recorders stay.** `add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate` and `add_untested_invariant` are never hidden. Losing one in the middle of a review would lose the reviewer's work.
- **Two phases for one loop.** The refutation tools belong to p6 and are also visible in p4, where the list of findings to refute is written.

Narrowing the list is not the same as the [phase-order gate](../pipeline/phases.md#the-phase-order-gate). `set_phase` decides what you see. The gate decides what may run, and `set_phase` returns a warning when an earlier phase is still open.

## Which detectors one call covers

`scan_all` runs the curated detectors in one call and accounts for each of them. The standalone passes are not part of it: `code_hygiene_scan`, `conservation_scan`, `effect_scan`, `interval_scan`, `pause_coverage_scan`, `process_defect_scan`, `spec_conformance_scan`, `taint_scan` and `vyper_scan` stay open until each is run or waived. `pragma_scan` was demoted after a measurement and is owed by nobody. See [Source-level detectors](../pipeline/detectors.md).

## Terse mode

With `set_verbosity("terse")`, `--terse` or `AUDIT_CORE_MCP_TERSE=1`, a tool returns counts and an `audit://<name>` link. The full artifact is on disk as always. Read it through the link when you need single findings. The shipped `.mcp.json` turns this on.

A tool's return is limited to its own result even when several tools share the file. No tool reports a skip that belongs to another one.

## Transports

**Standard input and output** is the default. The caller is the user who started the server and may name any path that user can read.

**HTTP** (`audit-core-mcp --http`, port 8350) is for other services. There the server decides four things itself:

| Question | Answer |
|---|---|
| Who calls? | A bearer token, checked against a file of SHA-256 digests. Mutual TLS as well, unless the server listens on this machine only |
| Which files? | Only those inside the workspace, after links are resolved. `file:` addresses are refused |
| How does a target get in? | `PUT /targets/<name>` with a git bundle or a tar archive. An archive that contains `.git` is refused, because its configuration could name programs that git starts |
| Is it alive? | `/health` answers from its own thread, also during a long run |

All tools run in one worker thread, one after another. They share files and change the environment while a build runs, so two at a time would disturb each other. The server itself keeps answering meanwhile.

The settings are on the [configuration page](../operations/configuration.md#the-server-over-http).
