---
type: operations
title: Installation, configuration and troubleshooting
description: How to install audit-core, choose an engagement mode, set options by file and environment, run the HTTP server, and solve the most common refusals.
tags: [installation, configuration, environment, engagement-mode, http, troubleshooting]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:36.673Z
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-e67edf8ba864d91c566c3630
    resource: repo://src/audit_core/bytecode_source.py
  - id: openwiki-source-abeb47318a4e708357f40469
    resource: repo://src/audit_core/config.py
  - id: openwiki-source-f2dd61a42ad8d499ba86d6d1
    resource: repo://src/audit_core/engagement_mode.py
  - id: openwiki-source-a5962eff2393ca9d633663fa
    resource: repo://src/audit_core/mcp_http.py
  - id: openwiki-source-5584e76405097ba433b40153
    resource: repo://src/audit_core/mcp_server.py
  - id: openwiki-source-9975aed53c49d75de17f9e83
    resource: repo://src/audit_core/runner.py
generated: { by: "claude-code", at: "2026-12-23T23:59:36.718Z" }
---

# Installation, configuration and troubleshooting

## Installing

```bash
pip install -e .            # the core
pip install -e ".[dev]"     # with tests and linters
```

Further extras are `sim` (economic simulation), `solvers` (z3 and clingo) and `jev` (the [decision model](../integrations/jev.md)). External programs are described under [External tools](../integrations/external-tools.md). For a finished environment with the tools, use the images in `deploy/oci/`.

## Engagement modes

The mode says what kind of work this is, and what is therefore not owed.

```bash
audit-core engagement-mode ./target --mode bounty
```

| Mode | For | Not owed |
|---|---|---|
| `formal` (default) | An audit for a client | Nothing is left out |
| `bounty` | A contest or bug bounty | Client terms, intake, SBOM, estimate, disclosure plan, p10 |
| `pr-diff` | The review of a change; needs `--base` | The same, and the scope sign-off |

An unknown mode leaves nothing out.

## The project file

`.audit-core.toml` in the target. A flag on the command line is stronger, and a built-in value is weaker. A broken file is ignored.

```toml
output-dir = "audit-output"

[coverage]
low-branch = 40.0          # warn below this branch coverage, in percent

[tools]
allow = ["slither"]
deny  = ["mythril"]
```

The rules for disclosure have a file of their own; see [Disclosure](../pipeline/reporting.md#disclosure).

## Environment variables

| Variable | Effect |
|---|---|
| `AUDIT_CORE_PHASE_GATE=off` | No phase-order check for this call |
| `AUDIT_CORE_DIAGNOSTIC=1` | Scratch run: every artifact is marked `diagnostic` |
| `AUDIT_CORE_SANDBOX` | Which commands are sandboxed: `targets` (default), `require`, `auto`, `off` |
| `AUDIT_CORE_SANDBOX_IMAGE` | Container image for the `docker` backend |
| `AUDIT_CORE_SANDBOX_NETWORK=1` | Network for the target's code |
| `AUDIT_CORE_ALLOW_UNTRUSTED_BUILD=1` | Run the target's code without a sandbox. Your risk |
| `AUDIT_CORE_OFFLINE=1` | Do not fetch the original project of a fork |
| `AUDIT_CORE_MEM_LIMIT_MB` | Memory limit for one external tool; `0` for none |
| `AUDIT_CORE_RPC_<chain id>`, `AUDIT_CORE_RPC_URL`, `ETH_RPC_URL` | Endpoints for bytecode, tried in this order |
| `FORK_RPC_URL` | Endpoint for fork tests |
| `AUDIT_CORE_MCP_PHASES`, `AUDIT_CORE_MCP_TERSE` | Start values of the MCP server |
| `AUDIT_CORE_REVIEWER_KEY` | SHA-256 of the key that signs [reviewer decisions](../pipeline/severity-model.md#a-person-decides-modulos-reviewer-inbox) |
| `TYPESAFE_API_KEY` | Turns on Jev, which **sends source code out** |

## The server over HTTP

```bash
audit-core-mcp --http --workspace /work --clients clients.json
```

`--clients` and `--workspace` are required. The clients file maps the SHA-256 of a token to a name. It must not be readable by everyone:

```json
{"<sha256 of the token>": {"client_id": "techne"}}
```

Without TLS the server accepts only this machine. For others, give `--cert`, `--key` and `--client-ca` together. Each option has a variable: `AUDIT_CORE_HTTP_HOST`, `AUDIT_CORE_HTTP_PORT`, `AUDIT_CORE_HEALTH_PORT`, `AUDIT_CORE_WORKSPACE`, `AUDIT_CORE_CLIENTS_FILE`, `AUDIT_CORE_TLS_CERT_FILE`, `AUDIT_CORE_TLS_KEY_FILE` and `AUDIT_CORE_TLS_CLIENT_CA_FILE`.

A client sends its target first:

```bash
git bundle create target.bundle --all
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/x-git-bundle" \
     --upload-file target.bundle http://127.0.0.1:8350/targets/my-target
```

The answer contains the path to use as `repo`. An upload may have 256 MiB and unpack to 2 GiB. `DELETE` on the same address removes the target.

The image is built from `deploy/oci/`. The steps for the Oikos cluster are in `deploy/oikos/README.md`.

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| A tool is refused because an earlier phase is open | The [phase-order gate](../pipeline/phases.md#the-phase-order-gate) | `phase-status` shows the open tools. Run or waive them |
| "unmet preconditions for …" | An earlier artifact is missing or incomplete | Run the command that the message names |
| An `apply-…` command ends with exit status 2 | The artifact to change does not exist | Run the step that writes it, then apply again |
| `incomplete` in an artifact, and `validate` fails | It was made with inputs missing | Produce the inputs, then run the step again |
| The target's code is refused: no sandbox | No working backend | Install `bubblewrap` or name a sandbox image |
| `forge` cannot download a compiler or a dependency | The sandbox has no network | Fetch them before, outside, or allow the network for this run |
| `skippedReason` everywhere in p3 | Analyzers are missing or broken | `audit-core tools` |
| All detector rows are empty | No file was in scope | Check `inScope` in `scope.json` |
| An exploit passes but the finding is not validated | A [gate](../pipeline/proof-and-sandbox.md#the-three-gates) failed or is `unknown` | Read the gate's reason in the exploit validation |
| MCP tools are missing | Another phase is selected | `set_phase` or `list_tool_groups` |
| A tool was ended by the system | It used more than its share of memory | Raise `AUDIT_CORE_MEM_LIMIT_MB`, or give it a smaller scope |
| `<pack>-…` is unknown | The pack is not installed | See [Ecosystem packs](../integrations/ecosystem-packs.md) |
