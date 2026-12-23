# What v2 guarantees

These rules hold in code, whatever the agent does. This page says what each one does, how to work with it, and
what it does not cover.

| Rule | Enforced by |
|---|---|
| No validated finding without a mechanical proof | `validation_gate.py`, `phases/p6_exploit_development/poc_gate.py`, `pack_receipt.py` |
| An `apply` step without its input fails | `prerequisites.py` |
| Secrets are removed before a file is written | `artifact_io.py`, `artifact_redaction.py` |
| The target's code runs confined | `confinement.py`, `runner.py` |
| An invariant is executable or it is reported as dropped | `invariant_repairs.py`, `handler_coverage.py` in p5 |

## A finding needs a proof

An exploitable finding enters `p6_exploit_development/validated-findings.json` only when its Foundry PoC passes and
then passes each gate:

- **Lint.** No `vm.store`, `vm.etch` or `vm.ffi`, no prank of a privileged role unless the finding is declared as
  trusted-admin, and no `deal` above the attacker capital in `economic-modeling.json`.
- **Counterfactual.** Put the attack between `// --- ATTACK START ---` and `// --- ATTACK END ---`. audit-core
  removes that block and runs the test again. The final assertion must now fail.
- **Fork.** A fork test pins a block number, and the pool it borrows from held that much at that block.

Otherwise the finding needs a carve-out (`informational`, `qa_gas` or `trusted_admin_design`) with its reason, or it
stays `unproven`. A finding from a non-EVM pack is a candidate until `pack-verify` has run its PoC and signed a
receipt.

## An apply step fails without its input

Every `apply_*` tool checks that its input exists and is valid. If not, it raises
`MissingPrerequisiteArtifactError`, the CLI exits non-zero, and the message names the command to run first.

## Target code runs confined

`forge`, `hardhat`, `slither`, `halmos` and package managers execute code from the target. They run in Bubblewrap,
in `sandbox-exec` on macOS, or in Docker. They see the repository and the toolchains, not the rest of your home, and
they have no network unless the command fetches dependencies or uses a fork.

| Variable | Effect |
|---|---|
| `AUDIT_CORE_SANDBOX` | Unset: confine every tool that runs target code, and refuse to run it bare. `require`: confine every tool. `auto`: confine every tool where a sandbox works. `off`: confine only calls that ask for it |
| `AUDIT_CORE_SANDBOX_IMAGE` | Use Docker with this toolchain image |
| `AUDIT_CORE_SANDBOX_NETWORK` | Allow the network inside the sandbox |
| `AUDIT_CORE_ALLOW_UNTRUSTED_BUILD` | Your consent to run target code with no isolation |

`FOUNDRY_FFI=false` alone does not disable FFI: forge 1.7.1 prefers `ffi = true` in the project's own config.
audit-core therefore points forge at a copy of that config with FFI off. Halmos, Kontrol, Medusa and Echidna have
their own switch in `halmos.toml`, `kontrol.toml`, `medusa.json` or the file given to Echidna. The sandbox shows
them a copy with it off. The run is refused where that is not possible: without Bubblewrap or Docker, when the file
cannot be read, or when a source comment asks for it (`@custom:halmos --ffi`).

A build cannot write to the target's `.git`
either, because git runs commands named in `.git/config` and audit-core calls git outside the sandbox.

## One tool cannot use all the memory

On Linux with a systemd user session (systemd 253 or newer), each tool runs in a cgroup and may use three quarters of
the RAM. A tool that needs more is killed with its child processes, and the artifact says so in `skippedReason`.
Tools that run at the same time each have their own limit. Elsewhere, for example in most containers, no limit
applies unless you set one.

| Variable | Effect |
|---|---|
| `AUDIT_CORE_MEM_LIMIT_MB` | The limit in MiB. `0`: no limit. Where no cgroup is available it limits address space instead, and Node or Java tools can then fail far below it |
| `AUDIT_CORE_MAX_PROCS` | The most processes your user may have while a tool runs |
| `AUDIT_CORE_MAX_FILE_MB` | The largest file a tool may write |

## Invariants compile, and handlers do something

When an invariant does not compile, `prepare_invariant_repairs` gives the agent the `solc` error and
`apply_invariant_repairs` takes the correction, at most twice. What still fails is listed in `invariant-suite.json`
under `compileGate`. A handler with fewer than 5% successful calls is flagged `LOW_COVERAGE_HANDLER` in
`test-results.json`: its invariants passed because nothing happened. Only Foundry reports these counts; Echidna and
Medusa results do not carry them.

## Engagement modes

`engagement_mode` records why you audit, and `phase_status` then works out what is left to do.

| Mode | Difference |
|---|---|
| `formal` | Default. Everything applies |
| `bounty` | Waives client paperwork (`engagement_terms`, `intake`, `sbom`, `effort_estimate`, `disclosure`) and p10 |
| `pr-diff` | As `bounty`, also `scope_signoff`. Needs `--base` |

`reaudit_delta` ends with a `trigger`: `none`, `pr-diff`, `full` or `blocked`, with the `/review-diff` or `/audit`
command to run.

## Solvers live in Logos

`design_model_check`, `mitigation_cutset`, `economic_optimum`, `exploit_frontier` and the Soufflé arm of
`rule_equivalence` ask [Logos](https://github.com/KrasForge/Logos). Both are parts of one system, so Logos is
installed with audit-core: `scripts/install-audit-toolchains.sh` does it, the runner image contains it, and
`runner-doctor` fails without it. audit-core finds `logos` on `PATH` or next to its own Python.

It is called as a command, not imported. They exchange documents and receipts, and audit-core checks that each
receipt is unchanged and answers its question. If Logos is missing all the same, the tools write a `skippedReason`
and never an empty result.

## Measuring the tools

- `attribution` traces the findings that survived p7 back to the tools that produced them, over many runs.
  It also weighs each detector. Set `AUDIT_CORE_HISTORY` to the `attribution.json` it wrote, and triage puts the
  hits of one severity in that order and records each detector's weight as `pastLift`. No hit is removed.
  `heldOut` measures the order on audits kept out of the weights, and triage ignores a history that did not help.
- `token-usage` adds up what an audit's sessions cost, subagents included.
- `release-benchmark` compares recall, precision and cost per verified finding with the last release. See
  [`benchmarks/README.md`](../benchmarks/README.md).
- `reviewer-cards` writes one card per finding for a human's inbox, bound to the evidence by its digest.
- `reviewer-decisions` brings the answers back. Modulo signs each decision over that digest:

  ```sh
  curl -fsS -H @token "$MODULO/api/inbox/receipts?source=audit-core&limit=200" > receipts.json
  audit-core reviewer-decisions <repo> --receipts receipts.json --trusted-key <sha256>
  ```

  The trusted key is the SHA-256 of Modulo's public signing key (`sha256sum` of its DER file). One wrong
  signature stops the whole file. A finding that changed after the reviewer saw it is refused and gets a new
  card. An approval makes the proposed severity final, a rejection closes the record as not a finding, a merge
  closes it as a duplicate, and a waiver is only recorded. Cards and decisions need the same `--engagement`.
  The MCP tool takes the key from `AUDIT_CORE_REVIEWER_KEY` alone, so an agent cannot name its own. An agent
  that can write the audit's files can still change them directly; the kept receipts show what was signed.

## The offline runner

`deploy/oci/` builds an image with Foundry, Slither, Halmos, Medusa, Echidna, Aderyn, Logos and 52 compilers. It
needs no network. Aderyn is compiled from its release commit, and Logos is copied from its own image.

```bash
docker build -f deploy/oci/Dockerfile --build-arg LOGOS_IMAGE=logos:dev -t audit-core:dev .
deploy/oci/offline.sh audit-core:dev      # runs `audit-core runner-doctor` without a network
```

`runner-doctor` does each thing it reports on: it builds, tests, analyses and proves a small hostile project, and
tries to leave the sandbox. `/doctor` only asks which binaries start.

The image runs `audit-core-mcp --http` on port 8350. A client needs a certificate from the configured CA and a
bearer token, and every path it names must lie in the workspace.

| Variable | Meaning |
|---|---|
| `AUDIT_CORE_HTTP_HOST`, `AUDIT_CORE_HTTP_PORT` | Address, default `127.0.0.1:8350` |
| `AUDIT_CORE_HEALTH_PORT` | Separate port for `/health`, without TLS |
| `AUDIT_CORE_WORKSPACE` | The only folder calls may touch |
| `AUDIT_CORE_CLIENTS_FILE` | JSON of SHA-256 token digest to `{"client_id": …}`; must not be readable by others |
| `AUDIT_CORE_TLS_CERT_FILE`, `AUDIT_CORE_TLS_KEY_FILE`, `AUDIT_CORE_TLS_CLIENT_CA_FILE` | Mutual TLS, reloaded when the files change |

[`deploy/oikos/`](../deploy/oikos/README.md) holds the cluster manifests.
