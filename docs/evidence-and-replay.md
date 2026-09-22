# Finding evidence and reproducible PoCs

These four commands expose three workflows through both CLI and MCP. Replay and
fix comparison currently support a Foundry project with `foundry.toml` at the Git
snapshot root. Evidence exploration works across all phase JSON artifacts.

## Explain a finding

```sh
audit-core explain-finding F-001 --output-dir /audits/vault-audit-output
```

The JSON response joins explicit `id`, `findingId`, `sourceId` and `candidateId`
references. Each evidence entry carries its artifact path, JSON pointer, current
artifact hash, original input receipt, freshness state and recorded lineage.
Missing PoC evidence, unexecuted checks, unreadable artifacts and conflicting
identity mappings appear under `issues`. Ambiguous identity links are shown for
review, not silently resolved. A recorded receipt establishes provenance, not
that an exploit or severity judgment is correct. The command does not alter the run.

MCP: `explain_finding(finding_id, output_dir)`.

## Export and replay a PoC

Keep the exploit and its legitimate-behavior control in the same Solidity test
file. Both should pass against the vulnerable version: the exploit test asserts
that the bad outcome occurs, while the control asserts legitimate behavior.

```sh
audit-core bundle-poc /repos/vault /audits/vault-F001 \
  --finding-id F-001 --revision vulnerable-commit \
  --test-path test/WithdrawalExploit.t.sol --test-name testExploit \
  --regression-test testLegitimateWithdrawal --seed 42

audit-core replay /audits/vault-F001
```

The bundle contains the committed project, initialized submodule contents at
the parent commit's pins, the test harness, build settings and a versioned
`replay-bundle.json` inventory. Dirty working-tree edits are excluded. To include
an explicitly authored, uncommitted harness, pass `--harness /path/to/Test.t.sol`;
it is overlaid at `--test-path` and included in the hash inventory.

The compiler must resolve to an exact version. The recipient installs that solc
version and the recorded Forge version; dependency/compiler downloading is
disabled during execution. Dependencies must be committed or available as
initialized pinned submodules. Filesystem links and special files are rejected.
Environment files and credential-like `.pem`/`.key` files are rejected rather
than silently stripped. The bundle contains source: inspect it before sharing.

Replay checks the complete project file inventory and Forge version, then runs
in a temporary copy with FFI disabled, a fixed seed and one worker thread.
The bundle itself is unchanged. Hashes detect content drift; they do not
cryptographically authenticate who created the bundle.

Outcomes are `reproduced`, `not-reproduced` or `unverified`. A crash, compiler
failure, no selected test, inconsistent result or version mismatch cannot count
as a reproduced exploit. Results include the selected test outcome, return code,
command, output digests and applied process-sandbox status. Process memory is
bounded to 4 GiB and `--timeout` accepts 1–3600 seconds (default 180).

For a fork, export with both `--chain-id` and `--fork-block`. Supply credentials
at replay time through an environment-variable name:

```sh
audit-core replay /audits/vault-F001 --rpc-env AUDIT_RPC_URL
```

`AUDIT_RPC_URL` must already be set. Its value is not placed in the result or
command log. Replay checks the endpoint's actual chain ID and records the fork
block hash. A fixed block number still requires a provider with the historical
state; portability does not imply offline fork execution.

MCP: `bundle_poc(...)` and `replay(bundle, rpc_env="", timeout=180)`.

## Verify a fix under the same controls

```sh
audit-core verify-fix /audits/vault-F001 \
  --repo /repos/vault --fixed-revision patched-commit \
  --result /audits/vault-audit-output/p9_remediation/fix-comparison.json
```

Four isolated executions use the bundle's compiler, Forge version, seed,
configuration, dependencies and captured tests:

1. Exploit against the vulnerable revision: must pass.
2. Identical exploit against the patched revision: must fail.
3. Legitimate-behavior control against the vulnerable revision: must pass.
4. Identical control against the patched revision: must pass.

The fix cannot rewrite the captured harness, test helpers or `lib` dependencies
to obtain acceptance. Each execution starts from a fresh copy, and fork block
hashes must agree across executions. The target checkout is never switched or
modified. `--result` writes comparison evidence that `explain-finding` can find
by its `findingId` when placed under an audit phase directory.

The result is `verified`, `exploit-still-works`, `regression` or `unverified`.
A missing baseline reproduction or missing control test prevents verification.
`verified` means these captured tests establish the intended before/after
behavior; it is not a claim that every behavior or vulnerability was checked.

MCP: `verify_fix(bundle, repo, fixed_revision, rpc_env="", timeout=180, result="")`.

CLI commands print structured JSON. Export succeeds with exit 0. Replay and
comparison return 0 for `reproduced` and `verified`, respectively; inconclusive
or adverse outcomes return 2. The explorer returns 2 when a finding is absent
or its evidence needs review.
