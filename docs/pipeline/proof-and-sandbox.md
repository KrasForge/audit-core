---
type: concept
title: Proof gates and the sandbox
description: What audit-core refuses in code, namely findings without proof, steps without their input, target code outside a sandbox, and secrets in output.
tags: [proof, sandbox, security, redaction, ffi]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-fc71d208ff45e7d222830ef4
    resource: repo://src/audit_core/artifact_redaction.py
  - id: openwiki-source-bf8b110345ef39777f1feba4
    resource: repo://src/audit_core/confinement.py
  - id: openwiki-source-700d4e63f7618cadb218afe6
    resource: repo://src/audit_core/phases/p6_exploit_development/poc_gate.py
  - id: openwiki-source-9975aed53c49d75de17f9e83
    resource: repo://src/audit_core/runner.py
  - id: openwiki-source-fdcc8d84d0f9408472fc09c8
    resource: repo://src/audit_core/validation_gate.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Proof gates and the sandbox

A rule that is only written down is skipped when time is short. The rules on this page are enforced by the program. Four promises:

1. A finding is called validated only with a proof.
2. A step does not run without the input it needs.
3. The target's code runs without network and without your secrets.
4. Secrets do not reach the artifacts.

## A finding needs a proof

`validated-findings.json` accepts a finding in three cases only:

| Case | Condition |
|---|---|
| EVM | The exploit compiled, passed, and got through all three gates |
| Ecosystem pack | A verified [execution receipt](../integrations/ecosystem-packs.md#receipts) |
| No exploit possible | A checked carve-out |

Everything else stays unproven. "I could not build the test" is unproven too, and never a carve-out.

### The three gates

A test that passes proves only that a test passed. It could write the stolen balance into storage itself. Each proof must therefore pass:

- **Lint.** No cheatcode that creates the result (`store`, `etch`, `mockCall` and similar), no impersonation of a privileged account unless the finding is about a trusted admin, and no more starting capital than declared. The check goes by the function's name or selector, so a renamed variable does not hide it.
- **Counterfactual.** The attack stands between `// --- ATTACK START ---` and `// --- ATTACK END ---`. Without that part, the same test must fail at its own assertion.
- **Fork.** A test on a fork names its block, and a pool it borrows from must have held that much at that block.

A gate that cannot decide says `unknown`. That does not count as passed.

Two things the gates cannot see: a test contract that deploys the target is its owner, and it starts with a large amount of ether. A reviewer sees both in the test.

### Carve-outs

A carve-out has a category (`informational`, `qa_gas` or `trusted_admin_design`), a reason and a demonstration. The first two categories say that nobody loses anything. They are refused together with a severity of Medium or above.

## A step needs its input

A consumer of an unfinished phase is refused or marks its output. An `apply_*` step without its artifact stops with an error. The rules are on the [artifacts page](../architecture/artifacts.md#when-input-is-missing).

## The sandbox

To build a project is to run its code: `hardhat.config.js` is a program, and `forge test` runs what the target's author wrote. All external programs are started by `runner.run`, which decides from the command whether it runs target code.

| Backend | When |
|---|---|
| `bwrap` | Linux, if user namespaces really work. This is tested, not assumed |
| `sandbox-exec` | macOS |
| `docker` | If `AUDIT_CORE_SANDBOX_IMAGE` names an image with the tools |

**Without a backend, a command that runs target code is refused.** You can accept the risk with `AUDIT_CORE_ALLOW_UNTRUSTED_BUILD=1`.

What the code inside sees:

- **Files.** The repository is writable. The home folder is empty except for toolchains, which are read-only. Wallets in `~/.foundry/keystores` and the token in `~/.cargo/credentials.toml` are not visible. Compiler caches are writable only when a download is allowed, because otherwise a build could replace the compiler of the next audit.
- **Network.** None. The exceptions are a dependency download, a fork test with a configured endpoint, tools that are clients of a service, and `AUDIT_CORE_SANDBOX_NETWORK=1`.
- **Environment.** Only a list of harmless variables, plus those that the tool declares. A key reaches the tool that asked for it and no other.
- **Git.** The `.git` folder cannot be written, so a build cannot leave a hook behind.
- **Memory.** Three quarters of the machine's memory at most, where the system supports it. If a tool exceeds it, all of its processes end together.

### Foundry's FFI

FFI lets a Solidity test start programs on the host. `FOUNDRY_FFI=false` does not stop it, because a `foundry.toml` with `ffi = true` takes precedence. audit-core therefore gives forge a cleaned copy of the project's configuration. Halmos, Kontrol, Medusa and Echidna have switches of their own, which are handled in the same way. The target's files are not changed.

## Secrets

The filter works at two places:

1. **On every write.** Known forms of secrets are masked. In addition, the values from the target's `.env` files and from your environment are masked wherever they appear, which also catches keys that have no known form.
2. **On everything that leaves**, such as the report, with stricter rules.

The first filter is gentler because evidence looks like secrets. A storage slot and a transaction hash have the same 64 digits as a private key. In artifacts such a value is masked only if it is labelled as a key or is one of the target's secrets. In the report every such value is masked. Addresses and function selectors always stay.
