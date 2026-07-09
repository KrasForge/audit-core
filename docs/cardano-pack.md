# Cardano / Aiken pack

The Cardano pack brings the audit methodology to **Cardano** validators written
in **Aiken** (`.ak`, compiling to Plutus/UPLC). Cardano uses the **eUTXO**
model: a validator is a pure function of `(datum, redeemer, script_context)`
that approves or rejects spending an output — a fundamentally different bug
surface from account-based chains, so the pack's detectors are eUTXO-shaped. It
is a self-contained, seamed module tree under `src/audit_core/cardano/`.

## Supported inputs

- An Aiken project (`aiken.toml` + `.ak` validators/libs). The source scan
  recognises `validator name { ... }` blocks and their `spend`/`mint`/`withdraw`/
  `publish`/`vote` handlers, `fn` definitions, `expect`/`when … is`/`if` guards,
  and datum/redeemer `type` declarations.
- No external tools are required; the fingerprint and detectors degrade
  gracefully on a non-Aiken directory.

## Commands

| Command | Purpose |
|---|---|
| `cardano-init [output]` | Scaffold the `cardano/` output tree with blank artefact templates. |
| `cardano-fingerprint <program>` | Validator names + purposes, datum/redeemer types, `aiken.toml` deps → `fingerprint.json`. |
| `cardano-build <program>` | Build / check the project (`aiken build`/`check`) → `build.json` (skips gracefully without `aiken`). |
| `cardano-detect <program>` | Run the static detectors → `findings.json`. |
| `cardano-threat-model <program>` | Build the p2 threat model → `threat-model.json`. |
| `cardano-exploit-gen <program>` | Generate per-category Aiken `test` stubs → `exploits/` + `exploit-prep.json`. |
| `cardano-run <program>` | Whole pipeline in one command. |
| `cardano-taxonomy` | List the Cardano vulnerability taxonomy. |
| `cardano-doctor` | Report which pack tools are available on PATH. |

## Detectors (18)

eUTXO-specific and broadly-applicable classes:

| Detector | Flags |
|---|---|
| `cardano.missing-value-check` | a `spend` validator that never inspects the outputs / continuing-output value, so funds can be redirected. |
| `cardano.double-satisfaction` | no guard against one redeemer satisfying multiple script inputs in a tx. |
| `cardano.missing-signer-check` | required authorization with no `must_be_signed_by` / `extra_signatories` check. |
| `cardano.missing-datum-check` | a continuing output whose datum is not validated / preserved. |
| `cardano.unbounded-datum` | validator logic iterating an attacker-sized list from the datum/redeemer. |
| `cardano.unchecked-mint` | a `mint` policy with no token-name / amount constraint. |
| `cardano.oracle-datum-staleness` | a datum-carried price/time consumed with no freshness check. |
| `cardano.unbounded-validity-range` | a transaction validity range used without bounding, weakening time-based logic. |
| `cardano.arithmetic-overflow` / `input-validation` / `rounding-direction` / `upgrade-authority` / `dos-griefing` | the broadly-applicable core, adapted to Aiken. |

Plus five detectors covering eUTXO-specific gaps not yet in the set above
(`#741`); note these deliberately avoid account-model concepts (no accounts,
no mutable contract storage, no wall-clock randomness on Cardano):

| Detector | Flags |
|---|---|
| `cardano.division-by-zero` | amount-like division with no non-zero guard on the denominator; Aiken's UPLC division builtins abort on a zero denominator. |
| `cardano.precision-loss` | amount-like operands divided immediately before being multiplied (`a / b * c`), truncating precision an `a * c / b` ordering would keep. |
| `cardano.missing-value-conservation` | a `spend`/`mint` handler that inspects outputs/mint structurally but never reads a specific value quantity off them, so an amount is not actually conserved. |
| `cardano.reference-input-trust` | a handler reads a reference input's datum with no check that the reference input comes from the expected script/address. |
| `cardano.redeemer-datum-confusion` | a handler uses a raw untyped `Data` parameter with no `expect`-cast to a concrete type before use. |

## Artefacts

Written under `<output>/cardano/`: `fingerprint.json`, `build.json`,
`threat-model.json`, `findings.json`, `exploit-prep.json`, plus
`validated-findings.json` and `run-summary.json` from `cardano-run`. The
`findings.json` shape is validated by the shared seamed-pack engine.
