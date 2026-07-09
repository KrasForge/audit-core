# Dynamic Gas & DoS Testing (Phase 5.11)

`audit-core gas-dos-test <repo>` (alias `gdt`) finds **gas-based liveness**
hazards — functions whose gas cost scales with caller-controllable input and can
be pushed past the block gas limit, bricking a shared flow (griefing / DoS). It
complements the mutation pass (5.10): mutation testing measures whether the
suite would *catch* a bug; this measures whether an attacker can *stall* the
protocol with size.

## What it finds

Offline-first: a structural scan always emits the **hotspot plan**, classified
by growth class (`O(n)-user` = scales with caller input, `O(n)-bounded`, `O(1)`):

| Kind | What it flags |
|---|---|
| `external-call-in-loop` | an external / value-moving call inside a loop — one reverting or expensive callee (or a large collection) bricks the whole batch (push-payment DoS) — **high** |
| `unbounded-loop` | a loop bound that is a caller-growable collection — gas is unbounded |
| `storage-write-in-loop` | a storage write per iteration — gas scales with the loop bound |
| `unbounded-growth` | a public/external function that grows a state array with no length cap — an attacker inflates it to brick every iterator |

## Scoring with a harness

The pass scaffolds a Foundry **gas-scaling harness** (`gas-harness/GasScaling.t.sol`)
that calls each hotspot with increasing input sizes and records the gas curve.
When Foundry is present (and `--skip-tools` is unset) it builds; drop the
measured curves into `p5_dynamic_analysis/gas-curves.json`:

```json
{ "curves": [ { "hotspotId": "G0001", "function": "payAll",
                "points": [ {"inputSize": 256, "gasUsed": 9000000} ] } ] }
```

and the pass folds them in, reporting `crossesLimitAt` — the input size at which
gas crosses a fraction (half) of `--block-gas-limit` (default 30M).

## Output

`p5_dynamic_analysis/gas-dos.json` (`GasDosResults`): ranked `hotspots[]`
(kind, growthClass, file:line, function, severity, rationale),
`scalingResults[]` (measured curves + projected thresholds), and the
`harnessScaffoldPath`. Hotspots feed Phase 4 manual review and the DoS bug
class.

## CLI / MCP

- CLI: `audit-core gas-dos-test <repo>` (alias `gdt`), `--block-gas-limit`,
  `--skip-tools`, `--scope`, `--markdown`, `--output-dir`.
- MCP tool: `gas_dos_test`.
