---
name: add-pack
description: Use when adding a new non-EVM ecosystem / language pack (Rust/Move/Cairo/Sway/Aiken/FunC/…) to audit-core — the `active/<pack>/` module layout, the single `register(subparsers)` that adds `<pack>-*` subcommands, the graceful-degradation tool wrappers, and the `pack_bridge` that folds `<pack>-detect` findings into the shared p7–p10 severity → report → remediate → monitor pipeline.
---

# Add an ecosystem pack

> **Packs live in the `audit-packs` repository, not here.** Work there. Describe the pack in `audit_packs/registry.py`, add its `audit_core.packs` entry point, and run
> `python scripts/lock.py`. A detector hit bridges to a p6 **candidate**; only a `pack-verify` receipt validates it.

audit-core is an **engine + packs** design. The 11-phase pipeline is EVM/Solidity-native;
for a non-EVM target an **ecosystem pack** supplies the language-specific front half
(fingerprint → threat-model → detect → exploit-gen → dynamic/prove) and then bridges its
findings into the *reused* p7 → p10 back half. Adding a pack means building that front half
and wiring it to the shared pipeline — nothing about p7–p10 changes.

Read the two existing reference packs before you start: `active/solana/` (the flagship,
IDL interface) and `active/cairo/` (ABI interface). Match their structure and naming
exactly — do not invent module or verb names.

## 1. Create `active/<pack>/` with the standard modules

Mirror an existing pack. The load-bearing modules (names are the real ones from `solana/` and
`cairo/`):

- **`cli.py`** — a single `register(subparsers)` entry point (see step 2).
- **`fingerprint.py`** → `run_fingerprint(...)`; parse the ecosystem's interface artefact
  (IDL/ABI/schema/spec/metadata/blueprint) plus entry points and program identifiers.
- **Interface parser** — the pack's own module for that artefact: `idl.py` (solana), `abi.py`
  (cairo/stylus/sway/ton), `schema.py` (cosmwasm), `metadata.py` (ink), spec/blueprint parsers
  (soroban/cardano). Move and rust_wasm have none — they parse sources directly.
- **`detectors.py` + `checks/`** — the pack's own source detectors, one module per lane, each
  emitting flat `Finding` records; `checks/__init__.py` exposes `run_findings(ctx)`.
- **`taxonomy.py`** — the pack's vulnerability taxonomy (`CATEGORIES` / a `get(category)` lookup
  with a `.title`); `pack_bridge` best-effort-resolves human titles from here.
- **`threat_model.py`** → `run_threat_model(...)`; taxonomy + actors, trust boundaries, invariants.
- **`exploit.py`** → `run_exploit_gen(...)`; PoC/exploit scaffolds for the flagged findings.
- **`findings.py`** — the flat `Finding` dataclass (`detector`/`category`/`severity`/`confidence`/
  `message`/`file`/`line`[/`instruction`]). Keep this shape — it is the bridge's contract.
- **`artefacts.py`** — output-tree scaffolding (`init_<pack>_output`, the `<PACK>_DIR` constant);
  artefacts land under `audit-output/<pack>/`.
- **`toolspec.py`** + **`integrations/`** — wrapped external analyzers/build (step 3).
- **`dynamic/`** — `run.py` (dynamic layer: fuzz / scenario / sandbox tests) and the prove layer
  (`prover.py` — Kani BMC, a real prover, property harnesses, or an honest stub), plus any
  harness generator (`snforge.py`, trident, drink, multitest, sandbox, fuzz-gen).
- **`source.py`** + **`templates/`** — source loading and JSON init templates. Ship templates as
  wheel data (`active/<pack>/templates/**/*.json` under `pyproject.toml`).

The p1 **`skeleton`** signature matcher is brace-based, so it already covers brace-family packs
(Rust, Cairo, Move, Sway, Aiken, TON FunC + Tact) — a new brace-language pack gets the
control-surface skeleton for free.

## 2. Register the `<pack>-*` subcommands

The whole pack surface is added through **one** `register(subparsers)` in `<pack>/cli.py` —
keep this seam intact. Each verb is a `sub.add_parser("<pack>-<verb>", …)` with a `_cmd_*`
handler bound via `p.set_defaults(func=_cmd_...)`. Follow the shared verb vocabulary:
`<pack>-doctor`, `-init`, `-fingerprint` (p1), `-threat-model` (p2), `-detect` (p3/p4),
`-exploit-gen` (p6), `-<dynamic>`/`-<prove>` (p5), `-build`, `-taxonomy`, and the
one-command `<pack>-run`. `<pack>-run` chains fingerprint → threat-model → detect →
exploit-gen → prove and calls `bridge_findings` at the end (each step in its own
`try/except` so one failure doesn't abort the pipeline).

Core does not import the pack. It finds it through the `audit_core.packs` entry point, whose
value is a `PackDescriptor` (`src/audit_core/pack_api.py`) with the pack's name, import root,
output directory, tier and PoC runners. `_register_language_packs` in `src/audit_core/cli.py`
then calls the `register` of each installed pack. In this repository, add the name to
`ACTIVE_PACKS` or `COLD_PACKS` in `pack_api.py`, so that a pack that is not installed can be
told apart from a misspelt one. A descriptor for another `PACK_BRIDGE_API` is refused.

`build_parser(include_packs=False)` counts only the core commands (the README capability-count
guard reads that parser).

## 3. Wrap real analyzers with the graceful-degradation contract

Every wrapped binary is **optional**. Use `audit_core.runner.tool_envelope(tool, binary,
skip_tools=..., install_hint=...)`, which returns `(envelope, should_run)` where the envelope is
`{tool, ran: False, ok: False, skippedReason: <reason>}`. Only shell out when `should_run`;
otherwise return the envelope untouched. A missing tool yields a structured
`ran:false` + `skippedReason` result, never a crash — and a `--skip-tools` flag on the verb
forces source-only. `<pack>-doctor` (driven by `toolspec.py`) reports up front what will run
vs. degrade. See `<pack>/integrations/_external.py` (`run_analyzer` + `normalise`) for the
wrap-and-normalise pattern that turns an analyzer's JSON into flat `Finding` records.

## 4. Wire `pack_bridge` into the shared pipeline

`<pack>-detect` writes a flat `audit-output/<pack>/findings.json`. `pack_bridge.bridge_findings(
findings_json, pack="<pack>")` (`src/audit_core/pack_bridge.py`) is a **pure, pack-agnostic**
function — it folds those flat records into a `validated-findings.json`-compatible dict
(`p6_exploit_development/validated-findings.json`), the exact shape p7 ingests. It:

- maps each pack `severity` to an engine `classification` **within the same severity tier**
  (refined by category keyword) so the pack severity survives into p7's automated prep;
- preserves `pack`/`detector`/`category`/`severity`/`confidence` verbatim as provenance;
- fabricates **no** PoC (static-detector findings legitimately start without one).

Because the bridge relies only on the shared flat `Finding` shape, a new pack needs **no**
changes to `pack_bridge.py` — just emit the standard `findings.json` and call `bridge_findings`
at the end of `<pack>-run` (also reachable as the `pack-bridge` CLI subcommand / `pack_bridge`
MCP tool). From there the flow is identical to an EVM audit:

```
<pack>-detect → findings.json
  → bridge_findings(pack="<pack>") → p6_exploit_development/validated-findings.json
    → p7 severity → p8 report → p9 remediate → p10 monitor
```

In Claude Code the whole sequence is one command: `/pack-audit <pack> <repo>`.

## 5. Docs + tests

- Add a row for the pack to the **capability matrix** in `openwiki/integrations/ecosystem-packs.md` (fingerprint /
  own detectors / external SAST wrapped / threat-model / exploit-gen / dynamic / fuzz-gen /
  prove), a per-pack reference subsection, and the prefix table. Be honest with the legend
  (**✓** real · **~** thin/stub · **—** absent) — Sway (no SAST, stub prover) and TON (no prove
  step) are the precedents for marking gaps.
- Add tests that **mock the external analyzers** (tests never require the real binaries);
  detectors ship golden good/bad fixtures. Cover the skip path so a missing binary degrades
  with a `skippedReason` instead of crashing.

## 6. Gate

- `python -m pytest -q -p no:cacheprovider` green (detector fixtures + `test_init` template match).
- `ruff check .` and `mypy` clean (both blocking in CI).
- Graceful degradation preserved: no new path crashes on a missing binary or malformed input.

## References

- [`../../../openwiki/integrations/ecosystem-packs.md`](../../../openwiki/integrations/ecosystem-packs.md) — the engine+packs model,
  the shared verb vocabulary, the capability matrix, and the per-pack reference.
- [`../../../openwiki/development/contributing.md`](../../../openwiki/development/contributing.md) — the "Adding an ecosystem pack"
  note and the PR checklist.
- [`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md) — the full per-phase tool sets the bridged
  findings flow into from p7 onward.
