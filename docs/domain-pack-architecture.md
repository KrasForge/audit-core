# Domain-Pack Architecture

A design for splitting audit-core into a **domain-agnostic engine** and
**pluggable domain packs**, with the current EVM/Solidity code becoming the
flagship pack (`web3-evm`). The goal is to make a *second* domain (non-EVM
chains today; anything tomorrow) cheap to add **without** diluting the web3
depth or rewriting the working pipeline.

> **Guiding principle: generalize lazily.** Only lift a concept into the engine
> when it is genuinely domain-agnostic. Everything EVM-specific stays in the
> pack. We are not building a web2 scanner; we are making the *methodology*
> reusable so new security domains can plug in.

## What is "engine" vs. what is "pack"

The methodology is the reusable part; the detectors and tool knowledge are not.

| Concern | Engine (domain-agnostic) | Pack (domain-specific) |
|---|---|---|
| Phase/step DAG execution | ✅ executor, ordering, context | steps + their dependencies |
| Artefact store & I/O | ✅ read/write, dirs, JSON/MD | artefact **schemas + templates** |
| Finding / severity / report model | ✅ base dataclasses | domain fields, taxonomy, rubric |
| Triage framework | ✅ confidence, correlation, hit-rate mechanics | detector→category mapping |
| `validate` | ✅ template-shape engine | invariant checks |
| `render` | ✅ registry/dispatch | per-artefact renderers |
| CLI / MCP surface | ✅ dispatch, `run`, `validate`, `tools` | command/tool registration |
| `runner` (subprocess, `which`, log) | ✅ fully generic | — |
| LLM adapter (`llm.py`) | ✅ transport/provider adapter | prompts |
| Tool registry (`tools`/`doctor`) | ✅ probe + report | the tool list |
| EVM bytecode / selectors / Keccak / DASP-10 / MEV / rounding / proxies | — | ✅ all of it |

Rule of thumb: if it mentions Solidity, EVM, a selector, a specific scanner, or
DASP, it's pack. If it's about *running phases, moving artefacts, scoring
findings, or emitting reports*, it's engine.

## Core abstractions the engine introduces

Five small contracts. Packs implement them; the engine knows only these.

```python
# 1. A unit of work in the pipeline.
@dataclass
class Step:
    id: str                       # "surface-scan"
    phase: str                    # "fingerprinting"  (grouping label)
    aliases: list[str]            # ["ss"]
    reads: list[str]              # upstream artefact names it consumes
    writes: list[str]             # artefact names it produces
    automated: bool               # part of the `run` sweep vs. manual/LLM
    run: "Callable[[Context], dict]"

# 2. An artefact's canonical shape (drives init templates + validate).
@dataclass
class ArtefactSchema:
    name: str                     # "fingerprint.json"
    phase_dir: str                # "p1_fingerprinting"
    template: dict | list         # blank canonical shape
    invariants: "list[Callable]"  # element-level / cross-phase checks

# 3. A detector emits findings into the shared triage flow.
class Detector(Protocol):
    id: str
    category: str                 # taxonomy key (DASP-10 for web3)
    def scan(self, ctx: "Context") -> "list[Finding]": ...

# 4. An external tool, for `tools`/`doctor` and graceful degradation.
@dataclass
class ToolSpec:
    name: str                     # "slither"
    binary: str                   # "slither"
    phases: list[str]
    category: str                 # "static-analysis"

# 5. The pack itself — the single registration surface.
class Pack(Protocol):
    name: str                     # "web3-evm"
    version: str
    def steps(self) -> list[Step]: ...
    def artefacts(self) -> list[ArtefactSchema]: ...
    def detectors(self) -> list[Detector]: ...
    def tools(self) -> list[ToolSpec]: ...
    def taxonomy(self) -> dict: ...          # e.g. DASP-10 categories
    def severity_model(self) -> object: ...  # platform rubrics, chaining rules
    def renderers(self) -> "dict[str, Callable]": ...
```

`Context` is the per-run state the engine threads through steps: resolved repo
path, output dir, an artefact store (`ctx.read("scope.json")`,
`ctx.write(name, data)`), config, and a logger.

### Why this also gives us `run` for free

Because each `Step` declares `reads`/`writes`, the engine can **topologically
order** steps and execute them — which *is* the `run` one-command pipeline from
the supporting roadmap, implemented generically instead of hand-wired. The DAG
replaces the implicit ordering currently living in the README + CLI.

## Proposed package layout

Monorepo, two importable packages (split into separate distributions only if a
pack ever needs to ship independently):

```
src/
  audit_core/                  # ENGINE — domain-agnostic
    engine/
      dag.py                   # step ordering + execution
      context.py               # Context + artefact store
      registry.py              # pack discovery/loading
    models/                    # base: Finding, Severity, Provenance, Report…
    validate.py                # template-shape engine + pack invariant hook
    render.py                  # renderer registry/dispatch
    runner.py                  # subprocess, which, log, save_raw
    llm.py                     # provider adapter (prompts live in packs)
    cli.py                     # generic dispatch; builds parser from packs
    mcp_server.py              # generic; registers tools from packs

  audit_core_web3/             # FLAGSHIP PACK — everything EVM/Solidity
    pack.py                    # implements Pack; registers the below
    phases/                    # moved from audit_core/phases (unchanged logic)
    models.py                  # Fingerprint, SelectorFingerprint, ValueFlow…
    keccak.py
    taxonomy.py                # DASP-10
    tools.py                   # ToolSpec list (slither, aderyn, foundry, …)
    json/                      # artefact templates (pack-provided)
```

Pack discovery via entry points (so a third-party pack needs no core change):

```toml
[project.entry-points."audit_core.packs"]
web3-evm = "audit_core_web3.pack:PACK"
```

The engine's `registry.py` loads all registered packs at startup; `--pack`
selects one when several are installed.

## What generalizes cleanly — and what does not

Being honest about the boundary keeps the engine small.

**Generalizes (→ engine):**
- Scope / engagement / provenance *concepts* (a target, a commit, in/out of
  scope) — the *fields* stay generic; domain specifics ride in a `details` bag.
- The Finding → confidence → correlation → severity → report flow, including the
  triage mechanics (hit-rate, correlation grouping, dismiss reasons).
- Coverage as a concept (percent covered, uncovered units) — the *collector* is
  pack-specific, the model is not.
- `validate`'s template-shape check, `render`'s dispatch, `runner`, the CLI/MCP
  plumbing, the `tools` probe.

**Does NOT generalize (stays in `web3-evm`):**
- DASP-10, selectors, ABIs, bytecode/CFG, storage layout, proxy patterns, gas,
  Keccak, MEV, rounding/precision, reentrancy, ERC detection, and every scanner
  wrapper. These are the moat — they belong to the pack, not the core.

The `taxonomy()` hook is the tell: DASP-10 is web3's vuln taxonomy; a Move pack
would register its own. The engine just needs *a* taxonomy to tag and group
findings — it doesn't care what the categories are.

## Migration path (incremental, always green)

Each step keeps the full test suite passing and ships independently. No big-bang
rewrite.

- **Step 0 — Define contracts, no behaviour change.** Add
  `engine/` with `Step`, `ArtefactSchema`, `Detector`, `ToolSpec`, `Pack`,
  `Context`, and a registry. Nothing uses them yet. Pure addition.
- **Step 1 — Wrap existing phases as Steps.** Register each current CLI
  subcommand as a `Step` (id, phase, reads/writes) pointing at today's
  orchestrator functions. Build `run` on the DAG. CLI still works as-is; `run`
  is new. Tests unchanged.
- **Step 2 — Move schemas/taxonomy/tools behind the pack.** Feed `init` and
  `validate` from `ArtefactSchema.template`/`invariants` instead of hard-coded
  paths; register DASP-10 and the tool list via the pack. Templates keep the
  same content, so golden tests stay green.
- **Step 3 — Relocate EVM code into `audit_core_web3/`.** Physically move
  `phases/`, `keccak.py`, EVM models, and `json/` into the pack package;
  update imports. The engine now imports *nothing* EVM-specific — it talks only
  to the registry. This is the load-bearing step; do it module-group by
  module-group with tests after each.
- **Step 4 — Make CLI/MCP pack-driven.** The parser and MCP tool set are built
  by iterating `registry.packs()` → `pack.steps()`. Adding a pack adds its
  commands automatically; the engine has zero domain imports.
- **Step 5 (optional) — Separate distributions.** Split `audit_core_web3` into
  its own wheel with an entry point, if independent release ever matters.

At every step the public CLI (`audit-core surface-scan …`, `validate`, the MCP
tools) behaves identically — the refactor is invisible to users.

## Proof by second pack

The design is only justified if a second pack is genuinely cheap. A first
non-EVM pack (e.g. **Move** for Aptos/Sui, or **Solana/Anchor**) would:

1. `pip install audit-core-move` (registers via entry point).
2. Provide its own `steps()` (source fingerprinting, its scanners, its fuzzers),
   `artefacts()` (templates), `taxonomy()` (Move Prover / known Move bug
   classes), `tools()` (e.g. `move-prover`, `aptos`), and renderers.
3. Reuse the engine's DAG, artefact store, triage→severity→report, `validate`,
   `render`, `run`, `tools`, MCP — **unchanged**.

If adding that pack touches any `audit_core/engine/` file, the boundary leaked
and needs fixing. That's the acceptance test for the whole refactor.

## Risks & non-goals

- **Over-abstraction.** The biggest risk is a generic framework nobody needs.
  Mitigation: don't add an engine hook until the web3 pack *and* a sketched
  second pack both need it. Generalize from two examples, never one.
- **Not web2.** This explicitly does not pursue web2/appsec. The engine merely
  *could* host another security domain; the roadmap stays chain-focused.
- **No behaviour/perf regressions.** The migration is mechanical and test-gated;
  the DAG executor must reproduce today's ordering exactly.
- **Backward compatibility.** Existing artefact shapes, CLI commands, MCP tool
  names, and output paths are frozen — packs adapt to them, not vice versa.

## Effort & sequencing

Steps 0–1 are small and high-value (they also deliver `run`). Step 2 is medium.
Step 3 is the bulk (mechanical file moves + import fixups, ~all of `phases/`).
Step 4 is medium. Step 5 is optional and deferrable indefinitely.

Recommended: land **Steps 0–1** first (contracts + DAG-driven `run`) since they
pay for themselves immediately, then pause — only continue to Steps 2–4 once a
concrete second domain is actually on the table. That keeps the option open at
low cost without paying for breadth before it's needed.
