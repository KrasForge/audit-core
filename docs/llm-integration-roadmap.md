# LLM Integration Roadmap

Phases where direct LLM API calls add value beyond what the VS Code Copilot orchestrator provides today. Each feature is optional — the pipeline degrades gracefully without an LLM backend.

---

## Current Architecture

```
┌───────────────────────────────────────────────┐
│  VS Code Copilot (Claude Sonnet 4 / Opus 4)  │
│  Orchestrates tools, reads artifacts, decides │
│  next phase, interprets results for auditor   │
└──────────────┬────────────────────────────────┘
               │ MCP protocol (stdio)
┌──────────────▼────────────────────────────────┐
│  audit-core MCP server (106 tools)            │
│  Deterministic pipeline — no LLM calls inside │
└───────────────────────────────────────────────┘
```

The orchestrator (Copilot) handles all reasoning today. The features below describe where **embedding LLM calls directly inside pipeline functions** produces better, more reproducible results than relying on the orchestrator alone.

---

## Near-Term — High Impact

### 1. Automated Threat Hypothesis Generation (Phase 2.2) ✅

**CLI:** `audit-core threat-tooling <repo> --llm`

Feed contract source + fingerprint.json + actors.json into an LLM to generate structured threat hypotheses. Currently the auditor writes these manually or the orchestrator suggests them conversationally.

**Why direct call wins:** The pipeline can enforce a strict JSON schema for hypotheses, batch-process all contracts in scope, and persist results deterministically to `threat-model.json`. The orchestrator's conversational output is harder to parse and doesn't survive across sessions.

**Output:** Appends to `threat-model.json` → `hypotheses[]`

---

### 2. Invariant Extraction (Phase 2.3) ✅

**CLI:** `audit-core spec-reconstruction --dir . --llm`

Extract implicit invariants from source code, NatSpec comments, and documentation. The LLM identifies properties like "total supply never exceeds cap" or "only owner can pause" that aren't explicitly tested.

**Why direct call wins:** Structured extraction with deduplication against existing `invariants.json`. The orchestrator can do this conversationally but can't easily deduplicate against 50+ existing invariants or batch across 20 contracts.

**Output:** Appends to `invariants.json` → `extracted[]`

---

### 3. Triage Reasoning (Phase 3.2) ✅

**CLI:** `audit-core triage-workflow --dir . --llm`

For each static analysis finding, generate a one-paragraph reasoning chain explaining why it's likely a true positive or false positive, referencing the specific code context.

**Why direct call wins:** Consistent reasoning format across hundreds of findings. Can be run in batch with structured JSON output per finding, persisted to `triage.json` for auditor review. Much faster than asking the orchestrator to reason about each finding one at a time.

**Output:** Adds `llm_reasoning` field to each entry in `triage.json`

---

### 4. PoC Scaffolding (Phase 6A) ✅

**CLI:** `audit-core exploit-prep --dir . --llm`

Given a validated finding from `exploit-candidates.json`, generate a Foundry test scaffold that demonstrates the exploit. The LLM produces a compilable test file with setup, attack, and assertion sections.

**Why direct call wins:** Template-based scaffolding (current) handles common patterns. LLM-based scaffolding handles novel logic bugs where the exploit path is non-obvious. The pipeline can validate the generated test compiles and wire it into the test workspace.

**Output:** Generates `test/PoC_*.t.sol` files, updates `exploit-prep.json`

---

## Medium-Term — Valuable Once Near-Term Stabilizes

### 5. Custom Semgrep Rule Generation (Phase 3.1) ✅

**CLI:** `audit-core standard-static-analyzers --dir . --generate-rules`

Given the threat model and contract patterns, generate project-specific Semgrep rules targeting the identified threat hypotheses. Run them as part of the static analysis pass.

**Why direct call wins:** Generic rules miss project-specific patterns. LLM-generated rules bridge the gap between "run Slither" and "manual grep for this exact pattern." Rules are persisted and reusable.

**Output:** Writes `.semgrep/custom-rules.yaml`, results merged into `static-analysis.json`

---

### 6. Report Draft Generation (Phase 8A) ✅

**CLI:** `audit-core report-prep --dir . --llm`

Given `triaged-findings.json`, generate a first draft of each finding's description, impact, and recommendation sections. The auditor reviews and edits.

**Why direct call wins:** Consistent format and tone across findings. Handles the mechanical work of describing code paths and impacts, freeing the auditor to focus on accuracy and nuance.

**Output:** Populates `description`, `impact`, `recommendation` fields in `report.json`

---

### 7. Severity Calibration (Phase 7B) ✅

**CLI:** `audit-core severity-calibration --dir . --llm`

Cross-reference each finding against historical audit data (via sqlite knowledge base) and LLM reasoning to suggest severity ratings with justification.

**Why direct call wins:** Consistent application of severity criteria across findings. References precedent from similar findings in past audits. The auditor makes the final call.

**Output:** Adds `llm_severity` and `severity_reasoning` to `triaged-findings.json`

---

### 8. Spec-Drift Detection (Phase 1.6) ✅

**CLI:** `audit-core doc-recon --dir . --llm`

Compare on-chain documentation (whitepaper, README, NatSpec) against actual contract behavior identified during fingerprinting. Flag discrepancies.

**Why direct call wins:** Semantic comparison between natural language specs and code behavior requires reasoning. Pattern matching catches syntax-level drift; LLM catches semantic drift ("docs say linear vesting but code implements cliff").

**Output:** Adds `spec_drift[]` to `recon.json`

---

## Architecture When LLM Backends Are Added

```
src/audit_core/llm.py  (~150 lines)
├── available() → bool
├── complete(system, user, *, model=None) → str
├── complete_json(system, user, schema, *, model=None) → dict
├── model_for_task(task) → str          # per-task model routing
└── TASK_MODELS: dict[str, str]         # task → OpenRouter model ID
      backends: "ollama" | "openai" | "anthropic" | "openrouter"
```

### Configuration

```bash
# .env — pick one backend
LLM_BACKEND=ollama          # local, free, private (default)
LLM_MODEL=deepseek-r1:14b   # or qwen2.5-coder:32b

# Or remote — with per-task model routing
LLM_BACKEND=openrouter
LLM_API_KEY=sk-or-...
# LLM_MODEL is optional — each task auto-selects its optimal model
```

### Design Principles

1. **Privacy-first** — default to local Ollama for pre-disclosure audit data
2. **Graceful degradation** — `--llm` flag is always optional; without it, LLM-assisted steps are skipped
3. **Structured output** — all LLM calls use `complete_json()` with a schema to ensure parseable results
4. **Auditor-in-the-loop** — LLM outputs are suggestions tagged with `"source": "llm"` in JSON artifacts; the auditor reviews before they influence downstream phases
5. **Cost control** — batch calls use the cheapest model that handles the task; expensive models only for reasoning-heavy steps

### Recommended Models by Task

| Task | OpenRouter Model ID | Reason |
|---|---|---|
| Threat hypotheses | `deepseek/deepseek-r1-0528` | Strong reasoning, low cost |
| Invariant extraction | `deepseek/deepseek-r1-0528` | Pattern recognition in code |
| Triage reasoning | `deepseek/deepseek-r1-0528` | Chain-of-thought explanations |
| PoC scaffolding | `anthropic/claude-sonnet-4` | Best code generation quality |
| Semgrep rules | `deepseek/deepseek-v3.2` | Fast, good at structured output |
| Report drafts | `anthropic/claude-sonnet-4` | Natural language quality |
| Severity calibration | `deepseek/deepseek-r1-0528` | Consistent reasoning |
| Spec-drift detection | `google/gemini-2.5-pro` | Long context for whitepaper + code |

When `LLM_BACKEND=openrouter`, each pipeline task auto-selects the model above via `model_for_task()`.  Override any task with `LLM_MODEL_<TASK>` env vars (e.g. `LLM_MODEL_POC_SCAFFOLDING=anthropic/claude-sonnet-4.5`).  For non-OpenRouter backends, all tasks use the global `LLM_MODEL`.

### Cost Estimates (per audit, ~20 contracts in scope)

| Feature | Calls | Tokens | Cost (DeepSeek R1) |
|---|---|---|---|
| Threat hypotheses | 20 | ~100K | ~$0.30 |
| Invariant extraction | 20 | ~80K | ~$0.25 |
| Triage reasoning | ~200 | ~400K | ~$1.20 |
| PoC scaffolding | ~5 | ~50K | ~$0.15 |
| **Total near-term** | | | **~$2.00** |

With Ollama (local): $0.00 but slower.

---

## Implementation Priority

```
Phase 1:  llm.py adapter + threat hypothesis generation (--llm flag)  ✅
Phase 2:  Invariant extraction + triage reasoning          ✅
Phase 3:  PoC scaffolding                                 ✅
Phase 4:  Report drafts + severity calibration            ✅
Phase 5:  Semgrep rule gen + spec-drift detection         ✅
Phase 6:  Per-task model routing via OpenRouter             ✅
```

Each phase ships independently. No phase depends on a previous one being complete.
