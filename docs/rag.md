# RAG grounding via a Noesis knowledge-graph retrieval layer (design)

> **Status: proposed — not yet implemented.** This document specifies the
> integration. Tracking issue: #1647. No code in this repo depends on Noesis
> yet; audit-core runs exactly as today until the adapter lands.

## Why

audit-core has ~9 generative-assist steps — threat hypotheses, adversary
hypotheses, invariant extraction, triage reasoning, PoC scaffolding, semgrep-rule
synthesis, report drafts, severity calibration, and spec-drift analysis. The
framework never calls an LLM API for these: each is delivered under **posture B**
— a `*_prepare` tool assembles a reasoning task deterministically and the
connected MCP agent reasons over it. Today the agent reasons from its parametric
memory alone. That is the classic **RAG gap**: the reasoning is not grounded in a
curated, queryable knowledge base of historical vulnerabilities, exploit
post-mortems, and prior audit findings — so it can drift, repeat stale
intuitions, and cannot cite where a claim came from.

Retrieval-Augmented Generation closes that gap: **before** a prepare tool emits
its task bundle, it *retrieves* the most relevant grounding from a knowledge base
and injects it into the task with provenance. The agent then reasons over real,
cited evidence instead of memory.

## What Noesis provides

[Noesis](https://github.com/Ikey168/Noesis) is a knowledge-graph engine that
exposes a **retrieval capability plane** — a REST API plus MCP tool servers over
a warehouse with vector search, and the ability to provision **namespaced domain
graphs** so a security-knowledge graph never collides with any other corpus.
audit-core uses it purely as a **RAG source**: a place to ask "what do we know
that is relevant to *this* query?" and get back ranked passages with sources.

Noesis is expected to grow well beyond its current document/argument-mining
capabilities. audit-core deliberately does **not** couple to any of that. It
depends only on the thin retrieval contract below, so whatever Noesis becomes
behind the endpoint, the integration surface does not change.

## The contract audit-core depends on

One small, stable interface — nothing more:

```
retrieve(query: str, *, k: int, namespace: str) -> list[Passage]
```

where each `Passage` carries:

| field    | meaning                                                        |
|----------|----------------------------------------------------------------|
| `text`   | the retrieved snippet to put in front of the model             |
| `source` | provenance label (document / pattern / incident id, URL, …)    |
| `score`  | retrieval relevance score (higher = more relevant)             |
| `ref`    | stable citation handle the LLM output can reference (`R1`, …)  |

That is the entire coupling. Everything Noesis does to *produce* those passages
(vector search, entity linking, community/centrality ranking, future
capabilities) is opaque to audit-core.

## Configuration

Same posture as the other optional toolchains — **availability gated**,
configured by environment variables, off by default:

| Variable          | Purpose                                       | Default      |
|-------------------|-----------------------------------------------|--------------|
| `NOESIS_URL`      | Base URL of the Noesis retrieval API          | *(unset)*    |
| `NOESIS_API_KEY`  | Bearer token, if the instance requires one    | *(unset)*    |
| `NOESIS_NAMESPACE`| Domain graph to query                         | `audit-core` |
| `NOESIS_TOP_K`    | Default number of passages to retrieve        | `5`          |

`available()` returns true **only** when `NOESIS_URL` is set. The full Noesis
stack is never required for audit-core to run.

## How a step uses it

The retrieval layer sits *in front of* the prepare step that builds the task
bundle. Concretely, for a consumer like the adversary-hypotheses prepare tool:

```
# before assembling the task bundle:
passages = rag.retrieve(query_for_this_step, k=rag.top_k())
grounding = rag.context_block(passages)   # "" when nothing retrieved

task_context = grounding + existing_task_body
# ... existing prepare-tool task assembly, unchanged ...
```

`context_block` renders the passages as a citable preamble, e.g.:

```
## Retrieved context (cite by ref)

[R1] Vault share-price inflation via first deposit … (source: rekt/eulerfinance-2023)
[R2] Rounding-direction bug lets attacker mint excess shares … (source: swc-registry/SWC-101)

Ground your hypotheses in the retrieved context above and cite the relevant
[R#] when a hypothesis is supported by it.
```

## Degradation guarantees (non-negotiable)

The layer is **strictly additive**. When Noesis is unconfigured, unreachable, or
returns nothing:

- `available()` is false / `retrieve()` returns `[]`,
- `context_block([])` returns `""`,
- the prompt is built **byte-identical to today**, and the step runs exactly as
  it does now.

`retrieve()` never raises to a caller — any network/parse error degrades to an
empty result and is logged, mirroring how the optional toolchains fail safe. RAG
can only *add* grounding; it can never break or block a step.

## Rollout

1. **This PR (design):** this document.
2. **First adapter PR (#1647):** `src/audit_core/rag.py` + wire one consumer
   (`adversary_hypotheses`) end-to-end, with gated tests (mocked HTTP) and the
   env config above.
3. **Follow-up PRs:** wire the remaining generative-assist tasks — threat hypotheses,
   invariant extraction, triage reasoning, report drafts, severity calibration,
   spec drift — one focused PR each.

## Non-goals

- **Not a detector precision/recall benchmark.** Grounding LLM steps is a
  different axis from measuring whether the *static* detectors fire on labeled
  contracts; that needs a code runner + labeled corpus and is tracked
  separately.
- **No hard dependency on Noesis.** It is an optional grounding source, gated
  exactly like nashpy/foundry/circom.
- **No corpus migration in this track.** Whether the existing
  `findings-corpus` is ingested into Noesis (so retrieval draws on it) is a
  separate decision, not required for the retrieval layer to be useful.
