# AI Tools for Smart Contract Auditing

Integration points for LLM and AI-powered tools across the audit pipeline. All tools are optional — the pipeline degrades gracefully without them.

---

## Per-Phase Tool Docs

| Phase | Tool | Doc |
|---|---|---|
| 1.6 Recon | Auditbase (AI vuln pattern search) | [1.6.1.2 auditbase](1.%20fingerprinting/1.6.1.2%20auditbase.md) |
| 2.2 Review Planning | LLM hypothesis generation | [2.2.2 llm-hypothesis-generation](2.%20threat-modeling/2.2.2%20llm-hypothesis-generation.md) |
| 2.3 Spec Reconstruction | RAG spec extraction | [2.3.3 rag-spec-extraction](2.%20threat-modeling/2.3.3%20rag-spec-extraction.md) |
| 3.1.1 Static Analysis | Olympix (AI-native analyzer) | [3.1.1.19 olympix](3.%20automated-triage/3.1.1.19%20olympix.md) |
| 4A Review Prep | LLM contract summarization | [4A. automated-review-prep](4.%20manual-review/4A/4A.%20automated-review-prep.md) |
| 4A Review Prep | LLM audit instructions generator | [4A. automated-review-prep](4.%20manual-review/4A/4A.%20automated-review-prep.md) |
| 5A Test Prep | Fuzz-utils LLM mode | [5A.4 fuzz-utils-llm](5.%20dynamic-analysis/5A/5A.4%20fuzz-utils-llm.md) |
| 6A Exploit Prep | LLM PoC scaffolding | [6A.5 llm-poc-scaffolding](6.%20exploit-development/6A/6A.5%20llm-poc-scaffolding.md) |
| 8A Report Prep | LLM finding writer | [8A.5 llm-finding-writer](8.%20reporting/8A/8A.5%20llm-finding-writer.md) |
| 8B Report Validation | LLM dispute defense generator | [8B.6 llm-dispute-defense](8.%20reporting/8B/8B.6%20llm-dispute-defense.md) |

---

## Architecture: LLM Adapter

For tools requiring direct LLM calls, a thin adapter module keeps the integration clean:

```
src/audit_core/llm.py  (~240 lines)
├── configure(backend, model, api_key)   # "ollama", "openai", "anthropic", "openrouter"
├── complete(system, user) → str         # single completion
├── complete_json(system, user) → dict   # structured output with JSON mode
└── available() → bool                   # graceful degradation check
```

**Design principles:**

- **Configurable backend** — Ollama (local/private), OpenAI, Anthropic, OpenRouter
- **Graceful degradation** — if no LLM configured, AI-assisted steps are skipped (same pattern as `--skip-tools` for external binaries)
- **Privacy-first** — default to local Ollama for pre-disclosure audit data
- **No LLM in the critical path** — all LLM outputs are suggestions that the auditor reviews; no phase depends exclusively on LLM availability
