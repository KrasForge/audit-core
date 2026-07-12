"""
Thin LLM adapter for audit-core.

Supports multiple backends (Ollama, OpenAI-compatible, Anthropic) via a
unified interface.  Every call is optional — ``available()`` returns False
when no backend is configured, and callers skip LLM-assisted steps.

Configuration is via environment variables:

    LLM_BACKEND=ollama            # "ollama" | "openai" | "anthropic" | "openrouter"
    LLM_MODEL=deepseek-r1:14b    # model name for the chosen backend
    LLM_API_KEY=                  # required for openai / anthropic / openrouter
    LLM_BASE_URL=                 # override base URL (e.g. Ollama on a remote host)
"""

from __future__ import annotations

import json
import os
from typing import Any

_PHASE = "llm"

# ── defaults ────────────────────────────────────────────────────────────────

_DEFAULT_URLS: dict[str, str] = {
    "ollama": "http://localhost:11434/v1",
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
}

_DEFAULT_MODELS: dict[str, str] = {
    "ollama": "deepseek-r1:14b",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-20250514",
    "openrouter": "deepseek/deepseek-r1",
}

# Per-task model routing for OpenRouter — maps task name → model ID.
# Only used when LLM_BACKEND=openrouter.  Override any task via
# LLM_MODEL_<TASK_UPPER>, e.g. LLM_MODEL_POC_SCAFFOLDING=anthropic/claude-sonnet-4.5
TASK_MODELS: dict[str, str] = {
    "threat_hypotheses": "deepseek/deepseek-r1-0528",
    "adversary_hypotheses": "deepseek/deepseek-r1-0528",
    "invariant_extraction": "deepseek/deepseek-r1-0528",
    "triage_reasoning": "deepseek/deepseek-r1-0528",
    "poc_scaffolding": "anthropic/claude-sonnet-4",
    "semgrep_rules": "deepseek/deepseek-v3.2",
    "report_drafts": "anthropic/claude-sonnet-4",
    "severity_calibration": "deepseek/deepseek-r1-0528",
    "spec_drift": "google/gemini-2.5-pro",
}


# ── public helpers ──────────────────────────────────────────────────────────

def _backend() -> str:
    return os.environ.get("LLM_BACKEND", "ollama").lower()


def _model() -> str:
    return os.environ.get("LLM_MODEL", "") or _DEFAULT_MODELS.get(_backend(), "")


def _api_key() -> str:
    explicit = os.environ.get("LLM_API_KEY", "")
    if explicit:
        return explicit
    # Fall back to provider-specific keys
    b = _backend()
    if b == "openai":
        return os.environ.get("OPENAI_API_KEY", "")
    if b == "anthropic":
        return os.environ.get("ANTHROPIC_API_KEY", "")
    if b == "openrouter":
        return os.environ.get("OPENROUTER_API_KEY", "") or os.environ.get("OPENAI_API_KEY", "")
    return ""  # ollama needs no key


def _base_url() -> str:
    return os.environ.get("LLM_BASE_URL", "") or _DEFAULT_URLS.get(_backend(), "")


def model_for_task(task: str) -> str:
    """Return the model to use for *task*.

    When ``LLM_BACKEND=openrouter``, returns the task-specific model from
    :data:`TASK_MODELS` (or a per-task env-var override such as
    ``LLM_MODEL_THREAT_HYPOTHESES``).  For other backends the global
    ``_model()`` is returned unchanged.
    """
    # Per-task env-var override always wins
    env_key = f"LLM_MODEL_{task.upper()}"
    env_val = os.environ.get(env_key, "").strip()
    if env_val:
        return env_val

    # Task-specific routing only applies to OpenRouter
    if _backend() == "openrouter" and task in TASK_MODELS:
        return TASK_MODELS[task]

    return _model()


def available() -> bool:
    """Return True if an LLM backend is configured and usable."""
    b = _backend()
    if b == "ollama":
        return True  # assume local Ollama is running; calls will fail gracefully
    if b == "anthropic":
        return bool(_api_key())
    # openai / openrouter need a key
    return bool(_api_key())


def complete(
    system: str,
    user: str,
    *,
    temperature: float = 0.3,
    model: str | None = None,
) -> str:
    """Send a chat completion request and return the assistant message text.

    *model* overrides the configured default for this single call.
    Raises ``RuntimeError`` on failure so callers can catch and degrade.
    """
    b = _backend()
    if b == "anthropic":
        return _complete_anthropic(system, user, temperature=temperature, model=model)
    return _complete_openai_compat(system, user, temperature=temperature, model=model)


def complete_json(
    system: str,
    user: str,
    schema: dict[str, Any] | None = None,
    *,
    temperature: float = 0.1,
    model: str | None = None,
) -> dict:
    """Chat completion that returns parsed JSON.

    If the backend supports JSON mode / structured output, it is enabled.
    Otherwise the raw text is parsed and validated.
    """
    # Append schema hint to system prompt so the model knows the shape
    if schema:
        system += (
            "\n\nYou MUST respond with valid JSON matching this schema:\n"
            + json.dumps(schema, indent=2)
        )

    raw = complete(system, user, temperature=temperature, model=model)
    # Strip markdown fences if the model wraps its response
    text = raw.strip()
    if text.startswith("```"):
        # Remove opening fence (```json or ```)
        first_nl = text.index("\n") if "\n" in text else len(text)
        text = text[first_nl + 1:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"LLM returned invalid JSON: {exc}\n---\n{raw[:500]}") from exc


# ── backend implementations ────────────────────────────────────────────────

def _complete_openai_compat(
    system: str, user: str, *, temperature: float, model: str | None = None,
) -> str:
    """OpenAI-compatible /v1/chat/completions (works for Ollama, OpenAI, OpenRouter)."""
    import urllib.error
    import urllib.request

    url = _base_url().rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": model or _model(),
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }).encode()

    headers = {"Content-Type": "application/json"}
    key = _api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"LLM request failed: {exc}") from exc

    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as exc:
        raise RuntimeError(f"Unexpected LLM response shape: {data}") from exc


def _complete_anthropic(
    system: str, user: str, *, temperature: float, model: str | None = None,
) -> str:
    """Anthropic Messages API."""
    import urllib.error
    import urllib.request

    url = "https://api.anthropic.com/v1/messages"
    body = json.dumps({
        "model": model or _model(),
        "max_tokens": 8192,
        "temperature": temperature,
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }).encode()

    headers = {
        "Content-Type": "application/json",
        "x-api-key": _api_key(),
        "anthropic-version": "2023-06-01",
    }

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Anthropic request failed: {exc}") from exc

    try:
        return data["content"][0]["text"]
    except (KeyError, IndexError) as exc:
        raise RuntimeError(f"Unexpected Anthropic response shape: {data}") from exc
