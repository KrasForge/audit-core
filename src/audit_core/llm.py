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

from audit_core.runner import log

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


def available() -> bool:
    """Return True if an LLM backend is configured and usable."""
    b = _backend()
    if b == "ollama":
        return True  # assume local Ollama is running; calls will fail gracefully
    if b == "anthropic":
        return bool(_api_key())
    # openai / openrouter need a key
    return bool(_api_key())


def complete(system: str, user: str, *, temperature: float = 0.3) -> str:
    """Send a chat completion request and return the assistant message text.

    Raises ``RuntimeError`` on failure so callers can catch and degrade.
    """
    b = _backend()
    if b == "anthropic":
        return _complete_anthropic(system, user, temperature=temperature)
    return _complete_openai_compat(system, user, temperature=temperature)


def complete_json(
    system: str,
    user: str,
    schema: dict[str, Any] | None = None,
    *,
    temperature: float = 0.1,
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

    raw = complete(system, user, temperature=temperature)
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
    system: str, user: str, *, temperature: float,
) -> str:
    """OpenAI-compatible /v1/chat/completions (works for Ollama, OpenAI, OpenRouter)."""
    import urllib.request
    import urllib.error

    url = _base_url().rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": _model(),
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
    system: str, user: str, *, temperature: float,
) -> str:
    """Anthropic Messages API."""
    import urllib.request
    import urllib.error

    url = "https://api.anthropic.com/v1/messages"
    body = json.dumps({
        "model": _model(),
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
