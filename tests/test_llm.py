"""Tests for audit_core.llm — LLM adapter."""

from __future__ import annotations

import json
from unittest.mock import patch, MagicMock

import pytest

from audit_core import llm


MOD = "audit_core.llm"


# ── available() ─────────────────────────────────────────────────────────────


class TestAvailable:
    @patch.dict("os.environ", {"LLM_BACKEND": "ollama"}, clear=False)
    def test_ollama_always_available(self):
        assert llm.available() is True

    @patch.dict("os.environ", {"LLM_BACKEND": "openai", "LLM_API_KEY": "sk-test"}, clear=False)
    def test_openai_with_key(self):
        assert llm.available() is True

    @patch.dict("os.environ", {"LLM_BACKEND": "openai", "LLM_API_KEY": "", "OPENAI_API_KEY": ""}, clear=False)
    def test_openai_without_key(self):
        assert llm.available() is False

    @patch.dict("os.environ", {"LLM_BACKEND": "anthropic", "ANTHROPIC_API_KEY": "sk-ant-test"}, clear=False)
    def test_anthropic_with_key(self):
        assert llm.available() is True

    @patch.dict("os.environ", {"LLM_BACKEND": "anthropic", "LLM_API_KEY": "", "ANTHROPIC_API_KEY": ""}, clear=False)
    def test_anthropic_without_key(self):
        assert llm.available() is False

    @patch.dict("os.environ", {"LLM_BACKEND": "openrouter", "LLM_API_KEY": "sk-or-test"}, clear=False)
    def test_openrouter_with_key(self):
        assert llm.available() is True


# ── _backend / _model / _api_key / _base_url ───────────────────────────────


class TestConfig:
    @patch.dict("os.environ", {"LLM_BACKEND": "anthropic"}, clear=False)
    def test_backend(self):
        assert llm._backend() == "anthropic"

    @patch.dict("os.environ", {}, clear=False)
    def test_default_backend(self):
        # With no LLM_BACKEND set, defaults to "ollama"
        env = dict(**__import__("os").environ)
        env.pop("LLM_BACKEND", None)
        with patch.dict("os.environ", env, clear=True):
            assert llm._backend() == "ollama"

    @patch.dict("os.environ", {"LLM_BACKEND": "openai", "LLM_MODEL": "gpt-4o"}, clear=False)
    def test_explicit_model(self):
        assert llm._model() == "gpt-4o"

    @patch.dict("os.environ", {"LLM_BACKEND": "ollama", "LLM_MODEL": ""}, clear=False)
    def test_default_model(self):
        assert llm._model() == "deepseek-r1:14b"

    @patch.dict("os.environ", {"LLM_BACKEND": "openai", "LLM_API_KEY": "", "OPENAI_API_KEY": "sk-oai"}, clear=False)
    def test_provider_key_fallback(self):
        assert llm._api_key() == "sk-oai"

    @patch.dict("os.environ", {"LLM_BACKEND": "openai", "LLM_API_KEY": "explicit"}, clear=False)
    def test_explicit_key_wins(self):
        assert llm._api_key() == "explicit"

    @patch.dict("os.environ", {"LLM_BACKEND": "ollama"}, clear=False)
    def test_ollama_base_url(self):
        assert "11434" in llm._base_url()

    @patch.dict("os.environ", {"LLM_BACKEND": "openai", "LLM_BASE_URL": "http://custom:8080/v1"}, clear=False)
    def test_custom_base_url(self):
        assert llm._base_url() == "http://custom:8080/v1"


# ── model_for_task ──────────────────────────────────────────────────────────


class TestModelForTask:
    @patch.dict("os.environ", {"LLM_BACKEND": "openrouter", "LLM_API_KEY": "sk-or-test"}, clear=False)
    def test_openrouter_returns_task_model(self):
        assert llm.model_for_task("threat_hypotheses") == "deepseek/deepseek-r1-0528"
        assert llm.model_for_task("poc_scaffolding") == "anthropic/claude-sonnet-4"
        assert llm.model_for_task("semgrep_rules") == "deepseek/deepseek-v3.2"
        assert llm.model_for_task("spec_drift") == "google/gemini-2.5-pro"

    @patch.dict("os.environ", {"LLM_BACKEND": "ollama", "LLM_MODEL": ""}, clear=False)
    def test_non_openrouter_returns_global(self):
        # For non-openrouter backends, task-specific routing is ignored
        assert llm.model_for_task("threat_hypotheses") == "deepseek-r1:14b"

    @patch.dict("os.environ", {"LLM_BACKEND": "openrouter", "LLM_API_KEY": "sk-or-test"}, clear=False)
    def test_unknown_task_returns_global(self):
        result = llm.model_for_task("nonexistent_task")
        assert result == llm._model()

    @patch.dict("os.environ", {
        "LLM_BACKEND": "openrouter",
        "LLM_API_KEY": "sk-or-test",
        "LLM_MODEL_POC_SCAFFOLDING": "anthropic/claude-sonnet-4.5",
    }, clear=False)
    def test_env_override_wins(self):
        assert llm.model_for_task("poc_scaffolding") == "anthropic/claude-sonnet-4.5"

    @patch.dict("os.environ", {
        "LLM_BACKEND": "ollama",
        "LLM_MODEL_THREAT_HYPOTHESES": "custom/model",
    }, clear=False)
    def test_env_override_works_for_any_backend(self):
        # Env override applies regardless of backend
        assert llm.model_for_task("threat_hypotheses") == "custom/model"


# ── complete_json ───────────────────────────────────────────────────────────


class TestCompleteJson:
    @patch(f"{MOD}.complete", return_value='[{"a": 1}]')
    def test_parses_json(self, mock_complete):
        result = llm.complete_json("system", "user")
        assert result == [{"a": 1}]

    @patch(f"{MOD}.complete", return_value='```json\n[{"a": 1}]\n```')
    def test_strips_markdown_fences(self, mock_complete):
        result = llm.complete_json("system", "user")
        assert result == [{"a": 1}]

    @patch(f"{MOD}.complete", return_value="not json at all")
    def test_invalid_json_raises(self, mock_complete):
        with pytest.raises(RuntimeError, match="invalid JSON"):
            llm.complete_json("system", "user")

    @patch(f"{MOD}.complete", return_value='{"key": "value"}')
    def test_schema_appended_to_system(self, mock_complete):
        llm.complete_json("sys", "usr", schema={"type": "object"})
        call_args = mock_complete.call_args
        assert "schema" in call_args[0][0].lower() or "schema" in call_args.kwargs.get("system", "").lower() or "JSON" in call_args[0][0]

    @patch(f"{MOD}.complete", return_value='{"ok": true}')
    def test_model_propagated_to_complete(self, mock_complete):
        llm.complete_json("sys", "usr", model="custom/model")
        assert mock_complete.call_args.kwargs.get("model") == "custom/model"


# ── _complete_openai_compat ─────────────────────────────────────────────────


class TestCompleteOpenAI:
    @patch(f"{MOD}._api_key", return_value="sk-test")
    @patch(f"{MOD}._model", return_value="gpt-4o-mini")
    @patch(f"{MOD}._base_url", return_value="http://localhost:11434/v1")
    @patch(f"{MOD}._backend", return_value="openai")
    def test_openai_compat_request(self, _b, _u, _m, _k):
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "choices": [{"message": {"content": "hello"}}]
        }).encode()
        mock_response.__enter__ = lambda s: s
        mock_response.__exit__ = MagicMock(return_value=False)

        with patch("urllib.request.urlopen", return_value=mock_response):
            result = llm._complete_openai_compat("system", "user", temperature=0.3)
            assert result == "hello"

    @patch(f"{MOD}._api_key", return_value="sk-test")
    @patch(f"{MOD}._model", return_value="gpt-4o-mini")
    @patch(f"{MOD}._base_url", return_value="http://localhost:11434/v1")
    @patch(f"{MOD}._backend", return_value="openrouter")
    def test_model_override_in_request_body(self, _b, _u, _m, _k):
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "choices": [{"message": {"content": "ok"}}]
        }).encode()
        mock_response.__enter__ = lambda s: s
        mock_response.__exit__ = MagicMock(return_value=False)

        with patch("urllib.request.urlopen", return_value=mock_response) as mock_urlopen:
            llm._complete_openai_compat(
                "system", "user", temperature=0.3,
                model="deepseek/deepseek-r1-0528",
            )
            # Extract the request body to verify model was overridden
            req = mock_urlopen.call_args[0][0]
            body = json.loads(req.data)
            assert body["model"] == "deepseek/deepseek-r1-0528"


class TestCompleteAnthropic:
    @patch(f"{MOD}._api_key", return_value="sk-ant-test")
    @patch(f"{MOD}._model", return_value="claude-sonnet-4-20250514")
    @patch(f"{MOD}._backend", return_value="anthropic")
    def test_anthropic_request(self, _b, _m, _k):
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "content": [{"text": "hello from claude"}]
        }).encode()
        mock_response.__enter__ = lambda s: s
        mock_response.__exit__ = MagicMock(return_value=False)

        with patch("urllib.request.urlopen", return_value=mock_response):
            result = llm._complete_anthropic("system", "user", temperature=0.3)
            assert result == "hello from claude"
