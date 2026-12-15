"""Thin client for the self-hosted LiteLLM gateway (OpenAI-compatible API).

MicroGuard only talks to LiteLLM. Which model answers (the company's own model on
vLLM, Claude, Gemini or OpenAI) is decided in litellm/config.yaml, not in code.
"""

from __future__ import annotations

import json
import re

import httpx

from ..config import get_settings
from ..scanners.runners import SECRET_PATTERNS


class LLMUnavailable(RuntimeError):
    pass


def redact(text: str) -> str:
    """Remove secrets before any code leaves the process."""
    for _rule, rx in SECRET_PATTERNS:
        text = rx.sub("<redacted-secret>", text)
    return re.sub(r"(['\"])[A-Za-z0-9_\-]{32,}\1", "'<redacted-long-literal>'", text)


def chat_json(system: str, user: str, retries: int = 2) -> dict:
    s = get_settings()
    if s.llm_mode != "litellm":
        raise LLMUnavailable("MG_LLM_MODE is not 'litellm'")
    payload = {
        "model": s.detector_model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": redact(user)}],
    }
    last_err: Exception | None = None
    for _ in range(retries + 1):
        try:
            r = httpx.post(f"{s.litellm_base_url.rstrip('/')}/v1/chat/completions", json=payload,
                           headers={"Authorization": f"Bearer {s.litellm_api_key}"}, timeout=60)
            r.raise_for_status()
            content = r.json()["choices"][0]["message"]["content"]
            match = re.search(r"\{.*\}", content, re.S)
            return json.loads(match.group(0) if match else content)
        except (httpx.HTTPError, KeyError, json.JSONDecodeError, AttributeError) as e:
            last_err = e
    raise LLMUnavailable(f"LiteLLM call failed: {last_err}")


def embed(texts: list[str]) -> list[list[float]]:
    s = get_settings()
    if s.llm_mode != "litellm":
        raise LLMUnavailable("embeddings need MG_LLM_MODE=litellm")
    try:
        r = httpx.post(f"{s.litellm_base_url.rstrip('/')}/v1/embeddings", json={"model": s.embedding_model, "input": texts},
                       headers={"Authorization": f"Bearer {s.litellm_api_key}"}, timeout=60)
        r.raise_for_status()
        return [d["embedding"] for d in r.json()["data"]]
    except (httpx.HTTPError, KeyError) as e:
        raise LLMUnavailable(str(e)) from e
