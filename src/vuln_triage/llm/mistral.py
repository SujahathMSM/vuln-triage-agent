"""Mistral chat completions (JSON mode) over plain HTTPS."""

from __future__ import annotations

import time

import httpx

URL = "https://api.mistral.ai/v1/chat/completions"


def _text(content) -> str:
    """Reasoning models may return a list of chunks (thinking + text). Keep only the text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text")
    return ""


class MistralLLM:
    name = "mistral"

    def __init__(self, api_key: str, model: str, http: httpx.Client | None = None, temperature: float = 0.1):
        self.api_key = api_key
        self.model = model
        self.temperature = temperature
        self.http = http or httpx.Client(timeout=60)

    def complete(self, system: str, user: str) -> tuple[str, dict]:
        body = {
            "model": self.model,
            "temperature": self.temperature,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        last: httpx.Response | None = None
        for attempt in range(3):
            r = self.http.post(URL, json=body, headers=headers)
            last = r
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(2 ** attempt)
                continue
            r.raise_for_status()
            data = r.json()
            usage = data.get("usage") or {}
            return _text(data["choices"][0]["message"].get("content")), {
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "model": data.get("model", self.model),
            }
        assert last is not None
        last.raise_for_status()
        raise RuntimeError("Mistral did not answer")
