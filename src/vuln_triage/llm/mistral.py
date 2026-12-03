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

    def __init__(self, api_key: str, model: str, http: httpx.Client | None = None, temperature: float = 0.1,
                 reasoning_effort: str | None = None, timeout_s: float = 180):
        self.api_key = api_key
        self.model = model
        self.temperature = temperature
        self.reasoning_effort = reasoning_effort
        self.http = http or httpx.Client(timeout=httpx.Timeout(timeout_s, connect=10))
        self.name = f"mistral:{model}" + (f"@{reasoning_effort}" if reasoning_effort else "")
        self.rejected_effort: str | None = None

    def complete(self, system: str, user: str) -> tuple[str, dict]:
        body = {
            "model": self.model,
            "temperature": self.temperature,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        headers = {"Authorization": f"Bearer {self.api_key}"}
        last: httpx.Response | None = None
        for attempt in range(3):
            try:
                r = self.http.post(URL, json=body, headers=headers)
            except httpx.TimeoutException:
                if attempt == 2:
                    raise
                continue  # one slow response shouldn't sink the ticket; try again
            last = r
            if r.status_code in (400, 422) and "reasoning_effort" in body:
                # Models accept different values (Large 4: low/medium/high, Small 4: none/high).
                # Rather than hard-code a table that goes stale, drop the setting and retry once.
                self.rejected_effort = f"{body.pop('reasoning_effort')}: {r.text[:200]}"
                continue
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(2 ** attempt)
                continue
            if r.is_error:  # surface Mistral's own error message, not just the status code
                raise httpx.HTTPStatusError(f"Mistral {r.status_code}: {r.text[:300]}", request=r.request, response=r)
            data = r.json()
            usage = data.get("usage") or {}
            return _text(data["choices"][0]["message"].get("content")), {
                "prompt_tokens": usage.get("prompt_tokens", 0),
                "completion_tokens": usage.get("completion_tokens", 0),
                "model": data.get("model", self.model),
            }
        if last is None:
            raise httpx.TimeoutException("Mistral timed out on every attempt")
        raise httpx.HTTPStatusError(f"Mistral {last.status_code}: {last.text[:300]}", request=last.request, response=last)
        raise RuntimeError("Mistral did not answer")
