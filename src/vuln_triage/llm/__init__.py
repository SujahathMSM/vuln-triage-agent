"""LLM providers. All return (text, usage) from complete(system, user)."""

from __future__ import annotations

from typing import Protocol

from ..config import Settings


class LLM(Protocol):
    name: str

    def complete(self, system: str, user: str) -> tuple[str, dict]: ...


def get_llm(settings: Settings) -> LLM:
    provider = settings.llm_provider
    if provider == "auto":
        provider = "mistral" if settings.mistral_api_key else "template"
    if provider == "mistral":
        from .mistral import MistralLLM

        if not settings.mistral_api_key:
            raise RuntimeError("LLM_PROVIDER=mistral but MISTRAL_API_KEY is not set")
        return MistralLLM(settings.mistral_api_key, settings.mistral_model,
                          reasoning_effort=settings.mistral_reasoning_effort or None,
                          timeout_s=settings.llm_timeout_s)
    if provider == "template":
        from .template import TemplateDrafter

        return TemplateDrafter()
    raise ValueError(f"unknown LLM_PROVIDER {provider!r}")
