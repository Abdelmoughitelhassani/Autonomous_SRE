from __future__ import annotations

from ..settings import Settings
from .base import LLMProvider
from .offline import OfflineHeuristicLLM
from .openai_compat import OpenAICompatProvider


def build_provider(settings: Settings) -> LLMProvider:
    settings.check_llm()
    if settings.llm_provider == "offline":
        return OfflineHeuristicLLM()
    return OpenAICompatProvider(settings.llm_base_url, settings.llm_api_key, settings.llm_model,
                                temperature=settings.llm_temperature,
                                reasoning_effort=settings.llm_reasoning_effort)
