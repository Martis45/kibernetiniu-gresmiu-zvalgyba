"""Analizatoriaus surinkimas iš aplinkos kintamųjų (be FastAPI priklausomybės, kad būtų lengva testuoti)."""
import os

from .audit import AuditLog
from .config import anthropic_api_key, get_settings, vt_api_key
from .llm import AnthropicProvider, OllamaProvider
from .pipeline import Analyzer
from .reputation import RateLimiter, VirusTotalClient


def build_analyzer(llm_provider: str = "") -> Analyzer:
    """LLM_PROVIDER=ollama | anthropic | none (numatytoji: ollama)."""
    s = get_settings()
    provider = (llm_provider or os.getenv("LLM_PROVIDER", "ollama")).lower()
    vt = VirusTotalClient(vt_api_key(), limiter=RateLimiter(s.vt_max_calls, s.vt_period_s),
                          timeout=s.http_timeout_s, cache_path=s.vt_cache_path)
    llm = None
    if provider == "ollama":
        llm = OllamaProvider(s.ollama_url, s.ollama_model, s.llm_temperature, s.llm_seed, s.http_timeout_s)
    elif provider == "anthropic":
        llm = AnthropicProvider(anthropic_api_key(), s.anthropic_model, s.llm_temperature, s.http_timeout_s)
    return Analyzer(s, vt=vt, llm=llm, audit=AuditLog(s.audit_log_path))
