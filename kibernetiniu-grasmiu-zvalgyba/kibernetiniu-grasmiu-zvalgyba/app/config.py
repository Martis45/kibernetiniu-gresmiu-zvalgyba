"""Nustatymai. API raktai skaitomi tik iš aplinkos kintamųjų (NFR3), niekada ne iš kodo."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    max_input_chars: int = 10_000          # FR1: per ilgos įvesties riba
    http_timeout_s: float = 15.0           # NFR5: išorinių paslaugų laiko limitas
    llm_temperature: float = 0.0           # NFR4: minimali temperatūra
    llm_seed: int = 42                     # NFR4: fiksuotas seed (kur modelis palaiko)
    llm_max_content_chars: int = 4000      # kiek turinio siunčiama LLM
    vt_max_calls: int = 4                  # VirusTotal viešas API: 4 užklausos
    vt_period_s: float = 60.0              # per minutę
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    anthropic_model: str = "claude-haiku-5-5"
    audit_log_path: str = "audit_log.jsonl"
    vt_cache_path: str = "vt_cache.json"


def get_settings() -> Settings:
    """Leidžia pakeisti dalį reikšmių aplinkos kintamaisiais."""
    base = Settings()
    return Settings(
        max_input_chars=base.max_input_chars,
        http_timeout_s=float(os.getenv("HTTP_TIMEOUT_S", base.http_timeout_s)),
        llm_temperature=base.llm_temperature,
        llm_seed=base.llm_seed,
        llm_max_content_chars=base.llm_max_content_chars,
        vt_max_calls=base.vt_max_calls,
        vt_period_s=base.vt_period_s,
        ollama_url=os.getenv("OLLAMA_URL", base.ollama_url),
        ollama_model=os.getenv("OLLAMA_MODEL", base.ollama_model),
        anthropic_model=os.getenv("ANTHROPIC_MODEL", base.anthropic_model),
        audit_log_path=os.getenv("AUDIT_LOG_PATH", base.audit_log_path),
        vt_cache_path=os.getenv("VT_CACHE_PATH", base.vt_cache_path),
    )


def vt_api_key() -> str:
    return os.getenv("VT_API_KEY", "")


def anthropic_api_key() -> str:
    return os.getenv("ANTHROPIC_API_KEY", "")
