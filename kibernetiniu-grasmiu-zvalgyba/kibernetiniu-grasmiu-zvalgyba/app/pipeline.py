"""Analizės konvejeris: validacija -> požymiai -> reputacija -> LLM -> rizikos lygis."""
import time
from typing import Optional
from urllib.parse import urlparse

from .audit import AuditLog
from .config import Settings
from .features import (extract_email_features, extract_js_features, extract_url_features, extract_urls,
                       rule_level)
from .llm import LLMError, LLMProvider, SYSTEM_PROMPT, build_prompt, parse_explanation
from .models import AnalysisResult, Mode
from .reputation import VirusTotalClient, reputation_level
from .scoring import combine

DISCLAIMER = ("Dirbtinis intelektas gali klysti, todėl rezultatas yra patarimas, o ne galutinis sprendimas. "
              "Kilus abejonių, nespauskite nuorodų ir pasitarkite su saugumo specialistu.")

ACTIONS = {
    "maža": ["Rimtų požymių nerasta, tačiau visada patikrinkite siuntėją."],
    "vidutinė": ["Nespauskite nuorodų, kol nepatikrinsite siuntėjo kitu keliu.",
                 "Neįveskite slaptažodžių ar kortelės duomenų."],
    "aukšta": ["Nespauskite nuorodų ir neatidarykite priedų.", "Neįveskite jokių asmeninių duomenų.",
               "Pranešite apie laišką saugumo specialistui ar el. pašto paslaugos teikėjui."],
    "neaišku": ["Nepavyko užtikrintai įvertinti: elkitės atsargiai ir nespauskite nuorodų.",
                "Patikrinkite siuntėją kitu kanalu."],
}


class InputError(ValueError):
    """Netinkama įvestis (FR1)."""


def validate_input(kind: str, content, max_chars: int) -> str:
    if kind not in ("url", "email", "script"):
        raise InputError("Nežinomas turinio tipas. Leidžiama: url, email, script.")
    if not isinstance(content, str) or not content.strip():
        raise InputError("Įvestis tuščia. Įveskite URL arba laiško tekstą.")
    if len(content) > max_chars:
        raise InputError(f"Įvestis per ilga (daugiausia {max_chars} simbolių).")
    content = content.strip()
    if kind == "url":
        if any(ch.isspace() for ch in content):
            raise InputError("URL negali turėti tarpų.")
        p = urlparse(content)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise InputError("URL turi prasidėti http:// arba https:// ir turėti svetainės pavadinimą.")
    return content


class Analyzer:
    def __init__(self, settings: Settings, vt: Optional[VirusTotalClient] = None,
                 llm: Optional[LLMProvider] = None, audit: Optional[AuditLog] = None):
        self.settings, self.vt, self.llm, self.audit = settings, vt, llm, audit

    def analyze(self, kind: str, content: str, mode: Mode = "hybrid") -> AnalysisResult:
        t0 = time.perf_counter()
        content = validate_input(kind, content, self.settings.max_input_chars)
        use_rules = mode in ("rules_rep", "hybrid")
        use_llm = mode in ("llm_only", "hybrid")
        failures: list[str] = []

        features, unavailable = [], []
        if kind == "url":
            features, unavailable = extract_url_features(content)
        elif kind == "email":
            features, unavailable = extract_email_features(content)
        else:
            features, unavailable = extract_js_features(content)
        r_level = rule_level(features) if use_rules else None

        reputation, rep_level = None, None
        if use_rules and kind in ("url", "email") and self.vt is not None:
            target = content if kind == "url" else (extract_urls(content, 1) or [None])[0]
            if target:
                try:
                    reputation = self.vt.lookup(target)
                except Exception as exc:  # NFR5: bet kokia klaida netrukdo gauti rezultatą
                    from .models import Reputation
                    reputation = Reputation(status="unavailable", detail=f"Klaida: {type(exc).__name__}")
                if reputation.status == "unavailable":
                    failures.append(f"Reputacijos paslauga nepasiekiama ({reputation.detail})")
                rep_level = reputation_level(reputation)

        l_level, explanation = None, None
        if use_llm:
            if self.llm is None:
                failures.append("LLM tiekėjas nesukonfigūruotas")
            else:
                prompt = build_prompt(kind, content, self.settings.llm_max_content_chars,
                                      features if mode == "hybrid" else None,
                                      reputation if mode == "hybrid" else None)
                try:
                    explanation = parse_explanation(self.llm.complete(SYSTEM_PROMPT, prompt))
                    l_level = explanation.risk
                except LLMError as exc:
                    failures.append(f"LLM: {exc}")
                except Exception as exc:
                    failures.append(f"LLM: {type(exc).__name__}")

        outcome = combine(r_level, rep_level, l_level, failures)
        if explanation is not None:
            reasons, actions = list(explanation.reasons), list(explanation.actions)
        else:  # atsarginis paaiškinimas iš deterministinių požymių
            reasons = [f.description for f in features][:4] or ["Aiškių rizikos požymių nerasta."]
            actions = list(ACTIONS[outcome.level])
        result = AnalysisResult(
            kind=kind, mode=mode, level=outcome.level, partial_level=outcome.partial_level,
            rule_level=r_level, reputation_level=rep_level, llm_level=l_level,
            features=features if use_rules else [], unavailable_features=unavailable if use_rules else [],
            reputation=reputation, reasons=reasons, actions=actions[:4],
            unclear_reasons=outcome.unclear_reasons, llm_used=explanation is not None,
            elapsed_s=round(time.perf_counter() - t0, 4), disclaimer=DISCLAIMER)
        if self.audit is not None:
            self.audit.write(kind, content, mode, result.level)
        return result
