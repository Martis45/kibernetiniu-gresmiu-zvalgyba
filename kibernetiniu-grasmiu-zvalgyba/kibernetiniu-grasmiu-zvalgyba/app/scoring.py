"""Galutinio rizikos lygio taisyklės (FR4, FR6). Taisyklės dokumentuotos docs/rules.md.

1. Jei bent viena naudota išorinė paslauga (reputacija, LLM) nepavyko arba grąžino netinkamą
   atsakymą -> „neaišku“ (partial_level = didžiausias iš turimų signalų, tik informacijai).
2. Jei turimi signalai prieštarauja (skiriasi dviem lygiais: maža ir aukšta) -> „neaišku“.
3. Kitaip galutinis lygis = didžiausias iš turimų signalų (konservatyvus).
"""
from dataclasses import dataclass
from typing import Optional

ORDER = {"maža": 0, "vidutinė": 1, "aukšta": 2}
NAMES = {v: k for k, v in ORDER.items()}


@dataclass
class Outcome:
    level: str
    partial_level: Optional[str]
    unclear_reasons: list[str]


def combine(rule: Optional[str], reputation: Optional[str], llm: Optional[str],
            failures: list[str]) -> Outcome:
    signals = [s for s in (rule, reputation, llm) if s is not None]
    partial = NAMES[max(ORDER[s] for s in signals)] if signals else None
    if failures:
        return Outcome("neaišku", partial, list(failures))
    if not signals:
        return Outcome("neaišku", None, ["Nėra jokio signalo"])
    values = [ORDER[s] for s in signals]
    if max(values) - min(values) >= 2:
        return Outcome("neaišku", partial, ["Signalai prieštarauja vienas kitam"])
    return Outcome(NAMES[max(values)], partial, [])
