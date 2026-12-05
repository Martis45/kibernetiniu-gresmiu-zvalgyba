"""Vienos analizės ataskaita HTML formatu (FR7). Visas tekstas HTML-escape'inamas."""
from html import escape

from .models import AnalysisResult

COLORS = {"maža": "#2e7d32", "vidutinė": "#ef6c00", "aukšta": "#c62828", "neaišku": "#546e7a"}


def render_report(r: AnalysisResult) -> str:
    li = lambda items: "".join(f"<li>{escape(i)}</li>" for i in items)
    signals = []
    if r.rule_level:
        signals.append(f"Taisyklių požymiai: {r.rule_level}")
    if r.reputation_level:
        signals.append(f"URL reputacija: {r.reputation_level}")
    if r.llm_level:
        signals.append(f"DI vertinimas: {r.llm_level}")
    unclear = (f"<h2>Kodėl „neaišku“</h2><ul>{li(r.unclear_reasons)}</ul>" if r.unclear_reasons else "")
    return f"""<!doctype html>
<html lang="lt"><head><meta charset="utf-8"><title>Analizės ataskaita</title></head>
<body style="font-family:sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem">
<h1>Analizės ataskaita</h1>
<p>Rizikos lygis: <strong style="color:{COLORS[r.level]}">{escape(r.level)}</strong></p>
<h2>Priežastys</h2><ul>{li(r.reasons)}</ul>
<h2>Ką daryti</h2><ul>{li(r.actions)}</ul>
<h2>Signalai</h2><ul>{li(signals) or "<li>nėra</li>"}</ul>
{unclear}
<p><em>{escape(r.disclaimer)}</em></p>
</body></html>"""
