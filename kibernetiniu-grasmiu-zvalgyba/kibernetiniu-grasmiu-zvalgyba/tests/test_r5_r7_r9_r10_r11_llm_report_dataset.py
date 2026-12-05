"""R5 (FR5) LLM schema; R7 (FR7) ataskaita; R9 (FR9) rinkinys; R10 (FR10) JS; R11 (FR11) tiekėjai."""
from pathlib import Path

import pytest

from app.features import extract_js_features, rule_level
from app.llm import AnthropicProvider, LLMError, OllamaProvider, parse_explanation
from app.models import Reputation
from app.report import render_report
from conftest import FakeResponse, FakeSession, FakeVT, llm_json
from experiment.dataset import DatasetError, load_dataset

ROOT = Path(__file__).resolve().parent.parent


# --- R5 ---
def test_r5_valid_json_accepted():
    e = parse_explanation(llm_json("aukšta", ["a", "b"], ["x"]))
    assert e.risk == "aukšta" and len(e.reasons) == 2


def test_r5_json_inside_text_or_fence_accepted():
    assert parse_explanation("```json\n" + llm_json("maža") + "\n```").risk == "maža"


@pytest.mark.parametrize("bad", [
    "ne json", "{}", llm_json("labai aukšta"),
    llm_json("maža", reasons=["1", "2", "3", "4", "5"]),   # >4 priežasčių
    llm_json("maža", reasons=[]),
])
def test_r5_invalid_responses_rejected(bad):
    with pytest.raises(LLMError):
        parse_explanation(bad)


def test_r5_pipeline_marks_unclear_when_schema_violated(make_analyzer):
    a = make_analyzer(llm_fn=lambda s, u: "ne json")
    r = a.analyze("url", "https://www.example.com", "llm_only")
    assert r.level == "neaišku" and not r.llm_used


def test_r5_at_most_4_reasons_in_output(make_analyzer):
    a = make_analyzer(llm_fn=lambda s, u: llm_json("maža", ["1", "2", "3", "4"]))
    r = a.analyze("url", "https://www.example.com", "llm_only")
    assert 1 <= len(r.reasons) <= 4 and r.llm_used


# --- R7 ---
R7_CASES = [  # 5 skirtingų analizių: URL (aukšta), URL (maža), el. laiškas, skriptas, „neaišku“
    ("url", "http://192.0.2.5/login", Reputation(status="ok", malicious=4), "aukšta"),
    ("url", "https://www.example.com", Reputation(status="ok", harmless=50), "maža"),
    ("email", "Skubiai patvirtinkite slaptažodį: http://bit.ly/x", Reputation(status="ok", suspicious=1), "vidutinė"),
    ("script", "eval(atob('aGVsbG8='));", None, "vidutinė"),
    ("url", "https://www.example.com", Reputation(status="unavailable", detail="išjungta"), "maža"),
]


@pytest.mark.parametrize("kind,content,rep,llm_risk", R7_CASES)
def test_r7_report_contains_level_reasons_actions_disclaimer(make_analyzer, kind, content, rep, llm_risk):
    a = make_analyzer(vt=FakeVT(rep) if rep else None, llm_fn=lambda s, u: llm_json(llm_risk))
    r = a.analyze(kind, content, "hybrid")
    html = render_report(r)
    assert r.level in html and r.reasons[0] in html and r.actions[0] in html
    assert "gali klysti" in html


def test_r7_report_escapes_html():
    from app.models import AnalysisResult
    r = AnalysisResult(kind="url", mode="hybrid", level="maža", reasons=["<script>alert(1)</script>"],
                       actions=["x"], disclaimer="d")
    assert "<script>alert(1)</script>" not in render_report(r)


# --- R9 ---
def test_r9_example_dataset_has_type_language_origin():
    s = load_dataset(str(ROOT / "experiment" / "dataset_example.csv"))
    assert s and all(x.type and x.language and x.origin for x in s)
    assert {x.origin for x in s} == {"synthetic"}


def test_r9_missing_column_and_bad_value_rejected(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("id,type,language,label,content\n1,url,lt,phishing,http://x.test\n", encoding="utf-8")
    with pytest.raises(DatasetError):
        load_dataset(str(p))
    p.write_text("id,type,language,origin,label,content\n1,url,lt,fake,phishing,http://x.test\n", encoding="utf-8")
    with pytest.raises(DatasetError):
        load_dataset(str(p))


# --- R10 ---
JS_BAD = [
    "eval(atob('aGVsbG8='));",
    "document.write(unescape('%3Cb%3E'));",
    "var s=String.fromCharCode(104,105);eval(s);",
    "new Function('return 1')(); window.location = 'http://x.test';",
    "var x='" + "A" * 90 + "';",
]


@pytest.mark.parametrize("code", JS_BAD)
def test_r10_suspicious_patterns_found(code):
    feats, _ = extract_js_features(code)
    assert feats


def test_r10_benign_script_has_no_findings():
    assert extract_js_features("function add(a,b){return a+b;}")[0] == []
    assert rule_level([]) == "maža"


# --- R11: abu tiekėjai pateikia tą pačią schemą ---
def test_r11_ollama_and_anthropic_yield_same_schema():
    text = llm_json("vidutinė")
    ollama = OllamaProvider("http://x", "llama3.2:3b", 0.0, 42, 5,
                            session=FakeSession(FakeResponse(200, {"message": {"content": text}})))
    claude = AnthropicProvider("k", "m", 0.0, 5,
                               session=FakeSession(FakeResponse(200, {"content": [{"type": "text", "text": text}]})))
    a, b = parse_explanation(ollama.complete("s", "u")), parse_explanation(claude.complete("s", "u"))
    assert a == b


def test_r11_provider_errors_become_llmerror():
    import requests
    with pytest.raises(LLMError):
        OllamaProvider("http://x", "m", 0.0, 1, 5, session=FakeSession(exc=requests.ConnectionError())).complete("s", "u")
    with pytest.raises(LLMError):
        AnthropicProvider("", "m", 0.0, 5).complete("s", "u")
