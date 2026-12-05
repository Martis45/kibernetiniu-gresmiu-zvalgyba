"""Nefunkciniai: R13 (NFR1) turinio nesaugojimas; R14 (NFR2) anonimizavimas; R15 (NFR3) saugumas;
R16 (NFR4) pakartojamumas; R17 (NFR5) atsparumas; R19 (NFR7) panaudojamumas."""
import ast
import json
import re
import time
from pathlib import Path

import pytest
import requests

from app.config import Settings
from app.llm import OllamaProvider
from app.models import Reputation
from app.pipeline import Analyzer
from app.reputation import RateLimiter, VirusTotalClient
from conftest import FakeResponse, FakeSession, FakeVT, llm_json
from experiment.check_pii import find_pii

ROOT = Path(__file__).resolve().parent.parent
APP_FILES = sorted((ROOT / "app").glob("*.py"))


# --- R13 ---
def test_r13_log_and_cache_contain_hash_not_content(make_analyzer, settings, tmp_path):
    secret_url = "https://slaptas-adresas.example.com/asmeninis-kelias?id=987654"
    vt = VirusTotalClient("k", session=FakeSession(FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {}}}})),
                          limiter=RateLimiter(4, 60, lambda: 0, lambda x: None), cache_path=settings.vt_cache_path)
    a = make_analyzer(vt=vt, llm_fn=lambda s, u: llm_json("maža"))
    a.analyze("url", secret_url, "hybrid")
    for path in (settings.audit_log_path, settings.vt_cache_path):
        text = Path(path).read_text(encoding="utf-8")
        assert "slaptas-adresas" not in text and "987654" not in text
    entry = json.loads(Path(settings.audit_log_path).read_text().splitlines()[0])
    assert len(entry["sha256"]) == 64 and entry["level"]


def test_r13_privacy_warning_present_in_ui():
    html = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    assert "siunčiamas išorinėms paslaugoms" in html


# --- R14 ---
def test_r14_pii_checker_finds_email_and_phone():
    assert find_pii("Rašykite jonas.jonaitis@gmail.com")
    assert find_pii("Skambinkite +370 612 34567")
    assert find_pii("Skambinkite 8 612 34567")


def test_r14_pii_checker_allows_reserved_example_domains():
    assert find_pii("Rašykite info@example.com") == []


def test_r14_example_dataset_is_clean():
    from experiment.dataset import load_dataset
    for s in load_dataset(str(ROOT / "experiment" / "dataset_example.csv")):
        assert find_pii(s.content) == [], s.id


# --- R15 ---
def test_r15_no_eval_exec_or_subprocess_in_app_code():
    banned_calls = {"eval", "exec", "compile", "__import__"}
    for f in APP_FILES:
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in banned_calls, f"{f.name}: {node.func.id}"
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
                assert not any(n.split(".")[0] in {"subprocess", "os.system"} for n in names), f.name


def test_r15_no_api_keys_in_source():
    pattern = re.compile(r"(sk-ant-|sk-[A-Za-z0-9]{20,}|[0-9a-f]{64})")
    for f in list((ROOT / "app").rglob("*")) + list((ROOT / "experiment").glob("*.py")):
        if f.is_file():
            assert not pattern.search(f.read_text(encoding="utf-8", errors="ignore")), f.name


def test_r15_analysis_never_contacts_the_analyzed_host(settings):
    target = "https://tikrinamas-adresas.example.com/x"
    vt_session = FakeSession(FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {}}}}))
    llm_session = FakeSession(FakeResponse(200, {"message": {"content": llm_json("maža")}}))
    a = Analyzer(settings,
                 vt=VirusTotalClient("k", session=vt_session, limiter=RateLimiter(4, 60, lambda: 0, lambda x: None)),
                 llm=OllamaProvider("http://localhost:11434", "m", 0.0, 42, 5, session=llm_session))
    a.analyze("url", target, "hybrid")
    hosts = {c[1] for c in vt_session.calls + llm_session.calls}
    assert hosts and all("tikrinamas-adresas" not in h for h in hosts)
    assert all(h.startswith(("https://www.virustotal.com/", "http://localhost:11434/")) for h in hosts)


# --- R16 ---
def test_r16_requirements_file_has_pinned_versions():
    lines = [l.strip() for l in (ROOT / "requirements.txt").read_text().splitlines()
             if l.strip() and not l.startswith("#")]
    assert lines and all(("==" in l) or (">=" in l and "<" in l) for l in lines)


def test_r16_temperature_zero_and_seed_sent_to_model():
    s = FakeSession(FakeResponse(200, {"message": {"content": llm_json()}}))
    OllamaProvider("http://x", "llama3.2:3b", Settings().llm_temperature, Settings().llm_seed, 5, session=s).complete("a", "b")
    opts = s.calls[0][2]["json"]["options"]
    assert opts["temperature"] == 0.0 and opts["seed"] == Settings().llm_seed


# --- R17 ---
@pytest.mark.parametrize("exc", [requests.Timeout(), requests.ConnectionError()])
def test_r17_external_failures_return_result_not_error(settings, exc):
    vt = VirusTotalClient("k", session=FakeSession(exc=exc), limiter=RateLimiter(4, 60, lambda: 0, lambda x: None),
                          timeout=0.1)
    llm = OllamaProvider("http://x", "m", 0.0, 1, 0.1, session=FakeSession(exc=exc))
    t0 = time.perf_counter()
    r = Analyzer(settings, vt=vt, llm=llm).analyze("url", "http://192.0.2.1/a", "hybrid")
    assert r.level == "neaišku" and r.partial_level in ("vidutinė", "aukšta")
    assert time.perf_counter() - t0 <= 20


def test_r17_unexpected_exception_in_vt_is_contained(settings):
    class Boom:
        def lookup(self, url):
            raise RuntimeError("netikėta")
    r = Analyzer(settings, vt=Boom(), llm=None).analyze("url", "https://www.example.com", "rules_rep")
    assert r.level == "neaišku"


# --- R19 ---
def test_r19_disclaimer_in_every_result(make_analyzer):
    a = make_analyzer(vt=FakeVT(Reputation(status="ok", harmless=10)), llm_fn=lambda s, u: llm_json("maža"))
    for mode in ("llm_only", "rules_rep", "hybrid"):
        r = a.analyze("url", "https://www.example.com", mode)
        assert "gali klysti" in r.disclaimer and len(r.reasons) <= 4


def test_r19_disclaimer_in_ui():
    html = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    assert "gali klysti" in html
