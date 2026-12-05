"""R3 (FR3) reputacija, talpykla, spartos riba; R4 (FR4) „neaišku“; R6 (FR6) rizikos lygio taisyklės."""
import itertools

import pytest
import requests

from app.models import Reputation
from app.reputation import RateLimiter, VirusTotalClient, reputation_level
from app.scoring import ORDER, combine
from conftest import FakeResponse, FakeSession, FakeVT, llm_json


class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


VT_OK = {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 60, "undetected": 10}}}}


def test_r3_second_lookup_uses_cache_no_api_call(tmp_path):
    s = FakeSession(FakeResponse(200, VT_OK))
    vt = VirusTotalClient("key", session=s, limiter=RateLimiter(4, 60, lambda: 0, lambda x: None),
                          cache_path=str(tmp_path / "c.json"))
    a = vt.lookup("https://www.example.com/a")
    b = vt.lookup("https://www.example.com/a")
    assert a.status == "ok" and a.malicious == 2 and not a.from_cache
    assert b.from_cache and len(s.calls) == 1


def test_r3_100_urls_never_exceed_4_calls_per_minute():
    clock = Clock()
    stamps = []

    class Rec(FakeSession):
        def get(self, url, **kw):
            stamps.append(clock.now())
            return FakeResponse(200, VT_OK)

    vt = VirusTotalClient("key", session=Rec(), limiter=RateLimiter(4, 60.0, clock.now, clock.sleep))
    for i in range(100):
        vt.lookup(f"https://site{i}.example.com/")
    assert len(stamps) == 100
    for i, t in enumerate(stamps):  # bet kuriame 60 s lange ne daugiau kaip 4 užklausos
        in_window = [x for x in stamps if t <= x < t + 60.0]
        assert len(in_window) <= 4


def test_r3_levels_from_virustotal_stats():
    assert reputation_level(Reputation(status="ok", malicious=5)) == "aukšta"
    assert reputation_level(Reputation(status="ok", malicious=1)) == "vidutinė"
    assert reputation_level(Reputation(status="ok", harmless=70)) == "maža"
    assert reputation_level(Reputation(status="unknown")) is None


# --- R4: trys scenarijai, kur turi būti „neaišku“ ---
def test_r4_api_disabled_gives_unclear(make_analyzer):
    vt = VirusTotalClient("", session=FakeSession())  # nėra rakto
    a = make_analyzer(vt=vt, llm_fn=lambda s, u: llm_json("maža"))
    r = a.analyze("url", "https://www.example.com", "hybrid")
    assert r.level == "neaišku" and r.unclear_reasons


def test_r4_bad_key_gives_unclear(make_analyzer):
    vt = VirusTotalClient("blogas", session=FakeSession(FakeResponse(401)),
                          limiter=RateLimiter(4, 60, lambda: 0, lambda x: None))
    a = make_analyzer(vt=vt, llm_fn=lambda s, u: llm_json("maža"))
    r = a.analyze("url", "https://www.example.com", "hybrid")
    assert r.level == "neaišku"


def test_r4_contradicting_signals_give_unclear(make_analyzer):
    vt = FakeVT(Reputation(status="ok", harmless=70))      # reputacija: maža
    a = make_analyzer(vt=vt, llm_fn=lambda s, u: llm_json("aukšta"))  # LLM: aukšta
    r = a.analyze("url", "https://www.example.com", "hybrid")
    assert r.level == "neaišku" and "prieštarauja" in " ".join(r.unclear_reasons)


# --- R6: taisyklių lentelė ir visų derinių patikra ---
@pytest.mark.parametrize("rule,rep,llm,failures,expected", [
    ("maža", "maža", "maža", [], "maža"),
    ("vidutinė", "maža", "maža", [], "vidutinė"),
    ("aukšta", "aukšta", "aukšta", [], "aukšta"),
    ("maža", None, "vidutinė", [], "vidutinė"),
    ("maža", None, "aukšta", [], "neaišku"),            # prieštarauja
    ("aukšta", "maža", None, [], "neaišku"),            # prieštarauja
    ("vidutinė", None, "aukšta", [], "aukšta"),
    ("maža", "maža", "maža", ["LLM klaida"], "neaišku"),  # išorinė paslauga nepavyko
    (None, None, None, [], "neaišku"),
])
def test_r6_rule_table(rule, rep, llm, failures, expected):
    assert combine(rule, rep, llm, failures).level == expected


def test_r6_every_combination_follows_documented_rules():
    levels = [None, "maža", "vidutinė", "aukšta"]
    for rule, rep, llm in itertools.product(levels, repeat=3):
        for failures in ([], ["klaida"]):
            out = combine(rule, rep, llm, failures)
            sig = [ORDER[s] for s in (rule, rep, llm) if s is not None]
            if failures or not sig or max(sig) - min(sig) >= 2:
                assert out.level == "neaišku"
            else:
                assert out.level == {v: k for k, v in ORDER.items()}[max(sig)]
