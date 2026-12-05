"""URL reputacija per VirusTotal v3 viešą API (FR3): talpykla (tik hash) ir 4 užklausų/min. riba."""
import base64
import hashlib
import json
import os
import time
from collections import deque
from typing import Callable, Optional

import requests

from .models import Reputation

VT_URL = "https://www.virustotal.com/api/v3/urls/{id}"


class RateLimiter:
    """Slenkančio lango ribotuvas: ne daugiau max_calls užklausų per period_s."""

    def __init__(self, max_calls: int, period_s: float,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self.max_calls, self.period_s = max_calls, period_s
        self._clock, self._sleep = clock, sleep
        self._calls: deque = deque()

    def acquire(self) -> None:
        while True:
            now = self._clock()
            while self._calls and now - self._calls[0] >= self.period_s:
                self._calls.popleft()
            if len(self._calls) < self.max_calls:
                self._calls.append(now)
                return
            self._sleep(self.period_s - (now - self._calls[0]))


def url_key(url: str) -> str:
    """Talpyklos raktas – tik URL išmaiša, ne pats URL (NFR1)."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def reputation_level(rep: Optional[Reputation]) -> Optional[str]:
    if rep is None or rep.status != "ok":
        return None
    if rep.malicious >= 3:
        return "aukšta"
    if rep.malicious >= 1 or rep.suspicious >= 1:
        return "vidutinė"
    return "maža"


class VirusTotalClient:
    def __init__(self, api_key: str, session=None, limiter: Optional[RateLimiter] = None,
                 timeout: float = 15.0, cache_path: Optional[str] = None):
        self.api_key = api_key
        self.session = session or requests.Session()
        self.limiter = limiter or RateLimiter(4, 60.0)
        self.timeout = timeout
        self.cache_path = cache_path
        self._cache: dict[str, dict] = {}
        self.api_calls = 0
        if cache_path and os.path.exists(cache_path):
            try:
                with open(cache_path, encoding="utf-8") as f:
                    self._cache = json.load(f)
            except (OSError, ValueError):
                self._cache = {}

    def _save(self) -> None:
        if self.cache_path:
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self._cache, f)

    def lookup(self, url: str) -> Reputation:
        key = url_key(url)
        if key in self._cache:
            rep = Reputation(**self._cache[key])
            rep.from_cache = True
            return rep
        if not self.api_key:
            return Reputation(status="unavailable", detail="Nenurodytas VT_API_KEY")
        vt_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode().rstrip("=")
        self.limiter.acquire()
        self.api_calls += 1
        try:
            resp = self.session.get(VT_URL.format(id=vt_id), headers={"x-apikey": self.api_key},
                                    timeout=self.timeout)
        except requests.RequestException as exc:
            return Reputation(status="unavailable", detail=f"Ryšio klaida: {type(exc).__name__}")
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            rep = Reputation(status="ok", malicious=int(stats.get("malicious", 0)),
                             suspicious=int(stats.get("suspicious", 0)),
                             harmless=int(stats.get("harmless", 0)),
                             undetected=int(stats.get("undetected", 0)))
        elif resp.status_code == 404:
            rep = Reputation(status="unknown", detail="VirusTotal šio URL dar nėra matęs")
        else:
            return Reputation(status="unavailable", detail=f"VirusTotal atsakė HTTP {resp.status_code}")
        self._cache[key] = rep.model_dump()
        self._save()
        return rep
