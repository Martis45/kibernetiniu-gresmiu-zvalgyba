import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.audit import AuditLog  # noqa: E402
from app.config import Settings  # noqa: E402
from app.llm import FunctionProvider  # noqa: E402
from app.models import Reputation  # noqa: E402
from app.pipeline import Analyzer  # noqa: E402


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


class FakeSession:
    """Imituoja requests.Session ir įrašo, į kokius adresus kreiptasi."""

    def __init__(self, response=None, exc=None):
        self.response, self.exc, self.calls = response, exc, []

    def get(self, url, **kw):
        self.calls.append(("GET", url, kw))
        if self.exc:
            raise self.exc
        return self.response or FakeResponse()

    def post(self, url, **kw):
        self.calls.append(("POST", url, kw))
        if self.exc:
            raise self.exc
        return self.response or FakeResponse()


class FakeVT:
    def __init__(self, rep: Reputation):
        self.rep, self.calls = rep, 0
        self.api_calls = 0

    def lookup(self, url):
        self.calls += 1
        return self.rep


def llm_json(risk="vidutinė", reasons=None, actions=None):
    return json.dumps({"risk": risk,
                       "reasons": reasons if reasons is not None else ["Įtartina nuoroda"],
                       "actions": actions if actions is not None else ["Nespauskite nuorodos"]}, ensure_ascii=False)


@pytest.fixture
def settings(tmp_path):
    return Settings(audit_log_path=str(tmp_path / "audit.jsonl"), vt_cache_path=str(tmp_path / "vt.json"))


@pytest.fixture
def make_analyzer(settings):
    def _make(vt=None, llm_fn=None):
        llm = FunctionProvider(llm_fn) if llm_fn else None
        return Analyzer(settings, vt=vt, llm=llm, audit=AuditLog(settings.audit_log_path))
    return _make
