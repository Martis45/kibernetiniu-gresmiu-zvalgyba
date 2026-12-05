"""HTTP sąsajos testai. Reikia fastapi ir httpx; jei jų nėra – praleidžiami (aplinkoje be PyPI)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

import app.main as main  # noqa: E402
from app.models import Reputation  # noqa: E402
from conftest import FakeVT, llm_json  # noqa: E402


@pytest.fixture
def client(make_analyzer):
    main._analyzer = make_analyzer(vt=FakeVT(Reputation(status="ok", harmless=10)), llm_fn=lambda s, u: llm_json("maža"))
    return TestClient(main.app)


def test_api_analyze_ok(client):
    r = client.post("/api/analyze", json={"type": "url", "content": "https://www.example.com"})
    assert r.status_code == 200 and r.json()["level"] == "maža"


def test_api_rejects_empty_input_with_400(client):
    r = client.post("/api/analyze", json={"type": "url", "content": ""})
    assert r.status_code == 400 and r.json()["detail"]


def test_api_report_is_html(client):
    r = client.post("/api/report", json={"type": "url", "content": "https://www.example.com"})
    assert r.status_code == 200 and "<html" in r.text
