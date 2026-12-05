"""Web sąsaja (FastAPI). Paleidimas: uvicorn app.main:app"""
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from .factory import build_analyzer
from .pipeline import InputError
from .report import render_report

app = FastAPI(title="Kibernetinių grėsmių žvalgyba (prototipas)")
_analyzer = None


def get_analyzer():
    global _analyzer
    if _analyzer is None:
        _analyzer = build_analyzer()
    return _analyzer


class AnalyzeRequest(BaseModel):
    type: str
    content: str
    mode: Literal["llm_only", "rules_rep", "hybrid"] = "hybrid"


def _run(req: AnalyzeRequest):
    try:
        return get_analyzer().analyze(req.type, req.content, req.mode)
    except InputError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/analyze")
def analyze(req: AnalyzeRequest):
    return _run(req)


@app.post("/api/report", response_class=HTMLResponse)
def report(req: AnalyzeRequest):
    return render_report(_run(req))


@app.get("/")
def index():
    return FileResponse(Path(__file__).parent / "static" / "index.html")
