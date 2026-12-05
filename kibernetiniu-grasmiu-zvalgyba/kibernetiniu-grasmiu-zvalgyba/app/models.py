"""Duomenų modeliai ir LLM atsakymo schema (FR5)."""
from typing import Literal, Optional

from pydantic import BaseModel, Field

Level = Literal["maža", "vidutinė", "aukšta", "neaišku"]
Kind = Literal["url", "email", "script"]
Mode = Literal["llm_only", "rules_rep", "hybrid"]  # konfigūracijos A, B, C


class Explanation(BaseModel):
    """Schema, kurią turi atitikti LLM atsakymas. Daugiau nei 4 priežastys atmetamos (NFR7)."""
    risk: Literal["maža", "vidutinė", "aukšta"]
    reasons: list[str] = Field(min_length=1, max_length=4)
    actions: list[str] = Field(min_length=1, max_length=4)


class Feature(BaseModel):
    code: str
    description: str
    weight: int


class Reputation(BaseModel):
    status: Literal["ok", "unknown", "unavailable"]
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    from_cache: bool = False
    detail: str = ""


class AnalysisResult(BaseModel):
    kind: Kind
    mode: Mode
    level: Level
    partial_level: Optional[Literal["maža", "vidutinė", "aukšta"]] = None
    rule_level: Optional[str] = None
    reputation_level: Optional[str] = None
    llm_level: Optional[str] = None
    features: list[Feature] = []
    unavailable_features: list[str] = []
    reputation: Optional[Reputation] = None
    reasons: list[str] = []
    actions: list[str] = []
    unclear_reasons: list[str] = []
    llm_used: bool = False
    elapsed_s: float = 0.0
    disclaimer: str = ""
