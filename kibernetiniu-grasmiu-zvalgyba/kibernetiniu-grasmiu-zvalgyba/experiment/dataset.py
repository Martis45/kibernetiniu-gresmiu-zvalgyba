"""Testinio rinkinio įkėlimas ir patikra (FR9). CSV stulpeliai: id,type,language,origin,label,content"""
import csv
from dataclasses import dataclass

REQUIRED = ["id", "type", "language", "origin", "label", "content"]
TYPES = {"url", "email", "script"}
LANGS = {"lt", "en"}
ORIGINS = {"real", "synthetic"}
LABELS = {"phishing", "legit"}


class DatasetError(ValueError):
    pass


@dataclass
class Sample:
    id: str
    type: str
    language: str
    origin: str
    label: str
    content: str

    @property
    def y(self) -> int:
        return 1 if self.label == "phishing" else 0


def load_dataset(path: str) -> list[Sample]:
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            raise DatasetError(f"Trūksta stulpelių: {', '.join(missing)}")
        samples = []
        for n, row in enumerate(reader, start=2):
            for col, allowed in (("type", TYPES), ("language", LANGS), ("origin", ORIGINS), ("label", LABELS)):
                if row[col] not in allowed:
                    raise DatasetError(f"{n} eilutė: netinkama {col} reikšmė „{row[col]}“")
            if not row["content"].strip():
                raise DatasetError(f"{n} eilutė: tuščias turinys")
            samples.append(Sample(**{c: row[c] for c in REQUIRED}))
    return samples
