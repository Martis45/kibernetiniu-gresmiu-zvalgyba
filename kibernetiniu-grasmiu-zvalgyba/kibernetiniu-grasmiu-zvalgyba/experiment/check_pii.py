"""Anonimizavimo patikra (NFR2): ieško el. pašto adresų ir telefono numerių testiniame rinkinyje.
Vardų ir pavardžių automatiškai nustatyti negalima – jie tikrinami rankiniu būdu.
Naudojimas: python -m experiment.check_pii dataset.csv
"""
import re
import sys

from .dataset import load_dataset

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)(?:\+370|8)[\s-]?\(?\d{1,3}\)?[\s-]?\d{2,3}[\s-]?\d{2,3}(?!\d)")
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "example.test")


def find_pii(text: str) -> list[str]:
    hits = []
    for m in EMAIL_RE.findall(text):
        if not m.lower().endswith(ALLOWED_EMAIL_DOMAINS):
            hits.append(f"el. paštas: {m}")
    hits += [f"telefonas: {m.strip()}" for m in PHONE_RE.findall(text)]
    return hits


def main(path: str) -> int:
    problems = 0
    for s in load_dataset(path):
        for h in find_pii(s.content):
            print(f"{s.id}: {h}")
            problems += 1
    print(f"Rasta galimų asmens duomenų: {problems}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
