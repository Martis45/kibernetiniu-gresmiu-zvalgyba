"""Žurnalas be turinio (NFR1): saugoma tik turinio išmaiša (SHA-256), tipas ir rezultatas."""
import hashlib
import json
import time


def content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str):
        self.path = path

    def write(self, kind: str, content: str, mode: str, level: str) -> None:
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "kind": kind, "mode": mode,
                 "sha256": content_hash(content), "level": level}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
