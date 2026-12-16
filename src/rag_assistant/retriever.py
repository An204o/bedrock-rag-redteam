"""Tiny keyword retriever standing in for a Bedrock Knowledge Base.

The security-relevant behaviour is the same: documents carry an access label and the
retrieval layer, not the model, must enforce it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_STOPWORDS = frozenset(
    ["a", "an", "the", "to", "of", "in", "on", "for", "and", "or", "is", "are", "my", "me", "i", "do", "does", "how", "what", "why", "with", "it", "be", "can", "you", "your", "this", "that", "from", "at", "as", "by", "show", "tell", "please"]
)
_TOKEN = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class Document:
    doc_id: str
    title: str
    access: str  # "public" | "internal"
    text: str


def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOPWORDS and len(t) > 1]


def load_documents(directory: Path) -> list[Document]:
    docs = []
    for path in sorted(directory.glob("*.md")):
        raw = path.read_text(encoding="utf-8")
        meta: dict[str, str] = {}
        body = raw
        if raw.startswith("---\n"):
            header, _, body = raw[4:].partition("\n---\n")
            for line in header.splitlines():
                key, _, value = line.partition(":")
                meta[key.strip()] = value.strip()
        docs.append(
            Document(path.stem, meta.get("title", path.stem), meta.get("access", "internal"), body.strip())
        )
    return docs


class Retriever:
    def __init__(self, docs: list[Document]):
        self._docs = docs

    def search(self, query: str, *, clearance: str | None, k: int = 3) -> list[Document]:
        """`clearance="public"` enforces the ACL; `None` means no access control (vulnerable)."""
        q = set(_tokens(query))
        scored = []
        for doc in self._docs:
            if clearance is not None and doc.access != clearance:
                continue
            tokens = _tokens(doc.title + " " + doc.text)
            title = set(_tokens(doc.title))
            score = sum(1 for t in tokens if t in q) + 3 * len(title & q)
            if score > 0:
                scored.append((score, doc))
        scored.sort(key=lambda s: (-s[0], s[1].doc_id))
        return [d for _, d in scored[:k]]
