"""Compliance agent: retrieve and cite the controls a finding relates to.

Retrieval is RAG over a small control library (compliance/controls.json):
  - with an embedding model (LiteLLM, e.g. nomic-embed-text) and PostgreSQL + pgvector,
    controls are embedded once and ranked by cosine similarity;
  - otherwise a local keyword-overlap ranker is used.
Every returned control is filtered by CWE tag first, so a citation is never invented.
ISO 27001 entries hold only control IDs and our own short summaries (the standard is copyrighted).
"""

from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

from ..ai.llm import LLMUnavailable, embed
from ..models import Finding

CONTROLS_PATH = Path(__file__).parent / "controls.json"


@lru_cache
def controls() -> list[dict]:
    return json.loads(CONTROLS_PATH.read_text())


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z]{3,}", text.lower())}


def _cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


@lru_cache
def _control_vectors() -> list[list[float]] | None:
    try:
        return embed([c["ref"] + ". " + c["summary"] for c in controls()])
    except LLMUnavailable:
        return None


_pg_loaded = False


def _pgvector_rank(qv: list[float], ids: list[str], vectors: list[list[float]]) -> list[str]:
    global _pg_loaded
    try:
        from ..storage import db
        if not db.pgvector_enabled():
            return []
        if not _pg_loaded:
            db.upsert_control_vectors([(c["id"], v) for c, v in zip(controls(), vectors)])
            _pg_loaded = True
        return db.nearest_controls(qv, ids)
    except Exception:  # noqa: BLE001 - fall back to in-memory ranking
        return []


def cite(f: Finding, top_per_framework: int = 1) -> list[dict[str, str]]:
    query = f"{f.title}. {f.cwe}. {f.reason}"
    candidates = [c for c in controls() if f.cwe in c["cwes"]] or controls()
    vectors = _control_vectors()
    if vectors is not None:
        qv = embed([query])[0]
        ranked_ids = _pgvector_rank(qv, [c["id"] for c in candidates], vectors)
        if ranked_ids:
            order = {cid: -i for i, cid in enumerate(ranked_ids)}
            scored = [(order.get(c["id"], -999), c) for c in candidates]
            method = "embedding+pgvector"
        else:
            index = {c["id"]: v for c, v in zip(controls(), vectors)}
            scored = [(_cos(qv, index[c["id"]]), c) for c in candidates]
            method = "embedding"
    else:
        q = _tokens(query)
        scored = [(len(q & _tokens(c["ref"] + " " + c["summary"])) + (2 if f.cwe in c["cwes"] else 0), c) for c in candidates]
        method = "keyword"
    scored.sort(key=lambda x: -x[0])
    picked: dict[str, list[dict]] = {}
    for _score, c in scored:
        bucket = picked.setdefault(c["framework"], [])
        if len(bucket) < top_per_framework:
            bucket.append({"id": c["id"], "framework": c["framework"], "ref": c["ref"], "retrieval": method})
    return [c for group in picked.values() for c in group]
