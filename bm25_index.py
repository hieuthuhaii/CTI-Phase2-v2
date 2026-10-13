#!/usr/bin/env python3
"""
bm25_index.py - Okapi BM25 over the same MITRE field documents as the dense channels.

One document per (object_id, field_name): the segment vectors of a long field
are concatenated in segment order.  Built lazily from the Chroma collection, so
it always matches the database rag.py is using.  No extra dependency.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Tuple

import rag

K1, B = 1.5, 0.75
TOKEN_RE = re.compile(r"[a-z0-9]+")
STOPWORDS = set("""
a an the and or of to in on for with by from as at is are was were be been being it its this that these
those which who whom whose such may can could would should will has have had do does did not no but if then
than so also into onto via over under using use used uses their they them there here other another
""".split())

_indexes: Dict[str, Tuple["BM25", List[Dict[str, Any]]]] = {}


def tokenize(text: str) -> List[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS and len(t) > 1]


class BM25:
    def __init__(self, docs: List[List[str]]):
        self.lengths = [len(d) for d in docs]
        self.avgdl = sum(self.lengths) / max(len(docs), 1)
        self.tf = [Counter(d) for d in docs]
        df = Counter(t for d in docs for t in set(d))
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}
        self.postings: Dict[str, List[int]] = defaultdict(list)
        for i, tf in enumerate(self.tf):
            for t in tf:
                self.postings[t].append(i)

    def top(self, query: List[str], k: int) -> List[Tuple[int, float]]:
        scores: Dict[int, float] = defaultdict(float)
        for t in set(query):
            idf = self.idf.get(t)
            if idf is None:
                continue
            for i in self.postings[t]:
                f = self.tf[i][t]
                scores[i] += idf * f * (K1 + 1) / (f + K1 * (1 - B + B * self.lengths[i] / self.avgdl))
        return sorted(scores.items(), key=lambda x: (-x[1], x[0]))[:k]


def channel_index(channel: str) -> Tuple[BM25, List[Dict[str, Any]]]:
    """(BM25, hits) for one retrieval channel; hits look like rag.chroma_query() hits."""
    if channel not in _indexes:
        rag._ensure_ready()
        got = rag._collection.get(where=rag._build_where(channel), include=["documents", "metadatas"])
        fields: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for doc, meta in zip(got["documents"], got["metadatas"]):
            key = (meta.get("object_id"), meta.get("field_name"))
            entry = fields.setdefault(key, {"metadata": meta, "segments": []})
            entry["segments"].append((meta.get("segment_index") or 0, doc or ""))
        hits = []
        for (object_id, field_name), entry in fields.items():
            hits.append({
                "metadata": entry["metadata"],
                "text": " ".join(t for _, t in sorted(entry["segments"])),
                "similarity": None,
                "distance": None,
                "vector_id": f"{object_id}::{field_name}::bm25",
            })
        _indexes[channel] = (BM25([tokenize(h["text"]) for h in hits]), hits)
    return _indexes[channel]


def bm25_query(text: str, top_k: int, channel: str) -> List[Dict[str, Any]]:
    """Top-k BM25 field hits of one channel (copies, with bm25_score)."""
    index, hits = channel_index(channel)
    out = []
    for i, score in index.top(tokenize(text), top_k):
        hit = dict(hits[i])
        hit["bm25_score"] = score
        out.append(hit)
    return out
