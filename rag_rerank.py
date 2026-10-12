#!/usr/bin/env python3
r"""
rag_rerank.py  -  MiniLM candidate pool  ->  CrossEncoder rerank  ->  Top-k fields

Drop-in layer on top of the CURRENT rag.py.  It does not edit rag.py; it
replaces rag.retrieve_field_hits() with a version that

  1. builds a candidate pool PER CHANNEL (attack-pattern and relationship), the
     top RERANK_FETCH_K unique fields each, using rag.chroma_query()
     (same model, DB, field filters and segment collapsing as the baseline);
  2. scores every (CTI chunk, field text) pair with a CrossEncoder;
  3. keeps the best `top_k` fields per chunk by CrossEncoder score.

Everything downstream is untouched (deduplicate_by_object_id, relationship
resolution, compact context, budget).  Two things change in each hit:

    hit["dense_similarity"]  the original MiniLM cosine
    hit["rerank_score"]      the CrossEncoder logit
    hit["similarity"]        sigmoid(rerank_score)   <- rag.py picks the
                             evidence chunk by highest `similarity`, so
                             matched_chunk / evidence now follow the reranker
                             instead of the MiniLM cosine.

Why per-channel pools and not the mixed Top-N: rank_probe showed T1036.003 at
rank 10 in the attack-pattern channel but > 50 in the mixed ranking, because
relationship fields crowd the mixed list.

Usage
-----
    import rag_rerank as rag          # installs the hook, same public API
    context, info = rag.retrieve_context_with_info(report_text)

    RERANK_ENABLED=0   -> behaves exactly like rag.py
    RERANK_MODEL       -> default cross-encoder/ms-marco-MiniLM-L-6-v2
    RERANK_FETCH_K     -> pool depth per channel (default 30)

    python rag_rerank.py --file data/thesis_report.txt --info
"""

from __future__ import annotations

import math
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import rag

RERANK_ENABLED = os.getenv("RERANK_ENABLED", "1").lower() not in ("0", "false", "no")
RERANK_MODEL = os.getenv("RERANK_MODEL", "cross-encoder/ms-marco-MiniLM-L-6-v2")
RERANK_FETCH_K = int(os.getenv("RERANK_FETCH_K", "30"))
RERANK_MAX_LENGTH = int(os.getenv("RERANK_MAX_LENGTH", "512"))
RERANK_BATCH_SIZE = int(os.getenv("RERANK_BATCH_SIZE", "32"))
# Prefix every field with its technique name ("Ingress Tool Transfer. The tool
# can be used to download files...").  Relationship fields use their target
# technique's name.  Set to 0 to score the raw field text only.
RERANK_INCLUDE_NAME = os.getenv("RERANK_INCLUDE_NAME", "1").lower() not in ("0", "false", "no")

_original_retrieve_field_hits = rag.retrieve_field_hits
_cross_encoder = None


# =====================================
# CROSS-ENCODER
# =====================================
def _load_cross_encoder():
    global _cross_encoder
    if _cross_encoder is None:
        print(f"[RERANK] Loading cross-encoder: {RERANK_MODEL}", file=sys.stderr)
        from sentence_transformers import CrossEncoder

        _cross_encoder = CrossEncoder(RERANK_MODEL, max_length=RERANK_MAX_LENGTH)
    return _cross_encoder


def _predict_logits(pairs: List[Tuple[str, str]]) -> List[float]:
    """Raw logits, whatever default activation the model/version applies."""
    model = _load_cross_encoder()
    try:
        import torch

        identity = torch.nn.Identity()
    except Exception:  # pragma: no cover - torch is a hard dependency of ST
        identity = None

    kwargs = {"batch_size": RERANK_BATCH_SIZE, "show_progress_bar": False}
    scores = None
    if identity is not None:
        # sentence-transformers renamed the argument between major versions.
        for name in ("activation_fn", "activation_fct"):
            try:
                scores = model.predict(pairs, **kwargs, **{name: identity})
                break
            except TypeError:
                continue
    if scores is None:
        scores = model.predict(pairs, **kwargs)
    return [float(x) for x in scores]


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    z = math.exp(value)
    return z / (1.0 + z)


# =====================================
# POOL
# =====================================
def _object(hit: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    object_id = str((hit.get("metadata") or {}).get("object_id") or "").strip()
    obj = (getattr(rag, "_object_index", None) or {}).get(object_id)
    return obj if isinstance(obj, dict) else None


def _technique_name(hit: Dict[str, Any]) -> str:
    obj = _object(hit)
    meta = hit.get("metadata") or {}
    index = getattr(rag, "_object_index", None) or {}
    if obj and obj.get("type") == "relationship":
        target = index.get(str(obj.get("target_ref") or ""))
        if isinstance(target, dict):
            return str(target.get("name") or "").strip()
        return ""
    if obj:
        return str(obj.get("name") or "").strip()
    return str(meta.get("name") or meta.get("doc_name") or "").strip()


def _document_text(hit: Dict[str, Any]) -> str:
    text = str(hit.get("text") or "").strip()
    if RERANK_INCLUDE_NAME:
        name = _technique_name(hit)
        if name:
            return f"{name}. {text}"
    return text


def hit_technique(hit: Dict[str, Any]) -> str:
    """ATT&CK id a field contributes to under the current resolution rules."""
    obj = _object(hit)
    if not obj:
        return ""
    index = getattr(rag, "_object_index", None) or {}
    meta = hit.get("metadata") or {}
    if meta.get("type") == "attack-pattern" or obj.get("type") == "attack-pattern":
        return str(rag.get_external_id(obj) or "").upper()
    if obj.get("type") != "relationship":
        return ""
    allowed = getattr(rag, "RESOLVE_RELATIONSHIP_TYPES", None)
    if allowed is not None and obj.get("relationship_type") not in allowed:
        return ""
    target = index.get(str(obj.get("target_ref") or ""))
    if not isinstance(target, dict) or target.get("type") != "attack-pattern":
        return ""
    if target.get("revoked") is True or target.get("x_mitre_deprecated") is True:
        return ""
    return str(rag.get_external_id(target) or "").upper()


def rank_chunk(
    chunk_text: str,
    fetch_stats: Optional[Dict[str, Any]] = None,
    fetch_k: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Full CrossEncoder ordering of the candidate pool for ONE CTI chunk.

    Each returned hit is a copy of the Chroma hit plus: query_type (channel),
    dense_rank (1-based rank inside its channel), dense_similarity, rerank_score.
    """
    fetch_k = int(fetch_k or RERANK_FETCH_K)
    floor = getattr(rag, "MIN_FIELD_SIMILARITY", None)

    pool: List[Dict[str, Any]] = []
    seen = set()
    for channel in rag.TYPED_RETRIEVAL_TYPES:
        hits = rag.chroma_query(
            chunk_text, top_k=fetch_k, object_type=channel, fetch_stats=fetch_stats
        )
        for dense_rank, hit in enumerate(hits, start=1):
            similarity = hit.get("similarity")
            if floor is not None and similarity is not None and similarity < floor:
                continue
            key = (channel, rag._field_key(hit))
            if key in seen:
                continue
            seen.add(key)
            row = dict(hit)
            row["query_type"] = channel
            row["dense_rank"] = dense_rank
            row["dense_similarity"] = similarity
            pool.append(row)

    if not pool:
        return []

    logits = _predict_logits([(chunk_text, _document_text(h)) for h in pool])
    for hit, logit in zip(pool, logits):
        hit["rerank_score"] = logit

    pool.sort(key=lambda h: (-h["rerank_score"], h["dense_rank"], str(h.get("vector_id", ""))))
    return pool


# =====================================
# DROP-IN REPLACEMENT FOR rag.retrieve_field_hits
# =====================================
def rerank_field_hits(text, top_k=rag.DEFAULT_TOP_K, stats=None):
    """Same contract as rag.retrieve_field_hits(): returns (chunks, hits)."""
    rag._ensure_ready()
    chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)

    if stats is None:
        stats = {}
    stats.update({
        "retrieval_mode": "rerank(typed pools)",
        "min_field_similarity": getattr(rag, "MIN_FIELD_SIMILARITY", None),
        "raw_hits": 0,
        "dropped_below_similarity": 0,
        "chunks_without_hits": 0,
        "raw_vectors_fetched": 0,
        "widened_queries": 0,
        "exact_fallback_queries": 0,
        "collapsed_segment_vectors": 0,
        "rerank_model": RERANK_MODEL,
        "rerank_fetch_k": RERANK_FETCH_K,
        "rerank_pairs_scored": 0,
        "rerank_selected_from_beyond_dense_top_k": 0,
        "rerank_seconds": 0.0,
    })

    started = time.time()
    all_hits: List[Dict[str, Any]] = []

    for chunk_index, chunk_text in enumerate(chunks, start=1):
        ranked = rank_chunk(chunk_text, fetch_stats=stats)
        stats["rerank_pairs_scored"] += len(ranked)

        kept = ranked[:top_k]
        for new_rank, hit in enumerate(kept, start=1):
            if hit["dense_rank"] > top_k:
                stats["rerank_selected_from_beyond_dense_top_k"] += 1
            row = dict(hit)
            row["chunk_index"] = chunk_index
            row["chunk_text"] = chunk_text
            row["rank"] = new_rank
            row["rerank_score"] = round(hit["rerank_score"], 4)
            row["similarity"] = _sigmoid(hit["rerank_score"])
            all_hits.append(row)
            stats["raw_hits"] += 1

        if not kept:
            stats["chunks_without_hits"] += 1

    stats["rerank_seconds"] = round(time.time() - started, 2)
    return chunks, all_hits


def install() -> None:
    """Make every rag.* entry point use the reranked retrieval."""
    rag.retrieve_field_hits = rerank_field_hits


def uninstall() -> None:
    rag.retrieve_field_hits = _original_retrieve_field_hits


def is_installed() -> bool:
    return rag.retrieve_field_hits is rerank_field_hits


if RERANK_ENABLED:
    install()


def __getattr__(name: str):
    """rag_rerank.retrieve_context, .build_compact_context, ... -> rag.*"""
    return getattr(rag, name)


# =====================================
# CLI
# =====================================
def _main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="rag.py with CrossEncoder reranking")
    parser.add_argument("text", nargs="*", help="CTI text (or use --file)")
    parser.add_argument("--file", help="CTI report .txt")
    parser.add_argument("--chroma-dir", help="Chroma folder override")
    parser.add_argument("--fetch-k", type=int, help="pool depth per channel")
    parser.add_argument("--top-k", type=int, default=rag.DEFAULT_TOP_K)
    parser.add_argument("--max-chars", type=int)
    parser.add_argument("--info", action="store_true")
    args = parser.parse_args()

    global RERANK_FETCH_K
    if args.fetch_k:
        RERANK_FETCH_K = args.fetch_k
    if args.chroma_dir:
        from pathlib import Path

        rag.CHROMA_DIR = Path(args.chroma_dir).resolve()

    if args.file:
        from pathlib import Path

        text = Path(args.file).read_text(encoding="utf-8")
    else:
        text = " ".join(args.text)
    if not text.strip():
        parser.error("provide text or --file")

    install()
    context, info = rag.retrieve_context_with_info(text, top_k=args.top_k, max_chars=args.max_chars)
    print(context)
    if args.info:
        print("\n[INFO]", info)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
