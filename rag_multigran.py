#!/usr/bin/env python3
r"""
rag_multigran.py  -  multi-granularity queries  ->  CrossEncoder  ->  technique-level Top-k

Second extension layer on top of rag.py (and the CrossEncoder of rag_rerank.py).
Neither file is edited; install() replaces rag.retrieve_field_hits() exactly like
rag_rerank.install() does, so every downstream step (deduplicate_by_object_id,
relationship resolution, compact context, budget) is unchanged.

Why (diagnosed with rank_probe.py / rerank_eval.py on thesis_report.txt)
-----------------------------------------------------------------------
rag_rerank.py can only reorder what the MiniLM pool already contains, and it
keeps the Top-k FIELDS of each chunk.  Three techniques never entered the pool
at any depth (T1027.013, T1027, T1082 at c6/c10) and T1036.003 entered it but
lost the top-3 race.  The causes:

  1. One vector per two-sentence chunk.  Chunk 3 is ~90 words and holds five
     behaviours (user execution, encrypted ZIP, renamed Python interpreter,
     mshta, ingress transfer); its single embedding matches none of the
     specific ones well.  "Collect and exfiltrate extensive system information"
     is diluted by "Remove a scheduled task ..." in the same chunk.
  2. Top-k counts fields: three relationship descriptions of the SAME technique
     use all three slots of a chunk.
  3. A fixed k=3 cannot hold a chunk that really contains five techniques.

What this layer does, per CTI chunk
-----------------------------------
  a. query units  = the chunk itself + each of its sentences + the clauses of
                    long sentences (MG_UNITS controls which granularities);
  b. pool         = union of the dense Top-MG_FETCH_K fields per unit and per
                    channel (attack-pattern, relationship);
  c. CE score     = CrossEncoder(unit, field) for the unit(s) that retrieved
                    the field; a field keeps its best unit and score;
  d. selection    = fields are grouped by the ATT&CK technique they contribute
                    to; the chunk keeps its Top-MG_TOP_TECHNIQUES techniques plus
                    any further technique with logit >= MG_MIN_LOGIT, at most
                    MG_MAX_TECHNIQUES; each kept technique emits its best field.

The CTI chunk numbering is unchanged (units map back to their parent chunk), so
matched_chunk, evidence and every audited GT chunk stay comparable.

Usage
-----
    import rag_multigran as rag       # installs the hook, same public API
    context, info = rag.retrieve_context_with_info(report_text)

    python rag_multigran.py --file data/thesis_report.txt --info
"""

from __future__ import annotations

import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import rag
import rag_rerank


def _env_flag(name: str, default: str) -> bool:
    return os.getenv(name, default).lower() not in ("0", "false", "no")


def _env_float(name: str) -> Optional[float]:
    value = os.getenv(name, "").strip()
    return float(value) if value else None


MG_ENABLED = _env_flag("MG_ENABLED", "1")
# Comma list of query granularities: chunk, sentence, clause.
MG_UNITS = tuple(u.strip() for u in os.getenv("MG_UNITS", "chunk,sentence,clause").split(",") if u.strip())
MG_FETCH_K = int(os.getenv("MG_FETCH_K", "15"))          # dense pool depth per unit and channel
MG_TOP_TECHNIQUES = int(os.getenv("MG_TOP_TECHNIQUES", "3"))
MG_MIN_LOGIT = _env_float("MG_MIN_LOGIT")                  # None = fixed Top-k only
MG_MAX_TECHNIQUES = int(os.getenv("MG_MAX_TECHNIQUES", "6"))
# Score floor: a selected technique whose CrossEncoder logit is below this value is
# dropped even inside the per-chunk Top-k (0 = the CrossEncoder's own 0.5 boundary).
# None keeps the candidate-v1 behaviour.  Chosen on the dev set: precision_levers.py.
MG_FLOOR_LOGIT = _env_float("MG_FLOOR_LOGIT")
# Technique score.  "field": best CrossEncoder logit over the technique's pooled
# fields (procedure examples are other actors' stories, often off-topic for the
# report sentence).  "def_max": max(field score, CE(unit, "Name. definition")).
# "def_only": the definition score alone ranks the techniques the dense pool found.
MG_TECH_SCORE = os.getenv("MG_TECH_SCORE", "field").strip().lower()
MG_DEF_CHARS = int(os.getenv("MG_DEF_CHARS", "400"))
# Hybrid: also pool the BM25 Top-MG_FETCH_K fields of every unit and channel
# (bm25_index.py, same field documents).  Off by default.
MG_BM25 = _env_flag("MG_BM25", "0")

# Clause splitting applies only to sentences longer than this many words, and a
# clause shorter than MG_MIN_CLAUSE_WORDS is merged into its neighbour.
MG_CLAUSE_MIN_SENTENCE_WORDS = int(os.getenv("MG_CLAUSE_MIN_SENTENCE_WORDS", "25"))
MG_MIN_CLAUSE_WORDS = int(os.getenv("MG_MIN_CLAUSE_WORDS", "6"))

_UNIT_ORDER = ("chunk", "sentence", "clause")
_CLAUSE_SPLIT_RE = re.compile(r"(?<=[,;:])\s+")

# CrossEncoder logits are cached per (model, query, document): evaluation runs
# several configurations over the same report and most pairs repeat.
_logit_cache: Dict[Tuple[str, str, str], float] = {}


# =====================================
# QUERY UNITS
# =====================================
def split_clauses(sentence: str) -> List[str]:
    """
    Split a long sentence at , ; : boundaries into clauses of reasonable length.

    Pieces shorter than MG_MIN_CLAUSE_WORDS are glued to the following piece
    (the last one to the previous), so a clause is never a fragment like "a new".
    Every clause is a contiguous, verbatim span of the sentence.
    """
    if len(sentence.split()) < MG_CLAUSE_MIN_SENTENCE_WORDS:
        return []

    pieces = [p for p in _CLAUSE_SPLIT_RE.split(sentence) if p.strip()]
    merged: List[str] = []
    carry = ""
    for piece in pieces:
        current = f"{carry} {piece}".strip() if carry else piece.strip()
        if len(current.split()) < MG_MIN_CLAUSE_WORDS:
            carry = current
            continue
        merged.append(current)
        carry = ""
    if carry:
        if merged:
            merged[-1] = f"{merged[-1]} {carry}"
        else:
            merged.append(carry)

    return merged if len(merged) > 1 else []


def query_units(chunk_text: str, units: Sequence[str] = MG_UNITS) -> List[Tuple[str, str]]:
    """(granularity, text) query units of one chunk, without duplicate texts."""
    out: List[Tuple[str, str]] = []
    seen = set()

    def add(kind: str, text: str) -> None:
        text = text.strip()
        if text and text not in seen:
            seen.add(text)
            out.append((kind, text))

    if "chunk" in units:
        add("chunk", chunk_text)
    sentences = rag._split_prose_sentences(chunk_text)
    for sentence in sentences:
        if "sentence" in units and len(sentences) > 1:
            add("sentence", sentence)
        if "clause" in units:
            for clause in split_clauses(sentence):
                add("clause", clause)
    if not out:
        add("chunk", chunk_text)
    return out


# =====================================
# CROSS-ENCODER SCORING (cached)
# =====================================
def _score_pairs(pairs: List[Tuple[str, str]]) -> List[float]:
    model = rag_rerank.RERANK_MODEL
    missing = list(dict.fromkeys(
        (model, q, d) for q, d in pairs if (model, q, d) not in _logit_cache
    ))
    if missing:
        logits = rag_rerank._predict_logits([(q, d) for _, q, d in missing])
        _logit_cache.update(zip(missing, logits))
    return [_logit_cache[(model, q, d)] for q, d in pairs]


_definition_docs: Optional[Dict[str, str]] = None


def definition_doc(technique: str) -> str:
    """'Name. leading sentences of the ATT&CK description' for a live technique id."""
    global _definition_docs
    if _definition_docs is None:
        _definition_docs = {}
        for obj in (getattr(rag, "_object_index", None) or {}).values():
            if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
                continue
            tid = str(rag.get_external_id(obj) or "").upper()
            if tid:
                text = rag._leading_sentences(rag._context_clean(obj.get("description")), MG_DEF_CHARS)
                _definition_docs[tid] = f"{obj.get('name', '')}. {text}".strip()
    return _definition_docs.get(technique, "")


def reset_cross_encoder(model_name: Optional[str] = None) -> None:
    """Switch the CrossEncoder used by rag_rerank (and therefore by this layer)."""
    if model_name:
        rag_rerank.RERANK_MODEL = model_name
    rag_rerank._cross_encoder = None


# =====================================
# PER-CHUNK RANKING
# =====================================
def score_chunk(
    chunk_text: str,
    fetch_k: Optional[int] = None,
    units: Sequence[str] = None,
    fetch_stats: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Technique-level CE ranking of ONE chunk.

    Returns one dict per ATT&CK technique, best first:
        {"technique": id, "logit": best CE logit, "hit": best field hit,
         "unit_kind": granularity, "unit_text": query unit, "fields": n}
    The hit is a copy of the Chroma hit plus query_type, dense_rank,
    dense_similarity, rerank_score, query_unit, query_unit_kind.
    """
    fetch_k = int(fetch_k or MG_FETCH_K)
    units = tuple(units or MG_UNITS)
    floor = getattr(rag, "MIN_FIELD_SIMILARITY", None)

    # (channel, field_key) -> pool entry with every unit that retrieved it
    pool: Dict[Tuple[str, Any], Dict[str, Any]] = {}
    for kind, unit_text in query_units(chunk_text, units):
        for channel in rag.TYPED_RETRIEVAL_TYPES:
            hits = rag.chroma_query(unit_text, top_k=fetch_k, object_type=channel, fetch_stats=fetch_stats)
            if MG_BM25:
                from bm25_index import bm25_query

                hits = list(hits) + bm25_query(unit_text, fetch_k, channel)
            for dense_rank, hit in enumerate(hits, start=1):
                similarity = hit.get("similarity")
                if floor is not None and similarity is not None and similarity < floor:
                    continue
                key = (channel, rag._field_key(hit))
                entry = pool.get(key)
                if entry is None:
                    entry = pool[key] = {"hit": hit, "channel": channel, "units": {}, "dense_rank": dense_rank}
                entry["dense_rank"] = min(entry["dense_rank"], dense_rank)
                entry["units"].setdefault(unit_text, (kind, dense_rank, similarity))

    if not pool:
        return []

    entries = list(pool.values())
    pairs, owners = [], []
    for index, entry in enumerate(entries):
        doc = rag_rerank._document_text(entry["hit"])
        for unit_text in entry["units"]:
            pairs.append((unit_text, doc))
            owners.append(index)
    logits = _score_pairs(pairs)
    if fetch_stats is not None:
        fetch_stats["mg_pairs_scored"] = fetch_stats.get("mg_pairs_scored", 0) + len(pairs)

    best: Dict[int, Tuple[float, str]] = {}
    for (unit_text, _), owner, logit in zip(pairs, owners, logits):
        if owner not in best or logit > best[owner][0]:
            best[owner] = (logit, unit_text)

    by_technique: Dict[str, Dict[str, Any]] = {}
    technique_units: Dict[str, Dict[str, str]] = {}
    for index, entry in enumerate(entries):
        technique = rag_rerank.hit_technique(entry["hit"])
        if not technique:
            continue
        for unit, (unit_kind, _, _) in entry["units"].items():
            technique_units.setdefault(technique, {})[unit] = unit_kind
        logit, unit_text = best[index]
        kind, _, _ = entry["units"][unit_text]
        row = by_technique.get(technique)
        if row is None:
            row = by_technique[technique] = {"technique": technique, "logit": None, "fields": 0}
        row["fields"] += 1
        if row["logit"] is None or logit > row["logit"] or (
            logit == row["logit"] and entry["dense_rank"] < row["hit"]["dense_rank"]
        ):
            hit = dict(entry["hit"])
            hit["query_type"] = entry["channel"]
            hit["dense_rank"] = entry["dense_rank"]
            hit["dense_similarity"] = entry["hit"].get("similarity")
            hit["rerank_score"] = logit
            hit["query_unit"] = unit_text
            hit["query_unit_kind"] = kind
            row.update({"logit": logit, "hit": hit, "unit_kind": kind, "unit_text": unit_text})

    if MG_TECH_SCORE in ("def_max", "def_only"):
        def_pairs, def_owners = [], []
        for technique in by_technique:
            doc = definition_doc(technique)
            if not doc:
                continue
            for unit in technique_units.get(technique, {}):
                def_pairs.append((unit, doc))
                def_owners.append(technique)
        def_logits = _score_pairs(def_pairs)
        if fetch_stats is not None:
            fetch_stats["mg_pairs_scored"] = fetch_stats.get("mg_pairs_scored", 0) + len(def_pairs)
        def_best: Dict[str, Tuple[float, str]] = {}
        for (unit, _), technique, logit in zip(def_pairs, def_owners, def_logits):
            if technique not in def_best or logit > def_best[technique][0]:
                def_best[technique] = (logit, unit)
        for technique, row in by_technique.items():
            row["field_logit"] = row["logit"]
            if technique not in def_best:
                continue
            logit, unit = def_best[technique]
            row["def_logit"] = logit
            if MG_TECH_SCORE == "def_only" or logit > row["logit"]:
                row["logit"] = logit
                row["unit_text"] = unit
                row["unit_kind"] = technique_units[technique][unit]
                row["hit"]["rerank_score"] = logit
                row["hit"]["query_unit"] = unit
                row["hit"]["query_unit_kind"] = row["unit_kind"]

    return sorted(by_technique.values(), key=lambda r: (-r["logit"], r["technique"]))


def select_techniques(ranked: List[Dict[str, Any]], top_k: int) -> List[Dict[str, Any]]:
    """Top-k techniques, plus any further one above MG_MIN_LOGIT (capped); MG_FLOOR_LOGIT drops weak ones."""
    if MG_FLOOR_LOGIT is not None:
        ranked = [row for row in ranked if row["logit"] >= MG_FLOOR_LOGIT]
    keep = list(ranked[:top_k])
    if MG_MIN_LOGIT is not None:
        cap = max(MG_MAX_TECHNIQUES, top_k)
        for row in ranked[top_k:]:
            if len(keep) >= cap or row["logit"] < MG_MIN_LOGIT:
                break
            keep.append(row)
    return keep


# =====================================
# DROP-IN REPLACEMENT FOR rag.retrieve_field_hits
# =====================================
def multigran_field_hits(text, top_k=None, stats=None):
    """
    Same contract as rag.retrieve_field_hits(): returns (chunks, hits).

    `top_k` here counts TECHNIQUES per chunk; when the caller passes the rag.py
    default (fields per chunk) MG_TOP_TECHNIQUES is used instead.
    """
    rag._ensure_ready()
    chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
    techniques_per_chunk = MG_TOP_TECHNIQUES if top_k in (None, rag.DEFAULT_TOP_K) else int(top_k)

    if stats is None:
        stats = {}
    stats.update({
        "retrieval_mode": "multigran(" + "+".join(MG_UNITS) + ")",
        "min_field_similarity": getattr(rag, "MIN_FIELD_SIMILARITY", None),
        "raw_hits": 0,
        "dropped_below_similarity": 0,
        "chunks_without_hits": 0,
        "raw_vectors_fetched": 0,
        "widened_queries": 0,
        "exact_fallback_queries": 0,
        "collapsed_segment_vectors": 0,
        "rerank_model": rag_rerank.RERANK_MODEL,
        "mg_fetch_k": MG_FETCH_K,
        "mg_top_techniques": techniques_per_chunk,
        "mg_min_logit": MG_MIN_LOGIT,
        "mg_max_techniques": MG_MAX_TECHNIQUES,
        "mg_pairs_scored": 0,
        "mg_query_units": 0,
        "mg_extra_by_threshold": 0,
        "rerank_seconds": 0.0,
    })

    started = time.time()
    all_hits: List[Dict[str, Any]] = []
    for chunk_index, chunk_text in enumerate(chunks, start=1):
        stats["mg_query_units"] += len(query_units(chunk_text))
        ranked = score_chunk(chunk_text, fetch_stats=stats)
        kept = select_techniques(ranked, techniques_per_chunk)
        stats["mg_extra_by_threshold"] += max(len(kept) - techniques_per_chunk, 0)

        for new_rank, row in enumerate(kept, start=1):
            hit = dict(row["hit"])
            hit["chunk_index"] = chunk_index
            hit["chunk_text"] = chunk_text
            hit["rank"] = new_rank
            hit["rerank_score"] = round(row["logit"], 4)
            hit["similarity"] = rag_rerank._sigmoid(row["logit"])
            all_hits.append(hit)
            stats["raw_hits"] += 1
        if not kept:
            stats["chunks_without_hits"] += 1

    stats["rerank_seconds"] = round(time.time() - started, 2)
    return chunks, all_hits


def install() -> None:
    rag.retrieve_field_hits = multigran_field_hits


def uninstall() -> None:
    rag.retrieve_field_hits = rag_rerank._original_retrieve_field_hits


def is_installed() -> bool:
    return rag.retrieve_field_hits is multigran_field_hits


if MG_ENABLED:
    install()


def __getattr__(name: str):
    """rag_multigran.retrieve_context, .build_compact_context, ... -> rag.*"""
    return getattr(rag, name)


# =====================================
# CLI
# =====================================
def _main() -> int:
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="rag.py with multi-granularity queries + CE rerank")
    parser.add_argument("text", nargs="*", help="CTI text (or use --file)")
    parser.add_argument("--file", help="CTI report .txt")
    parser.add_argument("--chroma-dir", help="Chroma folder override")
    parser.add_argument("--max-chars", type=int)
    parser.add_argument("--show-units", action="store_true", help="print the query units of every chunk and exit")
    parser.add_argument("--info", action="store_true")
    args = parser.parse_args()

    if args.chroma_dir:
        rag.CHROMA_DIR = Path(args.chroma_dir).resolve()
    text = Path(args.file).read_text(encoding="utf-8") if args.file else " ".join(args.text)
    if not text.strip():
        parser.error("provide text or --file")

    if args.show_units:
        for number, chunk in enumerate(rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK), start=1):
            print(f"--- chunk {number}")
            for kind, unit in query_units(chunk):
                print(f"  [{kind}] {unit}")
        return 0

    install()
    context, info = rag.retrieve_context_with_info(text, max_chars=args.max_chars)
    print(context)
    if args.info:
        print("\n[INFO]", info)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
