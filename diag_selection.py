#!/usr/bin/env python3
r"""
diag_selection.py - where are strict GT techniques lost inside the RAG candidate stage?

Configuration diagnosed: rag_multigran mg_all + BAAI/bge-reranker-base + score floor
(logit >= 0), i.e. the current final retrieval.  No LLM.

Per strict GT technique (P01-P10):
  ALIGNED           in the budgeted context with a provenance chunk = an evidence chunk
  WRONG_CHUNK_ONLY  in the context, but only through other chunks
  NOT_IN_POOL       no unit of any evidence chunk pooled it (dense Top-15 / unit / channel)
  RANK_GT3          pooled at an evidence chunk, best chunk-level CE rank > 3
  BELOW_FLOOR       rank <= 3 at an evidence chunk, but logit < floor
  BUDGET_CUT        selected at an evidence chunk, omitted by the context budget
Also: best UNIT-level rank (rank among the techniques scored for one sentence/clause)
and what-if selection rules (estimated before the context budget):
  chunk_top3   current rule          unit_top1 / unit_top2   per query unit
  chunk_top5   larger fixed k        (all with the same logit floor)

    python .\diag_selection.py          (~1 h CPU with bge)
    -> debug\diag_selection.json, debug\diag_selection.txt via redirect
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import rag
import rag_rerank
import rag_multigran as mg
import multigran_eval as me
from multireport_eval import evidence_chunks, load_benchmark
from rerank_eval import _parse_candidates

FLOOR = 0.0
RULES = {"chunk_top3": ("chunk", 3), "chunk_top5": ("chunk", 5), "unit_top1": ("unit", 1), "unit_top2": ("unit", 2)}


def unit_rankings(chunk: str) -> Tuple[Dict[str, float], List[Dict[str, float]]]:
    """(technique -> best logit over the chunk, [technique -> logit] per query unit), as score_chunk scores them."""
    pool: Dict[Any, Dict[str, Any]] = {}
    for kind, unit in mg.query_units(chunk, mg.MG_UNITS):
        for channel in rag.TYPED_RETRIEVAL_TYPES:
            for hit in rag.chroma_query(unit, top_k=mg.MG_FETCH_K, object_type=channel):
                key = (channel, rag._field_key(hit))
                pool.setdefault(key, {"hit": hit, "units": []})["units"].append(unit)
    units_order = [u for _, u in mg.query_units(chunk, mg.MG_UNITS)]
    pairs, owners = [], []
    entries = list(pool.values())
    for i, e in enumerate(entries):
        doc = rag_rerank._document_text(e["hit"])
        for u in dict.fromkeys(e["units"]):
            pairs.append((u, doc))
            owners.append((i, u))
    logits = mg._score_pairs(pairs)
    per_unit: Dict[str, Dict[str, float]] = {u: {} for u in units_order}
    for (i, u), lg in zip(owners, logits):
        tid = rag_rerank.hit_technique(entries[i]["hit"])
        if tid and (tid not in per_unit[u] or lg > per_unit[u][tid]):
            per_unit[u][tid] = lg
    chunk_best: Dict[str, float] = {}
    for scores in per_unit.values():
        for tid, lg in scores.items():
            chunk_best[tid] = max(lg, chunk_best.get(tid, float("-inf")))
    return chunk_best, list(per_unit.values())


def ranked(scores: Dict[str, float]) -> List[str]:
    return [t for t, _ in sorted(scores.items(), key=lambda x: (-x[1], x[0]))]


def select(chunk_best: Dict[str, float], per_unit: List[Dict[str, float]], rule: Tuple[str, int]) -> Set[str]:
    level, k = rule
    if level == "chunk":
        return {t for t in ranked(chunk_best)[:k] if chunk_best[t] >= FLOOR}
    out: Set[str] = set()
    for scores in per_unit:
        out |= {t for t in ranked(scores)[:k] if scores[t] >= FLOOR}
    return out


def main() -> int:
    mg.reset_cross_encoder("BAAI/bge-reranker-base")
    me._activate("mg_all_floor0")
    rag.CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0  # as in extract mode
    rag._ensure_ready()

    rows: List[Dict[str, Any]] = []
    rule_totals = {r: Counter() for r in RULES}
    only = set(sys.argv[1].split(",")) if len(sys.argv) > 1 else None
    for report in [r for r in load_benchmark(False, False) if r["in_recall"] and (not only or r["id"] in only)]:
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        gt = {t: set(evidence_chunks(s, chunks)) for t, s in report["strict"].items()}

        # the real final retrieval (fills the CrossEncoder cache for every chunk)
        details = rag.retrieve_context_details(text, top_k=rag.DEFAULT_TOP_K)
        context, info = rag.build_compact_context(details)
        in_context = _parse_candidates(context)
        provenance: Dict[str, Set[int]] = defaultdict(set)
        for cand in details["candidates"]:
            obj = cand.get("original_object")
            if cand.get("type") == "attack-pattern" and isinstance(obj, dict):
                provenance[str(rag.get_external_id(obj)).upper()].update(
                    c for c in cand.get("matched_chunks", []) if c is not None)

        per_chunk = [unit_rankings(c) for c in chunks]          # cached logits -> cheap
        for rule_name, rule in RULES.items():
            selected_at: Dict[str, Set[int]] = defaultdict(set)
            for idx, (best, units) in enumerate(per_chunk, start=1):
                for t in select(best, units, rule):
                    selected_at[t].add(idx)
            rule_totals[rule_name]["techniques"] += len(selected_at)
            rule_totals[rule_name]["gt_aligned"] += sum(bool(selected_at.get(t, set()) & ch) for t, ch in gt.items())

        for tid, ev_chunks in gt.items():
            best_chunk_rank, best_logit, best_unit_rank = None, None, None
            for c in ev_chunks:
                best, units = per_chunk[c - 1]
                if tid in best:
                    r = ranked(best).index(tid) + 1
                    if best_chunk_rank is None or r < best_chunk_rank:
                        best_chunk_rank, best_logit = r, best[tid]
                for scores in units:
                    if tid in scores:
                        ur = ranked(scores).index(tid) + 1
                        best_unit_rank = ur if best_unit_rank is None else min(best_unit_rank, ur)
            aligned = tid in in_context and bool(provenance.get(tid, set()) & ev_chunks)
            if aligned:
                cat = "ALIGNED"
            elif best_chunk_rank is None:
                cat = "NOT_IN_POOL"
            elif best_chunk_rank > 3:
                cat = "RANK_GT3"
            elif best_logit < FLOOR:
                cat = "BELOW_FLOOR"
            elif tid not in in_context:
                cat = "BUDGET_CUT"
            else:
                cat = "WRONG_CHUNK_ONLY"
            if cat != "ALIGNED" and tid in in_context and cat in ("NOT_IN_POOL", "RANK_GT3", "BELOW_FLOOR"):
                cat += "+IN_CONTEXT_OTHER_CHUNK"
            rows.append({"report": report["id"], "technique": tid, "category": cat,
                         "evidence_chunks": sorted(ev_chunks), "chunk_rank": best_chunk_rank,
                         "logit": None if best_logit is None else round(best_logit, 2),
                         "unit_rank": best_unit_rank, "omitted_by_budget": tid in (info.get("techniques_omitted") or [])})
        print(f"[DIAG] {report['id']} done: chunks={len(chunks)} context={len(in_context)} "
              f"omitted={len(info.get('techniques_omitted') or [])}", flush=True)

    cats = Counter(r["category"] for r in rows)
    print(f"\nStrict GT techniques: {len(rows)}")
    for cat, n in cats.most_common():
        print(f"  {cat:<38}{n:>3}")
    print("\nLost techniques (not ALIGNED):")
    for r in rows:
        if r["category"] != "ALIGNED":
            print(f"  {r['report']} {r['technique']:<10} {r['category']:<38} chunk_rank={r['chunk_rank']} "
                  f"logit={r['logit']} unit_rank={r['unit_rank']} ev={r['evidence_chunks']}")
    ranks = Counter(min(r["chunk_rank"], 11) for r in rows if r["category"].startswith("RANK_GT3"))
    print("\nRANK_GT3 chunk-rank histogram (11 = >10):", dict(sorted(ranks.items())))
    print("\nWhat-if selection rules (before the context budget, logit floor 0):")
    for name, t in rule_totals.items():
        print(f"  {name:<11} GT aligned {t['gt_aligned']:>2}/{len(rows)}   techniques selected {t['techniques']}")
    if only:
        return 0
    Path("debug/diag_selection.json").write_text(json.dumps({"rows": rows, "categories": cats,
                                                            "rules": {k: dict(v) for k, v in rule_totals.items()}},
                                                           ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
