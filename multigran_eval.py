#!/usr/bin/env python3
r"""
multigran_eval.py - baseline vs rag_rerank vs rag_multigran on an audited report.

Run from the project root (next to rag.py, rag_rerank.py, rag_multigran.py):

    python .\multigran_eval.py .\data\thesis_report.txt
    python .\multigran_eval.py .\data\thesis_report.txt --configs baseline,mg_all,mg_all_t0
    python .\multigran_eval.py .\data\thesis_report.txt --rerank-model BAAI/bge-reranker-base

Same GT, audited evidence chunks and metrics as rerank_eval.py (found, aligned,
candidates, other), measured on the compact context the LLM would receive.

Extra diagnostic per GT technique ("MG rank"): best technique-level position of
the technique at one of its audited evidence chunks in the multi-granularity CE
ranking (all units).  <=3 is kept by Top-3; "-" means no unit ever pooled it.

No LLM is called.  JSON goes to .\debug\multigran_eval.json.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import rag
import rag_rerank
import rag_multigran as mg
from rerank_eval import PLAUSIBLE, REJECTED, REVIEW, _cell, _load_gt, _parse_candidates

RECALL_AT = (15, 20, 25, 30, 35)

# name -> (layer, settings).  Settings are module globals of the layer.
CONFIGS: Dict[str, Any] = {
    "baseline": ("rag", {}),
    "rerank_k15": ("rerank", {"RERANK_FETCH_K": 15}),
    "mg_chunk": ("mg", {"MG_UNITS": ("chunk",), "MG_MIN_LOGIT": None}),
    "mg_sent": ("mg", {"MG_UNITS": ("chunk", "sentence"), "MG_MIN_LOGIT": None}),
    "mg_all": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": None}),
    "mg_all_t0": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": 0.0}),
    "mg_all_t2": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": 2.0}),
    "mg_all_bm25": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": None, "MG_BM25": True}),
    "mg_all_floor0": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": None, "MG_FLOOR_LOGIT": 0.0}),
    "mg_all_floor0_defmax": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": None,
                                    "MG_FLOOR_LOGIT": 0.0, "MG_TECH_SCORE": "def_max"}),
    "mg_all_defonly": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": None,
                              "MG_TECH_SCORE": "def_only"}),
    "mg_all_floor0_defonly": ("mg", {"MG_UNITS": ("chunk", "sentence", "clause"), "MG_MIN_LOGIT": None,
                                     "MG_FLOOR_LOGIT": 0.0, "MG_TECH_SCORE": "def_only"}),
}
DEFAULT_CONFIGS = "baseline,rerank_k15,mg_chunk,mg_sent,mg_all,mg_all_t0,mg_all_t2"

MG_DEFAULTS = {
    name: getattr(mg, name)
    for name in ("MG_UNITS", "MG_FETCH_K", "MG_TOP_TECHNIQUES", "MG_MIN_LOGIT", "MG_MAX_TECHNIQUES", "MG_BM25", "MG_FLOOR_LOGIT", "MG_TECH_SCORE")
}


def _activate(name: str) -> None:
    layer, settings = CONFIGS[name]
    mg.uninstall()  # restores the original rag.retrieve_field_hits
    for key, value in MG_DEFAULTS.items():
        setattr(mg, key, value)
    if layer == "rerank":
        for key, value in settings.items():
            setattr(rag_rerank, key, value)
        rag_rerank.install()
    elif layer == "mg":
        for key, value in settings.items():
            setattr(mg, key, value)
        mg.install()


def _aligned(item: Optional[Dict[str, Any]], expected: List[int]) -> bool:
    return bool(item) and item.get("matched_chunk") in set(expected)


def _run(text: str, gt: Dict[str, List[int]]) -> Dict[str, Any]:
    """
    One retrieval, measured twice:
      - as the LLM receives it (CONTEXT_MAX_CHARS budget) -> found / aligned / ...
      - before the budget: every technique in rag.py's context order, and in
        pure score order (similarity only) -> pool recall and aligned@N curves.
    """
    started = time.time()
    details = rag.retrieve_context_details(text, top_k=rag.DEFAULT_TOP_K)
    seconds = round(time.time() - started, 1)

    context, info = rag.build_compact_context(details)
    cands = _parse_candidates(context)
    full_context, _ = rag.build_compact_context(details, max_chars=10 ** 9)
    pool = _parse_candidates(full_context)

    rows: Dict[str, Dict[str, Any]] = {}
    for tid, expected in gt.items():
        item = cands.get(tid)
        rows[tid] = {
            "found": item is not None,
            "matched_chunk": item.get("matched_chunk") if item else None,
            "aligned": _aligned(item, expected),
            "in_pool": tid in pool,
            "pool_aligned": _aligned(pool.get(tid), expected),
            "via": (pool.get(tid) or {}).get("via"),
            "similarity": (pool.get(tid) or {}).get("similarity"),
        }

    orders = {
        "context_order": list(pool),
        "score_order": sorted(pool, key=lambda t: (-(pool[t].get("similarity") or 0.0), t)),
    }
    curves = {
        name: {n: sum(1 for t in order[:n] if t in gt and _aligned(pool[t], gt[t])) for n in RECALL_AT}
        for name, order in orders.items()
    }
    audited = set(gt) | REVIEW | REJECTED | PLAUSIBLE
    return {
        "seconds": seconds,
        "candidates": len(cands),
        "found": sum(r["found"] for r in rows.values()),
        "aligned": sum(r["aligned"] for r in rows.values()),
        "pool_size": len(pool),
        "pool_found": sum(r["in_pool"] for r in rows.values()),
        "pool_aligned": sum(r["pool_aligned"] for r in rows.values()),
        "aligned_at": curves,
        "plausible_found": sorted(PLAUSIBLE & set(cands)),
        "review_found": sorted(REVIEW & set(cands)),
        "rejected_found": sorted(REJECTED & set(cands)),
        "other": sorted(set(cands) - audited),
        "context_chars": info.get("used_chars"),
        "techniques_omitted": info.get("techniques_omitted"),
        "retrieval_stats": details.get("retrieval_stats", {}),
        "pool_order": orders,
        "rows": rows,
    }


def _mg_ranks(text: str, gt: Dict[str, List[int]]) -> Dict[str, Dict[str, Any]]:
    """Best technique-level position (all units) of each GT technique at its evidence chunks."""
    chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
    out: Dict[str, Dict[str, Any]] = {tid: {"rank": None} for tid in gt}
    for chunk_no in sorted({c for v in gt.values() for c in v if c <= len(chunks)}):
        ranked = mg.score_chunk(chunks[chunk_no - 1], units=("chunk", "sentence", "clause"))
        for position, row in enumerate(ranked, start=1):
            tid = row["technique"]
            if tid in gt and chunk_no in gt[tid]:
                current = out[tid]["rank"]
                if current is None or position < current:
                    out[tid] = {
                        "rank": position,
                        "chunk": chunk_no,
                        "logit": round(row["logit"], 3),
                        "unit_kind": row["unit_kind"],
                        "unit": row["unit_text"],
                        "field": f"{row['hit'].get('query_type')}:"
                                 f"{(row['hit'].get('metadata') or {}).get('field_name')}",
                    }
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--chroma-dir", type=Path)
    parser.add_argument("--configs", default=DEFAULT_CONFIGS)
    parser.add_argument("--rerank-model", help="CrossEncoder for rerank + mg layers")
    parser.add_argument("--evidence-map", type=Path)
    parser.add_argument("--output", type=Path, default=Path("debug") / "multigran_eval.json")
    args = parser.parse_args()

    if args.chroma_dir:
        rag.CHROMA_DIR = args.chroma_dir.resolve()
    if args.rerank_model:
        mg.reset_cross_encoder(args.rerank_model)
    gt = _load_gt(args.evidence_map)
    text = args.report.read_text(encoding="utf-8")
    names = [n.strip() for n in args.configs.split(",") if n.strip()]
    unknown = [n for n in names if n not in CONFIGS]
    if unknown:
        parser.error(f"unknown config(s): {unknown}; known: {sorted(CONFIGS)}")

    rag._ensure_ready()
    if any(CONFIGS[n][0] != "rag" for n in names):
        print(f"[EVAL] warming up CrossEncoder {rag_rerank.RERANK_MODEL} ...")
        rag_rerank._predict_logits([("warm up", "warm up")])

    results: Dict[str, Dict[str, Any]] = {}
    for name in names:
        _activate(name)
        print(f"[EVAL] {name} ...")
        results[name] = _run(text, gt)
    mg.uninstall()

    print("[EVAL] technique-level ranks (all units) ...")
    ranks = _mg_ranks(text, gt)

    width = 11
    print()
    print(f"CrossEncoder: {rag_rerank.RERANK_MODEL}   MG_FETCH_K={mg.MG_FETCH_K}   "
          f"MG_TOP_TECHNIQUES={mg.MG_TOP_TECHNIQUES}   MG_MAX_TECHNIQUES={mg.MG_MAX_TECHNIQUES}")
    print("OK = matched_chunk is an audited evidence chunk, XX = wrong chunk, -- = not a candidate")
    header = f"{'Technique':<11}" + "".join(f"{n:>{width}}" for n in names) + f"{'MGrank':>8}  best unit"
    print(header)
    print("-" * len(header))
    for tid in gt:
        r = ranks[tid]
        line = f"{tid:<11}" + "".join(f"{_cell(results[n]['rows'][tid]):>{width}}" for n in names)
        rank_cell = "-" if r["rank"] is None else str(r["rank"])
        unit = "" if r["rank"] is None else f"c{r['chunk']} {r['unit_kind']} logit={r['logit']} {r['field']}"
        print(line + f"{rank_cell:>8}  {unit}")
    print()
    total = len(gt)
    for key, title in (
        ("found", f"GT found (of {total})"),
        ("aligned", f"found AND aligned (of {total})"),
        ("candidates", "ATT&CK candidates"),
        ("seconds", "retrieval seconds"),
    ):
        print(f"{title:<26}" + "".join(f"{results[n][key]:>{width}}" for n in names))
    for key, title in (
        ("plausible_found", "plausible found"),
        ("review_found", "REVIEW found"),
        ("rejected_found", "REJECTED found"),
        ("other", "other (unaudited)"),
    ):
        print(f"{title:<26}" + "".join(f"{len(results[n][key]):>{width}}" for n in names))
    print(f"{'omitted by budget':<26}" + "".join(f"{len(results[n]['techniques_omitted'] or []):>{width}}" for n in names))
    print()
    print("Before the context budget (whole candidate pool):")
    for key, title in (
        ("pool_size", "pool techniques"),
        ("pool_found", f"pool GT found (of {total})"),
        ("pool_aligned", f"pool GT aligned (of {total})"),
    ):
        print(f"{title:<26}" + "".join(f"{results[n][key]:>{width}}" for n in names))
    for order, label in (("context_order", "ctx"), ("score_order", "score")):
        for n_at in RECALL_AT:
            title = f"aligned@{n_at} ({label} order)"
            print(f"{title:<26}" + "".join(f"{results[n]['aligned_at'][order][n_at]:>{width}}" for n in names))
    print()
    for name in names:
        if results[name]["other"]:
            print(f"[{name}] unaudited: {', '.join(results[name]['other'])}")

    payload = {
        "rerank_model": rag_rerank.RERANK_MODEL,
        "mg_fetch_k": mg.MG_FETCH_K,
        "configs": {n: {"layer": CONFIGS[n][0], "settings": {k: list(v) if isinstance(v, tuple) else v
                                                                for k, v in CONFIGS[n][1].items()}}
                    for n in names},
        "results": results,
        "mg_ranks": ranks,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n[OK] JSON saved: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
