#!/usr/bin/env python3
r"""
rerank_eval.py - baseline rag.py vs rag_rerank.py on an audited report.

Run from C:\CTI-Phase2 (next to rag.py and rag_rerank.py):

    python .\rerank_eval.py .\data\thesis_report.txt `
        --chroma-dir .\ab_test\mitre_chroma_mask `
        --fetch-k 15,30,50

What it measures (all on the compact context the LLM would actually receive):

  found            the technique id is among the candidates
  aligned          found AND its matched_chunk is one of the audited evidence
                   chunks  (this is the metric that fixes the "wrong chunk"
                   problem; plain recall can look fine while the evidence
                   snippet shown to the LLM is from the wrong place)
  candidates       number of ATT&CK candidates (drives LLM time: ~2.5 min / 5)
  other            candidates outside GT / REVIEW / PLAUSIBLE / REJECTED
                   (unaudited: look at them by hand, they are not all noise)
  CE rank          for rerank runs: best position of the technique, over its
                   evidence chunks, in the full CrossEncoder ordering of the
                   pool.  <=3 means top-3 already keeps it; 4-10 means a larger
                   final k would; "-" means the pool never contained it.

No LLM is called.  JSON goes to .\debug\rerank_eval.json.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import rag
import rag_rerank

GT: Dict[str, List[int]] = {
    "T1027.013": [3],
    "T1036.003": [3],
    "T1218.005": [3, 4, 5, 6, 7, 11],
    "T1053.005": [4, 10],
    "T1518.001": [5],
    "T1059.003": [5],
    "T1091": [7, 11],
    "T1059.001": [7, 12],
    "T1218.011": [9],
    "T1105": [3, 6, 8, 9, 12],
    "T1082": [6, 10],
    "T1027": [14],
    "T1059.007": [14],
    "T1055.002": [15, 21],
    "T1562.001": [20],
}
REVIEW = {"T1204.002", "T1218.007"}
REJECTED = {"T1027.012", "T1005", "T1041", "T1548.002"}
PLAUSIBLE = {"T1586.001", "T1140", "T1070.009"}


def _load_gt(path: Optional[Path]) -> Dict[str, List[int]]:
    if path is None:
        return dict(GT)
    data = json.loads(path.read_text(encoding="utf-8"))
    out: Dict[str, List[int]] = {}
    for tid, value in data.items():
        chunks = value.get("chunks", []) if isinstance(value, dict) else value
        out[str(tid).upper()] = [int(c) for c in chunks]
    return out


def _parse_candidates(context: str) -> Dict[str, Dict[str, Any]]:
    found: Dict[str, Dict[str, Any]] = {}
    for line in context.splitlines():
        line = line.strip()
        if not line.startswith('{"type":"attack-pattern"'):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        tid = str(item.get("technique_id") or "").upper()
        if tid and tid not in found:
            found[tid] = item
    return found


def _run(text: str, top_k: int, gt: Dict[str, List[int]]) -> Dict[str, Any]:
    started = time.time()
    details = rag.retrieve_context_details(text, top_k=top_k)
    context, info = rag.build_compact_context(details)
    seconds = round(time.time() - started, 1)

    cands = _parse_candidates(context)
    audited = set(gt) | REVIEW | REJECTED | PLAUSIBLE
    rows: Dict[str, Dict[str, Any]] = {}
    for tid, expected in gt.items():
        item = cands.get(tid)
        chunk = item.get("matched_chunk") if item else None
        rows[tid] = {
            "found": item is not None,
            "matched_chunk": chunk,
            "aligned": bool(item) and chunk in set(expected),
            "via": item.get("via") if item else None,
            "similarity": item.get("similarity") if item else None,
        }
    return {
        "seconds": seconds,
        "candidates": len(cands),
        "found": sum(1 for r in rows.values() if r["found"]),
        "aligned": sum(1 for r in rows.values() if r["aligned"]),
        "plausible_found": sorted(PLAUSIBLE & set(cands)),
        "review_found": sorted(REVIEW & set(cands)),
        "rejected_found": sorted(REJECTED & set(cands)),
        "other": sorted(set(cands) - audited),
        "context_chars": info.get("used_chars"),
        "techniques_omitted": info.get("techniques_omitted"),
        "retrieval_stats": {
            k: v for k, v in details.get("retrieval_stats", {}).items()
            if k.startswith("rerank_") or k in ("raw_hits", "retrieval_mode")
        },
        "rows": rows,
    }


def _ce_ranks(text: str, gt: Dict[str, List[int]], fetch_k: int) -> Dict[str, Optional[int]]:
    """Best position of each GT technique over its evidence chunks in the CE ordering."""
    chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
    wanted_chunks = sorted({c for v in gt.values() for c in v if c <= len(chunks)})
    best: Dict[str, Optional[int]] = {tid: None for tid in gt}
    for chunk_no in wanted_chunks:
        ranked = rag_rerank.rank_chunk(chunks[chunk_no - 1], fetch_k=fetch_k)
        seen = set()
        position = 0
        for hit in ranked:
            tid = rag_rerank.hit_technique(hit)
            if not tid or tid in seen:
                continue
            seen.add(tid)
            position += 1  # technique-level position
            if tid in gt and chunk_no in gt[tid]:
                if best[tid] is None or position < best[tid]:
                    best[tid] = position
    return best


def _cell(row: Dict[str, Any]) -> str:
    if not row["found"]:
        return "--"
    return f"c{row['matched_chunk']}{'OK' if row['aligned'] else 'XX'}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--chroma-dir", type=Path)
    parser.add_argument("--fetch-k", default="15,30,50", help="comma list of pool depths")
    parser.add_argument("--top-k", type=int, default=rag.DEFAULT_TOP_K)
    parser.add_argument("--evidence-map", type=Path)
    parser.add_argument("--output", type=Path, default=Path("debug") / "rerank_eval.json")
    parser.add_argument("--no-ce-rank", action="store_true", help="skip the CE-rank diagnostic")
    args = parser.parse_args()

    if args.chroma_dir:
        rag.CHROMA_DIR = args.chroma_dir.resolve()
    gt = _load_gt(args.evidence_map)
    text = args.report.read_text(encoding="utf-8")
    fetch_ks = [int(x) for x in args.fetch_k.split(",") if x.strip()]

    rag._ensure_ready()
    results: Dict[str, Dict[str, Any]] = {}

    rag_rerank.uninstall()
    print("[EVAL] baseline (rag.py) ...")
    results["baseline"] = _run(text, args.top_k, gt)

    for fk in fetch_ks:
        rag_rerank.RERANK_FETCH_K = fk
        rag_rerank.install()
        label = f"rerank K={fk}"
        print(f"[EVAL] {label} ...")
        results[label] = _run(text, args.top_k, gt)
        if not args.no_ce_rank:
            ranks = _ce_ranks(text, gt, fk)
            for tid, rank in ranks.items():
                results[label]["rows"][tid]["ce_rank"] = rank
    rag_rerank.uninstall()

    labels = list(results)
    total = len(gt)
    print()
    print("=" * (14 + 12 * len(labels) + 8 * len(fetch_ks)))
    print("RERANK EVAL  (OK = matched_chunk is an audited evidence chunk, XX = wrong chunk, -- = not a candidate)")
    print("=" * (14 + 12 * len(labels) + 8 * len(fetch_ks)))
    header = f"{'Technique':<12}" + "".join(f"{lab:>12}" for lab in labels)
    header += "".join(f"{'CE@' + str(fk):>8}" for fk in fetch_ks if not args.no_ce_rank)
    print(header)
    print("-" * len(header))
    for tid in gt:
        line = f"{tid:<12}" + "".join(f"{_cell(results[lab]['rows'][tid]):>12}" for lab in labels)
        if not args.no_ce_rank:
            for fk in fetch_ks:
                rank = results[f"rerank K={fk}"]["rows"][tid].get("ce_rank")
                line += f"{('-' if rank is None else rank):>8}"
        print(line)
    print()
    for key, title in (
        ("found", f"GT found (of {total})"),
        ("aligned", f"GT found AND evidence-aligned (of {total})"),
        ("candidates", "ATT&CK candidates"),
        ("seconds", "retrieval seconds"),
    ):
        print(f"{title:<42}" + "".join(f"{results[lab][key]:>12}" for lab in labels))
    for key, title in (
        ("plausible_found", "plausible found"),
        ("review_found", "REVIEW found"),
        ("rejected_found", "REJECTED found"),
        ("other", "other (unaudited)"),
    ):
        print(f"{title:<42}" + "".join(f"{len(results[lab][key]):>12}" for lab in labels))
    print()
    for lab in labels:
        if results[lab]["other"]:
            print(f"[{lab}] unaudited candidates: {', '.join(results[lab]['other'])}")
        if results[lab]["techniques_omitted"]:
            print(f"[{lab}] OMITTED by context budget: {results[lab]['techniques_omitted']}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n[OK] JSON saved: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
