#!/usr/bin/env python3
r"""
bm25_probe.py - cheap go/no-go diagnostic for hybrid (BM25 + dense) retrieval.

Question: does adding a lexical BM25 channel put more strict-GT techniques into
the candidate POOL at their evidence chunks?  No CrossEncoder, no LLM: if the
pool does not grow, reranking cannot recover those techniques either.

Fixed before looking at the benchmark (do not tune on P01-P10):
  * corpus  = the same fields the dense channels search (rag._build_where per
              channel: every attack-pattern field, relationship description),
              segments of one field concatenated -> one BM25 document per field;
  * queries = the rag_multigran units (chunk, sentence, clause) of every chunk;
  * depth   = top-15 per unit and channel for both BM25 and dense (= MG_FETCH_K);
  * BM25    = Okapi, k1 = 1.5, b = 0.75, lower-cased alphanumeric tokens with
              a small stop-word list;
  * rule    = proceed to a full CrossEncoder run only if dense+BM25 raises the
              strict pool recall at evidence chunks by >= 5 percentage points.

    python .\bm25_probe.py
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, Set

import rag
import rag_rerank
import rag_multigran as mg
from bm25_index import K1, B, bm25_query, channel_index
from multireport_eval import evidence_chunks, load_benchmark

DEPTH = 15
UNITS = ("chunk", "sentence", "clause")
DECISION_POINTS = 5.0


def main() -> int:
    rag._ensure_ready()
    for channel in rag.TYPED_RETRIEVAL_TYPES:
        print(f"[BM25] {channel}: {len(channel_index(channel)[1])} field documents")

    reports = [r for r in load_benchmark(include_dev=False, dev_only=False) if r["in_recall"]]
    totals = {"gt": 0, "dense": 0, "bm25": 0, "union": 0}
    pool_sizes = {"dense": 0, "bm25": 0, "union": 0}
    gained, lost_rows, per_report = [], [], {}

    for report in reports:
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        gt = {tid: set(evidence_chunks(spans, chunks)) for tid, spans in report["strict"].items()}

        # technique -> chunks where it entered the pool, per source
        pools: Dict[str, Dict[str, Set[int]]] = {"dense": defaultdict(set), "bm25": defaultdict(set)}
        for chunk_no, chunk in enumerate(chunks, start=1):
            for _, unit in mg.query_units(chunk, UNITS):
                for channel in rag.TYPED_RETRIEVAL_TYPES:
                    for hit in rag.chroma_query(unit, top_k=DEPTH, object_type=channel):
                        tid = rag_rerank.hit_technique(hit)
                        if tid:
                            pools["dense"][tid].add(chunk_no)
                    for hit in bm25_query(unit, DEPTH, channel):
                        tid = rag_rerank.hit_technique(hit)
                        if tid:
                            pools["bm25"][tid].add(chunk_no)

        union = defaultdict(set)
        for source in ("dense", "bm25"):
            for tid, cs in pools[source].items():
                union[tid] |= cs
        pools["union"] = union
        for source in pool_sizes:
            pool_sizes[source] += len(pools[source])

        row = {}
        for tid, expected in gt.items():
            flags = {s: bool(pools[s].get(tid, set()) & expected) for s in ("dense", "bm25", "union")}
            row[tid] = flags
            totals["gt"] += 1
            for s, ok in flags.items():
                totals[s] += ok
            if flags["union"] and not flags["dense"]:
                gained.append(f"{report['id']}:{tid}")
            if not flags["union"]:
                lost_rows.append(f"{report['id']}:{tid}")
        per_report[report["id"]] = {
            "gt": len(gt),
            **{s: sum(f[s] for f in row.values()) for s in ("dense", "bm25", "union")},
            "pool": {s: len(pools[s]) for s in ("dense", "bm25", "union")},
        }
        p = per_report[report["id"]]
        print(f"{report['id']:<4} GT={p['gt']:>2}  dense={p['dense']:>2}  bm25={p['bm25']:>2}  union={p['union']:>2}  "
              f"| pool techniques dense={p['pool']['dense']} bm25={p['pool']['bm25']} union={p['pool']['union']}",
              flush=True)

    n = totals["gt"]
    print()
    for s in ("dense", "bm25", "union"):
        print(f"strict pool recall at evidence chunks  {s:<6} {totals[s]:>3}/{n} = {100 * totals[s] / n:5.1f}%   "
              f"(mean pool {pool_sizes[s] / len(reports):.0f} techniques/report)")
    delta = 100 * (totals["union"] - totals["dense"]) / n
    print(f"\nunion - dense = {delta:+.1f} points   decision threshold = +{DECISION_POINTS} points"
          f"  ->  {'GO: run the full CrossEncoder benchmark' if delta >= DECISION_POINTS else 'NO-GO: BM25 does not widen the pool enough'}")
    print(f"gained by BM25 ({len(gained)}): {', '.join(gained)}")
    print(f"in no pool at all ({len(lost_rows)}): {', '.join(lost_rows)}")

    out = Path("debug") / "bm25_probe.json"
    out.write_text(json.dumps({"config": {"depth": DEPTH, "k1": K1, "b": B, "units": UNITS,
                                          "decision_points": DECISION_POINTS},
                               "totals": totals, "pool_sizes": pool_sizes, "delta_points": delta,
                               "gained": gained, "in_no_pool": lost_rows, "per_report": per_report},
                              ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] JSON saved: {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
