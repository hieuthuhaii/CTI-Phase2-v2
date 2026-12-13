#!/usr/bin/env python3
r"""
multireport_eval.py - ATT&CK candidate benchmark (data\manifest.json, GT v2).

    python .\multireport_eval.py                                   # baseline,rerank_k15,mg_all
    python .\multireport_eval.py --configs mg_all --rerank-model BAAI/bge-reranker-base --tag bge
    python .\multireport_eval.py --dev                             # thesis_report.txt only (dev set)

Follows data\README.md:
  * only strict_gt enters the recall denominator; review is reported apart;
  * evidence chunks are derived at run time: a strict technique's evidence
    chunks are the rag.split_cti_chunks() chunks containing one of its
    verbatim evidence spans (validate_gt.py checks every span is locatable);
  * Candidate Recall        - technique is in the budgeted LLM context;
  * Evidence-Aligned Recall - candidate AND at least one retained provenance
                              chunk (direct field hit or resolving relationship)
                              is an evidence chunk;
  * also: matched-chunk alignment (the single chunk whose evidence snippet the
    LLM is shown), pool recall before the context budget, candidates, runtime;
  * N01 (negative control) is reported apart and excluded from averages.

No LLM is called.  JSON: .\debug\benchmark_<tag>.json
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import rag
import rag_rerank
import rag_multigran as mg
import multigran_eval as me
from rerank_eval import _parse_candidates
from validate_gt import DATA, GT_DIR, norm, resolve_report

MANIFEST = DATA / "manifest.json"
DEV_REPORT = DATA / "thesis_report.txt"
DEV_GT = DATA / "gt" / "thesis_report.json"


# =====================================
# GT
# =====================================
def evidence_chunks(spans: List[Any], chunks: List[str]) -> List[int]:
    normalized = [norm(c) for c in chunks]
    found: Set[int] = set()
    for span in spans:
        text = span.get("text", "") if isinstance(span, dict) else str(span)
        q = norm(text)
        hits = [i for i, c in enumerate(normalized, start=1) if q and q in c]
        if not hits:
            raise ValueError(f"evidence span not found in any chunk (run validate_gt.py): {text[:80]!r}")
        found.update(hits)
    return sorted(found)


def load_benchmark(include_dev: bool, dev_only: bool) -> List[Dict[str, Any]]:
    """[{id, role, path, strict: {tid: spans}, review: {tid: spans}, chunk_gt: {tid: [chunks]} | None}]"""
    reports: List[Dict[str, Any]] = []
    if not dev_only:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        for entry in manifest["reports"]:
            rid = entry["report_id"]
            gt_path = GT_DIR / f"{rid}.json"
            gt = json.loads(gt_path.read_text(encoding="utf-8")) if gt_path.exists() else {"source_file": entry["source_file"]}
            path = resolve_report(gt, {"source_file": entry["source_file"]})
            if path is None:
                raise FileNotFoundError(f"{rid}: report text not found ({entry['source_file']})")
            reports.append({
                "id": rid,
                "role": entry.get("role", "positive"),
                "in_recall": bool(entry.get("include_in_enterprise_recall", True)),
                "path": path,
                "strict": {t["technique_id"].upper(): t.get("evidence", []) for t in gt.get("strict_gt", [])},
                "review": {t["technique_id"].upper(): t.get("evidence", []) for t in gt.get("review", [])},
                "chunk_gt": None,
            })
    if include_dev or dev_only:
        data = json.loads(DEV_GT.read_text(encoding="utf-8"))
        reports.append({
            "id": "DEV_thesis",
            "role": "dev",
            "in_recall": False,
            "path": DEV_REPORT,
            "strict": {},
            "review": {},
            "chunk_gt": {k: v["chunks"] for k, v in data.items() if not k.startswith("_")},
        })
    return reports


# =====================================
# ONE RUN
# =====================================
def run_report(text: str, gt: Dict[str, List[int]], review: Set[str]) -> Dict[str, Any]:
    started = time.time()
    details = rag.retrieve_context_details(text, top_k=rag.DEFAULT_TOP_K)
    seconds = round(time.time() - started, 1)

    context, info = rag.build_compact_context(details)
    cands = _parse_candidates(context)
    full_context, _ = rag.build_compact_context(details, max_chars=10 ** 9)
    pool = _parse_candidates(full_context)

    provenance: Dict[str, Set[int]] = {}
    for cand in details["candidates"]:
        obj = cand.get("original_object")
        if cand.get("type") != "attack-pattern" or not isinstance(obj, dict):
            continue
        tid = str(rag.get_external_id(obj) or "").upper()
        if tid:
            provenance.setdefault(tid, set()).update(c for c in cand.get("matched_chunks", []) if c is not None)

    rows = {}
    for tid, expected in gt.items():
        expected_set = set(expected)
        item = cands.get(tid)
        rows[tid] = {
            "evidence_chunks": expected,
            "candidate": item is not None,
            "aligned_any": item is not None and bool(provenance.get(tid, set()) & expected_set),
            "aligned_matched": item is not None and item.get("matched_chunk") in expected_set,
            "matched_chunk": item.get("matched_chunk") if item else None,
            "provenance_chunks": sorted(provenance.get(tid, set())),
            "in_pool": tid in pool,
            "pool_aligned_any": tid in pool and bool(provenance.get(tid, set()) & expected_set),
            "via": (pool.get(tid) or {}).get("via"),
        }
    return {
        "seconds": seconds,
        "candidates": len(cands),
        "pool_size": len(pool),
        "omitted": len(info.get("techniques_omitted") or []),
        "context_chars": info.get("used_chars"),
        "candidate_ids": list(cands),
        "review_candidates": sorted(review & set(cands)),
        "rows": rows,
    }


def _rate(numerator: int, denominator: int) -> Optional[float]:
    return None if denominator == 0 else numerator / denominator


def summarize(reports: List[Dict[str, Any]], name: str) -> Dict[str, Any]:
    keys = ("candidate", "aligned_any", "aligned_matched", "in_pool", "pool_aligned_any")
    scored = [r for r in reports if r["in_recall"] and r["gt"]]
    micro = {k: _rate(sum(sum(row[k] for row in r["results"][name]["rows"].values()) for r in scored),
                      sum(len(r["gt"]) for r in scored)) for k in keys}
    per_report = [{k: _rate(sum(row[k] for row in r["results"][name]["rows"].values()), len(r["gt"])) for k in keys}
                  for r in scored]
    macro = {k: (sum(p[k] for p in per_report) / len(per_report)) if per_report else None for k in keys}
    positives = [r for r in reports if r["in_recall"]]
    return {
        "reports_scored": len(scored),
        "gt_total": sum(len(r["gt"]) for r in scored),
        "micro": micro,
        "macro": macro,
        "candidates_mean": (sum(r["results"][name]["candidates"] for r in positives) / len(positives)) if positives else None,
        "omitted_total": sum(r["results"][name]["omitted"] for r in positives),
        "seconds_total": round(sum(r["results"][name]["seconds"] for r in positives), 1),
        "review_candidates_total": sum(len(r["results"][name]["review_candidates"]) for r in positives),
        "negative_control": {r["id"]: r["results"][name]["candidates"] for r in reports if r["role"] == "negative_control"},
    }


# =====================================
# MAIN
# =====================================
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--configs", default="baseline,rerank_k15,mg_all")
    parser.add_argument("--rerank-model")
    parser.add_argument("--tag", default="msmarco", help="suffix of the output JSON")
    parser.add_argument("--include-dev", action="store_true", help="also run thesis_report.txt (not averaged)")
    parser.add_argument("--dev", action="store_true", help="run only the dev report")
    parser.add_argument("--reports", help="comma list of report ids to run (default: all in the manifest)")
    args = parser.parse_args()

    if args.rerank_model:
        mg.reset_cross_encoder(args.rerank_model)
    names = [n.strip() for n in args.configs.split(",") if n.strip()]
    unknown = [n for n in names if n not in me.CONFIGS]
    if unknown:
        parser.error(f"unknown config(s): {unknown}; known: {sorted(me.CONFIGS)}")

    rag._ensure_ready()
    if any(me.CONFIGS[n][0] != "rag" for n in names):
        rag_rerank._predict_logits([("warm up", "warm up")])

    reports = load_benchmark(args.include_dev, args.dev)
    if args.reports:
        wanted = {r.strip() for r in args.reports.split(",") if r.strip()}
        reports = [r for r in reports if r["id"] in wanted]
        for r in reports:  # label-leak set L*: scored only when named explicitly (never pooled in a default run)
            if r["id"].startswith("L"):
                r["in_recall"] = True
    for report in reports:
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        report["chunks"] = len(chunks)
        report["gt"] = report["chunk_gt"] or {tid: evidence_chunks(spans, chunks) for tid, spans in report["strict"].items()}
        report["results"] = {}
        print(f"[REPORT] {report['id']} {report['path'].name}  chunks={len(chunks)} strict={len(report['gt'])}", flush=True)
        for name in names:
            me._activate(name)
            result = run_report(text, report["gt"], set(report["review"]))
            report["results"][name] = result
            rows = result["rows"].values()
            print(f"    {name:<11} cand={result['candidates']:>3} pool={result['pool_size']:>3} "
                  f"omitted={result['omitted']:>3} candRec={sum(r['candidate'] for r in rows)}/{len(report['gt'])} "
                  f"aligned={sum(r['aligned_any'] for r in rows)} matched={sum(r['aligned_matched'] for r in rows)} "
                  f"{result['seconds']}s", flush=True)
        mg.uninstall()

    # ---- tables
    width = 12
    print()
    print(f"CrossEncoder: {rag_rerank.RERANK_MODEL}")
    print("Per report: aligned_any / strict GT   (candidates in brackets)")
    print(f"{'report':<12}{'chunks':>7}{'GT':>4}" + "".join(f"{n[:width - 1]:>{width}}" for n in names))
    for r in reports:
        cells = []
        for n in names:
            res = r["results"][n]
            hit = sum(row["aligned_any"] for row in res["rows"].values())
            cells.append(f"{hit}/{len(r['gt'])} ({res['candidates']})" if r["gt"] else f"- ({res['candidates']})")
        print(f"{r['id']:<12}{r['chunks']:>7}{len(r['gt']):>4}" + "".join(f"{c:>{width}}" for c in cells))

    summaries = {n: summarize(reports, n) for n in names}
    print()
    print(f"Positive reports scored: {summaries[names[0]]['reports_scored']}, strict GT: {summaries[names[0]]['gt_total']}")

    def pct(value: Optional[float]) -> str:
        return "-" if value is None else f"{100 * value:.1f}%"

    lines = [
        ("Macro Candidate Recall", lambda s: pct(s["macro"]["candidate"])),
        ("Macro Evidence-Aligned Recall", lambda s: pct(s["macro"]["aligned_any"])),
        ("Micro Candidate Recall", lambda s: pct(s["micro"]["candidate"])),
        ("Micro Evidence-Aligned Recall", lambda s: pct(s["micro"]["aligned_any"])),
        ("Micro matched-chunk aligned", lambda s: pct(s["micro"]["aligned_matched"])),
        ("Micro pool recall (no budget)", lambda s: pct(s["micro"]["in_pool"])),
        ("Micro pool aligned (no budget)", lambda s: pct(s["micro"]["pool_aligned_any"])),
        ("Mean candidates / report", lambda s: "-" if s["candidates_mean"] is None else f"{s['candidates_mean']:.1f}"),
        ("Total omitted by budget", lambda s: str(s["omitted_total"])),
        ("REVIEW techniques retrieved", lambda s: str(s["review_candidates_total"])),
        ("Total retrieval seconds", lambda s: f"{s['seconds_total']:.0f}"),
        ("N01 candidates (neg. control)", lambda s: ", ".join(str(v) for v in s["negative_control"].values()) or "-"),
    ]
    for title, fmt in lines:
        print(f"{title:<32}" + "".join(f"{fmt(summaries[n]):>{width}}" for n in names))

    print("\nMissed strict techniques (not aligned) per config:")
    for n in names:
        missed = [f"{r['id']}:{tid}" for r in reports if r["in_recall"]
                  for tid, row in r["results"][n]["rows"].items() if not row["aligned_any"]]
        print(f"  [{n}] {len(missed)}: {', '.join(missed)}")

    output = Path("debug") / f"benchmark_{args.tag}{'_dev' if args.dev else ''}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "rerank_model": rag_rerank.RERANK_MODEL,
        "configs": names,
        "summaries": summaries,
        "reports": [{k: (str(v) if isinstance(v, Path) else v) for k, v in r.items() if k not in ("strict", "chunk_gt")}
                    for r in reports],
    }
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n[OK] JSON saved: {output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
