#!/usr/bin/env python3
r"""
e2e_eval.py - end-to-end check: does a better ATT&CK candidate pool give a better
FINAL technique list after the LLM (extract mode: Qwen via Ollama)?

    python .\e2e_eval.py                       # baseline vs mg_all+bge on P01-P10, N01
    python .\e2e_eval.py --configs baseline --reports P01,P02
    python .\e2e_eval.py --score-only          # rescore saved runs, no LLM

Per report and configuration it runs exactly what analyze_report.py (mode
extract) runs: extract_entities -> rag.retrieve_context_with_info (procedure
examples omitted, as in extract mode) -> extract_report.run_extraction.  Only the
retrieval layer differs between configurations.  rag.py, analyze_report.py and
extract_report.py are not modified.

Each run is saved under debug\e2e\<config>\<report>\ (context, prompts/raw LLM
output, extraction.json, result.json); an existing result.json is reused, so an
interrupted run resumes where it stopped.  Runs are interleaved per report
(baseline, then mg_all) so partial results stay paired.

Scoring against GT v2 (strict only in the denominator):
  recall     = strict GT techniques in the final list / strict GT
  precision  = strict hits / final techniques           (review hits count as wrong)
  lenient P  = (strict + review hits) / final techniques
  evidence-aligned hit = strict hit whose accepted evidence lies in a chunk that
                         contains one of the technique's GT evidence spans
N01 (negative control): every final technique is a false positive.
"""

from __future__ import annotations

import argparse
import json
import math
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

import rag
import rag_multigran as mg
import multigran_eval as me
from multireport_eval import evidence_chunks, load_benchmark
from validate_gt import norm

E2E_DIR = Path("debug") / "e2e"
CONFIGS = {
    "baseline": {"layer": "baseline", "rerank_model": None},
    "mg_all_bge": {"layer": "mg_all", "rerank_model": "BAAI/bge-reranker-base"},
    "mg_all_bge_floor0": {"layer": "mg_all_floor0", "rerank_model": "BAAI/bge-reranker-base"},
}


def _activate(name: str) -> None:
    spec = CONFIGS[name]
    if spec["rerank_model"] and mg.rag_rerank.RERANK_MODEL != spec["rerank_model"]:
        mg.reset_cross_encoder(spec["rerank_model"])
    me._activate(spec["layer"])


def run_one(report: Dict[str, Any], text: str, name: str, out_dir: Path) -> Dict[str, Any]:
    import analyze_report
    import extract_report
    from entity_extractor import extract_entities

    out_dir.mkdir(parents=True, exist_ok=True)
    extract_report.DEBUG_DIR = out_dir
    extract_report.EXTRACT_DUMP_FILE = str(out_dir / "extraction.json")

    _activate(name)
    rag.CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0  # same as analyze_report.py extract mode

    started = time.time()
    entities = extract_entities(text)
    context, rag_info = rag.retrieve_context_with_info(text)
    retrieval_seconds = time.time() - started
    (out_dir / "context.txt").write_text(context, encoding="utf-8")

    analyze_report.validate_ollama_config()
    started = time.time()
    draft = analyze_report.analyze_report_extract(text, entities, context)
    llm_seconds = time.time() - started
    (out_dir / "draft.json").write_text(draft + "\n", encoding="utf-8")

    extraction = extract_report.get_last_extraction()
    return {
        "report": report["id"],
        "config": name,
        "candidates": extraction.get("candidates"),
        "candidate_ids": list((extraction.get("candidate_details") or {}).keys()),
        "raw_supported": extraction.get("raw_supported"),
        "techniques": [
            {"technique_id": t["technique_id"], "name": t.get("name"), "evidence": t.get("evidence", "")}
            for t in extraction.get("validated", {}).get("techniques", [])
        ],
        "rag_info": rag_info,
        "retrieval_seconds": round(retrieval_seconds, 1),
        "llm_seconds": round(llm_seconds, 1),
    }


def score(result: Dict[str, Any], report: Dict[str, Any], chunks: List[str]) -> Dict[str, Any]:
    gt = report["gt"]
    review = set(report["review"])
    predicted = {t["technique_id"].upper(): t for t in result["techniques"]}
    normalized = [norm(c) for c in chunks]

    def evidence_chunk_ids(evidence: str) -> set:
        q = norm(evidence).strip(" .\"'")
        return {i for i, c in enumerate(normalized, start=1) if q and q in c}

    strict_hits = sorted(set(predicted) & set(gt))
    aligned_hits = [t for t in strict_hits if evidence_chunk_ids(predicted[t]["evidence"]) & set(gt[t])]
    review_hits = sorted(set(predicted) & review)
    candidate_hits = sorted(set(result.get("candidate_ids", [])) & set(gt))
    return {
        "gt": len(gt),
        "predicted": len(predicted),
        "candidates": result.get("candidates"),
        "candidate_hits": len(candidate_hits),
        "strict_hits": strict_hits,
        "aligned_hits": aligned_hits,
        "review_hits": review_hits,
        "false_positives": sorted(set(predicted) - set(gt) - review),
        "missed": sorted(set(gt) - set(predicted)),
        "lost_by_llm": sorted(set(candidate_hits) - set(predicted)),
    }


def _mcnemar(only_a: int, only_b: int) -> float:
    n = only_a + only_b
    if n == 0:
        return 1.0
    k = min(only_a, only_b)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def main() -> int:
    global E2E_DIR
    parser = argparse.ArgumentParser()
    parser.add_argument("--configs", default="baseline,mg_all_bge")
    parser.add_argument("--reports", help="comma list of report ids (default: all in manifest)")
    parser.add_argument("--score-only", action="store_true", help="do not call the LLM; score saved runs")
    parser.add_argument("--rerun", action="store_true", help="ignore saved result.json files")
    parser.add_argument("--out-dir", type=Path, default=E2E_DIR,
                        help="run folder (default debug/e2e = v1 runs); use a new one per prompt/fix setting")
    args = parser.parse_args()
    E2E_DIR = args.out_dir

    names = [n.strip() for n in args.configs.split(",") if n.strip()]
    unknown = [n for n in names if n not in CONFIGS]
    if unknown:
        parser.error(f"unknown config(s): {unknown}; known: {sorted(CONFIGS)}")

    reports = load_benchmark(include_dev=False, dev_only=False)
    if args.reports:
        wanted = {r.strip() for r in args.reports.split(",")}
        reports = [r for r in reports if r["id"] in wanted]

    rag._ensure_ready()
    table: Dict[str, Dict[str, Dict[str, Any]]] = {n: {} for n in names}
    for report in reports:
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        report["gt"] = {tid: evidence_chunks(spans, chunks) for tid, spans in report["strict"].items()}
        for name in names:
            out_dir = E2E_DIR / name / report["id"]
            result_file = out_dir / "result.json"
            if result_file.exists() and not args.rerun:
                result = json.loads(result_file.read_text(encoding="utf-8"))
            elif args.score_only:
                continue
            else:
                print(f"\n[E2E] {report['id']} / {name} ...", flush=True)
                try:
                    result = run_one(report, text, name, out_dir)
                except Exception as exc:  # keep going; the failure is recorded, not hidden
                    (out_dir / "error.txt").write_text(traceback.format_exc(), encoding="utf-8")
                    print(f"[E2E] FAILED {report['id']} / {name}: {exc}", flush=True)
                    continue
                result_file.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            result["score"] = score(result, report, chunks)
            table[name][report["id"]] = result
            s = result["score"]
            print(f"[E2E] {report['id']:<4} {name:<11} cand={s['candidates']:>3} final={s['predicted']:>3} "
                  f"strict={len(s['strict_hits'])}/{s['gt']} aligned={len(s['aligned_hits'])} "
                  f"review={len(s['review_hits'])} FP={len(s['false_positives'])} "
                  f"lost_by_llm={len(s['lost_by_llm'])} "
                  f"time={result['retrieval_seconds'] + result['llm_seconds']:.0f}s", flush=True)

    # ---- summary over reports present for every config
    ids = [r["id"] for r in reports if all(r["id"] in table[n] for n in names)]
    positives = [r for r in reports if r["id"] in ids and r["in_recall"]]
    negatives = [r for r in reports if r["id"] in ids and r["role"] == "negative_control"]
    width = 13
    print(f"\nReports complete for all configs: {len(ids)} ({len(positives)} positive)")
    print(f"{'metric':<34}" + "".join(f"{n:>{width}}" for n in names))

    def total(name: str, key: str, rows=None) -> int:
        rows = positives if rows is None else rows
        return sum(len(table[name][r["id"]]["score"][key]) if isinstance(table[name][r["id"]]["score"][key], list)
                   else table[name][r["id"]]["score"][key] for r in rows)

    def pct(a: int, b: int) -> str:
        return "-" if b == 0 else f"{100 * a / b:.1f}% ({a}/{b})"

    def macro(name: str, key: str) -> str:
        vals = [len(table[name][r["id"]]["score"][key]) / table[name][r["id"]]["score"]["gt"]
                for r in positives if table[name][r["id"]]["score"]["gt"]]
        return "-" if not vals else f"{100 * sum(vals) / len(vals):.1f}%"

    rows = [
        ("candidate recall (micro)", lambda n: pct(total(n, "candidate_hits"), total(n, "gt"))),
        ("FINAL recall (micro)", lambda n: pct(total(n, "strict_hits"), total(n, "gt"))),
        ("FINAL recall (macro)", lambda n: macro(n, "strict_hits")),
        ("FINAL evidence-aligned (micro)", lambda n: pct(total(n, "aligned_hits"), total(n, "gt"))),
        ("FINAL precision strict", lambda n: pct(total(n, "strict_hits"), total(n, "predicted"))),
        ("FINAL precision lenient (+review)", lambda n: pct(total(n, "strict_hits") + total(n, "review_hits"),
                                                           total(n, "predicted"))),
        ("final techniques / report", lambda n: f"{total(n, 'predicted') / max(len(positives), 1):.1f}"),
        ("GT candidates lost by the LLM", lambda n: str(total(n, "lost_by_llm"))),
        ("N01 final techniques (all FP)", lambda n: str(total(n, "predicted", negatives)) if negatives else "-"),
        ("time per report (s)", lambda n: f"{sum(table[n][i]['retrieval_seconds'] + table[n][i]['llm_seconds'] for i in ids) / max(len(ids), 1):.0f}"),
    ]
    for title, fmt in rows:
        print(f"{title:<34}" + "".join(f"{fmt(n):>{width}}" for n in names))

    if len(names) == 2 and positives:
        a, b = names
        pairs = [(r["id"], t) for r in positives for t in r["gt"]]
        hit = {n: {(r["id"], t) for r in positives for t in table[n][r["id"]]["score"]["strict_hits"]} for n in names}
        only_a, only_b = sorted(hit[a] - hit[b]), sorted(hit[b] - hit[a])
        print(f"\nFINAL strict hits only {a}: {len(only_a)} {[f'{i}:{t}' for i, t in only_a]}")
        print(f"FINAL strict hits only {b}: {len(only_b)} {[f'{i}:{t}' for i, t in only_b]}")
        print(f"exact McNemar p = {_mcnemar(len(only_a), len(only_b)):.4f}  (over {len(pairs)} strict techniques)")

    out = E2E_DIR / "summary.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({n: table[n] for n in names}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n[OK] JSON saved: {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
