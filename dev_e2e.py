#!/usr/bin/env python3
r"""
dev_e2e.py - compare ATT&CK verification prompt/context variants on the DEV reports.

Dev set (not part of the P01-P10 test benchmark):
  DEV_thesis    data\thesis_report.txt, GT data\gt\thesis_report.json (audited chunks)
  DEV_malaysia  Elastic APT40 report, GT data\gt\A_close_look_...json (DRAFT: the
                authors' own ATT&CK list mapped to 18.1, evidence quotes not yet
                reviewed); its ATT&CK id list lines are removed from the text.

Retrieval is fixed to the chosen configuration (rag_multigran mg_all +
BAAI/bge-reranker-base); the RAG context is computed once per report and reused,
so variants differ ONLY in the LLM verification stage:
  v1        prompt_attack_batch.txt     (current default, step-1 fixes on)
  v2        prompt_attack_batch_v2.txt  (evidence first, never-evidence list, rules)
  v2_hints  v2 + ATTACK_PASSAGE_HINTS (2 verbatim report passages per candidate)

    python .\dev_e2e.py                     # all variants, resumable
    python .\dev_e2e.py --score-only

Outputs under debug\dev_e2e\<variant>\<report>\ ; summary debug\dev_e2e\summary.json
"""

from __future__ import annotations

import argparse
import json
import re
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List

import rag
import rag_multigran as mg
import multigran_eval as me
from multireport_eval import evidence_chunks
from rerank_eval import PLAUSIBLE, REVIEW
from validate_gt import norm

OUT = Path("debug") / "dev_e2e"
ID_LINE_RE = re.compile(r"^\s*(?:[-*•]\s*)?T1\d{3}(?:\.\d{3})?\b.*$", re.MULTILINE)
REPORTS = {
    "DEV_thesis": {
        "text": Path("data/thesis_report.txt"),
        "gt": Path("data/gt/thesis_report.json"),
        "neutral": set(REVIEW) | set(PLAUSIBLE),
    },
    "DEV_malaysia": {
        "text": Path("data/A_close_look_at_the_advanced_techniques_used_in_a_Malaysian-focused_APT_campaign.txt"),
        "gt": Path("data/gt/A_close_look_at_the_advanced_techniques_used_in_a_Malaysian-focused_APT_campaign.json"),
        "neutral": set(),
    },
}
VARIANTS = {
    "v1": {"prompt": "prompt_attack_batch.txt", "hints": False},
    "v2": {"prompt": "prompt_attack_batch_v2.txt", "hints": False},
    "v2_hints": {"prompt": "prompt_attack_batch_v2.txt", "hints": True},
}


def load_gt(path: Path, chunks: List[str]) -> Dict[str, set]:
    data = json.loads(path.read_text(encoding="utf-8"))
    gt = {}
    for tid, value in data.items():
        if tid.startswith("_"):
            continue
        if isinstance(value, dict) and "chunks" in value:
            gt[tid.upper()] = set(value["chunks"])
        else:
            gt[tid.upper()] = set(evidence_chunks(value if isinstance(value, list) else [value], chunks))
    return gt


def context_for(rid: str, text: str) -> Dict[str, Any]:
    """mg_all + bge RAG context and entities, computed once per report."""
    cache = OUT / "_context" / f"{rid}.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    from entity_extractor import extract_entities

    if mg.rag_rerank.RERANK_MODEL != "BAAI/bge-reranker-base":
        mg.reset_cross_encoder("BAAI/bge-reranker-base")
    me._activate("mg_all")
    rag.CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0  # extract mode
    started = time.time()
    context, info = rag.retrieve_context_with_info(text)
    mg.uninstall()
    payload = {"context": context, "info": info, "entities": extract_entities(text),
               "retrieval_seconds": round(time.time() - started, 1)}
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return payload


def run_variant(variant: str, rid: str, text: str, ctx: Dict[str, Any], out_dir: Path) -> Dict[str, Any]:
    import analyze_report
    import extract_report

    spec = VARIANTS[variant]
    out_dir.mkdir(parents=True, exist_ok=True)
    extract_report.DEBUG_DIR = out_dir
    extract_report.EXTRACT_DUMP_FILE = str(out_dir / "extraction.json")
    extract_report.ATTACK_PROMPT_FILE = Path(spec["prompt"]).resolve()
    extract_report.PASSAGE_HINTS = spec["hints"]

    analyze_report.validate_ollama_config()
    started = time.time()
    analyze_report.analyze_report_extract(text, ctx["entities"], ctx["context"])
    ex = extract_report.get_last_extraction()
    return {
        "variant": variant, "report": rid, "llm_seconds": round(time.time() - started, 1),
        "candidates": list(ex["candidate_details"]),
        "decisions": ex["decisions"],
        "techniques": [{"technique_id": t["technique_id"], "evidence": t.get("evidence", ""),
                        "evidence_status": t.get("evidence_status")} for t in ex["validated"]["techniques"]],
    }


def score(result: Dict[str, Any], gt: Dict[str, set], neutral: set, chunks: List[str]) -> Dict[str, Any]:
    nchunks = [norm(c) for c in chunks]
    final = {t["technique_id"]: t for t in result["techniques"]}
    strict = [t for t in final if t in gt]
    aligned = [t for t in strict
               if any(norm(final[t]["evidence"]).strip(" .\"'") in nchunks[i - 1] for i in gt[t])]
    supported = {d["technique_id"] for d in result["decisions"] if d.get("supported") is True}
    in_cands = [t for t in gt if t in result["candidates"]]
    return {
        "gt": len(gt), "gt_in_candidates": len(in_cands), "final": len(final),
        "strict": strict, "aligned": aligned,
        "neutral": sorted(t for t in final if t not in gt and t in neutral),
        "wrong": sorted(t for t in final if t not in gt and t not in neutral),
        "llm_false_on_gt": sorted(t for t in in_cands if t not in supported),
        "guard_rejected_gt": sorted(t for t in in_cands if t in supported and t not in final),
        "llm_supported": len(supported),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variants", default=",".join(VARIANTS))
    parser.add_argument("--score-only", action="store_true")
    args = parser.parse_args()
    names = [v.strip() for v in args.variants.split(",") if v.strip()]

    rag._ensure_ready()
    rows: Dict[str, Dict[str, Any]] = {v: {} for v in names}
    for rid, spec in REPORTS.items():
        text = ID_LINE_RE.sub("", spec["text"].read_text(encoding="utf-8", errors="replace"))
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        gt = load_gt(spec["gt"], chunks)
        ctx = None
        for variant in names:
            out_dir = OUT / variant / rid
            result_file = out_dir / "result.json"
            if result_file.exists():
                result = json.loads(result_file.read_text(encoding="utf-8"))
            elif args.score_only:
                continue
            else:
                ctx = ctx or context_for(rid, text)
                print(f"\n[DEV] {rid} / {variant} ...", flush=True)
                try:
                    result = run_variant(variant, rid, text, ctx, out_dir)
                except Exception as exc:
                    (out_dir / "error.txt").write_text(traceback.format_exc(), encoding="utf-8")
                    print(f"[DEV] FAILED {rid} / {variant}: {exc}", flush=True)
                    continue
                result_file.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            s = result["score"] = score(result, gt, spec["neutral"], chunks)
            rows[variant][rid] = result
            print(f"[DEV] {rid:<13} {variant:<9} final={s['final']:>3} strict={len(s['strict'])}/{s['gt']} "
                  f"aligned={len(s['aligned'])} neutral={len(s['neutral'])} wrong={len(s['wrong'])} "
                  f"llm_false_on_gt={len(s['llm_false_on_gt'])} guard={len(s['guard_rejected_gt'])} "
                  f"(gt in candidates {s['gt_in_candidates']}) {result['llm_seconds']:.0f}s", flush=True)

    print(f"\n{'variant':<10}{'final':>7}{'strict':>8}{'aligned':>9}{'wrong':>7}{'precision':>11}{'recall':>8}"
          f"{'LLM-false GT':>14}")
    for variant in names:
        done = rows[variant].values()
        if not done:
            continue
        tot = lambda k: sum(len(r["score"][k]) if isinstance(r["score"][k], list) else r["score"][k] for r in done)
        final, strict = tot("final"), tot("strict")
        print(f"{variant:<10}{final:>7}{strict:>8}{tot('aligned'):>9}{tot('wrong'):>7}"
              f"{(strict / final if final else 0):>10.1%}{strict / tot('gt'):>8.1%}{tot('llm_false_on_gt'):>14}"
              f"   reports={len(done)}")
    (OUT / "summary.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
