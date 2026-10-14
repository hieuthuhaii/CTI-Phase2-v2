#!/usr/bin/env python3
r"""
llm_stage_analysis.py - where does the LLM stage lose correct techniques and admit wrong ones?

Reads the saved e2e runs (debug\e2e\<config>\<report>\extraction.json); no LLM call.

For every strict GT technique that WAS a candidate:
  LLM_FALSE        Qwen answered supported=false
                   (split by whether the candidate's matched_chunk was an evidence chunk)
  GUARD_REJECTED   Qwen said supported=true, a Python check in extract_report rejected it
  ACCEPTED         in the final list
For every accepted technique that is NOT strict GT:
  REVIEW           a review mapping of the GT
  FAMILY           same base technique as a strict GT (parent / sub-technique / sibling)
  OTHER            anything else
plus the evidence_status of accepted techniques (model evidence vs retrieval fallback).

    python .\llm_stage_analysis.py            # writes debug\llm_stage_analysis.json
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

import rag
from multireport_eval import evidence_chunks, load_benchmark

E2E = Path("debug") / "e2e"
CONFIGS = ("baseline", "mg_all_bge")
TID_RE = re.compile(r'"technique_id":\s*"(T\d{4}(?:\.\d{3})?)"')


def base(tid: str) -> str:
    return tid.split(".")[0]


def main() -> int:
    reports = load_benchmark(include_dev=False, dev_only=False)
    out: Dict[str, Any] = {}
    for cfg in CONFIGS:
        loss = Counter()
        loss_rows: List[Dict[str, Any]] = []
        fp = Counter()
        fp_rows: List[Dict[str, Any]] = []
        guard_reasons = Counter()
        evidence_status = Counter()
        decisions_total = Counter()
        for report in reports:
            path = E2E / cfg / report["id"] / "extraction.json"
            if not path.exists():
                continue
            ex = json.loads(path.read_text(encoding="utf-8"))
            text = report["path"].read_text(encoding="utf-8", errors="replace")
            chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
            gt = {t: set(evidence_chunks(s, chunks)) for t, s in report["strict"].items()}
            review = set(report["review"])
            cands = ex["candidate_details"]
            decisions = {d["technique_id"]: d for d in ex["decisions"]}
            accepted = {t["technique_id"]: t for t in ex["validated"]["techniques"]}
            rejected: Dict[str, List[str]] = defaultdict(list)
            for r in ex["rejections"]:
                if r.get("kind") == "technique_decisions":
                    m = TID_RE.search(r.get("item", ""))
                    if m:
                        rejected[m.group(1)].append(r["reason"])
            for d in decisions.values():
                decisions_total["supported_true" if d.get("supported") is True else "supported_false"] += 1
            for t in accepted.values():
                evidence_status[t.get("evidence_status", "?")] += 1

            for tid, chunks_ok in gt.items():
                if tid not in cands:
                    continue
                cand = cands[tid]
                hint_ok = cand.get("matched_chunk") in chunks_ok
                if tid in accepted:
                    kind = "ACCEPTED"
                elif decisions.get(tid, {}).get("supported") is True:
                    kind = "GUARD_REJECTED"
                    for reason in rejected.get(tid, ["(no reason recorded)"]):
                        guard_reasons[re.sub(r"\(.*?\)|'.*?'|T\d{4}(\.\d{3})?", "…", reason)[:90]] += 1
                else:
                    kind = "LLM_FALSE(hint ok)" if hint_ok else "LLM_FALSE(hint wrong chunk)"
                loss[kind] += 1
                if kind != "ACCEPTED":
                    loss_rows.append({
                        "report": report["id"], "technique": tid, "name": cand.get("name"), "kind": kind,
                        "matched_chunk": cand.get("matched_chunk"), "gt_chunks": sorted(chunks_ok),
                        "retrieval_evidence": cand.get("retrieval_evidence", "")[:160],
                        "model_evidence": decisions.get(tid, {}).get("evidence", "")[:160],
                        "guard_reasons": rejected.get(tid, []),
                    })

            for tid, t in accepted.items():
                if tid in gt:
                    continue
                if tid in review:
                    kind = "REVIEW"
                elif any(base(tid) == base(g) for g in gt):
                    kind = "FAMILY"
                else:
                    kind = "OTHER"
                fp[kind] += 1
                fp_rows.append({"report": report["id"], "technique": tid, "name": t.get("name"), "kind": kind,
                                "evidence_status": t.get("evidence_status"), "evidence": t.get("evidence", "")[:160]})

        out[cfg] = {"gt_candidates": dict(loss), "decisions": dict(decisions_total),
                    "false_accepts": dict(fp), "accepted_evidence_status": dict(evidence_status),
                    "guard_reasons": dict(guard_reasons.most_common()),
                    "lost": loss_rows, "false_accept_rows": fp_rows}

        print(f"\n===================== {cfg}")
        print("LLM decisions:", dict(decisions_total))
        print("strict GT candidates ->", dict(loss))
        print("accepted non-GT ->", dict(fp), "| evidence_status of all accepted:", dict(evidence_status))
        print("guard reasons for GT candidates Qwen supported:", dict(guard_reasons))
        print("-- lost strict GT candidates")
        for r in loss_rows:
            print(f"  {r['report']} {r['technique']:<10} {r['kind']:<27} hint c{r['matched_chunk']} gt {r['gt_chunks']}"
                  f" | {r['name']}")
        print("-- accepted non-GT techniques")
        for r in fp_rows:
            print(f"  {r['report']} {r['technique']:<10} {r['kind']:<7} {r['evidence_status']:<20} {r['name']}"
                  f" | {r['evidence'][:90]!r}")

    Path("debug/llm_stage_analysis.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                                                      encoding="utf-8")
    print("\n[OK] debug/llm_stage_analysis.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
