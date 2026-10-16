#!/usr/bin/env python3
r"""
ce_scoring_eval.py - candidate-level comparison of CrossEncoder technique scoring modes.

    python .\ce_scoring_eval.py --dataset dev
    python .\ce_scoring_eval.py --dataset test --configs mg_all_floor0,mg_all_floor0_defmax

Configs (multigran_eval.CONFIGS, all with BAAI/bge-reranker-base):
  mg_all_floor0          current final retrieval (field scores)
  mg_all_floor0_defmax   max(field score, CE(unit, "Name. definition"))
  mg_all_floor0_defonly  definition score only
Metrics (budgeted context, as multireport_eval): evidence-aligned candidate recall
(any provenance), candidate recall, number of candidates; N01 candidates on test.
Rule fixed before the dev run: adopt a mode if dev aligned recall rises and the
number of candidates grows by at most 20 %.  No LLM.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import rag
import rag_multigran as mg
import multigran_eval as me
import multireport_eval as mr
import dev_e2e as dev

DEFAULT = "mg_all_floor0,mg_all_floor0_defmax,mg_all_floor0_defonly"


def reports(dataset: str):
    if dataset == "dev":
        for rid, spec in dev.REPORTS.items():
            text = dev.ID_LINE_RE.sub("", spec["text"].read_text(encoding="utf-8", errors="replace"))
            chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
            yield rid, "positive", text, {t: sorted(c) for t, c in dev.load_gt(spec["gt"], chunks).items()}, spec["neutral"]
    else:
        for r in mr.load_benchmark(False, False):
            text = r["path"].read_text(encoding="utf-8", errors="replace")
            chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
            gt = {t: mr.evidence_chunks(s, chunks) for t, s in r["strict"].items()}
            yield r["id"], r["role"], text, gt, set(r["review"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", choices=("dev", "test"), required=True)
    parser.add_argument("--configs", default=DEFAULT)
    args = parser.parse_args()
    names = [n.strip() for n in args.configs.split(",") if n.strip()]

    mg.reset_cross_encoder("BAAI/bge-reranker-base")
    rag._ensure_ready()
    rag.CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0
    totals = {n: {"gt": 0, "aligned": 0, "candidate": 0, "cands": 0, "n01": 0} for n in names}
    per_report = {}
    for rid, role, text, gt, review in reports(args.dataset):
        for name in names:
            me._activate(name)
            res = mr.run_report(text, gt, review)
            t = totals[name]
            if role == "negative_control":
                t["n01"] += res["candidates"]
            else:
                t["gt"] += len(gt)
                t["cands"] += res["candidates"]
                t["aligned"] += sum(r["aligned_any"] for r in res["rows"].values())
                t["candidate"] += sum(r["candidate"] for r in res["rows"].values())
            per_report.setdefault(rid, {})[name] = {"candidates": res["candidates"],
                                                    "aligned": [k for k, r in res["rows"].items() if r["aligned_any"]]}
            print(f"[CE] {rid:<13} {name:<23} cand={res['candidates']:>3} "
                  f"aligned={sum(r['aligned_any'] for r in res['rows'].values())}/{len(gt)} {res['seconds']}s", flush=True)
        mg.uninstall()

    print(f"\n=== {args.dataset}")
    print(f"{'config':<24}{'aligned':>12}{'cand recall':>13}{'candidates':>12}{'N01':>6}")
    for name, t in totals.items():
        print(f"{name:<24}{t['aligned']:>5}/{t['gt']:<3}{100 * t['aligned'] / t['gt']:>4.0f}%"
              f"{100 * t['candidate'] / t['gt']:>12.1f}%{t['cands']:>12}{t['n01'] if args.dataset == 'test' else '-':>6}")
    out = Path("debug") / f"ce_scoring_{args.dataset}.json"
    out.write_text(json.dumps({"totals": totals, "per_report": per_report}, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
