#!/usr/bin/env python3
r"""
precision_levers.py - offline simulation of two precision levers on SAVED runs.

  floor   RAG: drop ATT&CK candidates whose CrossEncoder score is below a logit
          floor (similarity = sigmoid(logit) is stored per candidate).  Logit 0 =
          similarity 0.5 is the CrossEncoder's own decision boundary.  Dropping a
          candidate removes it from the final list (batches are judged per
          candidate, so the other decisions are assumed unchanged).
  unique  Qwen output: one evidence passage may support only one technique; when
          several accepted techniques share a passage, keep the one with the
          highest candidate score (ties: all kept).

Datasets:
  dev    debug\dev_e2e\v2\<report>    (DEV_thesis, DEV_malaysia)   -> choose here
  test   debug\e2e_v2\mg_all_bge\<id> (P01-P10, N01)               -> apply once

    python .\precision_levers.py
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

import rag
import dev_e2e as dev
from multireport_eval import evidence_chunks, load_benchmark
from validate_gt import norm

LEVERS = [
    ("none", None, False),
    ("floor0", 0.0, False),
    ("unique", None, True),
    ("floor0+unique", 0.0, True),
]


def logit(similarity: Optional[float]) -> float:
    if similarity is None:
        return float("-inf")
    s = min(max(float(similarity), 1e-6), 1 - 1e-6)
    return math.log(s / (1 - s))


def datasets() -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {"dev": [], "test": []}
    for rid, spec in dev.REPORTS.items():
        text = dev.ID_LINE_RE.sub("", spec["text"].read_text(encoding="utf-8", errors="replace"))
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        out["dev"].append({"id": rid, "role": "dev", "gt": dev.load_gt(spec["gt"], chunks),
                           "neutral": spec["neutral"], "chunks": chunks,
                           "ex": Path("debug/dev_e2e/v2") / rid / "extraction.json"})
    for r in load_benchmark(include_dev=False, dev_only=False):
        text = r["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        out["test"].append({"id": r["id"], "role": r["role"],
                            "gt": {t: set(evidence_chunks(s, chunks)) for t, s in r["strict"].items()},
                            "neutral": set(r["review"]), "chunks": chunks,
                            "ex": Path("debug/e2e_v2/mg_all_bge") / r["id"] / "extraction.json"})
    return out


def apply_levers(ex: Dict[str, Any], floor: Optional[float], unique: bool) -> Dict[str, Any]:
    cands = ex["candidate_details"]
    score = {t: logit(c.get("similarity")) for t, c in cands.items()}
    kept_cands = {t for t in cands if floor is None or score[t] >= floor}
    final = [t for t in ex["validated"]["techniques"] if t["technique_id"] in kept_cands]
    if unique:
        groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for t in final:
            groups[norm(t.get("evidence", "")).strip(" .\"'")].append(t)
        final = []
        for items in groups.values():
            best = max(score[t["technique_id"]] for t in items)
            final.extend(t for t in items if score[t["technique_id"]] == best)
    return {"candidates": kept_cands, "final": {t["technique_id"]: t for t in final}}


def main() -> int:
    data = datasets()
    for name, reports in data.items():
        print(f"\n=== {name}")
        print(f"{'lever':<15}{'cand':>6}{'GTcand':>8}{'final':>7}{'strict':>8}{'aligned':>9}{'neutral':>9}"
              f"{'wrong':>7}{'N01':>5}{'precision':>11}{'recall':>8}{'F1':>7}")
        for label, floor, unique in LEVERS:
            agg = defaultdict(int)
            for r in reports:
                ex = json.loads(r["ex"].read_text(encoding="utf-8"))
                res = apply_levers(ex, floor, unique)
                if r["role"] == "negative_control":
                    agg["n01"] += len(res["final"])
                    continue
                nchunks = [norm(c) for c in r["chunks"]]
                agg["gt"] += len(r["gt"])
                agg["cand"] += len(res["candidates"])
                agg["gt_cand"] += sum(t in res["candidates"] for t in r["gt"])
                agg["final"] += len(res["final"])
                for tid, t in res["final"].items():
                    if tid in r["gt"]:
                        agg["strict"] += 1
                        q = norm(t.get("evidence", "")).strip(" .\"'")
                        agg["aligned"] += any(q and q in nchunks[i - 1] for i in r["gt"][tid])
                    elif tid in r["neutral"]:
                        agg["neutral"] += 1
                    else:
                        agg["wrong"] += 1
            p = agg["strict"] / agg["final"] if agg["final"] else 0
            rec = agg["strict"] / agg["gt"]
            f1 = 2 * p * rec / (p + rec) if p + rec else 0
            n01 = str(agg["n01"]) if name == "test" else "-"
            print(f"{label:<15}{agg['cand']:>6}{agg['gt_cand']:>8}{agg['final']:>7}{agg['strict']:>8}"
                  f"{agg['aligned']:>9}{agg['neutral']:>9}{agg['wrong']:>7}{n01:>5}{p:>10.1%}{rec:>8.1%}{f1:>7.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
