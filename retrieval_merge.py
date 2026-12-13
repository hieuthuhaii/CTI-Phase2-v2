#!/usr/bin/env python3
"""
retrieval_merge.py - evaluation group 2a (retrieval), merges benchmark JSON files of multireport_eval.py.

Recall@3 at labelled chunks (= multireport_eval "aligned_any"): a strict GT technique counts as found when it
is among the per-chunk Top-3 techniques (after the score floor) of at least one chunk that contains one of
its verbatim evidence spans.  Also reported: candidate recall (technique anywhere in the LLM context),
candidates per report, runtime, and negative-control candidates.  Micro = pooled over techniques,
macro = mean over reports.  Sets: P (benchmark), S (loader reports), all; exact McNemar per set.

    python retrieval_merge.py debug/benchmark_group2.json debug/benchmark_group2_loader.json \
        debug/benchmark_group2_loader2.json debug/benchmark_group2_loader3.json \
        debug/benchmark_group2_loader4.json --out debug/attack_eval/retrieval
"""
from __future__ import annotations

import argparse
import json
from math import comb
from pathlib import Path

CONFIG_LABEL = {"baseline": "Baseline (rag.py, pipeline cũ)", "mg_all_floor0": "RAG cuối (đa mức + bge-reranker + ngưỡng)"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, default=Path("debug/attack_eval/retrieval"))
    args = ap.parse_args()
    reports = {}
    configs = []
    for f in args.files:
        d = json.loads(f.read_text(encoding="utf-8"))
        for c in d["configs"]:
            if c not in configs:
                configs.append(c)
        for r in d["reports"]:
            reports[r["id"]] = r
    n_p = sum(1 for i, r in reports.items() if i.startswith("P") and r.get("gt"))
    n_s = sum(1 for i, r in reports.items() if i.startswith("S") and r.get("gt"))
    sets = {f"P ({n_p} báo cáo cũ)": lambda i: i.startswith("P"), f"S ({n_s} báo cáo loader)": lambda i: i.startswith("S"),
            f"Gộp {n_p + n_s} báo cáo": lambda i: i[0] in "PS"}

    def pct(x):
        return "–" if x is None else f"{100 * x:.1f}%"

    md = ["# Nhóm 2a: truy hồi ATT&CK (Recall@3 tại các đoạn có nhãn)", "",
          "Recall@3 = kỹ thuật GT nằm trong Top-3 (sau ngưỡng điểm) của ít nhất một đoạn chứa câu bằng chứng của nó. "
          "Candidate recall = kỹ thuật GT có mặt trong tập ứng viên đưa vào LLM. Micro gộp theo kỹ thuật, macro trung bình theo báo cáo.", "",
          "| Tập | Cấu hình | GT | Recall@3 micro | Recall@3 macro | Candidate recall micro | Ứng viên/báo cáo | Thời gian/báo cáo |",
          "|---|---|---|---|---|---|---|---|"]
    out = {}
    for sname, keep in sets.items():
        rs = [r for i, r in reports.items() if keep(i) and r.get("gt")]
        if not rs:
            continue
        for c in configs:
            if not all(c in r["results"] for r in rs):
                continue
            tot = sum(len(r["gt"]) for r in rs)
            al = sum(sum(row["aligned_any"] for row in r["results"][c]["rows"].values()) for r in rs)
            ca = sum(sum(row["candidate"] for row in r["results"][c]["rows"].values()) for r in rs)
            per = [sum(row["aligned_any"] for row in r["results"][c]["rows"].values()) / len(r["gt"]) for r in rs]
            cands = [r["results"][c]["candidates"] for r in rs]
            secs = [r["results"][c]["seconds"] for r in rs]
            row = {"gt": tot, "recall3_micro": al / tot if tot else None, "recall3_macro": sum(per) / len(per) if per else None,
                   "candidate_recall_micro": ca / tot if tot else None, "candidates_mean": sum(cands) / len(cands),
                   "seconds_mean": sum(secs) / len(secs), "hits": al}
            out[f"{sname}|{c}"] = row
            md.append(f"| {sname} | {CONFIG_LABEL.get(c, c)} | {tot} | {pct(row['recall3_micro'])} ({al}/{tot}) | "
                      f"{pct(row['recall3_macro'])} | {pct(row['candidate_recall_micro'])} | {row['candidates_mean']:.1f} | "
                      f"{row['seconds_mean']:.0f} s |")
    if len(configs) >= 2:
        a, b = configs[0], configs[1]
        md += ["", f"Kiểm định McNemar chính xác ({CONFIG_LABEL.get(a, a)} so với {CONFIG_LABEL.get(b, b)}), "
                   "Recall@3 theo từng kỹ thuật GT:"]
        for sname, keep in sets.items():
            rs = [r for i, r in reports.items() if keep(i) and r.get("gt") and a in r["results"] and b in r["results"]]
            only_a = only_b = 0
            for r in rs:
                for t, ra in r["results"][a]["rows"].items():
                    rb = r["results"][b]["rows"].get(t)
                    if rb is None:
                        continue
                    only_a += bool(ra["aligned_any"]) and not rb["aligned_any"]
                    only_b += bool(rb["aligned_any"]) and not ra["aligned_any"]
            n = only_a + only_b
            pv = min(1.0, 2 * sum(comb(n, k) for k in range(min(only_a, only_b) + 1)) / 2 ** n) if n else 1.0
            out[f"{sname}|mcnemar"] = {"only_first": only_a, "only_second": only_b, "p_value": pv}
            md.append(f"- {sname}: chỉ baseline đúng {only_a}, chỉ RAG cuối đúng {only_b}, p = {pv:.2g}")
    neg = reports.get("N01")
    if neg:
        md += ["", "Đối chứng âm N01, số ứng viên: " + ", ".join(
            f"{CONFIG_LABEL.get(c, c)} {neg['results'][c]['candidates']}" for c in configs if c in neg["results"])]
    md += ["", "| Báo cáo | GT | " + " | ".join(f"{c} Recall@3" for c in configs) + " |",
           "|---|---|" + "---|" * len(configs)]
    for i in sorted(reports):
        r = reports[i]
        if not r.get("gt"):
            continue
        cells = [f"{sum(row['aligned_any'] for row in r['results'][c]['rows'].values())}/{len(r['gt'])}"
                 if c in r["results"] else "–" for c in configs]
        md.append(f"| {i} | {len(r['gt'])} | " + " | ".join(cells) + " |")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    args.out.with_suffix(".md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
