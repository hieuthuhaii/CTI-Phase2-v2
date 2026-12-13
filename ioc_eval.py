#!/usr/bin/env python3
"""
ioc_eval.py - evaluation group 1: IoC extraction, scored against data/ioc_gt/labels.csv.

Unit: one (report, type, normalised value) pair.  Types: ipv4, domain, url, md5, sha1, sha256
(hashes are also pooled as "hash").  Label 1 = gold IoC, 0 = not an IoC, 2 = neutral (host that appears
only inside an IoC URL) - neutral rows are removed from both predictions and gold.

Systems compared on the same reports and the same candidate pool:
  regex     every candidate the pipeline's rule-based extractor produced (in_regex = 1)
  pipeline  the final STIX indicators (in_pipeline = 1): regex + LLM context + Python guards

P = TP/(TP+FP), R = TP/(TP+FN), F1 = 2PR/(P+R).  Micro = pooled counts over all reports.
Macro = mean over reports that have at least one gold IoC (R) / at least one prediction (P).
A ratio with a zero denominator is reported as "–" (undefined), never as 0 or 100%.

    python ioc_eval.py [--labels data/ioc_gt/labels.csv] [--out debug/ioc_eval/summary]
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional

SYSTEMS = {"regex": "in_regex", "pipeline": "in_pipeline"}
TYPES = ["ipv4", "domain", "url", "hash"]


def ratio(a: int, b: int) -> Optional[float]:
    return a / b if b else None


def f1(p: Optional[float], r: Optional[float]) -> Optional[float]:
    if p is None or r is None or p + r == 0:
        return None if (p is None or r is None) else 0.0
    return 2 * p * r / (p + r)


def tally(rows: List[Dict[str, str]], col: str) -> Dict[str, int]:
    tp = sum(1 for r in rows if r[col] == "1" and r["label"] == "1")
    fp = sum(1 for r in rows if r[col] == "1" and r["label"] == "0")
    fn = sum(1 for r in rows if r[col] != "1" and r["label"] == "1")
    return {"tp": tp, "fp": fp, "fn": fn}


def scores(c: Dict[str, int]) -> Dict[str, Optional[float]]:
    p, r = ratio(c["tp"], c["tp"] + c["fp"]), ratio(c["tp"], c["tp"] + c["fn"])
    return {"precision": p, "recall": r, "f1": f1(p, r)}


def defang(value: str) -> str:
    """Listed values are written defanged (hxxp, [.]): antivirus quarantines summaries holding live IoCs."""
    return value.replace("http", "hxxp").replace(".", "[.]")


def kind(t: str) -> str:
    return "hash" if t in ("md5", "sha1", "sha256") else t


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", type=Path, default=Path("data/ioc_gt/labels.csv"))
    ap.add_argument("--out", type=Path, default=Path("debug/ioc_eval/summary"))
    args = ap.parse_args()
    rows = [r for r in csv.DictReader(args.labels.open(encoding="utf-8-sig")) if r["label"] in ("0", "1")]
    neutral = sum(1 for r in csv.DictReader(args.labels.open(encoding="utf-8-sig")) if r["label"] == "2")
    reports = sorted({r["report_id"] for r in rows} | set())
    by_report = defaultdict(list)
    for r in rows:
        by_report[r["report_id"]].append(r)

    res: Dict[str, Dict] = {"neutral_rows_excluded": neutral, "gold_iocs": sum(r["label"] == "1" for r in rows),
                            "non_iocs": sum(r["label"] == "0" for r in rows), "systems": {}}
    for name, col in SYSTEMS.items():
        micro = tally(rows, col)
        per_type = {t: {**tally([r for r in rows if kind(r["type"]) == t], col)} for t in TYPES}
        for t in per_type:
            per_type[t].update(scores(per_type[t]))
        per_report = {}
        for rid, rr in sorted(by_report.items()):
            c = tally(rr, col)
            c.update(scores(c))
            per_report[rid] = c
        mp = [v["precision"] for v in per_report.values() if v["precision"] is not None]
        mr = [v["recall"] for v in per_report.values() if v["recall"] is not None]
        res["systems"][name] = {
            "micro": {**micro, **scores(micro)},
            "macro": {"precision": sum(mp) / len(mp) if mp else None, "recall": sum(mr) / len(mr) if mr else None,
                      "reports_with_prediction": len(mp), "reports_with_gold": len(mr)},
            "per_type": per_type,
            "per_report": per_report,
        }
    # what the LLM/guards stage changed relative to regex
    removed_fp = sum(1 for r in rows if r["in_regex"] == "1" and r["in_pipeline"] != "1" and r["label"] == "0")
    removed_tp = [r for r in rows if r["in_regex"] == "1" and r["in_pipeline"] != "1" and r["label"] == "1"]
    missed_by_regex = [r for r in rows if r["in_regex"] != "1" and r["label"] == "1"]
    res["filter_effect"] = {
        "regex_fp_removed_by_pipeline": removed_fp,
        "regex_tp_removed_by_pipeline": len(removed_tp),
        "examples_tp_removed": [f'{r["report_id"]} {r["type"]} {defang(r["value"])}' for r in removed_tp][:20],
        "gold_missed_by_regex": [f'{r["report_id"]} {r["type"]} {defang(r["value"])}' for r in missed_by_regex],
        "pipeline_fp": [f'{r["report_id"]} {r["type"]} {defang(r["value"])} ({r["note"]})'
                        for r in rows if r["in_pipeline"] == "1" and r["label"] == "0"],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")

    def pc(x):
        return "–" if x is None else f"{100 * x:.1f}%"
    md = ["# Nhóm 1: đánh giá trích xuất IoC", "",
          f"Nhãn: {res['gold_iocs']} IoC, {res['non_iocs']} không phải IoC, {neutral} dòng trung tính bị loại "
          f"(host chỉ nằm trong URL IoC). Đơn vị đếm: cặp (báo cáo, loại, giá trị chuẩn hóa).", "",
          "| Hệ thống | TP | FP | FN | Precision | Recall | F1 | Macro-P | Macro-R |", "|---|---|---|---|---|---|---|---|---|"]
    for name, s in res["systems"].items():
        m, a = s["micro"], s["macro"]
        md.append(f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {pc(m['precision'])} | {pc(m['recall'])} | "
                  f"{pc(m['f1'])} | {pc(a['precision'])} | {pc(a['recall'])} |")
    md += ["", "| Loại | Hệ thống | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|---|"]
    for t in TYPES:
        for name, s in res["systems"].items():
            x = s["per_type"][t]
            md.append(f"| {t} | {name} | {x['tp']} | {x['fp']} | {x['fn']} | {pc(x['precision'])} | "
                      f"{pc(x['recall'])} | {pc(x['f1'])} |")
    md += ["", "| Báo cáo | regex TP/FP/FN | pipeline TP/FP/FN | pipeline P | pipeline R |", "|---|---|---|---|---|"]
    for rid in sorted(by_report):
        a, b = res["systems"]["regex"]["per_report"][rid], res["systems"]["pipeline"]["per_report"][rid]
        md.append(f"| {rid} | {a['tp']}/{a['fp']}/{a['fn']} | {b['tp']}/{b['fp']}/{b['fn']} | "
                  f"{pc(b['precision'])} | {pc(b['recall'])} |")
    fe = res["filter_effect"]
    md += ["", f"- Pipeline loại bỏ {fe['regex_fp_removed_by_pipeline']} FP của regex, "
               f"nhưng cũng loại nhầm {fe['regex_tp_removed_by_pipeline']} IoC đúng.",
           "- IoC đúng bị loại nhầm: " + ("; ".join(fe["examples_tp_removed"]) or "không có"),
           "- IoC đúng regex không bắt được: " + ("; ".join(fe["gold_missed_by_regex"]) or "không có"),
           "- FP còn lại của pipeline: " + ("; ".join(fe["pipeline_fp"]) or "không có")]
    args.out.with_suffix(".md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
