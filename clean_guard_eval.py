#!/usr/bin/env python3
r"""
clean_guard_eval.py - effect of ATTACK_CLEAN_GUARDS on the SAVED Qwen decisions of the
final-profile benchmark run (debug\final_pipeline\final\<id>\extraction.json) and of the
scenario reports.  No LLM call: only the deterministic checks change.

    python .\clean_guard_eval.py

The guards were written from errors seen in the KB3 scenario report, which is not in the
benchmark, so the benchmark numbers are a held-out check.
"""

from __future__ import annotations

import contextlib
import copy
import importlib
import io
import json
import os
from pathlib import Path

import extract_report as er
import rag
from multireport_eval import evidence_chunks, load_benchmark
from validate_gt import norm

FINAL = Path("debug") / "final_pipeline" / "final"
SCENARIOS = {
    "KB1": ("data/ohiiho_turf_wars_diicot_ssh_botnet.txt",
            "output/ohiiho_turf_wars_diicot_ssh_botnet_llm_debug/extraction_meta_v3.json"),
    "KB2": ("data/kb2_nimzaloader.txt", "output/kb2_nimzaloader_llm_debug/last_extraction.json"),
    "KB3": ("data/kb3_countloader.txt", "output/kb3_countloader_llm_debug/last_extraction.json"),
}


def load(clean: bool):
    global er
    os.environ["ATTACK_CLEAN_GUARDS"] = "1" if clean else "0"
    er = importlib.reload(er)


def replay(ex, text):
    meta = dict(ex["validated"])
    meta.setdefault("_known", {})
    with contextlib.redirect_stdout(io.StringIO()):
        techniques, rejections, _ = er.validate_attack_decisions(
            copy.deepcopy(ex["decisions"]), text, copy.deepcopy(ex["candidate_details"]), meta)
    reasons = {}
    for r in rejections:
        try:
            reasons[json.loads(r["item"])["technique_id"]] = r["reason"]
        except (ValueError, KeyError):
            pass
    return [t["technique_id"] for t in techniques], reasons


def main() -> int:
    reports = load_benchmark(include_dev=False, dev_only=False)
    runs = []
    for report in reports:
        path = FINAL / report["id"] / "extraction.json"
        if not path.exists():
            continue
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        report["gt"] = {t: set(evidence_chunks(s, chunks)) for t, s in report["strict"].items()}
        runs.append((report, json.loads(path.read_text(encoding="utf-8")), text))

    out = {}
    for clean in (False, True):
        load(clean)
        agg = {"final": 0, "strict": 0, "review": 0, "wrong": 0, "n01": 0, "gt": 0, "same_as_saved": 0}
        per = {}
        for report, ex, text in runs:
            ids, reasons = replay(ex, text)
            per[report["id"]] = (ids, reasons)
            saved = sorted(t["technique_id"] for t in ex["validated"]["techniques"])
            agg["same_as_saved"] += sorted(ids) == saved
            if report["role"] == "negative_control":
                agg["n01"] += len(ids)
                continue
            gt, review = report["gt"], set(report["review"])
            agg["gt"] += len(gt)
            agg["final"] += len(ids)
            agg["strict"] += sum(t in gt for t in ids)
            agg["review"] += sum(t in review for t in ids)
            agg["wrong"] += sum(t not in gt and t not in review for t in ids)
        p = agg["strict"] / agg["final"] if agg["final"] else 0.0
        r = agg["strict"] / agg["gt"] if agg["gt"] else 0.0
        agg.update(precision=round(p, 4), recall=round(r, 4), f1=round(2 * p * r / (p + r), 4) if p + r else 0.0)
        out["clean" if clean else "current"] = {"aggregate": agg, "per_report": per}
        print(f"{'clean' if clean else 'current':<8} final={agg['final']:<4} strict={agg['strict']:<4} "
              f"review={agg['review']:<4} wrong={agg['wrong']:<4} N01={agg['n01']}  "
              f"P={p:.1%} R={r:.1%} F1={agg['f1']:.3f}  reproduces saved: {agg['same_as_saved']}/{len(runs)}")

    print("\nRemoved by the clean guards on the benchmark (GT label):")
    for report, _ex, _text in runs:
        before = set(out["current"]["per_report"][report["id"]][0])
        after_ids, reasons = out["clean"]["per_report"][report["id"]]
        for tid in sorted(before - set(after_ids)):
            label = ("STRICT-GT" if tid in report.get("gt", {}) else
                     "review" if tid in set(report.get("review", [])) else "wrong")
            print(f"  {report['id']} {tid:<10} {label:<9} {reasons.get(tid, '')[:90]}")

    print("\nScenario reports:")
    for name, (text_path, ex_path) in SCENARIOS.items():
        text = Path(text_path).read_text(encoding="utf-8")
        ex = json.loads(Path(ex_path).read_text(encoding="utf-8"))
        load(False)
        before, _ = replay(ex, text)
        load(True)
        after, reasons = replay(ex, text)
        removed = sorted(set(before) - set(after))
        print(f"  {name}: {len(before)} -> {len(after)}")
        for tid in removed:
            print(f"     - {tid:<10} {reasons.get(tid, '')[:100]}")
    os.environ.pop("ATTACK_CLEAN_GUARDS", None)
    Path("debug/clean_guard_eval.json").write_text(
        json.dumps({k: v["aggregate"] for k, v in out.items()}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
