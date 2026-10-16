#!/usr/bin/env python3
r"""
verify_pass.py - second Qwen pass that re-checks ACCEPTED ATT&CK techniques.

Input: saved extraction runs (first pass = prompt v2).  The RAG score floor
(logit >= 0, chosen on dev) is applied first; every remaining accepted technique
is then shown to Qwen with ONLY its definition, the quoted evidence and the
surrounding passage (the evidence chunk +- 1 chunk), in batches of 5, with
prompt_attack_verify.txt.  verified=false removes the technique.

    python .\verify_pass.py --dataset dev     # choose here (rule: adopt if dev F1 rises)
    python .\verify_pass.py --dataset test    # confirm once

Resumable: verifications are cached in <run>\verify.json.  No change to the
first-pass files.
"""

from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

import precision_levers as pl
from validate_gt import norm

PROMPT = Path("prompt_attack_verify.txt")
CACHE_NAME = "verify.json"
BATCH = 5
FLOOR = 0.0


def passage_for(evidence: str, chunks: List[str]) -> str:
    q = norm(evidence).strip(" .\"'")
    for i, chunk in enumerate(chunks):
        if q and q in norm(chunk):
            return " ".join(chunks[max(i - 1, 0): i + 2])
    return evidence


def verify_run(report: Dict[str, Any], call_llm, parse_json) -> Dict[str, Any]:
    cache = report["ex"].parent / CACHE_NAME
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    ex = json.loads(report["ex"].read_text(encoding="utf-8"))
    kept = pl.apply_levers(ex, FLOOR, False)["final"]
    items = []
    for tid, t in kept.items():
        cand = ex["candidate_details"].get(tid, {})
        items.append({"technique_id": tid, "name": cand.get("name", t.get("name", "")),
                      "definition": cand.get("definition", ""), "evidence": t.get("evidence", ""),
                      "passage": passage_for(t.get("evidence", ""), report["chunks"])})
    template = PROMPT.read_text(encoding="utf-8")
    verdicts: Dict[str, Dict[str, Any]] = {}
    started = time.time()
    for start in range(0, len(items), BATCH):
        batch = items[start:start + BATCH]
        ids = [b["technique_id"] for b in batch]
        prompt = (template.replace("__COUNT__", str(len(batch))).replace("__IDS__", ", ".join(ids))
                  .replace("__ITEMS__", "\n".join(json.dumps(b, ensure_ascii=False) for b in batch)))
        for attempt in (1, 2):
            print(f"[VERIFY] {report['id']} batch {start // BATCH + 1} attempt {attempt} ids={ids}", flush=True)
            try:
                form = parse_json(call_llm(prompt))
            except Exception as exc:  # malformed output / Ollama error: retry, then keep
                print(f"[VERIFY] call failed: {type(exc).__name__}: {exc}", flush=True)
                form = {}
            for v in form.get("verifications", []) if isinstance(form, dict) else []:
                tid = str(v.get("technique_id", "")).upper()
                if tid in ids and isinstance(v.get("verified"), bool):
                    verdicts[tid] = {"verified": v["verified"], "reason": str(v.get("reason", v.get("error", "")))}
            if all(t in verdicts for t in ids):
                break
        for tid in ids:  # unanswered after the retry: keep the first-pass decision
            verdicts.setdefault(tid, {"verified": True, "reason": "(no verdict; kept)"})
    out = {"floor": FLOOR, "items": items, "verdicts": verdicts, "seconds": round(time.time() - started, 1)}
    cache.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return out


def main() -> int:
    global PROMPT, CACHE_NAME
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", choices=("dev", "test"), required=True)
    parser.add_argument("--prompt", type=Path, default=PROMPT)
    parser.add_argument("--cache-name", default=CACHE_NAME, help="per-run cache file (one per prompt)")
    args = parser.parse_args()

    PROMPT, CACHE_NAME = args.prompt, args.cache_name

    import analyze_report

    analyze_report.validate_ollama_config()
    reports = pl.datasets()[args.dataset]
    agg = {label: defaultdict(int) for label in ("floor0", "floor0+verify")}
    for report in reports:
        ver = verify_run(report, analyze_report.call_ollama, analyze_report.extract_json_strict)
        ex = json.loads(report["ex"].read_text(encoding="utf-8"))
        base_final = pl.apply_levers(ex, FLOOR, False)["final"]
        finals = {"floor0": base_final,
                  "floor0+verify": {t: v for t, v in base_final.items() if ver["verdicts"][t]["verified"]}}
        for label, final in finals.items():
            a = agg[label]
            if report["role"] == "negative_control":
                a["n01"] += len(final)
                continue
            a["gt"] += len(report["gt"])
            a["final"] += len(final)
            a["strict"] += sum(t in report["gt"] for t in final)
            a["neutral"] += sum(t not in report["gt"] and t in report["neutral"] for t in final)
            a["wrong"] += sum(t not in report["gt"] and t not in report["neutral"] for t in final)
        rejected = [t for t, v in ver["verdicts"].items() if not v["verified"]]
        print(f"[VERIFY] {report['id']}: rejected {len(rejected)}/{len(ver['verdicts'])} "
              f"(GT among rejected: {[t for t in rejected if t in report['gt']]}) {ver['seconds']}s", flush=True)

    print(f"\n=== {args.dataset}")
    print(f"{'setting':<15}{'final':>7}{'strict':>8}{'neutral':>9}{'wrong':>7}{'N01':>5}{'precision':>11}{'recall':>8}{'F1':>7}")
    for label, a in agg.items():
        p = a["strict"] / a["final"] if a["final"] else 0
        r = a["strict"] / a["gt"]
        f1 = 2 * p * r / (p + r) if p + r else 0
        n01 = str(a["n01"]) if args.dataset == "test" else "-"
        print(f"{label:<15}{a['final']:>7}{a['strict']:>8}{a['neutral']:>9}{a['wrong']:>7}{n01:>5}{p:>10.1%}{r:>8.1%}{f1:>7.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
