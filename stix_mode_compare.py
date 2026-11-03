#!/usr/bin/env python3
r"""
stix_mode_compare.py - head-to-head on the 11 GT reports: Qwen WRITES STIX (stix mode,
STIXAgent-style; debug\stix_mode_eval) vs Qwen fills a form and Python builds STIX (extract
mode, the final pipeline; debug\stixagent_eval).  Same model, same RAG, same reports.

  STIXAgent metrics : schema compliance of the model's raw JSON and of the final bundle,
                      validation errors by category, names present in the report (>= 60),
                      Bayesian mean with 95% HDI
  GT v2 metrics     : ATT&CK strict hits / review / wrong, precision, recall, F1, N01 count,
                      exact McNemar test on the GT techniques found by one mode only

    python .\stix_mode_compare.py
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from scipy.stats import binomtest

import stixagent_eval as se
from multireport_eval import load_benchmark

BASE = Path(__file__).resolve().parent
MODES = {"extract": BASE / "debug" / "stixagent_eval", "stix": BASE / "debug" / "stix_mode_eval"}


def attack_ids(bundle: Dict[str, Any]) -> List[str]:
    ids = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        for ref in obj.get("external_references", []) or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ids.append(ref["external_id"].upper())
                break
    return sorted(set(ids))


def load_bundle(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"objects": []}


def main() -> int:
    reports = load_benchmark(include_dev=False, dev_only=False)
    per_mode: Dict[str, Dict[str, Any]] = {}
    hits: Dict[str, set] = {}
    for mode, root in MODES.items():
        rows, final_scores, raw_scores, presence_rates = [], [], [], []
        errors_final: Counter = Counter()
        errors_raw: Counter = Counter()
        agg = Counter()
        hits[mode] = set()
        for report in reports:
            stix_path = root / report["id"] / f"{report['path'].stem}_stix.json"
            text = report["path"].read_text(encoding="utf-8", errors="replace")
            bundle_text = stix_path.read_text(encoding="utf-8") if stix_path.exists() else ""
            final_score, err, _ = se.compliance(bundle_text) if bundle_text else (0.0, Counter({"json_decode": 1}), 0)
            errors_final.update(err)
            raw_path = root / report["id"] / "raw_output.txt"
            if mode == "stix":
                raw_text = raw_path.read_text(encoding="utf-8") if raw_path.exists() else ""
                raw_score, raw_err, _ = se.compliance(raw_text) if raw_text else (0.0, Counter({"json_decode": 1}), 0)
            else:
                raw_score, raw_err = final_score, err   # extract mode: the model writes no STIX
            errors_raw.update(raw_err)
            bundle = load_bundle(stix_path)
            presence = se.content_presence(bundle, text)
            flat = [v for values in presence.values() for v in values]
            rate = 100 * sum(flat) / len(flat) if flat else 0.0
            types = Counter(o.get("type") for o in bundle.get("objects", []))
            ids = attack_ids(bundle)
            row = {"report": report["id"], "final_file": stix_path.exists(), "raw_score": round(raw_score, 2),
                   "final_score": round(final_score, 2), "names_present_pct": round(rate, 1),
                   "attack": len(ids), "indicators": types.get("indicator", 0),
                   "malware": types.get("malware", 0), "actors": types.get("threat-actor", 0),
                   "relationships": types.get("relationship", 0)}
            if report["role"] == "negative_control":
                agg["n01"] += len(ids)
            else:
                gt, review = set(report["strict"]), set(report["review"])
                row.update(strict=sum(t in gt for t in ids), wrong=sum(t not in gt and t not in review for t in ids))
                agg["gt"] += len(gt)
                agg["final"] += len(ids)
                agg["strict"] += row["strict"]
                agg["review"] += sum(t in review for t in ids)
                agg["wrong"] += row["wrong"]
                hits[mode] |= {(report["id"], t) for t in ids if t in gt}
            rows.append(row)
            raw_scores.append(raw_score)
            final_scores.append(final_score)
            presence_rates.append(rate)
        p = agg["strict"] / agg["final"] if agg["final"] else 0.0
        r = agg["strict"] / agg["gt"] if agg["gt"] else 0.0
        per_mode[mode] = {
            "rows": rows,
            "raw_compliance": se.bayes_mean(raw_scores),
            "final_compliance": se.bayes_mean(final_scores),
            "names_present": se.bayes_mean(presence_rates),
            "errors_raw": dict(errors_raw), "errors_final": dict(errors_final),
            "attack": {**agg, "precision": round(p, 4), "recall": round(r, 4),
                       "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0},
            "final_files": sum(row["final_file"] for row in rows),
        }

    only_extract = len(hits["extract"] - hits["stix"])
    only_stix = len(hits["stix"] - hits["extract"])
    discordant = only_extract + only_stix
    mcnemar_p = binomtest(only_extract, discordant, 0.5).pvalue if discordant else 1.0
    summary = {"modes": per_mode, "mcnemar": {"only_extract": only_extract, "only_stix": only_stix,
                                              "p_exact": round(mcnemar_p, 4)}}
    out = BASE / "debug" / "stix_mode_compare.json"
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    for mode, data in per_mode.items():
        a = data["attack"]
        print(f"\n== {mode} mode  (final files {data['final_files']}/{len(reports)})")
        print(f"{'report':<7}{'raw':>8}{'final':>8}{'names%':>8}{'ATT&CK':>8}{'strict':>8}{'wrong':>7}{'IoC':>6}{'mal':>5}{'act':>5}{'rel':>5}")
        for row in data["rows"]:
            print(f"{row['report']:<7}{row['raw_score']:>8.1f}{row['final_score']:>8.1f}{row['names_present_pct']:>8.1f}"
                  f"{row['attack']:>8}{row.get('strict', '-'):>8}{row.get('wrong', '-'):>7}{row['indicators']:>6}"
                  f"{row['malware']:>5}{row['actors']:>5}{row['relationships']:>5}")
        for label, key in (("raw compliance", "raw_compliance"), ("final compliance", "final_compliance"),
                           ("names present", "names_present")):
            b = data[key]
            print(f"  {label:<17} mean {b['mean']:.2f} sd {b['sd']:.2f} HDI [{b['hdi_low']:.2f}, {b['hdi_high']:.2f}]")
        print(f"  errors raw {data['errors_raw'] or 'none'} | final {data['errors_final'] or 'none'}")
        print(f"  ATT&CK P={a['precision']:.1%} R={a['recall']:.1%} F1={a['f1']:.3f} "
              f"(final {a['final']}, strict {a['strict']}, wrong {a['wrong']}, N01 {a['n01']})")
    m = summary["mcnemar"]
    print(f"\nGT techniques found only by extract: {m['only_extract']}, only by stix: {m['only_stix']}, "
          f"exact McNemar p = {m['p_exact']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
