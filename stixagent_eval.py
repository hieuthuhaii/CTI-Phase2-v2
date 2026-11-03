#!/usr/bin/env python3
r"""
stixagent_eval.py - evaluate the pipeline's STIX bundles the way STIXAgent does
(Loh & Madisetti, "STIXAgent - A Multi-Agent Framework for Standardized Management of CTI
Reports", Journal of Information Security 16, 2025, doi:10.4236/jis.2025.164028):

  1. schema compliance score = (total fields - validation errors) / total fields x 100,
     jsonschema Draft7Validator against the golden schema; unparsable output scores 0;
  2. validation errors by category: regex match, enumeration, missing value, JSON decode, other;
  3. content check: each object's `name` is "present" in the report when fuzzywuzzy-style
     partial_ratio(normalized name, normalized report) >= 60 (lower case, no punctuation);
  4. Bayesian estimate of the mean score per metric (Normal likelihood, Normal prior on the
     mean centred at 50 with a large SD, as in the paper; conjugate Normal-Inverse-Gamma here,
     95% highest-density interval from the Student-t posterior).

Bundles: the 11 GT benchmark reports rebuilt with the CURRENT pipeline from the saved Qwen
answers of the final-profile run (no LLM call), plus the KB1-KB3 scenario bundles.

    python .\stixagent_eval.py              # rebuild + evaluate
    python .\stixagent_eval.py --no-rebuild # evaluate existing bundles
"""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Dict, List, Tuple

from jsonschema import Draft7Validator
from scipy import stats

from multireport_eval import load_benchmark
from stix_profile import is_external_object

BASE = Path(__file__).resolve().parent
SCHEMA = json.loads((BASE / "schemas" / "stix_lite_schema.json").read_text(encoding="utf-8"))
OUT = BASE / "debug" / "stixagent_eval"
FINAL = BASE / "debug" / "final_pipeline" / "final"
SCENARIOS = {
    "KB1": BASE / "output" / "ohiiho_turf_wars_diicot_ssh_botnet_stix.json",
    "KB2": BASE / "output" / "kb2_nimzaloader_stix.json",
    "KB3": BASE / "output" / "kb3_countloader_stix.json",
}
SCENARIO_TEXT = {
    "KB1": BASE / "data" / "ohiiho_turf_wars_diicot_ssh_botnet.txt",
    "KB2": BASE / "data" / "kb2_nimzaloader.txt",
    "KB3": BASE / "data" / "kb3_countloader.txt",
}
THRESHOLD = 60


# ------------------------------------------------------------------ metric 1 + 2
def count_fields(node: Any) -> int:
    if isinstance(node, dict):
        return sum(1 + count_fields(value) for value in node.values())
    if isinstance(node, list):
        return sum(count_fields(item) for item in node)
    return 0


def error_category(error) -> str:
    return {
        "pattern": "regex_match", "enum": "enumeration", "const": "enumeration",
        "required": "missing_value",
    }.get(error.validator, "other")


def compliance(bundle_text: str) -> Tuple[float, Counter, int]:
    try:
        bundle = json.loads(bundle_text)
    except ValueError:
        return 0.0, Counter({"json_decode": 1}), 0
    errors = list(Draft7Validator(SCHEMA).iter_errors(bundle))
    total = count_fields(bundle)
    if total == 0:
        return 0.0, Counter(error_category(e) for e in errors), 0
    return max(total - len(errors), 0) / total * 100, Counter(error_category(e) for e in errors), total


# ------------------------------------------------------------------ metric 3
def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", (text or "").lower())).strip()


def partial_ratio(short: str, long: str) -> int:
    """fuzzywuzzy.fuzz.partial_ratio (difflib implementation)."""
    if not short or not long:
        return 0
    if len(short) > len(long):
        short, long = long, short
    best = 0.0
    for block in SequenceMatcher(None, short, long, autojunk=False).get_matching_blocks():
        start = max(block.b - block.a, 0)
        window = long[start: start + len(short)]
        ratio = SequenceMatcher(None, short, window, autojunk=False).ratio()
        best = max(best, ratio)
        if best > 0.995:
            break
    return int(round(best * 100))


def object_name(obj: Dict[str, Any]) -> str:
    name = obj.get("name") or ""
    if obj.get("type") == "indicator":
        name = name.split(":", 1)[-1]      # "domain-name: evil.com" -> the value
    return name


def content_presence(bundle: Dict[str, Any], report_text: str) -> Dict[str, List[int]]:
    report = normalize(report_text)
    found: Dict[str, List[int]] = defaultdict(list)
    for obj in bundle.get("objects", []):
        if obj.get("type") in ("identity", "marking-definition") and is_external_object(obj):
            continue
        name = object_name(obj)
        if not name:
            continue
        score = partial_ratio(normalize(name), report)
        found[obj["type"]].append(int(score >= THRESHOLD))
    return found


# ------------------------------------------------------------------ metric 4
def bayes_mean(values: List[float], mu0: float = 50.0, kappa0: float = 0.01,
               alpha0: float = 1.0, beta0: float = 1.0) -> Dict[str, float]:
    """Normal-Inverse-Gamma posterior for the mean: (mean, sd, 95% HDI)."""
    n = len(values)
    if n == 0:
        return {}
    mean = sum(values) / n
    ss = sum((v - mean) ** 2 for v in values)
    kappa = kappa0 + n
    mu = (kappa0 * mu0 + n * mean) / kappa
    alpha = alpha0 + n / 2
    beta = beta0 + 0.5 * ss + kappa0 * n * (mean - mu0) ** 2 / (2 * kappa)
    scale = math.sqrt(beta / (alpha * kappa))
    t = stats.t(df=2 * alpha, loc=mu, scale=scale)
    sd = t.std()
    low, high = t.ppf(0.025), t.ppf(0.975)
    # scores are percentages: the interval is reported inside [0, 100]
    return {"mean": mu, "sd": sd, "hdi_low": max(low, 0.0), "hdi_high": min(high, 100.0)}


# ------------------------------------------------------------------ bundles
def rebuild(report_id: str, report_path: Path) -> Path:
    out_dir = OUT / report_id
    out_dir.mkdir(parents=True, exist_ok=True)
    draft = out_dir / "replay_draft.json"
    py = sys.executable
    subprocess.run([py, "replay_extraction.py", "--report", str(report_path),
                    "--extraction", str(FINAL / report_id / "extraction.json"), "--out", str(draft)],
                   check=True, capture_output=True, cwd=BASE)
    subprocess.run([py, "pipeline.py", "--file", str(report_path), "--draft-file", str(draft),
                    "--output-dir", str(out_dir)], check=True, capture_output=True, cwd=BASE)
    return out_dir / f"{report_path.stem}_stix.json"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-rebuild", action="store_true")
    args = parser.parse_args()

    items: List[Tuple[str, Path, Path]] = []
    for report in load_benchmark(include_dev=False, dev_only=False):
        if not (FINAL / report["id"] / "extraction.json").exists():
            continue
        stix = OUT / report["id"] / f"{report['path'].stem}_stix.json"
        if not args.no_rebuild or not stix.exists():
            print(f"[rebuild] {report['id']}", flush=True)
            stix = rebuild(report["id"], report["path"])
        items.append((report["id"], stix, report["path"]))
    items += [(name, path, SCENARIO_TEXT[name]) for name, path in SCENARIOS.items()]

    rows, scores, content_rates = [], [], []
    errors_total: Counter = Counter()
    by_type: Dict[str, List[int]] = defaultdict(list)
    for name, stix_path, text_path in items:
        text = stix_path.read_text(encoding="utf-8") if stix_path.exists() else ""
        score, errors, fields = compliance(text) if text else (0.0, Counter({"json_decode": 1}), 0)
        errors_total.update(errors)
        bundle = json.loads(text) if text else {"objects": []}
        presence = content_presence(bundle, text_path.read_text(encoding="utf-8", errors="replace"))
        flat = [v for values in presence.values() for v in values]
        for typ, values in presence.items():
            by_type[typ] += values
        rate = 100 * sum(flat) / len(flat) if flat else 0.0
        scores.append(score)
        content_rates.append(rate)
        rows.append({"report": name, "fields": fields, "errors": sum(errors.values()), "score": round(score, 2),
                     "named_objects": len(flat), "names_present_pct": round(rate, 1)})

    summary = {
        "compliance_bayes": bayes_mean(scores),
        "content_bayes": bayes_mean(content_rates),
        "errors_by_category": dict(errors_total),
        "names_present_by_type": {t: {"present": sum(v), "total": len(v), "pct": round(100 * sum(v) / len(v), 1)}
                                  for t, v in sorted(by_type.items())},
        "rows": rows,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"\n{'report':<8}{'fields':>8}{'errors':>8}{'score':>9}{'named':>7}{'present%':>10}")
    for r in rows:
        print(f"{r['report']:<8}{r['fields']:>8}{r['errors']:>8}{r['score']:>9.2f}{r['named_objects']:>7}{r['names_present_pct']:>10.1f}")
    for label, key in (("schema compliance", "compliance_bayes"), ("names present", "content_bayes")):
        b = summary[key]
        print(f"{label:<18} posterior mean {b['mean']:.2f}  sd {b['sd']:.2f}  95% HDI [{b['hdi_low']:.2f}, {b['hdi_high']:.2f}]")
    print("errors by category:", summary["errors_by_category"] or "none")
    print("names present by type:", {t: f"{v['present']}/{v['total']} ({v['pct']}%)" for t, v in summary["names_present_by_type"].items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
