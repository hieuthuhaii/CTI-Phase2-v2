#!/usr/bin/env python3
r"""
guard_replay.py - replay extract_report.validate_attack_decisions() on the SAVED
Qwen decisions of the e2e runs, with optional what-if changes to the Python
checks.  No LLM call: Qwen's supported/evidence answers are fixed, only the
deterministic post-processing changes.

    python .\guard_replay.py

Variants (applied by monkeypatching, extract_report.py is not edited):
  current       unchanged code (must reproduce the saved final lists)
  window        if the model evidence is not verbatim as a whole, still accept its
                longest verbatim contiguous window (>= 8 words) - never text the
                model did not write
  t1105_verb    T1105 guard needs only the transfer verb (download/fetch/retrieve/
                transfer/pull), not also a remote-source word
  no_resdev     reject T1587.001 / T1588.001 / T1588.002 unless the evidence shows
                developing or acquiring (develop/build/buy/purchase/acquire/...)
  all           window + t1105_verb + no_resdev

CAUTION: measured on the test reports.  Use it to understand the error sources;
confirm any adopted change on held-out reports.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

import extract_report as er
import rag
from multireport_eval import evidence_chunks, load_benchmark
from validate_gt import norm

E2E = Path("debug") / "e2e"
CONFIGS = ("baseline", "mg_all_bge")
MIN_WINDOW_WORDS = 8
RESDEV = {"T1587.001", "T1588.001", "T1588.002"}
RESDEV_CUE = re.compile(r"\b(develop\w*|built|build\w*|author\w*|creat\w*|cod(e|ed|ing)|"
                        r"buy\w*|bought|purchas\w*|acquir\w*|obtain\w*|rent\w*|leas\w*|sold|sell\w*|"
                        r"maas|as-a-service|underground|forum|marketplace)\b", re.I)

_orig_trim = er._trim_verbatim_attack_evidence
_orig_guards = copy.deepcopy(er.ATTACK_BEHAVIOR_GUARDS)
_orig_guard_failure = er._behavior_guard_failure


def _trim_with_window(evidence, report_text, report_norm, candidate, technique_id):
    out = _orig_trim(evidence, report_text, report_norm, candidate, technique_id)
    if out[0]:
        return out
    words = er._strip_wrapping_quotes(evidence).split()
    for size in range(min(er.EVIDENCE_MAX_WORDS, len(words)), MIN_WINDOW_WORDS - 1, -1):
        for start in range(len(words) - size + 1):
            window = " ".join(words[start:start + size])
            if not er.occurs_in(window, report_norm, min_chars=er.MIN_EVIDENCE_CHARS):
                continue
            anchors = er.technique_literal_anchors(candidate.get("name", ""), candidate.get("definition", ""))
            if anchors and not (er._anchor_tokens(window) & anchors):
                continue
            if er._behavior_guard_failure(technique_id, window):
                continue
            return window, "model_window"
    return "", ""


def _guard_with_resdev(technique_id, evidence):
    reason = _orig_guard_failure(technique_id, evidence)
    if reason:
        return reason
    if str(technique_id).upper() in RESDEV and not RESDEV_CUE.search(evidence or ""):
        return "resource-development technique needs evidence of developing/acquiring the capability"
    return ""


def apply(variant: str) -> None:
    er._trim_verbatim_attack_evidence = _orig_trim
    er.ATTACK_BEHAVIOR_GUARDS.clear()
    er.ATTACK_BEHAVIOR_GUARDS.update(copy.deepcopy(_orig_guards))
    er._behavior_guard_failure = _orig_guard_failure
    parts = {"all": {"window", "t1105_verb", "no_resdev"}}.get(variant, {variant})
    if "window" in parts:
        er._trim_verbatim_attack_evidence = _trim_with_window
    if "t1105_verb" in parts:
        er.ATTACK_BEHAVIOR_GUARDS["T1105"]["required_all_groups"] = \
            er.ATTACK_BEHAVIOR_GUARDS["T1105"]["required_all_groups"][:1]
    if "no_resdev" in parts:
        er._behavior_guard_failure = _guard_with_resdev


def replay(ex: Dict[str, Any], report_text: str) -> List[str]:
    meta = dict(ex["validated"])
    meta.setdefault("_known", {})
    techniques, _, _ = er.validate_attack_decisions(
        copy.deepcopy(ex["decisions"]), report_text, copy.deepcopy(ex["candidate_details"]), meta)
    return [t["technique_id"] for t in techniques], {t["technique_id"]: t.get("evidence", "") for t in techniques}


def main() -> int:
    reports = load_benchmark(include_dev=False, dev_only=False)
    data: List[Tuple[Dict[str, Any], str, List[str], Dict[str, Any], str]] = []
    for report in reports:
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        report["gt"] = {t: set(evidence_chunks(s, chunks)) for t, s in report["strict"].items()}
        report["chunks_norm"] = [norm(c) for c in chunks]
        for cfg in CONFIGS:
            path = E2E / cfg / report["id"] / "extraction.json"
            if path.exists():
                data.append((report, cfg, json.loads(path.read_text(encoding="utf-8")), text))

    import io, contextlib
    results = {}
    print(f"{'variant':<12}{'config':<12}{'final':>6}{'strict':>8}{'aligned':>9}{'review':>8}{'wrong':>7}"
          f"{'N01':>5}{'precision':>11}{'recall':>9}   reproduces saved")
    for variant in ("current", "window", "t1105_verb", "no_resdev", "all"):
        apply(variant)
        for cfg in CONFIGS:
            agg = {"final": 0, "strict": 0, "aligned": 0, "review": 0, "wrong": 0, "n01": 0, "gt": 0, "same": 0, "runs": 0}
            for report, c, ex, text in data:
                if c != cfg:
                    continue
                with contextlib.redirect_stdout(io.StringIO()):
                    ids, ev = replay(ex, text)
                saved = [t["technique_id"] for t in ex["validated"]["techniques"]]
                agg["runs"] += 1
                agg["same"] += sorted(ids) == sorted(saved)
                if report["role"] == "negative_control":
                    agg["n01"] += len(ids)
                    continue
                gt, review = report["gt"], set(report["review"])
                agg["gt"] += len(gt)
                agg["final"] += len(ids)
                hits = [t for t in ids if t in gt]
                agg["strict"] += len(hits)
                agg["review"] += sum(t in review for t in ids)
                agg["wrong"] += sum(t not in gt and t not in review for t in ids)
                for t in hits:
                    q = norm(ev[t]).strip(" .\"'")
                    if any(q and q in report["chunks_norm"][i - 1] for i in gt[t]):
                        agg["aligned"] += 1
            results[(variant, cfg)] = agg
            prec = agg["strict"] / agg["final"] if agg["final"] else 0
            rec = agg["strict"] / agg["gt"] if agg["gt"] else 0
            print(f"{variant:<12}{cfg:<12}{agg['final']:>6}{agg['strict']:>8}{agg['aligned']:>9}{agg['review']:>8}"
                  f"{agg['wrong']:>7}{agg['n01']:>5}{prec:>10.1%}{rec:>9.1%}   {agg['same']}/{agg['runs']}")
    apply("current")
    Path("debug/guard_replay.json").write_text(
        json.dumps({f"{v}|{c}": a for (v, c), a in results.items()}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
