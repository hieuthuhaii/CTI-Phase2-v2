#!/usr/bin/env python3
r"""
validate_gt.py - sanity checks for data\ground_truth\P*.json before any evaluation.

    python .\validate_gt.py                 # all checks, chunk mapping included
    python .\validate_gt.py --no-chunks     # skip loading the embedding model

Checks per GT file
  * schema: report_id, strict_gt / review lists, technique_id + evidence[].text
  * counts agree with data\gt_summary_rag_candidate.csv
  * the report text file exists (source_file, without the P01_ prefix, or the
    source_file column of gt_summary_rag_candidate.csv)
  * technique ids exist in ATT&CK 18.1, are not revoked/deprecated, and the
    name matches; no technique is both strict and review
  * every evidence span occurs verbatim in the report (whitespace/quote
    normalised) and on the given source_lines
  * the report text contains no ATT&CK id that would leak the answer
  * (default) the 1-based rag.split_cti_chunks() chunk(s) of every span
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
GT_DIR = DATA / "ground_truth"
SUMMARY = DATA / "gt_summary_rag_candidate.csv"
ATTACK_FILE = BASE / "enterprise-attack-18.1.json"
ATTACK_ID_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def norm(text: str) -> str:
    text = (text.replace("’", "'").replace("‘", "'")
                .replace("“", '"').replace("”", '"').replace(" ", " "))
    return re.sub(r"\s+", " ", text).strip().lower()


def load_attack() -> Dict[str, Dict[str, Any]]:
    bundle = json.loads(ATTACK_FILE.read_text(encoding="utf-8"))
    out = {}
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                out[ref["external_id"]] = obj
    return out


def resolve_report(gt: Dict[str, Any], summary_row: Optional[Dict[str, str]]) -> Optional[Path]:
    names = []
    src = str(gt.get("source_file") or "")
    if src:
        names += [src, re.sub(r"^[PN]\d{2}_", "", src)]
    if summary_row and summary_row.get("source_file"):
        stem = summary_row["source_file"].strip()
        names += [stem, stem + ".txt"]
    for name in names:
        path = DATA / name
        if path.is_file():
            return path
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-chunks", action="store_true")
    args = parser.parse_args()

    summary = {}
    with SUMMARY.open(encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            summary[row["report_id"].strip()] = row

    attack = load_attack()
    split = None
    if not args.no_chunks:
        import rag
        rag._ensure_ready()
        split = lambda text: rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)

    problems: List[str] = []
    totals = {"strict": 0, "review": 0, "spans": 0}

    for path in sorted(GT_DIR.glob("*.json")):
        gt = json.loads(path.read_text(encoding="utf-8"))
        rid = gt.get("report_id") or path.stem
        row = summary.get(rid)
        report = resolve_report(gt, row)
        print(f"\n=== {rid}  {gt.get('title', '')}")
        print(f"    report file: {report.name if report else 'NOT FOUND'}")

        def problem(msg: str) -> None:
            problems.append(f"{rid}: {msg}")
            print(f"    [PROBLEM] {msg}")

        if rid != path.stem:
            problem(f"report_id {rid!r} differs from file name {path.stem!r}")
        if row is None:
            problem("not listed in gt_summary_rag_candidate.csv")
        if report is None:
            problem(f"report text not found for source_file={gt.get('source_file')!r}")
            continue

        raw = report.read_text(encoding="utf-8", errors="replace")
        lines = raw.splitlines()
        text_norm = norm(raw)
        leaked = sorted(set(ATTACK_ID_RE.findall(raw)))
        if leaked and not gt.get("label_leak"):  # L* = separate label-leak set, leak expected
            problem(f"report text contains ATT&CK ids (answer leak): {leaked}")
        chunks = split(raw) if split else None
        chunk_norm = [norm(c) for c in chunks] if chunks else None
        if chunks is not None:
            print(f"    chunks: {len(chunks)}")

        strict = gt.get("strict_gt") or []
        review = gt.get("review") or []
        totals["strict"] += len(strict)
        totals["review"] += len(review)
        if row:
            if int(row["strict_gt_count"]) != len(strict):
                problem(f"strict count {len(strict)} != summary {row['strict_gt_count']}")
            if int(row["review_count"]) != len(review):
                problem(f"review count {len(review)} != summary {row['review_count']}")

        strict_ids = [str(t.get("technique_id", "")).upper() for t in strict]
        review_ids = [str(t.get("technique_id", "")).upper() for t in review]
        for dup in sorted({t for t in strict_ids if strict_ids.count(t) > 1}):
            problem(f"{dup} listed twice in strict_gt")
        for both in sorted(set(strict_ids) & set(review_ids)):
            problem(f"{both} is both strict and review")

        for label, items in (("strict", strict), ("review", review)):
            for item in items:
                tid = str(item.get("technique_id", "")).upper()
                obj = attack.get(tid)
                if obj is None:
                    problem(f"[{label}] {tid} does not exist in ATT&CK 18.1")
                elif obj.get("revoked") or obj.get("x_mitre_deprecated"):
                    problem(f"[{label}] {tid} is revoked/deprecated in ATT&CK 18.1")
                else:
                    official = obj.get("name", "")
                    given = str(item.get("name", ""))
                    if official.lower() not in given.lower():
                        problem(f"[{label}] {tid} name {given!r} does not contain official {official!r}")

                spans = item.get("evidence") or []
                if not spans:
                    problem(f"[{label}] {tid} has no evidence")
                found_chunks = set()
                for span in spans:
                    totals["spans"] += 1 if label == "strict" else 0
                    text = span.get("text", "") if isinstance(span, dict) else str(span)
                    q = norm(text)
                    if not q or q not in text_norm:
                        problem(f"[{label}] {tid} evidence not verbatim in report: {text[:70]!r}")
                        continue
                    for line_no in (span.get("source_lines") or []) if isinstance(span, dict) else []:
                        if not (1 <= line_no <= len(lines)) or q not in norm(lines[line_no - 1]):
                            problem(f"[{label}] {tid} evidence not on source line {line_no}: {text[:50]!r}")
                    if chunk_norm is not None:
                        hits = [i for i, c in enumerate(chunk_norm, start=1) if q in c]
                        if not hits:
                            problem(f"[{label}] {tid} evidence straddles a chunk boundary: {text[:50]!r}")
                        found_chunks.update(hits)
                if label == "strict" and chunk_norm is not None:
                    print(f"    strict {tid:<10} chunks {sorted(found_chunks)}")

    print("\n" + "=" * 70)
    print(f"strict total {totals['strict']}   review total {totals['review']}   strict evidence spans {totals['spans']}")
    print(f"{len(problems)} problem(s)")
    for p in problems:
        print("  -", p)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
