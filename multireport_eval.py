#!/usr/bin/env python3
r"""
multireport_eval.py - run the multigran_eval configurations over many CTI reports.

    python .\multireport_eval.py                                  # every data\*.txt
    python .\multireport_eval.py --configs baseline,mg_all --rerank-model BAAI/bge-reranker-base
    python .\multireport_eval.py --reports "data\A_*.txt" --gt-dir data\gt

Per report and configuration it records candidates, pool size, techniques cut by
the context budget and retrieval time.  When data\gt\<report stem>.json exists,
it also records found / aligned (on the budgeted context) and pool recall.

GT file format (one per report, technique id -> evidence):
    {
      "T1059.001": ["Execute a remote PowerShell payload in memory."],
      "T1105":     {"chunks": [3, 8]}
    }
Evidence quotes are verbatim report passages; they are mapped to the 1-based
chunk numbers of rag.split_cti_chunks() here, so annotators never need chunk
numbers.  A quote that cannot be located is an error, not a silent skip.

Lines that only list ATT&CK ids ("- T1193 - Spearphishing Attachment") are
removed from the report text before retrieval: they would leak the answer.

No LLM is called.  JSON goes to .\debug\multireport_eval.json.
"""

from __future__ import annotations

import argparse
import glob
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import rag
import rag_rerank
import rag_multigran as mg
import multigran_eval as me

SKIP_FILES = {"haha1.txt", "report1.txt"}
ATTACK_ID_LINE_RE = re.compile(r"^\s*(?:[-*•]\s*)?T1\d{3}(?:\.\d{3})?\b.*$", re.MULTILINE)


def _norm(text: str) -> str:
    text = text.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    return re.sub(r"\s+", " ", text).strip().lower()


def load_report(path: Path) -> Tuple[str, int]:
    """Report text without ATT&CK-id list lines, and how many lines were removed."""
    text = path.read_text(encoding="utf-8", errors="replace")
    removed = len(ATTACK_ID_LINE_RE.findall(text))
    return ATTACK_ID_LINE_RE.sub("", text), removed


def load_gt(path: Path, chunks: List[str]) -> Dict[str, List[int]]:
    """GT file -> {technique: [chunk numbers]}; quotes are located in the chunks."""
    data = json.loads(path.read_text(encoding="utf-8"))
    normalized = [_norm(c) for c in chunks]
    gt: Dict[str, List[int]] = {}
    for tid, value in data.items():
        if str(tid).startswith("_"):
            continue  # comments / metadata keys
        found: List[int] = []
        if isinstance(value, dict) and "chunks" in value:
            found = [int(c) for c in value["chunks"]]
        else:
            quotes = value.get("evidence", []) if isinstance(value, dict) else value
            for quote in ([quotes] if isinstance(quotes, str) else quotes):
                q = _norm(quote)
                hits = [i for i, c in enumerate(normalized, start=1) if q and q in c]
                if not hits:
                    # a quote may straddle two chunks: try every adjacent pair
                    hits = [i for i in range(1, len(normalized))
                            if q in f"{normalized[i - 1]} {normalized[i]}"]
                    hits = [h for i in hits for h in (i, i + 1)]
                if not hits:
                    raise ValueError(f"{path.name}: evidence for {tid} not found in report: {quote[:80]!r}")
                found.extend(hits)
        gt[str(tid).upper()] = sorted(set(found))
    return gt


def _report_paths(pattern: str) -> List[Path]:
    paths, seen_text = [], set()
    for name in sorted(glob.glob(pattern)):
        path = Path(name)
        if path.name in SKIP_FILES or not path.is_file() or path.stat().st_size == 0:
            continue
        digest = hash(path.read_bytes())
        if digest in seen_text:  # exact duplicate of a report already listed
            print(f"[SKIP] duplicate content: {path.name}")
            continue
        seen_text.add(digest)
        paths.append(path)
    return paths


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", default=str(Path("data") / "*.txt"))
    parser.add_argument("--gt-dir", type=Path, default=Path("data") / "gt")
    parser.add_argument("--configs", default="baseline,rerank_k15,mg_all")
    parser.add_argument("--rerank-model")
    parser.add_argument("--only-gt", action="store_true", help="skip reports without a GT file")
    parser.add_argument("--output", type=Path, default=Path("debug") / "multireport_eval.json")
    args = parser.parse_args()

    if args.rerank_model:
        mg.reset_cross_encoder(args.rerank_model)
    names = [n.strip() for n in args.configs.split(",") if n.strip()]
    unknown = [n for n in names if n not in me.CONFIGS]
    if unknown:
        parser.error(f"unknown config(s): {unknown}; known: {sorted(me.CONFIGS)}")

    rag._ensure_ready()
    if any(me.CONFIGS[n][0] != "rag" for n in names):
        rag_rerank._predict_logits([("warm up", "warm up")])

    reports: Dict[str, Dict[str, Any]] = {}
    for path in _report_paths(args.reports):
        text, removed = load_report(path)
        chunks = rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)
        gt_path = args.gt_dir / f"{path.stem}.json"
        gt = load_gt(gt_path, chunks) if gt_path.exists() else {}
        if args.only_gt and not gt:
            continue
        print(f"[REPORT] {path.name}  chunks={len(chunks)}  gt={len(gt)}  id_lines_removed={removed}", flush=True)

        entry: Dict[str, Any] = {"file": path.name, "chunks": len(chunks), "words": len(text.split()),
                                 "id_lines_removed": removed, "gt": gt, "results": {}}
        for name in names:
            me._activate(name)
            started = time.time()
            result = me._run(text, gt)
            result.pop("pool_order", None)
            result.pop("retrieval_stats", None)
            entry["results"][name] = result
            print(f"    {name:<11} cand={result['candidates']:>3} pool={result['pool_size']:>3} "
                  f"omitted={len(result['techniques_omitted'] or []):>3} "
                  + (f"aligned={result['aligned']}/{len(gt)} pool_aligned={result['pool_aligned']}/{len(gt)} " if gt else "")
                  + f"{time.time() - started:.0f}s", flush=True)
        mg.uninstall()
        reports[path.stem] = entry

    # ---- summary
    width = 12
    print()
    print(f"CrossEncoder: {rag_rerank.RERANK_MODEL}")
    print(f"{'report':<44}{'chunks':>7}" + "".join(f"{n[:width - 1]:>{width}}" for n in names))
    for stem, entry in reports.items():
        cells = []
        for n in names:
            r = entry["results"][n]
            cells.append(f"{r['aligned']}/{len(entry['gt'])}" if entry["gt"] else f"c{r['candidates']}")
        print(f"{stem[:43]:<44}{entry['chunks']:>7}" + "".join(f"{c:>{width}}" for c in cells))
    print("(cells: aligned/GT when the report has GT, otherwise c<candidates>)")

    print()
    totals = {n: {"gt": 0, "aligned": 0, "pool_aligned": 0, "candidates": 0, "omitted": 0, "seconds": 0.0}
              for n in names}
    for entry in reports.values():
        for n in names:
            r, t = entry["results"][n], totals[n]
            t["candidates"] += r["candidates"]
            t["omitted"] += len(r["techniques_omitted"] or [])
            t["seconds"] += r["seconds"]
            if entry["gt"]:
                t["gt"] += len(entry["gt"])
                t["aligned"] += r["aligned"]
                t["pool_aligned"] += r["pool_aligned"]
    for key, title in (("aligned", "GT aligned (micro)"), ("pool_aligned", "pool GT aligned (micro)"),
                       ("candidates", "total candidates"), ("omitted", "total omitted by budget"),
                       ("seconds", "total retrieval seconds")):
        cells = []
        for n in names:
            value = totals[n][key]
            if key in ("aligned", "pool_aligned"):
                cells.append(f"{value}/{totals[n]['gt']}")
            else:
                cells.append(f"{value:.0f}" if isinstance(value, float) else str(value))
        print(f"{title:<30}" + "".join(f"{c:>{width}}" for c in cells))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"rerank_model": rag_rerank.RERANK_MODEL, "configs": names,
                                       "totals": totals, "reports": reports},
                                      ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n[OK] JSON saved: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
