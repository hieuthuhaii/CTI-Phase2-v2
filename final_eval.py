#!/usr/bin/env python3
r"""
final_eval.py - run the COMPLETE pipeline (pipeline.run_pipeline) on the GT v2
benchmark and score the FINAL STIX bundles.

    python .\final_eval.py                      # profile final, P01-P10 + N01, resumable
    python .\final_eval.py --profile baseline
    python .\final_eval.py --score-only

Stages exercised per report: entities -> RAG -> Qwen (extract) -> evidence checks
-> STIX draft -> deterministic UUIDv5 -> normalizer -> layered validation ->
deterministic repair.  Outputs: debug\final_pipeline\<profile>\<report>\.

Scores:
  STIX validity   VALID_DIRECT / VALID_REPAIRED / INVALID_FINAL / FAILED
  ATT&CK          attack-pattern objects of the final bundle vs strict GT:
                  recall, strict precision, evidence-aligned (accepted evidence lies
                  in a GT evidence chunk), N01 false techniques
  ID determinism  re-running ID assignment on the final bundle changes nothing
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import time
import traceback
from pathlib import Path
from typing import Any, Dict

import profiles

OUT = Path("debug") / "final_pipeline"


def attack_ids(bundle: Dict[str, Any]) -> Dict[str, str]:
    out = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") == "attack-pattern":
            for ref in obj.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    out[ref["external_id"].upper()] = obj["id"]
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=tuple(profiles.PROFILES), default="final")
    parser.add_argument("--reports", help="comma list of report ids (default: all)")
    parser.add_argument("--score-only", action="store_true")
    args = parser.parse_args()

    active = profiles.apply_profile(args.profile)
    import extract_report
    import pipeline
    import rag
    import uuid_generator as ug
    from multireport_eval import evidence_chunks, load_benchmark
    from validate_gt import norm

    schema = pipeline.load_schema(pipeline.DEFAULT_SCHEMA_PATH)
    reports = load_benchmark(include_dev=False, dev_only=False)
    if args.reports:
        wanted = {r.strip() for r in args.reports.split(",")}
        reports = [r for r in reports if r["id"] in wanted]

    root = OUT / args.profile
    rows = []
    for report in reports:
        out_dir = root / report["id"]
        result_file = out_dir / "pipeline_result.json"
        if not result_file.exists():
            if args.score_only:
                continue
            out_dir.mkdir(parents=True, exist_ok=True)
            extract_report.DEBUG_DIR = out_dir
            extract_report.EXTRACT_DUMP_FILE = str(out_dir / "extraction.json")
            print(f"\n[FINAL] {report['id']} / {args.profile} ...", flush=True)
            started = time.time()
            log = io.StringIO()
            try:
                with contextlib.redirect_stdout(log):
                    result = pipeline.run_pipeline(
                        report["path"], schema=schema, output_dir=out_dir,
                        attack_file=pipeline.DEFAULT_ATTACK_FILE, top_k=3,
                        allow_custom=True, repair_enabled=True, repair_llm=False,
                        save_intermediates=True, print_traceback_on_error=True,
                    )
                payload = {**pipeline.asdict(result), "seconds": round(time.time() - started, 1), "profile": active}
            except Exception:
                payload = {"status": "CRASHED", "error": traceback.format_exc(), "profile": active}
            (out_dir / "pipeline_log.txt").write_text(log.getvalue(), encoding="utf-8")
            result_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n",
                                   encoding="utf-8")

        payload = json.loads(result_file.read_text(encoding="utf-8"))
        text = report["path"].read_text(encoding="utf-8", errors="replace")
        chunks = [norm(c) for c in rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)]
        gt = {t: set(evidence_chunks(s, rag.split_cti_chunks(text, rag.SENTENCES_PER_CHUNK)))
              for t, s in report["strict"].items()}

        final_file = payload.get("final_file")
        bundle = json.loads(Path(final_file).read_text(encoding="utf-8")) if final_file and Path(final_file).exists() else {}
        found = attack_ids(bundle)
        extraction = out_dir / "extraction.json"
        evidence = {}
        if extraction.exists():
            ex = json.loads(extraction.read_text(encoding="utf-8"))
            evidence = {t["technique_id"].upper(): t.get("evidence", "") for t in ex.get("validated", {}).get("techniques", [])}
        aligned = [t for t in found if t in gt and any(
            norm(evidence.get(t, "")).strip(" .\"'") and norm(evidence.get(t, "")).strip(" .\"'") in chunks[i - 1]
            for i in gt[t])]

        idempotent = None
        if bundle:
            again, _ = ug.repair_ids_with_map(json.loads(json.dumps(bundle)))
            idempotent = again == bundle

        row = {
            "id": report["id"], "role": report["role"], "status": payload.get("status"),
            "initial_valid": payload.get("initial_valid"), "final_valid": payload.get("final_valid"),
            "objects": len(bundle.get("objects", [])), "gt": len(gt), "final": len(found),
            "strict": sorted(t for t in found if t in gt), "aligned": sorted(aligned),
            "review": sorted(t for t in found if t not in gt and t in report["review"]),
            "wrong": sorted(t for t in found if t not in gt and t not in report["review"]),
            "idempotent_ids": idempotent, "seconds": payload.get("seconds"),
        }
        rows.append(row)
        print(f"[FINAL] {row['id']:<4} status={row['status']:<15} objects={row['objects']:>3} "
              f"attack={row['final']:>3} strict={len(row['strict'])}/{row['gt']} aligned={len(row['aligned'])} "
              f"wrong={len(row['wrong'])} ids_idempotent={row['idempotent_ids']} {row['seconds']}s", flush=True)

    pos = [r for r in rows if r["role"] != "negative_control"]
    if pos:
        gt_n = sum(r["gt"] for r in pos)
        fin = sum(r["final"] for r in pos)
        tp = sum(len(r["strict"]) for r in pos)
        p = tp / fin if fin else 0.0
        rc = tp / gt_n if gt_n else 0.0
        f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
        status = {}
        for r in rows:
            status[r["status"]] = status.get(r["status"], 0) + 1
        print(f"\n=== profile {args.profile}: {len(rows)} reports ({len(pos)} positive, {gt_n} strict GT)")
        print(f"STIX status            {status}")
        print(f"ATT&CK recall          {rc:.1%} ({tp}/{gt_n})")
        print(f"ATT&CK precision       {p:.1%} ({tp}/{fin})")
        print(f"F1                     {f1:.3f}")
        print(f"evidence-aligned       {sum(len(r['aligned']) for r in pos)}/{gt_n}")
        print(f"N01 false techniques   {sum(r['final'] for r in rows if r['role'] == 'negative_control')}")
        print(f"IDs idempotent         {sum(1 for r in rows if r['idempotent_ids'])}/{sum(1 for r in rows if r['idempotent_ids'] is not None)}")
        secs = [r["seconds"] for r in rows if r["seconds"]]
        if secs:
            print(f"time per report        {sum(secs) / len(secs):.0f} s")
    (root / "summary.json").parent.mkdir(parents=True, exist_ok=True)
    (root / "summary.json").write_text(json.dumps({"profile": active, "rows": rows}, ensure_ascii=False, indent=2) + "\n",
                                       encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
