#!/usr/bin/env python3
r"""
stix_mode_eval.py - run the 11 GT benchmark reports with Qwen WRITING the STIX bundle itself
(pipeline.py --analyze-mode stix, the STIXAgent-style design; same final-profile RAG), for a
head-to-head comparison with the extract mode (Qwen fills a form, Python builds STIX).

    python .\stix_mode_eval.py            # run every report not yet done (resumable)

Per report, debug\stix_mode_eval\<id>\ holds the pipeline artifacts, raw_output.txt (the
model's JSON before parsing/sanitizing), pipeline_log.txt and run.json (status, seconds).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from multireport_eval import load_benchmark

BASE = Path(__file__).resolve().parent
OUT = BASE / "debug" / "stix_mode_eval"


def run(report_id: str, report_path: Path) -> dict:
    out_dir = OUT / report_id
    out_dir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "HF_HUB_OFFLINE": "1",
           "STIX_RAW_OUTPUT_FILE": str(out_dir / "raw_output.txt")}
    started = time.time()
    with open(out_dir / "pipeline_log.txt", "w", encoding="utf-8") as log:
        proc = subprocess.run(
            [sys.executable, "pipeline.py", "--file", str(report_path), "--analyze-mode", "stix",
             "--output-dir", str(out_dir), "--no-version-registry"],
            cwd=BASE, env=env, stdout=log, stderr=subprocess.STDOUT)
    stix = out_dir / f"{report_path.stem}_stix.json"
    result = {"report": report_id, "returncode": proc.returncode, "seconds": round(time.time() - started, 1),
              "final_file": str(stix) if stix.exists() else None,
              "raw_output": (out_dir / "raw_output.txt").exists()}
    (out_dir / "run.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> int:
    for report in load_benchmark(include_dev=False, dev_only=False):
        done = OUT / report["id"] / "run.json"
        if done.exists():
            print(f"[skip] {report['id']} (already run)", flush=True)
            continue
        print(f"[run ] {report['id']} {time.strftime('%H:%M')}", flush=True)
        result = run(report["id"], report["path"])
        print(f"[done] {report['id']} {result['seconds'] / 60:.1f} min, final file: {bool(result['final_file'])}",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
