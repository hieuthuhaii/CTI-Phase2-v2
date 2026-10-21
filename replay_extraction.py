#!/usr/bin/env python3
r"""
replay_extraction.py - rebuild a STIX draft from SAVED Qwen answers with the
CURRENT deterministic checks (no LLM call).

Use it after changing extract_report.py / entity_extractor.py rules, then finish
the pipeline in its draft-injection mode:

    python .\replay_extraction.py --report data\X.txt --extraction <dir>\last_extraction.json --out output\X_replay_draft.json
    python .\pipeline.py --file data\X.txt --draft-file output\X_replay_draft.json

The saved answers are the meta_form and the ATT&CK decisions in last_extraction.json;
candidate details come from the same file.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import extract_report as er
from entity_extractor import extract_entities


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--extraction", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    text = args.report.read_text(encoding="utf-8", errors="replace")
    saved = json.loads(args.extraction.read_text(encoding="utf-8"))
    entities = extract_entities(text)

    meta, meta_rejections, _ = er.validate_metadata(saved["meta_form"], text, entities)
    techniques, attack_rejections, _ = er.validate_attack_decisions(
        saved["decisions"], text, saved["candidate_details"], meta)
    validated = {
        "report_name": meta["report_name"], "malware": meta["malware"],
        "threat_actors": meta["threat_actors"], "campaigns": meta["campaigns"],
        "iocs": meta["iocs"], "links": meta["links"], "techniques": techniques,
        "source": er.report_source(text),
        "dates": er.report_dates(text),
    }
    draft = er.build_draft(validated)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(draft, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    counts = {}
    for obj in draft["objects"]:
        counts[obj["type"]] = counts.get(obj["type"], 0) + 1
    print(f"[REPLAY] draft objects: {counts}")
    print(f"[REPLAY] rejected: metadata {len(meta_rejections)}, techniques {len(attack_rejections)}")
    print(f"[OK] {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
