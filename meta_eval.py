#!/usr/bin/env python3
r"""
meta_eval.py - compare metadata prompts (malware / actors / IoCs / links) with ONE
Qwen call per report and prompt.  No ATT&CK stage.

    python .\meta_eval.py                         # prompts v1 and v2, 3 reports, resumable
    python .\meta_eval.py --score-only

Reports are outside the ATT&CK test set: the OHIIHO Diicot report, the dev
thesis_report and the Malaysian APT40 report (its ATT&CK id lines removed).

EXPECTED below is a DRAFT labelling by Claude from the report text (not
user-reviewed GT): names the report clearly gives, optional names that are
acceptable, and the links the report states.  Scored after validate_metadata,
i.e. on what would enter the STIX bundle.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Set

import extract_report as er
from entity_extractor import extract_entities

OUT = Path("debug") / "meta_eval"
PROMPTS = {"v1": Path("prompt_extract_meta.txt"), "v2": Path("prompt_extract_meta_v2.txt"),
           "v3": Path("prompt_extract_meta_v3.txt")}
ID_LINE_RE = re.compile(r"^\s*(?:[-*•]\s*)?T1\d{3}(?:\.\d{3})?\b.*$", re.MULTILINE)
HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.I)

EXPECTED: Dict[str, Dict[str, Any]] = {
    "OHIIHO": {
        "text": Path("data/ohiiho_turf_wars_diicot_ssh_botnet.txt"),
        "malware": {"xmrig", "cnrig", "kinsing", "rete"},
        "malware_ok": {"opera", "javaminer", "diicot"},
        "actors": [{"diicot/outlaw", "diicot", "outlaw"}],
        "links": set(),                       # rivals are evicted, never dropped/used
    },
    "THESIS": {
        "text": Path("data/thesis_report.txt"),
        "malware": {"countloader", "acr stealer", "gachiloader", "kidkadi", "rhadamanthys"},
        "malware_ok": {"countloader 3.2", "cobalt strike", "adaptixc2", "purehvnc rat", "amatera stealer", "pureminer"},
        "actors": [],
        "links": {("countloader", "drops", "acr stealer"), ("countloader 3.2", "drops", "acr stealer"),
                  ("gachiloader", "drops", "kidkadi"), ("gachiloader", "drops", "rhadamanthys")},
    },
    "MALAYSIA": {
        "text": Path("data/A_close_look_at_the_advanced_techniques_used_in_a_Malaysian-focused_APT_campaign.txt"),
        "malware": set(),
        "malware_ok": set(),
        "actors": [{"apt40", "leviathan", "apt40/leviathan"}],
        "links": set(),
    },
}


def run(prompt: str, rid: str, text: str, entities: Dict[str, Any]) -> Dict[str, Any]:
    cache = OUT / prompt / f"{rid}.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    import analyze_report

    er.META_PROMPT_FILE = PROMPTS[prompt].resolve()
    raw = analyze_report.call_ollama(er.build_meta_prompt(report_text=text, entities=entities))
    try:
        form = analyze_report.extract_json_strict(raw)
    except Exception as exc:
        form = {"_parse_error": str(exc)}
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps({"raw": raw, "form": form}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"raw": raw, "form": form}


def score(form: Dict[str, Any], text: str, entities: Dict[str, Any], exp: Dict[str, Any]) -> Dict[str, Any]:
    proposed = [str((m or {}).get("name", m) if isinstance(m, dict) else m) for m in form.get("malware", []) or []]
    meta, _, _ = er.validate_metadata(form, text, entities)
    malware = {m["name"].strip().lower() for m in meta["malware"]}
    actors = {a["name"].strip().lower() for a in meta["threat_actors"]}
    links = {(l["source"].lower(), l["relationship"], l["target"].lower()) for l in meta["links"]}
    actor_hits = sum(bool(group & actors) for group in exp["actors"])
    return {
        "malware_found": sorted(malware & exp["malware"]),
        "malware_missed": sorted(exp["malware"] - malware),
        "malware_wrong": sorted(malware - exp["malware"] - exp["malware_ok"]),
        "actors": sorted(actors), "actor_hits": actor_hits, "actor_expected": len(exp["actors"]),
        "links_correct": sorted(links & exp["links"]),
        "links_wrong": sorted(links - exp["links"]),
        "links_expected": len({(s.replace(" 3.2", ""), r, t) for s, r, t in exp["links"]}),
        "iocs": len(meta["iocs"]),
        "proposed_observable_names": [n for n in proposed if HASH_RE.match(n.strip()) or re.fullmatch(r"[\d.\[\]/]+", n.strip())],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prompts", default="v1,v2")
    parser.add_argument("--score-only", action="store_true")
    args = parser.parse_args()
    prompts = [p.strip() for p in args.prompts.split(",") if p.strip()]

    totals: Dict[str, Dict[str, int]] = {p: {} for p in prompts}
    for rid, exp in EXPECTED.items():
        text = ID_LINE_RE.sub("", exp["text"].read_text(encoding="utf-8", errors="replace"))
        entities = extract_entities(text)
        for prompt in prompts:
            if args.score_only and not (OUT / prompt / f"{rid}.json").exists():
                continue
            print(f"[META] {rid} / {prompt} ...", flush=True)
            out = run(prompt, rid, text, entities)
            s = score(out["form"], text, entities, exp)
            print(f"[META] {rid:<9} {prompt}: malware found={s['malware_found']} missed={s['malware_missed']} "
                  f"wrong={s['malware_wrong']} | actors={s['actors']} | links ok={s['links_correct']} "
                  f"wrong={s['links_wrong']} | iocs={s['iocs']} | observable-as-name proposed={len(s['proposed_observable_names'])}",
                  flush=True)
            t = totals[prompt]
            for key, value in (("malware_expected", len(exp["malware"])), ("malware_found", len(s["malware_found"])),
                               ("malware_wrong", len(s["malware_wrong"])), ("actor_expected", s["actor_expected"]),
                               ("actor_hits", s["actor_hits"]), ("links_expected", s["links_expected"]),
                               ("links_correct", len({(a.replace(" 3.2", ""), b, c) for a, b, c in s["links_correct"]})),
                               ("links_wrong", len(s["links_wrong"])), ("iocs", s["iocs"]),
                               ("observable_names", len(s["proposed_observable_names"]))):
                t[key] = t.get(key, 0) + value

    print(f"\n{'prompt':<8}{'malware':>12}{'wrong names':>13}{'actors':>9}{'links ok':>10}{'links wrong':>13}{'iocs':>6}{'hash/IP names':>15}")
    for prompt, t in totals.items():
        if not t:
            continue
        print(f"{prompt:<8}{t['malware_found']:>7}/{t['malware_expected']:<4}{t['malware_wrong']:>13}"
              f"{t['actor_hits']:>6}/{t['actor_expected']:<2}{t['links_correct']:>7}/{t['links_expected']:<2}"
              f"{t['links_wrong']:>13}{t['iocs']:>6}{t['observable_names']:>15}")
    (OUT / "summary.json").parent.mkdir(parents=True, exist_ok=True)
    (OUT / "summary.json").write_text(json.dumps(totals, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
