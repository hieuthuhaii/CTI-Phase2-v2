#!/usr/bin/env python3
"""
ioc_label_sheet.py - build the IoC labelling worksheet for evaluation group 1.

Candidate pool per report = union of
  (a) the pipeline's regex output (<stem>_entities.json),
  (b) the pipeline's final indicators (<stem>_stix.json),
  (c) an independent liberal scan of the report text (defanged tokens, hxxp/http URLs,
      32/40/64-hex strings, IPv4) so that IoCs the extractor missed can still be labelled.
Every value is normalised to (type, value):
  ipv4  dotted quad (CIDR kept)        domain  lower case, no trailing dot
  url   refanged, scheme+host lower    md5/sha1/sha256  lower-case hex
Output: data/ioc_gt/worksheet.csv (one row per candidate, with a context snippet).
The `label` column is filled by hand: 1 = IoC of the report, 0 = not an IoC.

    python ioc_label_sheet.py
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from entity_extractor import extract_entities, refang

BASE = Path(__file__).resolve().parent
OUT = BASE / "data" / "ioc_gt" / "worksheet.csv"

DEF_DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))"
LIBERAL = [
    ("url", re.compile(r"\b(?:hxxps?|https?)(?:://|\[://\]|\[:\]//)"
                       r"(?:[ \t]?\[\.\][ \t]?|\[:\]|\(\.\)|\[dot\]|[^\s\"'<>()\[\]“”‘’])+", re.I)),
    ("defanged", re.compile(rf"\b[\w-]+(?:(?:\.|{DEF_DOT})[\w-]+)*{DEF_DOT}[\w-]+(?:(?:\.|{DEF_DOT})[\w-]+)*")),
    ("hex", re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.|\[\.\]|\(\.\))){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")),
]
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?$")
TRAIL = ".,;:)]}>\"'“”‘’"


def sets() -> List[Tuple[str, Path, Path]]:
    """(report_id, report_text_file, folder_with_outputs)"""
    out = []
    manifest = json.loads((BASE / "data" / "manifest.json").read_text(encoding="utf-8"))
    for r in manifest["reports"]:
        rid = r["report_id"]
        if rid.startswith("L"):  # L set: texts in data/sample_leak, outputs in output_leak
            out.append((rid, BASE / "data" / r["source_file"], BASE / "output_leak"))
            continue
        if rid.startswith("S"):  # loader extension: ids come from the manifest, outputs in output_sample
            out.append((rid, BASE / "data" / r["source_file"], BASE / "output_sample"))
            continue
        name = r["source_file"].split("_", 1)[1]
        txt = BASE / "data" / name
        if not txt.exists():
            txt = BASE / "data" / r["source_file"]
        out.append((rid, txt, BASE / "debug" / "stix_validity" / "benchmark" / rid))
    return out


def norm(kind: str, value: str) -> Optional[Tuple[str, str]]:
    v = refang(value.strip()).rstrip(TRAIL)
    if not v:
        return None
    if kind in ("md5", "sha1", "sha256", "hex"):
        v = v.lower()
        t = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(v))
        return (t, v) if t and re.fullmatch(r"[0-9a-f]+", v) else None
    if kind == "url" or re.match(r"(?i)^https?://", v):
        m = re.match(r"(?i)^(https?)://([^/]+)(.*)$", v)
        if not m:
            return None
        return ("url", f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3)}")
    if IPV4_RE.match(v):
        return ("ipv4", v)
    v = v.lower().rstrip(".")
    if "." in v and re.fullmatch(r"[a-z0-9.-]+", v):
        return ("domain", v)
    return None


def load_entities(path: Path, text: str) -> Dict:
    """
    The pipeline's saved regex output; when it is missing (antivirus has quarantined some
    <stem>_entities.json files because they hold live malicious URLs) the same deterministic
    extract_entities(report_text) call that the pipeline made is repeated in memory.
    """
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    print(f"[note] {path.name} missing: regex output recomputed with extract_entities")
    return extract_entities(text)


def from_entities(e: Dict) -> List[Tuple[str, str]]:
    vals = [("domain", d) for d in e.get("domains", [])] + [("ipv4", i) for i in e.get("ips", [])]
    vals += [("url", u) for u in e.get("urls", [])]
    for t, hs in (e.get("hashes") or {}).items():
        vals += [(t, h) for h in hs]
    return [n for n in (norm(k, v) for k, v in vals) if n]


PATTERN_RE = re.compile(r"\[(ipv4-addr|domain-name|url|file:hashes\.'?([A-Za-z0-9-]+)'?)(?::value)?\s*=\s*'([^']+)'\]")


def from_stix(path: Path) -> List[Tuple[str, str]]:
    if not path.exists():
        return []
    out = []
    for o in json.loads(path.read_text(encoding="utf-8")).get("objects", []):
        if o.get("type") != "indicator":
            continue
        for m in PATTERN_RE.finditer(o.get("pattern", "")):
            kind = m.group(1)
            k = {"ipv4-addr": "ipv4", "domain-name": "domain", "url": "url"}.get(kind, "hex")
            n = norm(k, m.group(3))
            if n:
                out.append(n)
    return out


def liberal(text: str) -> List[Tuple[str, str, str]]:
    out = []
    for kind, rx in LIBERAL:
        for m in rx.finditer(text):
            n = norm("url" if kind == "url" else ("hex" if kind == "hex" else "auto"), m.group(0))
            if n:
                out.append((n[0], n[1], m.group(0)))
    return out


def context(text: str, needles: List[str]) -> str:
    low = text.lower()
    for nd in needles:
        i = low.find(nd.lower())
        if i >= 0:
            s = text[max(0, i - 140): i + len(nd) + 140]
            return re.sub(r"\s+", " ", s).strip()
    return ""


def main() -> int:
    rows = []
    for rid, txt, folder in sets():
        text = txt.read_text(encoding="utf-8", errors="replace")
        stem = txt.stem
        ent_data = load_entities(folder / f"{stem}_entities.json", text)
        ent = set(from_entities(ent_data))
        pipe = set(from_stix(folder / f"{stem}_stix.json"))
        lib = liberal(text)
        surfaces: Dict[Tuple[str, str], str] = {}
        dforms = ent_data.get("defanged_forms", {})
        for t, v, s in lib:
            surfaces.setdefault((t, v), s)
        pool = sorted(ent | pipe | set(surfaces), key=lambda x: (x[0], x[1]))
        for t, v in pool:
            surf = surfaces.get((t, v), "")
            rows.append({
                "report_id": rid, "report": stem[:60], "type": t, "value": v,
                "in_regex": int((t, v) in ent), "in_pipeline": int((t, v) in pipe),
                "liberal_only": int((t, v) not in ent and (t, v) not in pipe),
                "surface": surf, "context": context(text, [x for x in [surf] + dforms.get(v.casefold(), []) + [v] if x]),
                "label": "", "note": "",
            })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} candidate rows -> {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
