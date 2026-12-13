#!/usr/bin/env python3
"""
leak_spec.py - SEPARATE ATT&CK set L01-L10 (data/sample_leak): loader-folder reports that carry their own
ATT&CK mapping (T-id lists, tables or T-id section headings).  Kept apart from the main GT (P/S) on purpose:
these reports leak the answer, so their results must never be pooled with the P/S numbers.

Ground truth = the techniques the REPORT AUTHORS list in the given line range (not re-labelled), one evidence
span per line that names the technique (the line itself, without bullet / table pipes).  Overrides fix an id
that contradicts the technique name the authors wrote next to it.  No review labels.

    python data/ground_truth/leak_spec.py      # writes L01.json ... L10.json, manifest + summary rows
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE.parent
ATTACK = DATA.parent / "enterprise-attack-18.1.json"
TID = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")

# rid: (file, title, first line, last line, {written id: corrected id})
REPORTS = {
    "L01": ("QBOT_Malware_Analysis.txt", "QBOT malware analysis (Elastic)", 93, 103, {}),
    "L02": ("Agenda Ransomware Group Adds SmokeLoader and NETXLOADER to Their Arsenal.txt",
            "Agenda ransomware with SmokeLoader and NETXLOADER (Trend Micro)", 70, 135, {}),
    "L03": ("Black Basta Ransomware Gang Infiltrates Networks via QAKBOT, Brute Ratel, and Cobalt Strike.txt",
            "Black Basta via QAKBOT, Brute Ratel and Cobalt Strike (Trend Micro)", 185, 259, {}),
    "L04": ("Buzzing in the Background BumbleBee, a New Modular Backdoor Evolved From BookWorm.txt",
            "BumbleBee backdoor evolved from BookWorm (Trend Micro)", 91, 106,
            {"T1548.003": "T1543.003"}),  # written "T1548.003 - Create or Modify System Process: Windows Service"
    "L05": ("Report_54.txt", "Syncro RMM abuse (Report_54)", 31, 67, {}),
    "L06": ("Report_45.txt", "Talos campaign against Brazilian users (Report_45)", 81, 131, {}),
    "L07": ("Report_116.txt", "Media-industry intrusion with DLL search-order hijacking (Report_116)", 77, 91, {}),
    "L08": ("Cyberespionage Group Earth Hundun's Continuous Refinement of Waterbear and Deuterbear.txt",
            "Earth Hundun Waterbear and Deuterbear (Trend Micro)", 259, 279, {}),
    "L09": ("SocGholish’s Intrusion Techniques Facilitate Distribution of RansomHub Ransomware.txt",
            "SocGholish delivering RansomHub (Trend Micro)", 128, 155, {}),
    "L10": ("Decoding Water Sigbin's Latest Obfuscation Tricks.txt",
            "Water Sigbin PowerShell loader delivering XMRig (Trend Micro)", 66, 75, {}),
}

REVOKED = {"T1574.002": "T1574.001"}  # DLL Side-Loading, revoked by Hijack Execution Flow: DLL in ATT&CK 18.1
# the chunker splits these table cells across two chunks: the bare id is the span
SHORT_SPAN = {("L04", "T1573.001"): "T1573.001", ("L09", "T1082"): "T1082",
              ("L09", "T1041"): "T1041"}


def span_of(line: str) -> str:
    s = line.strip()
    if s.startswith("- "):
        s = s[2:]
    s = s.strip("| ").strip()
    if "|" in s:  # table row: keep only the cell that names the technique (whole rows can straddle chunks)
        s = next(c.strip() for c in s.split("|") if TID.search(c))
    return s


def build() -> int:
    bundle = json.loads(ATTACK.read_text(encoding="utf-8"))
    attack = {}
    for o in bundle["objects"]:
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for ref in o.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    attack[ref["external_id"]] = o

    def name(tid):
        if "." in tid:
            return f"{attack[tid.split('.')[0]]['name']}: {attack[tid]['name']}"
        return attack[tid]["name"]

    manifest_path = DATA / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["reports"] = [r for r in manifest["reports"] if not r["report_id"].startswith("L")]
    summary_path = DATA / "gt_summary_rag_candidate.csv"
    rows = [r for r in csv.DictReader(summary_path.open(encoding="utf-8-sig")) if not r["report_id"].startswith("L")]
    total = 0
    for rid, (file, title, first, last, fix) in REPORTS.items():
        lines = (DATA / "sample_leak" / file).read_text(encoding="utf-8").splitlines()
        found = {}
        for ln in range(first, last + 1):
            for written in TID.findall(lines[ln - 1]):
                tid = fix.get(written, REVOKED.get(written, written))
                if tid not in attack:
                    raise SystemExit(f"{rid} line {ln}: {written} not a current ATT&CK 18.1 technique")
                found.setdefault(tid, {"written": written, "spans": []})
                sp = SHORT_SPAN.get((rid, tid)) or span_of(lines[ln - 1])
                if all(sp != s for s, _ in found[tid]["spans"]):
                    found[tid]["spans"].append((sp, ln))
        strict = [{"technique_id": tid, "name": name(tid),
                   "evidence": [{"text": s, "source_lines": [ln]} for s, ln in v["spans"]],
                   "reason": "Listed in the report's own ATT&CK mapping"
                             + ("" if v["written"] == tid else
                                f" (written {v['written']}, revoked in ATT&CK 18.1)" if v["written"] in REVOKED else
                                f" (written {v['written']}, id corrected to match the name)")}
                  for tid, v in found.items()]
        src = f"sample_leak/{file}"
        gt = {
            "report_id": rid, "source_file": src, "title": title, "attack_domain": "enterprise-attack",
            "role": "positive", "include_in_enterprise_recall": False, "label_leak": True, "audit_version": "v2-leak",
            "audit_policy": {
                "strict_gt": "Techniques listed by the report authors in their own ATT&CK mapping (lines "
                             f"{first}-{last}); separate label-leak set, never pooled with P/S.",
                "chunk_policy": "Derive exact evidence chunks at evaluation time using the current rag.split_cti_chunks().",
            },
            "note": "Label-leak report: the text contains its own ATT&CK mapping.", "strict_gt": strict, "review": [],
        }
        (HERE / f"{rid}.json").write_text(json.dumps(gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        manifest["reports"].append({"report_id": rid, "title": title, "source_file": src, "role": "positive",
                                    "strict_gt_count": len(strict), "review_count": 0,
                                    "include_in_enterprise_recall": False, "label_leak": True})
        rows.append({"report_id": rid, "source_file": src[:-4], "strict_gt_count": str(len(strict)), "review_count": "0"})
        total += len(strict)
        print(f"{rid}: strict {len(strict)}")
    manifest["leak_extension"] = {
        "reports": sorted(REPORTS), "source": "data/sample_leak (label-leak reports from Data_train/dataset/loader)",
        "strict_gt_total": total, "labels": "the reports' own ATT&CK mappings", "pooled_with_main_set": False,
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with summary_path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["report_id", "source_file", "strict_gt_count", "review_count"])
        w.writeheader()
        w.writerows(rows)
    print("total strict", total)
    return 0


if __name__ == "__main__":
    raise SystemExit(build())
