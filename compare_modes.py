"""
Compare retrieval configurations on one CTI report.

Run it with the REAL embedding model against the Chroma folder you want to test:

    python compare_modes.py data\\thesis_report.txt
    python compare_modes.py data\\thesis_report.txt --chroma-dir ab_test\\mitre_chroma_mask

Everything printed is paste-ready. Build-time settings (MASK_RELATIONSHIP_SOURCE, relationship
types/fields, LONG_FIELD_MODE) live inside the database, so to compare them keep one Chroma
folder per setting and run this script once per folder.
"""
import argparse
from collections import Counter
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("report", nargs="?", default="data/thesis_report.txt")
parser.add_argument("--chroma-dir", help="Chroma folder to test (default: mitre_chroma next to rag.py)")
args = parser.parse_args()

import rag

if args.chroma_dir:
    rag.CHROMA_DIR = Path(args.chroma_dir).resolve()   # rag.py opens Chroma lazily, so this is in time

GT = {
    "T1204.002": "Malicious File",                 "T1027.013": "Encrypted/Encoded File",
    "T1036.003": "Rename Legitimate Utilities",    "T1218.005": "Mshta",
    "T1053.005": "Scheduled Task",                 "T1518.001": "Security Software Discovery",
    "T1059.003": "Windows Command Shell",          "T1091":     "Replication Through Removable Media",
    "T1027.012": "LNK Icon Smuggling",             "T1059.001": "PowerShell",
    "T1218.011": "Rundll32",                       "T1218.007": "Msiexec",
    "T1105":     "Ingress Tool Transfer",          "T1082":     "System Information Discovery",
    "T1005":     "Data from Local System",         "T1041":     "Exfiltration Over C2 Channel",
    "T1027":     "Obfuscated Files or Information", "T1059.007": "JavaScript",
    "T1055.002": "Portable Executable Injection",  "T1548.002": "Bypass User Account Control",
    "T1562.001": "Disable or Modify Tools",
}
# not in the 21 above, but supported by the report text (found in earlier runs)
PLAUSIBLE = {
    "T1586.001": "Social Media Accounts",          "T1140":     "Deobfuscate/Decode Files",
    "T1070.009": "Clear Persistence",
}

# label, mode, min similarity, typed channels, resolve relationships
CONFIGS = [
    ("A", "mixed baseline (floor 0.40)",           "mixed", 0.40, ("attack-pattern", "relationship"), True),
    ("B", "mixed, no floor (pure Table 5)",        "mixed", None, ("attack-pattern", "relationship"), True),
    ("C", "mixed, direct hits only",               "mixed", 0.40, ("attack-pattern", "relationship"), False),
    ("D", "typed = AP + relationship (floor .40)", "typed", 0.40, ("attack-pattern", "relationship"), True),
    ("E", "typed, no floor",                       "typed", None, ("attack-pattern", "relationship"), True),
    ("F", "typed, direct hits only",               "typed", 0.40, ("attack-pattern", "relationship"), False),
    ("G", "attack-pattern channel only",           "typed", 0.40, ("attack-pattern",),                False),
    ("H", "relationship channel only (+resolve)",  "typed", 0.40, ("relationship",),                  True),
]

DEFAULTS = (rag.RETRIEVAL_MODE, rag.MIN_FIELD_SIMILARITY, rag.TYPED_RETRIEVAL_TYPES, rag.RESOLVE_RELATIONSHIP_REFS)
text = Path(args.report).read_text(encoding="utf-8")


def ap_ids(candidates):
    out = {}
    for c in candidates:
        o = c.get("original_object") or {}
        if o.get("type") == "attack-pattern":
            out[rag.get_external_id(o)] = c
    return out


results = {}
for key, label, mode, floor, channels, resolve in CONFIGS:
    rag.RETRIEVAL_MODE, rag.MIN_FIELD_SIMILARITY = mode, floor
    rag.TYPED_RETRIEVAL_TYPES, rag.RESOLVE_RELATIONSHIP_REFS = channels, resolve
    d = rag.retrieve_context_details(text, 3)
    found = ap_ids(d["candidates"])
    by_type = Counter(h["metadata"].get("type") for h in d["field_hits"])
    results[key] = {
        "label": label, "d": d, "found": found, "by_type": by_type,
        "ctx": len(rag.retrieve_context(text, 3)),
    }
rag.RETRIEVAL_MODE, rag.MIN_FIELD_SIMILARITY, rag.TYPED_RETRIEVAL_TYPES, rag.RESOLVE_RELATIONSHIP_REFS = DEFAULTS

print(f"report: {args.report} | chroma: {rag.CHROMA_DIR} | ground truth: {len(GT)} (+{len(PLAUSIBLE)} plausible)\n")
head = (f"{'':2s} {'config':38s} {'hits':>4s} {'AP':>3s} {'rel':>3s} {'mal':>3s} | {'obj':>4s} {'tech':>4s} {'viaDirect':>9s} | "
        f"{'GT':>5s} {'+plaus':>6s} {'noise':>5s} {'prec':>5s} | {'ctx chars':>9s} {'~tokens':>7s}")
print(head)
print("-" * len(head))
for key, r in results.items():
    d, found = r["d"], r["found"]
    gt_found = set(found) & set(GT)
    pl_found = set(found) & set(PLAUSIBLE)
    noise = set(found) - set(GT) - set(PLAUSIBLE)
    direct = sum(1 for c in found.values() if c.get("hit_count", 0) > 0)
    prec = 100 * len(gt_found) / len(found) if found else 0
    t = r["by_type"]
    print(f"{key:2s} {r['label']:38s} {len(d['field_hits']):4d} {t.get('attack-pattern', 0):3d} {t.get('relationship', 0):3d} "
          f"{t.get('malware', 0) + t.get('tool', 0) + t.get('intrusion-set', 0):3d} | "
          f"{d['unique_object_count']:4d} {len(found):4d} {direct:9d} | "
          f"{len(gt_found):2d}/{len(GT)} {len(pl_found):6d} {len(noise):5d} {prec:4.0f}% | "
          f"{r['ctx']:9,d} {r['ctx'] // 4:7,d}")

print("\ncolumns: hits=field hits kept | AP/rel/mal=hits by object type | obj=final objects | tech=attack-patterns passed on | "
      "viaDirect=techniques that were direct hits (rest come from relationship resolution) | "
      "GT=ground-truth found | +plaus=extra supported | noise=found but neither | prec=GT/tech | ~tokens=chars/4")

print("\n--- retrieval stats per config ---")
for key, r in results.items():
    s = r["d"]["retrieval_stats"]
    print(f"{key}: dropped_below_floor={s.get('dropped_below_similarity')} chunks_without_hits={s.get('chunks_without_hits')} "
          f"collapsed_segments={s.get('collapsed_segment_vectors')} exact_fallbacks={s.get('exact_fallback_queries')}")

print("\n--- which config finds which technique  (X = found) ---")
keys = list(results)
print(f"{'technique':10s} {'name':34s} " + " ".join(f"{k:>2s}" for k in keys))
for tid, name in list(GT.items()) + list(PLAUSIBLE.items()):
    mark = ["X" if tid in results[k]["found"] else "." for k in keys]
    flag = "" if tid in GT else "  (+plausible)"
    print(f"{tid:10s} {name[:34]:34s} " + " ".join(f"{m:>2s}" for m in mark) + flag)

union = set()
for r in results.values():
    union |= set(r["found"])
print(f"\nunion over all configs: {len(union & set(GT))}/{len(GT)} ground truth")
print("never found by any config:", sorted(set(GT) - union))

print("\n--- noise techniques (found, neither ground truth nor plausible) ---")
for key, r in results.items():
    noise = sorted(set(r["found"]) - set(GT) - set(PLAUSIBLE))
    shown = ", ".join(noise[:25]) + (f"  (+{len(noise) - 25} more)" if len(noise) > 25 else "")
    print(f"{key}: {len(noise):2d}  {shown}")
