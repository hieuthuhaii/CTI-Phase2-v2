"""
Compare retrieval configurations on one CTI report and compute both:

1) Report-level technique recall:
   A ground-truth technique counts as found if it appears anywhere in the
   final attack-pattern candidate pool.

2) Evidence-aligned recall:
   A STRICT ground-truth technique counts as evidence-aligned only if the
   final candidate provenance includes at least one CTI chunk manually
   annotated as valid evidence for that technique.

The strict benchmark contains 15 audited GT techniques. Two ambiguous
techniques are tracked as REVIEW and four unsupported mappings as REJECTED.

Examples:
    python compare_modes_evidence.py data\\thesis_report.txt
    python compare_modes_evidence.py data\\thesis_report.txt --chroma-dir ab_test\\mitre_chroma_mask

Important:
- Build-time settings such as MASK_RELATIONSHIP_SOURCE live inside the Chroma
  database. Keep one Chroma folder per build setting when comparing them.
- EVIDENCE below is a manual annotation for this specific thesis_report.txt.
  If the report or ground truth changes, update EVIDENCE too.
"""

import argparse
from collections import Counter
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("report", nargs="?", default="data/thesis_report.txt")
parser.add_argument(
    "--chroma-dir",
    help="Chroma folder to test (default: mitre_chroma next to rag.py)",
)
args = parser.parse_args()

import rag

if args.chroma_dir:
    # rag.py opens Chroma lazily, so changing this before the first retrieval is safe.
    rag.CHROMA_DIR = Path(args.chroma_dir).resolve()


# -----------------------------------------------------------------------------
# Audited STRICT ground truth for this report
# -----------------------------------------------------------------------------
# These 15 techniques were retained after manually comparing the CTI evidence
# with the MITRE ATT&CK 18.1 definitions. Only these techniques contribute to
# GT Recall and Evidence-Aligned Recall.
GT = {
    "T1027.013": "Encrypted/Encoded File",
    "T1036.003": "Rename Legitimate Utilities",
    "T1218.005": "Mshta",
    "T1053.005": "Scheduled Task",
    "T1518.001": "Security Software Discovery",
    "T1059.003": "Windows Command Shell",
    "T1091": "Replication Through Removable Media",
    "T1059.001": "PowerShell",
    "T1218.011": "Rundll32",
    "T1105": "Ingress Tool Transfer",
    "T1082": "System Information Discovery",
    "T1027": "Obfuscated Files or Information",
    "T1059.007": "JavaScript",
    "T1055.002": "Portable Executable Injection",
    "T1562.001": "Disable or Modify Tools",
}

# Ambiguous mappings found during GT audit. They are excluded from the strict
# GT denominator and are NOT counted as generic noise. They are reported
# separately so the experiment remains auditable.
REVIEW = {
    "T1204.002": "Malicious File",
    "T1218.007": "Msiexec",
}

# Techniques explicitly removed from the strict GT because the CTI evidence
# did not satisfy the ATT&CK 18.1 behavior closely enough. If retrieved, they
# are reported separately as audited rejects.
REJECTED = {
    "T1027.012": "LNK Icon Smuggling",
    "T1005": "Data from Local System",
    "T1041": "Exfiltration Over C2 Channel",
    "T1548.002": "Bypass User Account Control",
}

# Supported extras that are outside the strict GT but are still plausible
# behaviors in the report. These are not counted as generic noise.
PLAUSIBLE = {
    "T1586.001": "Social Media Accounts",
    "T1140": "Deobfuscate/Decode Files",
    "T1070.009": "Clear Persistence",
}


# -----------------------------------------------------------------------------
# Evidence annotation for STRICT GT only
# -----------------------------------------------------------------------------
# A technique is evidence-aligned if its final candidate provenance contains
# ANY chunk listed here. Multiple chunks are allowed when the report explicitly
# describes the same behavior more than once.
#
# Chunk numbering is 1-based and must match rag.split_cti_chunks() /
# retrieve_context_details().
EVIDENCE = {
    "T1027.013": {
        "chunks": {3},
        "note": "encrypted ZIP plus password supplied in the Word document",
    },
    "T1036.003": {
        "chunks": {3},
        "note": "legitimate Python interpreter renamed to Setup.exe",
    },
    "T1218.005": {
        "chunks": {3, 4, 5, 6, 7, 11},
        "note": "explicit mshta.exe execution/use",
    },
    "T1053.005": {
        "chunks": {4, 10},
        "note": "scheduled task creation and later removal",
    },
    "T1518.001": {
        "chunks": {5},
        "note": "checks for CrowdStrike Falcon through WMI",
    },
    "T1059.003": {
        "chunks": {5},
        "note": "cmd.exe /c start /b mshta.exe",
    },
    "T1091": {
        "chunks": {7, 11},
        "note": "propagation/spread through removable USB media",
    },
    "T1059.001": {
        "chunks": {7, 12},
        "note": "PowerShell execution, including remote in-memory payload",
    },
    "T1218.011": {
        "chunks": {9},
        "note": "downloaded DLL executed with rundll32.exe",
    },
    "T1105": {
        "chunks": {3, 6, 8, 9, 12},
        "note": "retrieves/downloads CountLoader, next-stage payloads, EXE/ZIP/DLL/MSI or remote payload",
    },
    "T1082": {
        "chunks": {6, 10},
        "note": "profiles the compromised host / collects system information",
    },
    "T1027": {
        "chunks": {14},
        "note": "GachiLoader is described as heavily obfuscated JavaScript malware",
    },
    "T1059.007": {
        "chunks": {14},
        "note": "GachiLoader is written in JavaScript/Node.js",
    },
    "T1055.002": {
        "chunks": {15, 21},
        "note": "explicit Portable Executable (PE) injection behavior",
    },
    "T1562.001": {
        "chunks": {20},
        "note": "kills SecHealthUI.exe and configures Microsoft Defender exclusions",
    },
}


# Fail early if the audited sets overlap or GT/evidence drift apart.
named_sets = {
    "GT": set(GT),
    "REVIEW": set(REVIEW),
    "REJECTED": set(REJECTED),
    "PLAUSIBLE": set(PLAUSIBLE),
}

labels = list(named_sets)
overlaps = []
for i, left in enumerate(labels):
    for right in labels[i + 1:]:
        common = sorted(named_sets[left] & named_sets[right])
        if common:
            overlaps.append((left, right, common))

if overlaps:
    raise ValueError(f"Audit sets overlap: {overlaps}")

missing_evidence = sorted(set(GT) - set(EVIDENCE))
extra_evidence = sorted(set(EVIDENCE) - set(GT))
if missing_evidence or extra_evidence:
    raise ValueError(
        "GT/EVIDENCE mismatch. "
        f"Missing evidence entries={missing_evidence}; extra evidence entries={extra_evidence}"
    )


# -----------------------------------------------------------------------------
# Retrieval configurations
# -----------------------------------------------------------------------------
# label, description, retrieval mode, min similarity, typed channels,
# resolve relationship refs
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

DEFAULTS = (
    rag.RETRIEVAL_MODE,
    rag.MIN_FIELD_SIMILARITY,
    rag.TYPED_RETRIEVAL_TYPES,
    rag.RESOLVE_RELATIONSHIP_REFS,
)

report_path = Path(args.report)
text = report_path.read_text(encoding="utf-8")
chunks = rag.split_cti_chunks(text)

# Validate evidence chunk numbers against the current report chunking.
invalid_chunk_refs = []
for tid, meta in EVIDENCE.items():
    for chunk_no in meta["chunks"]:
        if chunk_no < 1 or chunk_no > len(chunks):
            invalid_chunk_refs.append((tid, chunk_no))
if invalid_chunk_refs:
    raise ValueError(
        f"Evidence map contains chunk numbers outside 1..{len(chunks)}: {invalid_chunk_refs}"
    )


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def ap_ids(candidates):
    """Map final attack-pattern candidates by ATT&CK external ID."""
    out = {}
    for c in candidates:
        o = c.get("original_object") or {}
        if o.get("type") == "attack-pattern":
            tid = rag.get_external_id(o)
            if tid:
                out[tid] = c
    return out


def candidate_chunks(candidate):
    """Return 1-based CTI chunks that contributed to a final candidate."""
    retrieval = candidate.get("retrieval") or {}
    values = retrieval.get("matched_chunks")
    if values is None:
        values = candidate.get("matched_chunks") or []

    out = set()
    for value in values or []:
        try:
            out.add(int(value))
        except (TypeError, ValueError):
            pass
    return out


def is_direct_candidate(candidate):
    """True when the technique itself was directly retrieved as attack-pattern."""
    retrieval = candidate.get("retrieval") or {}
    if retrieval.get("direct_field_hit_count", 0) > 0:
        return True
    if candidate.get("hit_count", 0) > 0:
        return True
    modes = set(retrieval.get("retrieval_modes") or [])
    return "direct_field_match" in modes


def evaluate_evidence_alignment(found):
    """
    Evaluate GT candidates against manually annotated evidence chunks.

    Returns:
      aligned: GT technique -> detail, when candidate provenance overlaps valid evidence
      off_evidence: GT technique -> detail, when technique is found but only from other chunks
      missed: set of GT techniques not found at report level
    """
    aligned = {}
    off_evidence = {}
    missed = set()

    for tid in GT:
        expected = set(EVIDENCE[tid]["chunks"])
        candidate = found.get(tid)

        if candidate is None:
            missed.add(tid)
            continue

        observed = candidate_chunks(candidate)
        overlap = observed & expected
        detail = {
            "expected_chunks": expected,
            "observed_chunks": observed,
            "aligned_chunks": overlap,
        }

        if overlap:
            aligned[tid] = detail
        else:
            off_evidence[tid] = detail

    return aligned, off_evidence, missed


def fmt_chunks(values):
    values = sorted(values)
    return "[" + ",".join(str(v) for v in values) + "]"


# -----------------------------------------------------------------------------
# Run all retrieval configurations
# -----------------------------------------------------------------------------
results = {}

for key, label, mode, floor, channels, resolve in CONFIGS:
    rag.RETRIEVAL_MODE = mode
    rag.MIN_FIELD_SIMILARITY = floor
    rag.TYPED_RETRIEVAL_TYPES = channels
    rag.RESOLVE_RELATIONSHIP_REFS = resolve

    d = rag.retrieve_context_details(text, 3)
    found = ap_ids(d["candidates"])
    by_type = Counter(h["metadata"].get("type") for h in d["field_hits"])
    aligned, off_evidence, missed = evaluate_evidence_alignment(found)

    results[key] = {
        "label": label,
        "d": d,
        "found": found,
        "by_type": by_type,
        "ctx": len(rag.retrieve_context(text, 3)),
        "aligned": aligned,
        "off_evidence": off_evidence,
        "missed": missed,
    }

# Restore rag.py globals after the experiment.
(
    rag.RETRIEVAL_MODE,
    rag.MIN_FIELD_SIMILARITY,
    rag.TYPED_RETRIEVAL_TYPES,
    rag.RESOLVE_RELATIONSHIP_REFS,
) = DEFAULTS


# -----------------------------------------------------------------------------
# Summary table
# -----------------------------------------------------------------------------
print(
    f"report: {args.report} | chroma: {rag.CHROMA_DIR} | "
    f"chunks: {len(chunks)} | ground truth: {len(GT)} (+{len(PLAUSIBLE)} plausible)\n"
)

head = (
    f"{'':2s} {'config':38s} {'hits':>4s} {'AP':>3s} {'rel':>3s} {'mal':>3s} | "
    f"{'obj':>4s} {'tech':>4s} {'viaDirect':>9s} | "
    f"{'GT':>5s} {'EA':>5s} {'offEv':>5s} {'+pl':>3s} {'rev':>3s} {'rej':>3s} {'noise':>5s} "
    f"{'GT/t':>5s} {'EA/t':>5s} | {'ctx chars':>9s} {'~tokens':>7s}"
)
print(head)
print("-" * len(head))

for key, r in results.items():
    d = r["d"]
    found = r["found"]

    found_ids = set(found)
    gt_found = found_ids & set(GT)
    pl_found = found_ids & set(PLAUSIBLE)
    review_found = found_ids & set(REVIEW)
    rejected_found = found_ids & set(REJECTED)

    noise = (
        found_ids
        - set(GT)
        - set(PLAUSIBLE)
        - set(REVIEW)
        - set(REJECTED)
    )

    direct = sum(1 for c in found.values() if is_direct_candidate(c))
    gt_per_tech = 100 * len(gt_found) / len(found) if found else 0.0
    ea_per_tech = 100 * len(r["aligned"]) / len(found) if found else 0.0
    t = r["by_type"]

    print(
        f"{key:2s} {r['label']:38s} "
        f"{len(d['field_hits']):4d} "
        f"{t.get('attack-pattern', 0):3d} "
        f"{t.get('relationship', 0):3d} "
        f"{t.get('malware', 0) + t.get('tool', 0) + t.get('intrusion-set', 0):3d} | "
        f"{d['unique_object_count']:4d} {len(found):4d} {direct:9d} | "
        f"{len(gt_found):2d}/{len(GT):<2d} "
        f"{len(r['aligned']):2d}/{len(GT):<2d} "
        f"{len(r['off_evidence']):5d} "
        f"{len(pl_found):3d} {len(review_found):3d} {len(rejected_found):3d} {len(noise):5d} "
        f"{gt_per_tech:4.0f}% {ea_per_tech:4.0f}% | "
        f"{r['ctx']:9,d} {r['ctx'] // 4:7,d}"
    )

print(
    "\ncolumns: "
    "hits=field hits kept | AP/rel/mal=hits by object type | obj=final objects | "
    "tech=attack-patterns passed on | viaDirect=techniques directly retrieved as attack-pattern | "
    "GT=STRICT report-level GT found anywhere | "
    "EA=evidence-aligned STRICT GT | "
    "offEv=STRICT GT found only from non-evidence chunks | "
    "+pl=supported plausible extras | rev=ambiguous REVIEW techniques retrieved | "
    "rej=audited REJECTED techniques retrieved | "
    "noise=other retrieved techniques outside all audited buckets | "
    "GT/t=STRICT GT/total technique candidates | "
    "EA/t=evidence-aligned STRICT GT/total technique candidates | ~tokens=chars/4"
)


# -----------------------------------------------------------------------------
# Retrieval stats
# -----------------------------------------------------------------------------
print("\n--- retrieval stats per config ---")
for key, r in results.items():
    s = r["d"]["retrieval_stats"]
    print(
        f"{key}: dropped_below_floor={s.get('dropped_below_similarity')} "
        f"chunks_without_hits={s.get('chunks_without_hits')} "
        f"collapsed_segments={s.get('collapsed_segment_vectors')} "
        f"exact_fallbacks={s.get('exact_fallback_queries')}"
    )


# -----------------------------------------------------------------------------
# Report-level coverage matrix
# -----------------------------------------------------------------------------
print("\n--- report-level coverage by audited category (X = found anywhere) ---")
keys = list(results)
print(f"{'technique':10s} {'name':34s} {'bucket':10s} " + " ".join(f"{k:>2s}" for k in keys))

rows = (
    [(tid, name, "GT") for tid, name in GT.items()]
    + [(tid, name, "REVIEW") for tid, name in REVIEW.items()]
    + [(tid, name, "REJECTED") for tid, name in REJECTED.items()]
    + [(tid, name, "PLAUSIBLE") for tid, name in PLAUSIBLE.items()]
)

for tid, name, bucket in rows:
    mark = ["X" if tid in results[k]["found"] else "." for k in keys]
    print(
        f"{tid:10s} {name[:34]:34s} {bucket:10s} "
        + " ".join(f"{m:>2s}" for m in mark)
    )


# -----------------------------------------------------------------------------
# Evidence-aligned coverage matrix
# -----------------------------------------------------------------------------
print("\n--- evidence-aligned GT coverage ---")
print("legend: X=found from a valid evidence chunk | ~=found, but only from other chunks | .=not found")
print(f"{'technique':10s} {'name':34s} {'evidence':16s} " + " ".join(f"{k:>2s}" for k in keys))

for tid, name in GT.items():
    evidence_text = fmt_chunks(EVIDENCE[tid]["chunks"])
    marks = []
    for key in keys:
        if tid in results[key]["aligned"]:
            marks.append("X")
        elif tid in results[key]["off_evidence"]:
            marks.append("~")
        else:
            marks.append(".")

    print(
        f"{tid:10s} {name[:34]:34s} {evidence_text:16s} "
        + " ".join(f"{m:>2s}" for m in marks)
    )


# -----------------------------------------------------------------------------
# Evidence-aligned summary and provenance of off-evidence hits
# -----------------------------------------------------------------------------
print("\n--- evidence-aligned summary per config ---")
for key, r in results.items():
    report_gt = set(r["found"]) & set(GT)
    aligned_ids = set(r["aligned"])
    off_ids = set(r["off_evidence"])
    missed_ids = set(GT) - report_gt

    print(
        f"{key}: report_GT={len(report_gt)}/{len(GT)} "
        f"EA={len(aligned_ids)}/{len(GT)} "
        f"off_evidence={len(off_ids)} "
        f"not_found={len(missed_ids)}"
    )

    if off_ids:
        for tid in sorted(off_ids):
            detail = r["off_evidence"][tid]
            print(
                f"    ~ {tid:10s} {GT[tid]:34s} "
                f"expected={fmt_chunks(detail['expected_chunks'])} "
                f"observed={fmt_chunks(detail['observed_chunks'])}"
            )


# -----------------------------------------------------------------------------
# Union statistics
# -----------------------------------------------------------------------------
union = set()
for r in results.values():
    union |= set(r["found"])

print(f"\nunion over all configs: {len(union & set(GT))}/{len(GT)} report-level ground truth")
print("never found by any config:", sorted(set(GT) - union))

aligned_union = set()
for r in results.values():
    aligned_union |= set(r["aligned"])

print(
    f"evidence-aligned union over all configs: "
    f"{len(aligned_union)}/{len(GT)} ground truth"
)
print("never evidence-aligned by any config:", sorted(set(GT) - aligned_union))


# -----------------------------------------------------------------------------
# Candidate audit buckets
# -----------------------------------------------------------------------------
print("\n--- candidate audit buckets ---")
for key, r in results.items():
    found_ids = set(r["found"])
    review_found = sorted(found_ids & set(REVIEW))
    rejected_found = sorted(found_ids & set(REJECTED))
    noise = sorted(
        found_ids
        - set(GT)
        - set(PLAUSIBLE)
        - set(REVIEW)
        - set(REJECTED)
    )

    print(
        f"{key}: REVIEW={len(review_found):2d} "
        f"REJECTED={len(rejected_found):2d} "
        f"OTHER_NOISE={len(noise):2d}"
    )

    if review_found:
        print("    review:", ", ".join(review_found))
    if rejected_found:
        print("    rejected:", ", ".join(rejected_found))
    if noise:
        shown = ", ".join(noise[:25])
        if len(noise) > 25:
            shown += f"  (+{len(noise) - 25} more)"
        print("    other noise:", shown)


# -----------------------------------------------------------------------------
# Evidence map audit trail
# -----------------------------------------------------------------------------
print("\n--- evidence map used for this run ---")
for tid, name in GT.items():
    meta = EVIDENCE[tid]
    print(
        f"{tid:10s} {name:34s} chunks={fmt_chunks(meta['chunks']):16s} | {meta['note']}"
    )


print("\n--- GT audit decisions used for this run ---")
print("STRICT GT:")
for tid, name in GT.items():
    print(f"  KEEP    {tid:10s} {name}")

print("REVIEW (excluded from strict scoring):")
for tid, name in REVIEW.items():
    print(f"  REVIEW  {tid:10s} {name}")

print("REJECTED (excluded from GT; reported separately if retrieved):")
for tid, name in REJECTED.items():
    print(f"  REMOVE  {tid:10s} {name}")
