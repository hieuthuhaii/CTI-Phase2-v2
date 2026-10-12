#!/usr/bin/env python3
r"""
rank_probe.py

Probe MiniLM/Chroma FIELD ranks with the CURRENT rag.py before implementing a
CrossEncoder reranker.

What this script answers
------------------------
1. At the audited evidence chunk(s), where does each STRICT-GT technique rank
   in the actual MIXED field ranking used by the current baseline?
2. Where does it rank in the attack-pattern-only and relationship-only channels?
3. Does the strongest dense hit for that technique come from a WRONG report
   chunk, which can explain a bad matched_chunk/retrieval_evidence?

This script does NOT modify rag.py, does NOT call Ollama/Qwen, and does NOT
rerank anything. It deliberately calls rag.chroma_query() and
rag.split_cti_chunks() so its ranks use the same model, DB, field filters,
segment collapsing, and chunk numbering as the current pipeline.

Run from C:\CTI-Phase2, next to rag.py:

    python .\rank_probe.py .\data\thesis_report.txt

Optional explicit DB:

    python .\rank_probe.py .\data\thesis_report.txt `
        --chroma-dir .\ab_test\mitre_chroma_mask `
        --max-rank 50

JSON is saved by default to:

    .\debug\rank_probe.json

Interpretation for a proposed MiniLM Top-N -> CrossEncoder -> Top-3 pipeline:

    MIX evidence rank <= 3       already visible to baseline Top-3
    MIX evidence rank 4..15      a Top-15 reranker can see it
    MIX evidence rank 16..20     need at least Top-20
    MIX evidence rank 21..30     need at least Top-30
    MIX evidence rank > 30       reranking alone is less attractive
    not seen within max-rank     increase probe depth or change retrieval

IMPORTANT:
- MIX rank is the decision metric because the current baseline uses mixed
  retrieval. AP/REL ranks are diagnostics only.
- A relationship hit counts only when current rag.py would actually resolve it:
  allowed relationship_type and target_ref -> live attack-pattern.
- Rank is FIELD rank inside one chunk/channel, not report-level technique rank.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import rag
except Exception as exc:
    print("[ERROR] Cannot import rag.py:", exc)
    print("Place rank_probe.py next to rag.py and run it from C:\\CTI-Phase2.")
    raise


# -----------------------------------------------------------------------------
# STRICT GT evidence map used for thesis_report.txt
# -----------------------------------------------------------------------------
# These are the audited evidence chunks, using rag.py's current two-sentence
# chunk numbering. For another report, pass --evidence-map custom.json.

DEFAULT_TARGETS: Dict[str, Dict[str, Any]] = {
    "T1027.013": {"name": "Encrypted/Encoded File", "chunks": [3]},
    "T1036.003": {"name": "Rename Legitimate Utilities", "chunks": [3]},
    "T1218.005": {"name": "Mshta", "chunks": [3, 4, 5, 6, 7, 11]},
    "T1053.005": {"name": "Scheduled Task", "chunks": [4, 10]},
    "T1518.001": {"name": "Security Software Discovery", "chunks": [5]},
    "T1059.003": {"name": "Windows Command Shell", "chunks": [5]},
    "T1091": {"name": "Replication Through Removable Media", "chunks": [7, 11]},
    "T1059.001": {"name": "PowerShell", "chunks": [7, 12]},
    "T1218.011": {"name": "Rundll32", "chunks": [9]},
    "T1105": {"name": "Ingress Tool Transfer", "chunks": [3, 6, 8, 9, 12]},
    "T1082": {"name": "System Information Discovery", "chunks": [6, 10]},
    "T1027": {"name": "Obfuscated Files or Information", "chunks": [14]},
    "T1059.007": {"name": "JavaScript", "chunks": [14]},
    "T1055.002": {"name": "Portable Executable Injection", "chunks": [15, 21]},
    "T1562.001": {"name": "Disable or Modify Tools", "chunks": [20]},
}

CHANNELS: Tuple[Tuple[str, Optional[str]], ...] = (
    ("mixed", None),
    ("attack_pattern", "attack-pattern"),
    ("relationship", "relationship"),
)


# -----------------------------------------------------------------------------
# Basic helpers
# -----------------------------------------------------------------------------

def _normalize_tid(value: Any) -> str:
    return str(value or "").strip().upper()


def _safe_float(value: Any) -> Optional[float]:
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _preview(text: Any, limit: int = 180) -> str:
    value = " ".join(str(text or "").split())
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 3)].rstrip() + "..."


def _load_targets(path: Optional[Path]) -> Dict[str, Dict[str, Any]]:
    """
    Optional custom JSON formats:

      {
        "T1105": {"name": "Ingress Tool Transfer", "chunks": [3,6,8,9,12]}
      }

    or simply:

      {
        "T1105": [3,6,8,9,12]
      }
    """
    if path is None:
        return {tid: dict(info) for tid, info in DEFAULT_TARGETS.items()}

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("--evidence-map must contain a JSON object")

    result: Dict[str, Dict[str, Any]] = {}
    for raw_tid, value in data.items():
        tid = _normalize_tid(raw_tid)
        if not tid:
            continue

        if isinstance(value, list):
            name = ""
            chunks = value
        elif isinstance(value, dict):
            name = str(value.get("name") or "").strip()
            chunks = value.get("chunks", [])
        else:
            raise ValueError(
                f"{raw_tid}: expected a list of chunk indexes or an object"
            )

        normalized: List[int] = []
        for item in chunks:
            try:
                chunk = int(item)
            except (TypeError, ValueError):
                raise ValueError(f"{tid}: invalid chunk index {item!r}")
            if chunk < 1:
                raise ValueError(f"{tid}: chunk indexes must be >= 1")
            if chunk not in normalized:
                normalized.append(chunk)

        result[tid] = {"name": name, "chunks": normalized}

    if not result:
        raise ValueError("Evidence map contains no valid technique entries")
    return result


def _configure_rag(chroma_dir: Optional[Path]) -> None:
    """Apply an optional DB override before rag.py lazily loads Chroma."""
    if chroma_dir is not None:
        if getattr(rag, "_collection", None) is not None:
            raise RuntimeError(
                "rag.py already loaded Chroma before --chroma-dir was applied. "
                "Restart the process."
            )
        rag.CHROMA_DIR = chroma_dir.resolve()

    rag._ensure_ready()


# -----------------------------------------------------------------------------
# Map a retrieved FIELD to the technique it contributes to under current rag.py
# -----------------------------------------------------------------------------

def _object_for_hit(hit: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    metadata = hit.get("metadata") or {}
    object_id = str(metadata.get("object_id") or "").strip()
    if not object_id:
        return None
    obj = (getattr(rag, "_object_index", None) or {}).get(object_id)
    return obj if isinstance(obj, dict) else None


def _direct_external_id(
    obj: Optional[Dict[str, Any]], metadata: Dict[str, Any]
) -> str:
    if isinstance(obj, dict):
        tid = _normalize_tid(rag.get_external_id(obj))
        if tid:
            return tid

    for key in ("technique_id", "external_id"):
        tid = _normalize_tid(metadata.get(key))
        if tid.startswith("T"):
            return tid
    return ""


def _relationship_allowed(rel: Dict[str, Any]) -> bool:
    allowed = getattr(rag, "RESOLVE_RELATIONSHIP_TYPES", None)
    if allowed is None:
        return True
    return rel.get("relationship_type") in allowed


def _hit_to_technique(hit: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Return the ATT&CK technique represented by a field under the CURRENT
    pipeline semantics.

    Direct AP field:
        object_id -> attack-pattern -> external_id

    Relationship field:
        relationship.target_ref -> attack-pattern -> external_id
        only if current RESOLVE_RELATIONSHIP_TYPES allows that relationship.
    """
    metadata = hit.get("metadata") or {}
    object_type = str(metadata.get("type") or "").strip()
    field_name = str(
        metadata.get("field_name") or metadata.get("field") or "unknown"
    ).strip() or "unknown"
    obj = _object_for_hit(hit)

    if object_type == "attack-pattern":
        tid = _direct_external_id(obj, metadata)
        if not tid:
            return None
        return {
            "technique_id": tid,
            "route": "direct",
            "field_name": field_name,
            "relationship_type": "",
            "source_name": "",
            "target_name": str((obj or {}).get("name") or metadata.get("name") or ""),
        }

    if object_type != "relationship" or not isinstance(obj, dict):
        return None

    if not _relationship_allowed(obj):
        return None

    index = getattr(rag, "_object_index", None) or {}
    target_ref = str(obj.get("target_ref") or "").strip()
    target = index.get(target_ref)
    if not isinstance(target, dict) or target.get("type") != "attack-pattern":
        return None

    if target.get("revoked") is True or target.get("x_mitre_deprecated") is True:
        return None

    tid = _normalize_tid(rag.get_external_id(target))
    if not tid:
        return None

    source = index.get(str(obj.get("source_ref") or "").strip())
    return {
        "technique_id": tid,
        "route": "relationship",
        "field_name": field_name,
        "relationship_type": str(obj.get("relationship_type") or ""),
        "source_name": str((source or {}).get("name") or ""),
        "target_name": str(target.get("name") or ""),
    }


# -----------------------------------------------------------------------------
# One chunk/channel probe
# -----------------------------------------------------------------------------

def _probe_channel(
    *,
    chunk_text: str,
    chunk_index: int,
    channel_name: str,
    object_type: Optional[str],
    max_rank: int,
    target_ids: set,
) -> Dict[str, Dict[str, Any]]:
    """Keep the first/best-rank occurrence of every target in this channel."""
    hits = rag.chroma_query(
        chunk_text,
        top_k=max_rank,
        object_type=object_type,
    )

    found: Dict[str, Dict[str, Any]] = {}
    for rank, hit in enumerate(hits, start=1):
        mapped = _hit_to_technique(hit)
        if not mapped:
            continue

        tid = mapped["technique_id"]
        if tid not in target_ids or tid in found:
            continue

        metadata = hit.get("metadata") or {}
        found[tid] = {
            "channel": channel_name,
            "chunk": chunk_index,
            "rank": rank,
            "similarity": _safe_float(hit.get("similarity")),
            "route": mapped["route"],
            "field_name": mapped["field_name"],
            "relationship_type": mapped["relationship_type"],
            "source_name": mapped["source_name"],
            "target_name": mapped["target_name"],
            "object_id": str(metadata.get("object_id") or ""),
            "vector_id": str(hit.get("vector_id") or ""),
            "matched_text": _preview(hit.get("text")),
        }

    return found


def _best_by_rank(rows: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    rows = list(rows)
    if not rows:
        return None

    def key(row: Dict[str, Any]):
        sim = row.get("similarity")
        return (
            int(row.get("rank") or 10**9),
            -(sim if sim is not None else float("-inf")),
            int(row.get("chunk") or 10**9),
        )

    return min(rows, key=key)


def _best_by_similarity(rows: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    rows = list(rows)
    if not rows:
        return None

    def key(row: Dict[str, Any]):
        sim = row.get("similarity")
        return (
            sim if sim is not None else float("-inf"),
            -int(row.get("rank") or 10**9),
            -int(row.get("chunk") or 10**9),
        )

    return max(rows, key=key)


def _current_baseline_selected_hit(
    rows: Iterable[Dict[str, Any]],
    baseline_k: int,
) -> Optional[Dict[str, Any]]:
    """
    Approximate the CURRENT compact-context evidence choice for one technique
    under mixed retrieval. Only hits visible to baseline Top-k are eligible.

    Current rag.py prefers a direct attack-pattern hit when one exists; only if
    there is no direct hit does it use a relationship-resolved hit. Within that
    route, the highest dense similarity wins.
    """
    visible = [
        row for row in rows
        if int(row.get("rank") or 10**9) <= baseline_k
    ]
    direct = [row for row in visible if row.get("route") == "direct"]
    if direct:
        return _best_by_similarity(direct)
    relationship = [
        row for row in visible if row.get("route") == "relationship"
    ]
    return _best_by_similarity(relationship)


def _bucket(rank: Optional[int], max_rank: int) -> str:
    if rank is None:
        return f">{max_rank}/not-seen"
    if rank <= 3:
        return "TOP3"
    if rank <= 10:
        return "R4-10"
    if rank <= 15:
        return "R11-15"
    if rank <= 20:
        return "R16-20"
    if rank <= 30:
        return "R21-30"
    return "R31+"


def _verdict(rank: Optional[int], max_rank: int) -> str:
    # Deliberately based on MIXED evidence rank.
    if rank is None:
        return f"NOT_SEEN_WITHIN_{max_rank}"
    if rank <= 3:
        return "ALREADY_IN_BASELINE_TOP3"
    if rank <= 15:
        return "TOP15_RERANK_CAN_SEE"
    if rank <= 20:
        return "NEEDS_AT_LEAST_TOP20"
    if rank <= 30:
        return "NEEDS_AT_LEAST_TOP30"
    return "DEEPER_THAN_30_CONSIDER_OTHER_RETRIEVAL"


# -----------------------------------------------------------------------------
# Full report probe
# -----------------------------------------------------------------------------

def run_probe(
    *,
    report_text: str,
    targets: Dict[str, Dict[str, Any]],
    max_rank: int,
) -> Dict[str, Any]:
    if max_rank < 3:
        raise ValueError("--max-rank must be >= 3")

    rag._ensure_ready()
    chunks = rag.split_cti_chunks(report_text, rag.SENTENCES_PER_CHUNK)
    target_ids = set(targets)

    # Evidence map must still match the exact chunking produced by current rag.py.
    invalid = []
    for tid, info in targets.items():
        for chunk in info.get("chunks", []):
            if chunk > len(chunks):
                invalid.append((tid, chunk))
    if invalid:
        detail = ", ".join(f"{tid}:chunk{chunk}" for tid, chunk in invalid)
        raise ValueError(
            f"Evidence map references chunks outside this report's {len(chunks)} "
            f"chunks: {detail}"
        )

    # technique -> channel -> hits across all report chunks
    observations: Dict[str, Dict[str, List[Dict[str, Any]]]] = {
        tid: {name: [] for name, _ in CHANNELS}
        for tid in targets
    }

    total_queries = len(chunks) * len(CHANNELS)
    query_no = 0

    for chunk_index, chunk_text in enumerate(chunks, start=1):
        for channel_name, object_type in CHANNELS:
            query_no += 1
            print(
                f"[PROBE] {query_no}/{total_queries} | "
                f"chunk={chunk_index}/{len(chunks)} | "
                f"channel={channel_name} | top={max_rank}"
            )

            found = _probe_channel(
                chunk_text=chunk_text,
                chunk_index=chunk_index,
                channel_name=channel_name,
                object_type=object_type,
                max_rank=max_rank,
                target_ids=target_ids,
            )
            for tid, row in found.items():
                observations[tid][channel_name].append(row)

    results: Dict[str, Dict[str, Any]] = {}

    for tid, target in targets.items():
        expected = set(target.get("chunks", []))
        channel_results: Dict[str, Dict[str, Any]] = {}

        for channel_name, _ in CHANNELS:
            rows = observations[tid][channel_name]
            evidence_rows = [row for row in rows if row["chunk"] in expected]
            off_rows = [row for row in rows if row["chunk"] not in expected]

            channel_results[channel_name] = {
                "best_evidence_by_rank": _best_by_rank(evidence_rows),
                "best_evidence_by_similarity": _best_by_similarity(evidence_rows),
                "best_report_by_rank": _best_by_rank(rows),
                "best_report_by_similarity": _best_by_similarity(rows),
                "current_baseline_selected_hit": _current_baseline_selected_hit(
                    rows, int(rag.DEFAULT_TOP_K)
                ),
                "best_off_evidence_by_similarity": _best_by_similarity(off_rows),
                "evidence_hits": sorted(
                    evidence_rows, key=lambda r: (r["chunk"], r["rank"])
                ),
                "off_evidence_hits": sorted(
                    off_rows, key=lambda r: (r["chunk"], r["rank"])
                ),
            }

        mixed_evidence = channel_results["mixed"]["best_evidence_by_rank"]
        mixed_rank = mixed_evidence["rank"] if mixed_evidence else None

        # Mirror the CURRENT baseline more closely: only mixed hits inside
        # DEFAULT_TOP_K are visible, direct AP hits take precedence over
        # relationship-resolved hits, and dense similarity then chooses the
        # representative hit. If that selected hit is off-evidence, matched_chunk
        # is at risk of being wrong in the current compact context.
        current_selected = channel_results["mixed"]["current_baseline_selected_hit"]
        wrong_chunk_risk = bool(
            current_selected and current_selected["chunk"] not in expected
        )

        results[tid] = {
            "name": target.get("name", ""),
            "expected_evidence_chunks": sorted(expected),
            "mixed_evidence_rank": mixed_rank,
            "mixed_evidence_bucket": _bucket(mixed_rank, max_rank),
            "rerank_verdict": _verdict(mixed_rank, max_rank),
            "wrong_chunk_risk_from_dense_similarity": wrong_chunk_risk,
            "channels": channel_results,
        }

    ranks = {
        tid: row.get("mixed_evidence_rank")
        for tid, row in results.items()
    }

    summary = {
        "targets": len(results),
        "mixed_evidence_within_top3": sum(
            1 for rank in ranks.values() if rank is not None and rank <= 3
        ),
        "mixed_evidence_within_top10": sum(
            1 for rank in ranks.values() if rank is not None and rank <= 10
        ),
        "mixed_evidence_within_top15": sum(
            1 for rank in ranks.values() if rank is not None and rank <= 15
        ),
        "mixed_evidence_within_top20": sum(
            1 for rank in ranks.values() if rank is not None and rank <= 20
        ),
        "mixed_evidence_within_top30": sum(
            1 for rank in ranks.values() if rank is not None and rank <= 30
        ),
        "mixed_evidence_not_seen_within_probe_depth": sum(
            1 for rank in ranks.values() if rank is None
        ),
        "wrong_chunk_risk_from_dense_similarity": sum(
            1
            for row in results.values()
            if row.get("wrong_chunk_risk_from_dense_similarity")
        ),
    }

    return {
        "config": {
            "rag_module": str(Path(rag.__file__).resolve()),
            "chroma_dir": str(Path(rag.CHROMA_DIR).resolve()),
            "mitre_raw_file": str(Path(rag.MITRE_RAW_FILE).resolve()),
            "model_name": str(rag.MODEL_NAME),
            "collection_name": str(rag.COLLECTION_NAME),
            "sentences_per_chunk": int(rag.SENTENCES_PER_CHUNK),
            "retrieval_mode": str(rag.RETRIEVAL_MODE),
            "relationship_resolution_types": (
                sorted(rag.RESOLVE_RELATIONSHIP_TYPES)
                if rag.RESOLVE_RELATIONSHIP_TYPES is not None
                else None
            ),
            "max_rank_probed": max_rank,
            "report_chunks": len(chunks),
        },
        "summary": summary,
        "results": results,
        "chunks": [
            {"chunk": i, "text": _preview(text, 500)}
            for i, text in enumerate(chunks, start=1)
        ],
    }


# -----------------------------------------------------------------------------
# Human-readable output
# -----------------------------------------------------------------------------

def _rank_text(row: Optional[Dict[str, Any]], max_rank: int) -> str:
    return str(row["rank"]) if row else f">{max_rank}"


def _sim_text(row: Optional[Dict[str, Any]]) -> str:
    if not row or row.get("similarity") is None:
        return "-"
    return f"{row['similarity']:.3f}"


def print_summary(result: Dict[str, Any]) -> None:
    cfg = result["config"]
    summary = result["summary"]
    rows = result["results"]
    max_rank = int(cfg["max_rank_probed"])

    print()
    print("=" * 136)
    print("RANK PROBE - EVIDENCE-ALIGNED MINI-LM FIELD RANKS")
    print("=" * 136)
    print(f"rag.py      : {cfg['rag_module']}")
    print(f"Chroma DB   : {cfg['chroma_dir']}")
    print(f"Model       : {cfg['model_name']}")
    print(f"Chunks      : {cfg['report_chunks']}")
    print(f"Probe depth : Top-{max_rank} unique fields/chunk/channel")
    print(f"RAG mode    : {cfg['retrieval_mode']} (MIX rank is the rerank decision metric)")
    print()

    header = (
        f"{'Technique':<11} {'Name':<35} {'Evidence chunks':<20} "
        f"{'MIX':>5} {'AP':>5} {'REL':>5} {'MIXchunk':>8} {'sim':>6} "
        f"{'WrongChunk':>10}  Verdict"
    )
    print(header)
    print("-" * len(header))

    for tid, row in rows.items():
        channels = row["channels"]
        mix = channels["mixed"]["best_evidence_by_rank"]
        ap = channels["attack_pattern"]["best_evidence_by_rank"]
        rel = channels["relationship"]["best_evidence_by_rank"]
        mix_chunk = str(mix["chunk"]) if mix else "-"

        print(
            f"{tid:<11} "
            f"{row['name'][:35]:<35} "
            f"{str(row['expected_evidence_chunks']):<20} "
            f"{_rank_text(mix, max_rank):>5} "
            f"{_rank_text(ap, max_rank):>5} "
            f"{_rank_text(rel, max_rank):>5} "
            f"{mix_chunk:>8} "
            f"{_sim_text(mix):>6} "
            f"{('YES' if row['wrong_chunk_risk_from_dense_similarity'] else 'no'):>10}  "
            f"{row['rerank_verdict']}"
        )

    print()
    print("SUMMARY - evidence-aligned MIXED coverage")
    print(f"  Top-3  : {summary['mixed_evidence_within_top3']}/{summary['targets']}")
    print(f"  Top-10 : {summary['mixed_evidence_within_top10']}/{summary['targets']}")
    print(f"  Top-15 : {summary['mixed_evidence_within_top15']}/{summary['targets']}")
    print(f"  Top-20 : {summary['mixed_evidence_within_top20']}/{summary['targets']}")
    print(f"  Top-30 : {summary['mixed_evidence_within_top30']}/{summary['targets']}")
    print(
        f"  >Top-{max_rank}/not seen: "
        f"{summary['mixed_evidence_not_seen_within_probe_depth']}/{summary['targets']}"
    )
    print(
        "  strongest dense mapped hit outside audited evidence chunks: "
        f"{summary['wrong_chunk_risk_from_dense_similarity']}/{summary['targets']}"
    )

    print()
    print("DETAIL - techniques needing rerank / alternate retrieval")

    for tid, row in rows.items():
        mixed = row["channels"]["mixed"]
        evidence = mixed["best_evidence_by_rank"]
        current_selected = mixed["current_baseline_selected_hit"]

        interesting = (
            evidence is None
            or int(evidence.get("rank") or 10**9) > 3
            or row["wrong_chunk_risk_from_dense_similarity"]
        )
        if not interesting:
            continue

        print()
        print(f"[{tid}] {row['name']}")
        print(f"  expected chunks: {row['expected_evidence_chunks']}")

        if evidence:
            print(
                "  best evidence MIXED: "
                f"chunk={evidence['chunk']} rank={evidence['rank']} "
                f"sim={_sim_text(evidence)} route={evidence['route']} "
                f"field={evidence['field_name']}"
            )
            print(f"    text: {evidence['matched_text']}")
        else:
            print(f"  best evidence MIXED: not seen within Top-{max_rank}")

        if current_selected:
            aligned = (
                current_selected["chunk"] in set(row["expected_evidence_chunks"])
            )
            print(
                "  current baseline-selected MIXED hit: "
                f"chunk={current_selected['chunk']} rank={current_selected['rank']} "
                f"sim={_sim_text(current_selected)} "
                f"{'EVIDENCE' if aligned else 'OFF-EVIDENCE'} "
                f"route={current_selected['route']}"
            )
            print(f"    text: {current_selected['matched_text']}")

        ap = row["channels"]["attack_pattern"]["best_evidence_by_rank"]
        rel = row["channels"]["relationship"]["best_evidence_by_rank"]
        print(
            f"  evidence AP rank={_rank_text(ap, max_rank)} | "
            f"REL rank={_rank_text(rel, max_rank)}"
        )
        print(f"  verdict: {row['rerank_verdict']}")

    print()
    print("HOW TO READ THIS")
    print("  1. Use MIX evidence rank to choose RERANK_FETCH_K.")
    print("  2. AP/REL ranks only explain which channel has the useful field.")
    print("  3. WrongChunk=YES means a denser/high-similarity mapped hit exists outside")
    print("     the audited evidence chunks; rag_rerank.py must use rerank-aware final")
    print("     matched_chunk/retrieval_evidence selection, not dense similarity again.")


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Probe evidence-aligned ATT&CK MiniLM ranks with the current rag.py "
            "before implementing CrossEncoder reranking."
        )
    )
    parser.add_argument(
        "report",
        type=Path,
        help="CTI report text file, e.g. .\\data\\thesis_report.txt",
    )
    parser.add_argument(
        "--max-rank",
        type=int,
        default=50,
        help="Maximum unique FIELD rank per chunk/channel to inspect (default: 50)",
    )
    parser.add_argument(
        "--chroma-dir",
        type=Path,
        default=None,
        help="Optional Chroma DB override; otherwise uses rag.CHROMA_DIR",
    )
    parser.add_argument(
        "--evidence-map",
        type=Path,
        default=None,
        help=(
            "Optional JSON technique->evidence chunks map for another report; "
            "default is the strict thesis_report.txt audit"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("debug") / "rank_probe.json",
        help="JSON output path (default: .\\debug\\rank_probe.json)",
    )
    args = parser.parse_args()

    if not args.report.exists():
        parser.error(f"Report not found: {args.report}")
    if args.max_rank < 3:
        parser.error("--max-rank must be >= 3")
    if args.evidence_map is not None and not args.evidence_map.exists():
        parser.error(f"Evidence map not found: {args.evidence_map}")

    targets = _load_targets(args.evidence_map)
    _configure_rag(args.chroma_dir)

    report_text = args.report.read_text(encoding="utf-8")
    result = run_probe(
        report_text=report_text,
        targets=targets,
        max_rank=args.max_rank,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print_summary(result)
    print()
    print(f"[OK] JSON saved: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
