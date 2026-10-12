
import argparse
import json
import os
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

import chromadb
from sentence_transformers import SentenceTransformer


# ============================================================
# EXACT LEGACY REPLAY CONFIG
# ============================================================

MODEL_NAME = "all-MiniLM-L6-v2"
COLLECTION_NAME = "mitre"

KEEP_TYPES = {
    "attack-pattern",
    "malware",
    "intrusion-set",
    "tool",
    "relationship",
}

MAX_DESC = 1200
DEFAULT_TOP_K = 3

FIGURE11_EXPECTED = [
    ("T1036.003", "Rename Legitimate Utilities"),
    ("T1569.002", "Service Execution"),
    ("T1543.003", "Windows Service"),
]


# ============================================================
# LEGACY sourcebuild.py — reproduced exactly in behavior
# ============================================================

def clean_text(text):
    if text is None:
        return ""

    text = str(text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"https?://\S+", " ", text)
    text = re.sub(r"\(Citation:.*?\)", " ", text)
    text = re.sub(r"\s+", " ", text).strip()

    return text


def get_external_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("external_id"):
            return ref["external_id"]

    return ""


def get_tactics(obj):
    vals = []

    for p in obj.get("kill_chain_phases", []):
        phase = p.get("phase_name")

        if phase:
            vals.append(
                phase.replace("-", " ").title()
            )

    return vals


def safe_name(v):
    v = v or "unknown"

    return re.sub(
        r"[^a-zA-Z0-9._-]+",
        "_",
        v,
    )[:140]


def build_attack_pattern(obj):
    tid = get_external_id(obj)
    name = obj.get("name", "")

    desc = clean_text(
        obj.get("description", "")
    )[:MAX_DESC]

    tactics = get_tactics(obj)
    plats = obj.get(
        "x_mitre_platforms",
        [],
    )

    text = (
        f"{tid} {name}. "
        f"{desc} "
        f"Tactics: {', '.join(tactics)}. "
        f"Platforms: {', '.join(plats)}"
    )

    return {
        "text": text.strip(),
        "metadata": {
            "type": "attack-pattern",
            "technique_id": tid,
            "name": name,
            "platforms": plats,
            "tactics": tactics,
            "id": obj.get("id"),
        },
    }


def build_named(obj, t):
    name = obj.get("name", "")

    aliases = (
        obj.get("aliases", [])
        or obj.get("x_mitre_aliases", [])
    )

    desc = clean_text(
        obj.get("description", "")
    )[:MAX_DESC]

    plats = obj.get(
        "x_mitre_platforms",
        [],
    )

    text = (
        f"{name}. "
        f"Aliases: {', '.join(aliases)}. "
        f"{desc} "
        f"Platforms: {', '.join(plats)}"
    )

    return {
        "text": text.strip(),
        "metadata": {
            "type": t,
            "name": name,
            "aliases": aliases,
            "platforms": plats,
            "id": obj.get("id"),
        },
    }


def build_relationship(obj, id2name):
    src = obj.get("source_ref", "")
    tgt = obj.get("target_ref", "")
    rel = obj.get(
        "relationship_type",
        "",
    )

    src_name = id2name.get(
        src,
        src,
    )

    tgt_name = id2name.get(
        tgt,
        tgt,
    )

    text = (
        f"{src_name} "
        f"{rel} "
        f"{tgt_name}"
    )

    return {
        "text": text,
        "metadata": {
            "type": "relationship",
            "relationship_type": rel,
            "source_ref": src,
            "target_ref": tgt,
            "id": obj.get("id"),
        },
    }


def legacy_sourcebuild(
    input_file: Path,
    output_dir: Path,
) -> Dict[str, Any]:
    """
    Clean replay of the historical sourcebuild.py.

    Important:
    - one composite document per MITRE object;
    - descriptions truncated to 1200 chars;
    - URLs / citation markers removed;
    - five object types;
    - original legacy filename policy is preserved, including overwrite
      behavior if two objects resolve to the same filename.
    """

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    with input_file.open(
        "r",
        encoding="utf-8",
    ) as f:
        data = json.load(f)

    objects = data.get(
        "objects",
        [],
    )

    id2name = {}

    for obj in objects:
        if obj.get("name"):
            id2name[
                obj.get("id")
            ] = obj.get("name")

    stats = Counter()
    attempted_total = 0

    for obj in objects:
        if (
            obj.get("revoked") is True
            or obj.get(
                "x_mitre_deprecated"
            ) is True
        ):
            continue

        t = obj.get("type")

        if t not in KEEP_TYPES:
            continue

        try:
            if t == "attack-pattern":
                doc = build_attack_pattern(
                    obj
                )

            elif t in {
                "malware",
                "intrusion-set",
                "tool",
            }:
                doc = build_named(
                    obj,
                    t,
                )

            elif t == "relationship":
                doc = build_relationship(
                    obj,
                    id2name,
                )

            else:
                continue

            folder = output_dir / t
            folder.mkdir(
                exist_ok=True
            )

            fname = (
                safe_name(
                    doc["metadata"].get(
                        "name"
                    )
                    or obj.get("id")
                )
                + ".json"
            )

            with (
                folder / fname
            ).open(
                "w",
                encoding="utf-8",
            ) as fw:
                json.dump(
                    doc,
                    fw,
                    ensure_ascii=False,
                    indent=2,
                )

            stats[t] += 1
            attempted_total += 1

        except Exception as exc:
            print(
                "[SOURCEBUILD ERROR]",
                obj.get("id"),
                exc,
            )

    # Count actual files after legacy filename-overwrite behavior.
    actual_by_type = {}

    for t in KEEP_TYPES:
        folder = output_dir / t

        actual_by_type[t] = (
            len(
                list(
                    folder.glob(
                        "*.json"
                    )
                )
            )
            if folder.exists()
            else 0
        )

    actual_total = sum(
        actual_by_type.values()
    )

    summary = {
        "input": str(input_file),
        "output": str(output_dir),
        "attempted_total_saved": (
            attempted_total
        ),
        "attempted_by_type": dict(
            stats
        ),
        "actual_files_after_overwrite": (
            actual_total
        ),
        "actual_files_by_type": (
            actual_by_type
        ),
        "filename_overwrite_count": (
            attempted_total
            - actual_total
        ),
    }

    with (
        output_dir
        / "summary.json"
    ).open(
        "w",
        encoding="utf-8",
    ) as fw:
        json.dump(
            summary,
            fw,
            ensure_ascii=False,
            indent=2,
        )

    return summary


# ============================================================
# LEGACY build_rag.py — reproduced exactly in behavior
# ============================================================

def safe_metadata(
    meta: dict,
    file_name: str,
    file_path: str,
):
    clean = {}

    if not isinstance(
        meta,
        dict,
    ):
        meta = {}

    for k, v in meta.items():

        if v is None:
            continue

        if isinstance(
            v,
            list,
        ):
            if not v:
                continue

            clean[k] = ", ".join(
                str(x)
                for x in v
            )

        elif isinstance(
            v,
            (
                str,
                int,
                float,
                bool,
            ),
        ):
            clean[k] = v

        else:
            clean[k] = str(v)

    clean["source_file"] = (
        file_name
    )

    clean["type"] = clean.get(
        "type",
        "unknown",
    )

    clean["doc_name"] = (
        clean.get(
            "name",
            file_name,
        )
    )

    return clean


def legacy_build_rag(
    input_dir: Path,
    db_dir: Path,
    batch_size: int = 32,
) -> Tuple[Any, SentenceTransformer, Dict[str, Any]]:
    """
    Replays the original build_rag.py:
    - SentenceTransformer('all-MiniLM-L6-v2')
    - NO normalize_embeddings=True
    - Chroma create_collection('mitre') with NO metric override
    - indexes every JSON except summary.json
    """

    print(
        "[LOAD] embedding model..."
    )

    model = SentenceTransformer(
        MODEL_NAME
    )

    print("[LOAD] chroma...")

    db_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    client = (
        chromadb.PersistentClient(
            path=str(db_dir)
        )
    )

    try:
        client.delete_collection(
            COLLECTION_NAME
        )

    except Exception:
        pass

    # Exact legacy behavior:
    # no metadata / hnsw:space override.
    col = client.create_collection(
        COLLECTION_NAME
    )

    docs: List[str] = []
    metas: List[Dict[str, Any]] = []
    ids: List[str] = []

    count = 0
    files_seen = 0
    files_skipped = 0

    # Exact old traversal style.
    for root, _, files in os.walk(
        str(input_dir)
    ):
        for file in files:

            if not file.endswith(
                ".json"
            ):
                continue

            if file == "summary.json":
                continue

            files_seen += 1

            path = os.path.join(
                root,
                file,
            )

            try:
                with open(
                    path,
                    "r",
                    encoding="utf-8",
                ) as f:
                    obj = json.load(f)

                text = obj.get(
                    "text",
                    "",
                ).strip()

                meta = obj.get(
                    "metadata",
                    {},
                )

                if not text:
                    files_skipped += 1
                    continue

                clean_meta = (
                    safe_metadata(
                        meta,
                        file,
                        path,
                    )
                )

                doc_id = (
                    clean_meta.get(
                        "id",
                        f"doc-{count}",
                    )
                )

                docs.append(text)
                metas.append(
                    clean_meta
                )
                ids.append(
                    str(doc_id)
                )

                count += 1

            except Exception as exc:
                files_skipped += 1

                print(
                    "[BUILD_RAG ERROR]",
                    file,
                    exc,
                )

    print(
        "[INFO] loaded docs:",
        len(docs),
    )

    if not docs:
        raise RuntimeError(
            "No legacy documents found."
        )

    print(
        "[EMBED] creating vectors..."
    )

    # Exact legacy behavior:
    # normalize_embeddings is NOT enabled.
    embeddings = model.encode(
        docs,
        batch_size=batch_size,
        show_progress_bar=True,
    ).tolist()

    total = len(docs)
    save_batch_size = 1000

    for i in range(
        0,
        total,
        save_batch_size,
    ):
        print(
            f"[SAVE] {i}/{total}"
        )

        col.add(
            documents=docs[
                i:i + save_batch_size
            ],
            embeddings=embeddings[
                i:i + save_batch_size
            ],
            metadatas=metas[
                i:i + save_batch_size
            ],
            ids=ids[
                i:i + save_batch_size
            ],
        )

    build_info = {
        "model": MODEL_NAME,
        "collection": (
            COLLECTION_NAME
        ),
        "loaded_docs": len(docs),
        "source_files_seen": (
            files_seen
        ),
        "source_files_skipped": (
            files_skipped
        ),
        "normalized_embeddings": (
            False
        ),
        "chroma_metric_override": (
            False
        ),
        "collection_count": (
            col.count()
        ),
    }

    return (
        col,
        model,
        build_info,
    )


# ============================================================
# LEGACY rag.py — reproduced exactly in behavior
# ============================================================

def split_cti_chunks(
    text,
    sentences_per_chunk=2,
):
    """
    Exact old splitter:
        re.split(r'(?<=[.!?])\\s+', text.strip())
    """

    sents = re.split(
        r"(?<=[.!?])\s+",
        text.strip(),
    )

    chunks = []

    for i in range(
        0,
        len(sents),
        sentences_per_chunk,
    ):
        chunk = " ".join(
            sents[
                i:i + sentences_per_chunk
            ]
        ).strip()

        if chunk:
            chunks.append(
                chunk
            )

    if not chunks:
        chunks = [
            text.strip()
        ]

    return chunks


def dedupe(items):
    """
    Exact old dedupe:
    JSON-serialize the whole retrieved item.
    """
    seen = set()
    output = []

    for x in items:
        key = json.dumps(
            x,
            sort_keys=True,
            ensure_ascii=False,
        )

        if key not in seen:
            seen.add(key)
            output.append(x)

    return output


def chroma_query_exact(
    model,
    collection,
    chunk_text,
    top_k=3,
):
    """
    Exact legacy retrieval:
    - raw model.encode([chunk_text])
    - no query normalization
    - query full collection
    - no where/type filter
    - include only documents + metadatas
    """

    emb = model.encode(
        [chunk_text]
    ).tolist()

    result = collection.query(
        query_embeddings=emb,
        n_results=top_k,
        include=[
            "documents",
            "metadatas",
        ],
    )

    docs = result[
        "documents"
    ][0]

    metas = result[
        "metadatas"
    ][0]

    rows = []

    for doc, meta in zip(
        docs,
        metas,
    ):
        rows.append(
            {
                "text": doc,
                "metadata": meta,
            }
        )

    return rows


def classify_items(items):
    atk = []
    ent = []
    rel = []

    for item in items:
        t = (
            item.get(
                "metadata",
                {},
            ).get(
                "type",
                "",
            )
        )

        if t == "attack-pattern":
            atk.append(item)

        elif t == "relationship":
            rel.append(item)

        else:
            ent.append(item)

    return (
        atk,
        ent,
        rel,
    )


def legacy_retrieve(
    text: str,
    model,
    collection,
    top_k: int = 3,
) -> Dict[str, Any]:
    chunks = split_cti_chunks(
        text,
        2,
    )

    all_hits = []
    chunk_results = []

    for chunk_index, chunk in enumerate(
        chunks
    ):
        hits = chroma_query_exact(
            model=model,
            collection=collection,
            chunk_text=chunk,
            top_k=top_k,
        )

        all_hits.extend(
            hits
        )

        chunk_results.append(
            {
                "chunk_index": (
                    chunk_index
                ),
                "chunk": chunk,
                "top_k_full_db": hits,
            }
        )

    deduped_hits = dedupe(
        all_hits
    )

    atk, ent, rel = (
        classify_items(
            deduped_hits
        )
    )

    return {
        "chunks": chunks,
        "chunk_results": (
            chunk_results
        ),
        "all_raw_hits_count": (
            len(all_hits)
        ),
        "deduped_hits_count": (
            len(deduped_hits)
        ),
        "all_deduped_hits": (
            deduped_hits
        ),
        "attack_patterns_all": atk,
        "entities_all": ent,
        "relationships_all": rel,

        # Exact old final context slicing.
        "attack_patterns_final": (
            atk[:top_k]
        ),
        "entities_final": (
            ent[:top_k]
        ),
        "relationships_final": (
            rel[:top_k]
        ),
    }


# ============================================================
# FIGURE 11 COMPARISON
# ============================================================

def attack_pattern_id(
    item: Dict[str, Any],
) -> str:
    return str(
        item.get(
            "metadata",
            {},
        ).get(
            "technique_id",
            "",
        )
    )


def attack_pattern_name(
    item: Dict[str, Any],
) -> str:
    return str(
        item.get(
            "metadata",
            {},
        ).get(
            "name",
            "",
        )
    )


def compare_figure11(
    final_attack_patterns: List[
        Dict[str, Any]
    ],
) -> Dict[str, Any]:
    actual_ids = [
        attack_pattern_id(item)
        for item
        in final_attack_patterns
    ]

    expected_ids = [
        technique_id
        for technique_id, _
        in FIGURE11_EXPECTED
    ]

    expected_set = set(
        expected_ids
    )

    actual_set = set(
        actual_ids
    )

    return {
        "expected_order": [
            {
                "technique_id": tid,
                "name": name,
            }
            for tid, name
            in FIGURE11_EXPECTED
        ],
        "actual_order": [
            {
                "technique_id": (
                    attack_pattern_id(
                        item
                    )
                ),
                "name": (
                    attack_pattern_name(
                        item
                    )
                ),
            }
            for item
            in final_attack_patterns
        ],
        "exact_order_match": (
            actual_ids
            == expected_ids
        ),
        "set_match": (
            actual_set
            == expected_set
        ),
        "matched_count": len(
            actual_set
            & expected_set
        ),
    }


# ============================================================
# OUTPUT
# ============================================================

def print_item(
    prefix: str,
    item: Dict[str, Any],
):
    meta = item.get(
        "metadata",
        {},
    )

    print(
        f"{prefix}"
        f"type={meta.get('type')} | "
        f"id="
        f"{meta.get('technique_id') or meta.get('id')} | "
        f"name="
        f"{meta.get('name') or meta.get('doc_name')}"
    )


def print_result(
    source_summary: Dict[str, Any],
    build_info: Dict[str, Any],
    retrieval: Dict[str, Any],
    comparison: Dict[str, Any],
    top_k: int,
):
    print()
    print(
        "=" * 78
    )
    print(
        "LEGACY FULL-DB REPLAY SUMMARY"
    )
    print(
        "=" * 78
    )

    print(
        f"Legacy object attempts      : "
        f"{source_summary['attempted_total_saved']}"
    )

    print(
        f"Actual JSON files           : "
        f"{source_summary['actual_files_after_overwrite']}"
    )

    print(
        f"Filename overwrites         : "
        f"{source_summary['filename_overwrite_count']}"
    )

    print(
        f"Vectors in Chroma           : "
        f"{build_info['collection_count']}"
    )

    print(
        f"CTI chunks (legacy splitter): "
        f"{len(retrieval['chunks'])}"
    )

    print(
        f"Top-k full DB / chunk       : "
        f"{top_k}"
    )

    print(
        f"Raw hits                    : "
        f"{retrieval['all_raw_hits_count']}"
    )

    print(
        f"Deduped hits                : "
        f"{retrieval['deduped_hits_count']}"
    )

    print()
    print(
        "[PER-CHUNK TOP-K ACROSS FULL DATABASE]"
    )

    for chunk_result in retrieval[
        "chunk_results"
    ]:
        print()
        print(
            f"Chunk "
            f"{chunk_result['chunk_index']}: "
            f"{chunk_result['chunk']}"
        )

        for rank, item in enumerate(
            chunk_result[
                "top_k_full_db"
            ],
            start=1,
        ):
            print_item(
                f"  {rank}. ",
                item,
            )

    print()
    print(
        "[FINAL ATTACK PATTERNS — exact legacy atk[:top_k]]"
    )

    if not retrieval[
        "attack_patterns_final"
    ]:
        print("  []")

    else:
        for rank, item in enumerate(
            retrieval[
                "attack_patterns_final"
            ],
            start=1,
        ):
            print_item(
                f"  {rank}. ",
                item,
            )

    print()
    print(
        "[FINAL ENTITIES — exact legacy ent[:top_k]]"
    )

    if not retrieval[
        "entities_final"
    ]:
        print("  []")

    else:
        for rank, item in enumerate(
            retrieval[
                "entities_final"
            ],
            start=1,
        ):
            print_item(
                f"  {rank}. ",
                item,
            )

    print()
    print(
        "[FINAL RELATIONSHIPS — exact legacy rel[:top_k]]"
    )

    if not retrieval[
        "relationships_final"
    ]:
        print("  []")

    else:
        for rank, item in enumerate(
            retrieval[
                "relationships_final"
            ],
            start=1,
        ):
            print_item(
                f"  {rank}. ",
                item,
            )

    print()
    print(
        "[FIGURE 11 COMPARISON]"
    )

    print(
        "Expected:"
    )

    for index, item in enumerate(
        comparison[
            "expected_order"
        ],
        start=1,
    ):
        print(
            f"  {index}. "
            f"{item['technique_id']} | "
            f"{item['name']}"
        )

    print(
        "Actual:"
    )

    for index, item in enumerate(
        comparison[
            "actual_order"
        ],
        start=1,
    ):
        print(
            f"  {index}. "
            f"{item['technique_id']} | "
            f"{item['name']}"
        )

    print(
        f"Matched techniques : "
        f"{comparison['matched_count']}/3"
    )

    print(
        f"Same set           : "
        f"{comparison['set_match']}"
    )

    print(
        f"Exact same order   : "
        f"{comparison['exact_order_match']}"
    )


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Clean, isolated replay of the historical "
            "sourcebuild.py + build_rag.py + rag.py "
            "using all five MITRE ATT&CK object types."
        )
    )

    parser.add_argument(
        "--attack",
        default=(
            "enterprise-attack-18.1.json"
        ),
        help=(
            "Path to enterprise-attack-18.1.json"
        ),
    )

    parser.add_argument(
        "--file",
        default=(
            r"data\thesis_report.txt"
        ),
        help=(
            "Path to thesis_report.txt"
        ),
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=DEFAULT_TOP_K,
        help=(
            "Legacy top-k per CTI chunk "
            "(default: 3)"
        ),
    )

    parser.add_argument(
        "--work-dir",
        default=(
            "legacy_full_db_replay"
        ),
        help=(
            "Isolated work directory. "
            "The script never overwrites your current "
            "attack_rag_db or mitre_chroma."
        ),
    )

    parser.add_argument(
        "--output",
        default=(
            r"output\legacy_full_db_comparison.json"
        ),
        help=(
            "Output JSON result path."
        ),
    )

    parser.add_argument(
        "--keep-work-dir",
        action="store_true",
        help=(
            "Keep the temporary legacy source/vector DB "
            "after the comparison finishes."
        ),
    )

    args = parser.parse_args()

    attack_file = Path(
        args.attack
    ).resolve()

    report_file = Path(
        args.file
    ).resolve()

    work_dir = Path(
        args.work_dir
    ).resolve()

    output_file = Path(
        args.output
    ).resolve()

    if not attack_file.exists():
        raise FileNotFoundError(
            f"ATT&CK file not found: "
            f"{attack_file}"
        )

    if not report_file.exists():
        raise FileNotFoundError(
            f"CTI report not found: "
            f"{report_file}"
        )

    # A clean isolated build is required for a reproducible replay.
    if work_dir.exists():
        print(
            "[RESET] Removing old isolated replay dir:",
            work_dir,
        )

        shutil.rmtree(
            work_dir
        )

    source_dir = (
        work_dir
        / "attack_rag_db"
    )

    db_dir = (
        work_dir
        / "mitre_chroma"
    )

    print(
        "=" * 78
    )
    print(
        "STEP 1/3 — LEGACY SOURCEBUILD REPLAY"
    )
    print(
        "=" * 78
    )

    source_summary = (
        legacy_sourcebuild(
            input_file=attack_file,
            output_dir=source_dir,
        )
    )

    print(
        json.dumps(
            source_summary,
            ensure_ascii=False,
            indent=2,
        )
    )

    print()
    print(
        "=" * 78
    )
    print(
        "STEP 2/3 — LEGACY BUILD_RAG REPLAY"
    )
    print(
        "=" * 78
    )

    (
        collection,
        model,
        build_info,
    ) = legacy_build_rag(
        input_dir=source_dir,
        db_dir=db_dir,
    )

    print(
        json.dumps(
            build_info,
            ensure_ascii=False,
            indent=2,
        )
    )

    print()
    print(
        "=" * 78
    )
    print(
        "STEP 3/3 — LEGACY RAG QUERY REPLAY"
    )
    print(
        "=" * 78
    )

    report_text = (
        report_file.read_text(
            encoding="utf-8",
            errors="replace",
        )
    )

    retrieval = legacy_retrieve(
        text=report_text,
        model=model,
        collection=collection,
        top_k=args.top_k,
    )

    comparison = compare_figure11(
        retrieval[
            "attack_patterns_final"
        ]
    )

    print_result(
        source_summary=source_summary,
        build_info=build_info,
        retrieval=retrieval,
        comparison=comparison,
        top_k=args.top_k,
    )

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    payload = {
        "mode": (
            "exact-clean-legacy-full-db-replay"
        ),
        "legacy_semantics": {
            "sourcebuild": {
                "object_types": sorted(
                    KEEP_TYPES
                ),
                "max_description_chars": (
                    MAX_DESC
                ),
                "attack_pattern_document": (
                    "external_id + name + description + "
                    "tactics + platforms in one text"
                ),
                "named_object_document": (
                    "name + aliases + description + "
                    "platforms in one text"
                ),
                "relationship_document": (
                    "resolved_source_name + "
                    "relationship_type + "
                    "resolved_target_name"
                ),
            },
            "embedding": {
                "model": MODEL_NAME,
                "normalize_embeddings": False,
            },
            "chroma": {
                "collection": (
                    COLLECTION_NAME
                ),
                "metric_override": False,
                "query_type_filter": False,
            },
            "rag": {
                "sentences_per_chunk": 2,
                "top_k_full_db_per_chunk": (
                    args.top_k
                ),
                "dedupe": (
                    "whole retrieved item via "
                    "json.dumps(sort_keys=True)"
                ),
                "final_slice": (
                    "attack_patterns[:top_k], "
                    "entities[:top_k], "
                    "relationships[:top_k]"
                ),
            },
        },
        "source_summary": (
            source_summary
        ),
        "build_info": build_info,
        "retrieval": retrieval,
        "figure11_comparison": (
            comparison
        ),
    }

    output_file.write_text(
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print(
        f"[OK] Saved comparison: "
        f"{output_file}"
    )

    if args.keep_work_dir:
        print(
            f"[KEEP] Isolated legacy DB: "
            f"{work_dir}"
        )

    else:
        # Close persistent DB references before cleanup.
        del collection

        try:
            shutil.rmtree(
                work_dir
            )

            print(
                f"[CLEAN] Removed isolated replay dir: "
                f"{work_dir}"
            )

        except Exception as exc:
            print(
                "[WARN] Could not remove replay dir:",
                exc,
            )


if __name__ == "__main__":
    main()
