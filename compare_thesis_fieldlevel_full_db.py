
import argparse
import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

import chromadb
from sentence_transformers import SentenceTransformer


# ============================================================
# CONFIG
# ============================================================

MODEL_NAME = "all-MiniLM-L6-v2"
DEFAULT_TOP_K = 3
SENTENCES_PER_CHUNK = 2

KEEP_TYPES = {
    "attack-pattern",
    "malware",
    "intrusion-set",
    "tool",
    "relationship",
}

FIGURE11_EXPECTED = [
    ("T1036.003", "Rename Legitimate Utilities"),
    ("T1569.002", "Service Execution"),
    ("T1543.003", "Windows Service"),
]

# Các cấu hình field-level cần kiểm tra.
FIELDSET_CONFIGS = {
    "F1_semantic_minimal": {
        "attack-pattern": ["name", "description"],
        "malware": ["name", "aliases", "description"],
        "intrusion-set": ["name", "aliases", "description"],
        "tool": ["name", "aliases", "description"],
        "relationship": ["relationship", "description"],
    },
    "F2_description_oriented": {
        "attack-pattern": ["description"],
        "malware": ["name", "aliases", "description"],
        "intrusion-set": ["name", "aliases", "description"],
        "tool": ["name", "aliases", "description"],
        "relationship": ["relationship", "description"],
    },
    "F3_expanded_thesis_style": {
        "attack-pattern": ["name", "description", "tactics", "platforms"],
        "malware": ["name", "aliases", "description", "platforms"],
        "intrusion-set": ["name", "aliases", "description"],
        "tool": ["name", "aliases", "description", "platforms"],
        "relationship": ["relationship", "description"],
    },
}


# ============================================================
# TEXT / MITRE HELPERS
# ============================================================

def clean_text(value: Any) -> str:
    if value is None:
        return ""

    text = str(value)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\(Citation:.*?\)", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def get_external_id(obj: Dict[str, Any]) -> str:
    for ref in obj.get("external_references", []) or []:
        if not isinstance(ref, dict):
            continue

        external_id = ref.get("external_id")
        if external_id:
            return str(external_id)

    return ""


def get_aliases(obj: Dict[str, Any]) -> List[str]:
    aliases = (
        obj.get("aliases")
        or obj.get("x_mitre_aliases")
        or []
    )

    return [
        str(x).strip()
        for x in aliases
        if str(x).strip()
    ]


def get_tactics(obj: Dict[str, Any]) -> List[str]:
    output: List[str] = []

    for phase in obj.get("kill_chain_phases", []) or []:
        if not isinstance(phase, dict):
            continue

        name = phase.get("phase_name")
        if not name:
            continue

        value = str(name).replace("-", " ").title()

        if value not in output:
            output.append(value)

    return output


def get_platforms(obj: Dict[str, Any]) -> List[str]:
    output: List[str] = []

    for item in obj.get("x_mitre_platforms", []) or []:
        value = str(item).strip()

        if value and value not in output:
            output.append(value)

    return output


def stringify(values: Iterable[Any]) -> str:
    return ", ".join(
        str(v).strip()
        for v in values
        if str(v).strip()
    )


# ============================================================
# LOAD ATT&CK
# ============================================================

def load_attack_bundle(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects", [])

    if not isinstance(objects, list):
        raise ValueError("Invalid ATT&CK bundle: objects is not a list")

    id2name: Dict[str, str] = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue

        object_id = obj.get("id")
        name = obj.get("name")

        if object_id and name:
            id2name[str(object_id)] = str(name)

    filtered: List[Dict[str, Any]] = []

    for obj in objects:
        if not isinstance(obj, dict):
            continue

        if obj.get("type") not in KEEP_TYPES:
            continue

        if obj.get("revoked") is True:
            continue

        if obj.get("x_mitre_deprecated") is True:
            continue

        filtered.append(obj)

    return filtered, id2name


# ============================================================
# FIELD-LEVEL DOCUMENT CONSTRUCTION
# ============================================================

def object_common_metadata(obj: Dict[str, Any]) -> Dict[str, Any]:
    obj_type = str(obj.get("type", ""))
    object_id = str(obj.get("id", ""))
    name = str(obj.get("name", ""))

    metadata: Dict[str, Any] = {
        "type": obj_type,
        "object_id": object_id,
        "name": name,
        "external_id": get_external_id(obj),
    }

    if obj_type == "attack-pattern":
        metadata["tactics"] = get_tactics(obj)
        metadata["platforms"] = get_platforms(obj)

    elif obj_type in {"malware", "tool"}:
        metadata["aliases"] = get_aliases(obj)
        metadata["platforms"] = get_platforms(obj)

    elif obj_type == "intrusion-set":
        metadata["aliases"] = get_aliases(obj)

    return metadata


def build_field_values(
    obj: Dict[str, Any],
    id2name: Dict[str, str],
) -> Dict[str, str]:
    obj_type = str(obj.get("type", ""))

    values = {
        "name": clean_text(obj.get("name", "")),
        "description": clean_text(obj.get("description", "")),
        "aliases": stringify(get_aliases(obj)),
        "tactics": stringify(get_tactics(obj)),
        "platforms": stringify(get_platforms(obj)),
        "external_id": get_external_id(obj),
    }

    if obj_type == "relationship":
        src = str(obj.get("source_ref", ""))
        tgt = str(obj.get("target_ref", ""))
        rel = str(obj.get("relationship_type", ""))

        src_name = id2name.get(src, src)
        tgt_name = id2name.get(tgt, tgt)

        values["relationship"] = clean_text(
            f"{src_name} {rel} {tgt_name}"
        )

    return values


def build_field_documents(
    objects: Sequence[Dict[str, Any]],
    id2name: Dict[str, str],
    config: Dict[str, List[str]],
) -> Tuple[List[str], List[Dict[str, Any]], Counter]:
    documents: List[str] = []
    metadatas: List[Dict[str, Any]] = []
    stats: Counter = Counter()

    for obj in objects:
        obj_type = str(obj.get("type", ""))

        allowed_fields = config.get(obj_type, [])

        if not allowed_fields:
            continue

        values = build_field_values(
            obj,
            id2name,
        )

        common_meta = object_common_metadata(obj)

        for field_name in allowed_fields:
            text = str(values.get(field_name, "")).strip()

            if not text:
                continue

            meta = dict(common_meta)
            meta["field"] = field_name

            # Chroma metadata chỉ nhận primitive.
            for key, value in list(meta.items()):
                if isinstance(value, list):
                    meta[key] = ", ".join(
                        str(x)
                        for x in value
                    )

            documents.append(text)
            metadatas.append(meta)
            stats[f"{obj_type}:{field_name}"] += 1

    return documents, metadatas, stats


# ============================================================
# LEGACY REPORT CHUNKER
# ============================================================

def split_cti_chunks(
    text: str,
    sentences_per_chunk: int = SENTENCES_PER_CHUNK,
) -> List[str]:
    """
    Giữ đúng splitter legacy đã tái hiện Figure 11:
        re.split(r'(?<=[.!?])\\s+', text.strip())
    """

    sents = re.split(
        r"(?<=[.!?])\s+",
        text.strip(),
    )

    chunks: List[str] = []

    for i in range(
        0,
        len(sents),
        sentences_per_chunk,
    ):
        chunk = " ".join(
            sents[i:i + sentences_per_chunk]
        ).strip()

        if chunk:
            chunks.append(chunk)

    if not chunks:
        chunks = [text.strip()]

    return chunks


# ============================================================
# CHROMA BUILD / QUERY
# ============================================================

def build_collection(
    *,
    db_dir: Path,
    collection_name: str,
    model: SentenceTransformer,
    documents: Sequence[str],
    metadatas: Sequence[Dict[str, Any]],
    batch_size: int,
):
    if db_dir.exists():
        shutil.rmtree(db_dir)

    db_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    client = chromadb.PersistentClient(
        path=str(db_dir)
    )

    collection = client.create_collection(
        name=collection_name,
        metadata={
            "hnsw:space": "cosine",
            "embedding_model": MODEL_NAME,
            "mode": "field-level",
        },
    )

    vectors = model.encode(
        list(documents),
        batch_size=batch_size,
        show_progress_bar=True,
        normalize_embeddings=True,
    ).tolist()

    ids = [
        f"field-{i:08d}"
        for i in range(len(documents))
    ]

    save_batch = 1000

    for start in range(
        0,
        len(documents),
        save_batch,
    ):
        end = start + save_batch

        collection.add(
            documents=list(
                documents[start:end]
            ),
            embeddings=vectors[start:end],
            metadatas=list(
                metadatas[start:end]
            ),
            ids=ids[start:end],
        )

    return client, collection


def query_chunk(
    *,
    chunk: str,
    model: SentenceTransformer,
    collection,
    top_k: int,
) -> List[Dict[str, Any]]:
    query_vector = model.encode(
        [chunk],
        normalize_embeddings=True,
        show_progress_bar=False,
    ).tolist()

    result = collection.query(
        query_embeddings=query_vector,
        n_results=top_k,
        include=[
            "documents",
            "metadatas",
            "distances",
        ],
    )

    ids = result.get("ids", [[]])[0]
    docs = result.get("documents", [[]])[0]
    metas = result.get("metadatas", [[]])[0]
    distances = result.get("distances", [[]])[0]

    rows: List[Dict[str, Any]] = []

    count = max(
        len(ids),
        len(docs),
        len(metas),
        len(distances),
    )

    for rank in range(count):
        meta = (
            metas[rank]
            if rank < len(metas)
            and isinstance(metas[rank], dict)
            else {}
        )

        distance = (
            float(distances[rank])
            if rank < len(distances)
            else None
        )

        similarity = (
            1.0 - distance
            if distance is not None
            else None
        )

        rows.append(
            {
                "vector_id": (
                    ids[rank]
                    if rank < len(ids)
                    else ""
                ),
                "text": (
                    docs[rank]
                    if rank < len(docs)
                    else ""
                ),
                "metadata": meta,
                "distance": distance,
                "similarity": similarity,
                "rank": rank + 1,
            }
        )

    return rows


# ============================================================
# FIELD -> ORIGINAL OBJECT RESOLUTION
# ============================================================

def resolve_field_hit_to_object(
    hit: Dict[str, Any],
    object_map: Dict[str, Dict[str, Any]],
    chunk_index: int,
    chunk_text: str,
) -> Dict[str, Any]:
    meta = hit.get("metadata", {})

    object_id = str(
        meta.get("object_id", "")
    )

    original = object_map.get(
        object_id,
        {},
    )

    return {
        "object_id": object_id,
        "type": str(
            meta.get(
                "type",
                original.get("type", ""),
            )
        ),
        "external_id": str(
            meta.get(
                "external_id",
                get_external_id(original),
            )
            or ""
        ),
        "name": str(
            meta.get(
                "name",
                original.get("name", ""),
            )
            or ""
        ),
        "matched_field": str(
            meta.get("field", "")
        ),
        "matched_text": str(
            hit.get("text", "")
        ),
        "distance": hit.get("distance"),
        "similarity": hit.get("similarity"),
        "rank_in_chunk": hit.get("rank"),
        "query_chunk_index": chunk_index,
        "query_chunk": chunk_text,
    }


def dedupe_original_objects(
    resolved_hits: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Thesis-style aggregation:
    - top-k FIELD hits first
    - resolve each field to original object
    - dedupe repeated original objects
    - preserve first-seen object order
    - retain all semantic matches for inspection
    """

    by_object: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for hit in resolved_hits:
        key = str(
            hit.get("object_id")
            or hit.get("external_id")
            or hit.get("name")
            or ""
        )

        if not key:
            continue

        if key not in by_object:
            item = dict(hit)
            item["best_similarity"] = hit.get(
                "similarity"
            )
            item["match_count"] = 1
            item["matches"] = [dict(hit)]

            by_object[key] = item
            order.append(key)
            continue

        item = by_object[key]
        item["match_count"] += 1
        item["matches"].append(
            dict(hit)
        )

        sim = hit.get("similarity")

        if (
            isinstance(sim, (int, float))
            and (
                not isinstance(
                    item.get("best_similarity"),
                    (int, float),
                )
                or sim > item["best_similarity"]
            )
        ):
            item["best_similarity"] = sim

    return [
        by_object[key]
        for key in order
    ]


def classify_objects(
    objects: Sequence[Dict[str, Any]],
) -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
]:
    atk: List[Dict[str, Any]] = []
    ent: List[Dict[str, Any]] = []
    rel: List[Dict[str, Any]] = []

    for item in objects:
        obj_type = str(
            item.get("type", "")
        )

        if obj_type == "attack-pattern":
            atk.append(item)

        elif obj_type == "relationship":
            rel.append(item)

        else:
            ent.append(item)

    return atk, ent, rel


# ============================================================
# RUN ONE FIELDSET
# ============================================================

def run_fieldset(
    *,
    config_name: str,
    config: Dict[str, List[str]],
    objects: Sequence[Dict[str, Any]],
    id2name: Dict[str, str],
    object_map: Dict[str, Dict[str, Any]],
    report_text: str,
    model: SentenceTransformer,
    root_work_dir: Path,
    top_k: int,
    batch_size: int,
) -> Dict[str, Any]:
    print()
    print("=" * 80)
    print(f"FIELDSET: {config_name}")
    print("=" * 80)

    documents, metadatas, field_stats = (
        build_field_documents(
            objects=objects,
            id2name=id2name,
            config=config,
        )
    )

    print(
        f"[INFO] Field vectors to build: "
        f"{len(documents)}"
    )

    db_dir = (
        root_work_dir
        / config_name
        / "mitre_chroma"
    )

    collection_name = "mitre"

    client, collection = build_collection(
        db_dir=db_dir,
        collection_name=collection_name,
        model=model,
        documents=documents,
        metadatas=metadatas,
        batch_size=batch_size,
    )

    chunks = split_cti_chunks(
        report_text,
        SENTENCES_PER_CHUNK,
    )

    raw_field_hits: List[Dict[str, Any]] = []
    resolved_hits: List[Dict[str, Any]] = []
    chunk_results: List[Dict[str, Any]] = []

    for chunk_index, chunk in enumerate(chunks):
        hits = query_chunk(
            chunk=chunk,
            model=model,
            collection=collection,
            top_k=top_k,
        )

        raw_field_hits.extend(hits)

        resolved_for_chunk: List[Dict[str, Any]] = []

        for hit in hits:
            resolved = resolve_field_hit_to_object(
                hit=hit,
                object_map=object_map,
                chunk_index=chunk_index,
                chunk_text=chunk,
            )

            resolved_hits.append(resolved)
            resolved_for_chunk.append(resolved)

        chunk_results.append(
            {
                "chunk_index": chunk_index,
                "chunk": chunk,
                "top_k_fields": resolved_for_chunk,
            }
        )

    unique_objects = dedupe_original_objects(
        resolved_hits
    )

    atk, ent, rel = classify_objects(
        unique_objects
    )

    final_atk = atk[:top_k]
    final_ent = ent[:top_k]
    final_rel = rel[:top_k]

    expected_ids = [
        technique_id
        for technique_id, _
        in FIGURE11_EXPECTED
    ]

    actual_ids = [
        str(
            item.get(
                "external_id",
                "",
            )
        )
        for item in final_atk
    ]

    expected_set = set(expected_ids)
    actual_set = set(actual_ids)

    comparison = {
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
                "technique_id": item.get(
                    "external_id",
                    "",
                ),
                "name": item.get(
                    "name",
                    "",
                ),
            }
            for item in final_atk
        ],
        "matched_count": len(
            expected_set & actual_set
        ),
        "same_set": (
            expected_set == actual_set
        ),
        "exact_same_order": (
            expected_ids == actual_ids
        ),
    }

    print()
    print(
        "[FINAL ATTACK PATTERNS "
        "— field→object→dedupe→classify→atk[:3]]"
    )

    for index, item in enumerate(
        final_atk,
        start=1,
    ):
        print(
            f"  {index}. "
            f"{item.get('external_id')} | "
            f"{item.get('name')} | "
            f"field={item.get('matched_field')} | "
            f"sim={item.get('similarity')}"
        )

    print()
    print("[FIGURE 11 COMPARISON]")
    print(
        f"Matched techniques : "
        f"{comparison['matched_count']}/3"
    )
    print(
        f"Same set           : "
        f"{comparison['same_set']}"
    )
    print(
        f"Exact same order   : "
        f"{comparison['exact_same_order']}"
    )

    result = {
        "config_name": config_name,
        "config": config,
        "field_vector_count": len(documents),
        "field_stats": dict(field_stats),
        "collection_count": collection.count(),
        "chunk_count": len(chunks),
        "raw_field_hits_count": len(
            raw_field_hits
        ),
        "resolved_field_hits_count": len(
            resolved_hits
        ),
        "unique_original_objects_count": len(
            unique_objects
        ),
        "chunk_results": chunk_results,
        "unique_objects": unique_objects,
        "attack_patterns_final": final_atk,
        "entities_final": final_ent,
        "relationships_final": final_rel,
        "figure11_comparison": comparison,
    }

    # Close references before next config cleanup / exit.
    del collection
    del client

    return result


# ============================================================
# MAIN
# ============================================================

def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Compare thesis-style field-level MITRE ATT&CK retrieval "
            "across the full 5-object-type database while preserving "
            "the legacy 2-sentence chunking and Figure-11-style "
            "post-retrieval classification."
        )
    )

    parser.add_argument(
        "--attack",
        default="enterprise-attack-18.1.json",
        help="Path to enterprise-attack-18.1.json",
    )

    parser.add_argument(
        "--file",
        default=r"data\thesis_report.txt",
        help="Path to thesis_report.txt",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=DEFAULT_TOP_K,
        help="Top-k FIELD hits per CTI chunk (default: 3)",
    )

    parser.add_argument(
        "--batch-size",
        type=int,
        default=32,
        help="Embedding batch size (default: 32)",
    )

    parser.add_argument(
        "--only",
        default="",
        help=(
            "Optional comma-separated fieldset names. "
            "Default: run F1, F2, F3."
        ),
    )

    parser.add_argument(
        "--work-dir",
        default="thesis_fieldlevel_full_db_replay",
        help=(
            "Isolated work directory. "
            "Current attack_rag_db / mitre_chroma are untouched."
        ),
    )

    parser.add_argument(
        "--output",
        default=r"output\thesis_fieldlevel_full_db_comparison.json",
        help="Output JSON path",
    )

    parser.add_argument(
        "--keep-work-dir",
        action="store_true",
        help="Keep isolated Chroma DBs after finishing",
    )

    args = parser.parse_args()

    attack_path = Path(
        args.attack
    ).resolve()

    report_path = Path(
        args.file
    ).resolve()

    work_dir = Path(
        args.work_dir
    ).resolve()

    output_path = Path(
        args.output
    ).resolve()

    if not attack_path.exists():
        raise FileNotFoundError(
            f"ATT&CK file not found: {attack_path}"
        )

    if not report_path.exists():
        raise FileNotFoundError(
            f"CTI report not found: {report_path}"
        )

    if work_dir.exists():
        print(
            f"[RESET] Removing old work dir: "
            f"{work_dir}"
        )
        shutil.rmtree(work_dir)

    work_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    print(
        f"[LOAD] ATT&CK: {attack_path}"
    )

    objects, id2name = load_attack_bundle(
        attack_path
    )

    object_map = {
        str(obj.get("id", "")): obj
        for obj in objects
        if obj.get("id")
    }

    type_stats = Counter(
        str(obj.get("type", ""))
        for obj in objects
    )

    print(
        f"[LOAD] Active objects: "
        f"{len(objects)}"
    )
    print(
        json.dumps(
            dict(type_stats),
            ensure_ascii=False,
            indent=2,
        )
    )

    report_text = report_path.read_text(
        encoding="utf-8",
        errors="replace",
    )

    chunks = split_cti_chunks(
        report_text,
        SENTENCES_PER_CHUNK,
    )

    print(
        f"[LOAD] Legacy 2-sentence chunks: "
        f"{len(chunks)}"
    )

    print(
        f"[LOAD] Embedding model: "
        f"{MODEL_NAME}"
    )

    model = SentenceTransformer(
        MODEL_NAME
    )

    selected = FIELDSET_CONFIGS

    if args.only.strip():
        requested = {
            item.strip()
            for item
            in args.only.split(",")
            if item.strip()
        }

        unknown = (
            requested
            - set(FIELDSET_CONFIGS)
        )

        if unknown:
            raise ValueError(
                "Unknown fieldset(s): "
                + ", ".join(
                    sorted(unknown)
                )
            )

        selected = {
            name: config
            for name, config
            in FIELDSET_CONFIGS.items()
            if name in requested
        }

    results: List[Dict[str, Any]] = []

    for config_name, config in selected.items():
        result = run_fieldset(
            config_name=config_name,
            config=config,
            objects=objects,
            id2name=id2name,
            object_map=object_map,
            report_text=report_text,
            model=model,
            root_work_dir=work_dir,
            top_k=args.top_k,
            batch_size=args.batch_size,
        )

        results.append(result)

    payload = {
        "mode": (
            "thesis-field-level-full-db-legacy-chunker"
        ),
        "embedding_model": MODEL_NAME,
        "normalized_embeddings": True,
        "distance_metric": "cosine",
        "query_scope": (
            "all field vectors across five MITRE object types"
        ),
        "sentences_per_chunk": SENTENCES_PER_CHUNK,
        "top_k_fields_per_chunk": args.top_k,
        "post_retrieval_flow": (
            "field hit -> original object -> dedupe original objects "
            "-> classify -> attack_patterns[:top_k]"
        ),
        "attack_file": str(attack_path),
        "report_file": str(report_path),
        "active_object_type_counts": dict(type_stats),
        "figure11_expected": [
            {
                "technique_id": tid,
                "name": name,
            }
            for tid, name
            in FIGURE11_EXPECTED
        ],
        "results": results,
    }

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("=" * 80)
    print("COMPARISON SUMMARY")
    print("=" * 80)

    for result in results:
        cmp = result[
            "figure11_comparison"
        ]

        print(
            f"{result['config_name']:<32} "
            f"match={cmp['matched_count']}/3 | "
            f"same_set={cmp['same_set']} | "
            f"exact_order={cmp['exact_same_order']} | "
            f"vectors={result['field_vector_count']}"
        )

    print()
    print(
        f"[OK] Saved comparison: "
        f"{output_path}"
    )

    if args.keep_work_dir:
        print(
            f"[KEEP] Work dir: "
            f"{work_dir}"
        )
    else:
        try:
            shutil.rmtree(
                work_dir
            )
            print(
                f"[CLEAN] Removed work dir: "
                f"{work_dir}"
            )
        except Exception as exc:
            print(
                f"[WARN] Could not remove work dir: "
                f"{exc}"
            )


if __name__ == "__main__":
    main()
