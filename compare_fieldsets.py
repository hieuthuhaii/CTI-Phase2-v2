import argparse
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

import numpy as np
from sentence_transformers import SentenceTransformer


MODEL_NAME = "all-MiniLM-L6-v2"

FIGURE11_EXPECTED = {
    "T1036.003": "Rename Legitimate Utilities",
    "T1569.002": "Service Execution",
    "T1543.003": "Windows Service",
}

FIELDSET_CONFIGS = {
    "A_description": {
        "mode": "separate",
        "fields": ["description"],
    },
    "B_name_description": {
        "mode": "separate",
        "fields": ["name", "description"],
    },
    "C_name_description_tactics": {
        "mode": "separate",
        "fields": ["name", "description", "tactics"],
    },
    "D_name_description_tactics_platforms": {
        "mode": "separate",
        "fields": ["name", "description", "tactics", "platforms"],
    },
    "E_externalid_name_description_tactics_platforms": {
        "mode": "separate",
        "fields": [
            "external_id",
            "name",
            "description",
            "tactics",
            "platforms",
        ],
    },
    # This reproduces the historical sourcebuild.py text shape
    # visible in the Figure 11 screenshot.
    "F_legacy_composite_fig11": {
        "mode": "composite",
        "fields": [
            "external_id",
            "name",
            "description",
            "tactics",
            "platforms",
        ],
    },
}


def clean_text(value: Any) -> str:
    if value is None:
        return ""

    text = str(value)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"https?://\S+", " ", text)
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


def get_tactics(obj: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for phase in obj.get("kill_chain_phases", []) or []:
        if not isinstance(phase, dict):
            continue
        phase_name = phase.get("phase_name")
        if phase_name:
            value = str(phase_name).replace("-", " ").title()
            if value not in values:
                values.append(value)
    return values


def get_platforms(obj: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for item in obj.get("x_mitre_platforms", []) or []:
        value = str(item).strip()
        if value and value not in values:
            values.append(value)
    return values


def stringify(values: Iterable[Any]) -> str:
    return ", ".join(
        str(value).strip()
        for value in values
        if str(value).strip()
    )


def field_values(obj: Dict[str, Any]) -> Dict[str, str]:
    return {
        "external_id": get_external_id(obj),
        "name": clean_text(obj.get("name", "")),
        "description": clean_text(obj.get("description", "")),
        "tactics": stringify(get_tactics(obj)),
        "platforms": stringify(get_platforms(obj)),
    }


def load_attack_patterns(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects", [])
    if not isinstance(objects, list):
        raise ValueError("Invalid ATT&CK bundle: objects must be a list")

    output: List[Dict[str, Any]] = []

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") is True:
            continue
        if obj.get("x_mitre_deprecated") is True:
            continue
        output.append(obj)

    return output


def prepare_report_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\u00a0", " ")

    text = re.sub(
        r"^\s*=+\s*EXTRACTED_TEXT\s*=+\s*$",
        "",
        text,
        flags=re.MULTILINE | re.IGNORECASE,
    )

    text = re.sub(
        r"\s+-\s+(?=[A-Z0-9])",
        "\n- ",
        text,
    )

    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)

    return text.strip()


def split_sentences(text: str) -> List[str]:
    text = prepare_report_text(text)
    units: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        line = re.sub(
            r"^(?:[-*•]+|\d+[.)])\s*",
            "",
            line,
        ).strip()

        if not line:
            continue

        parts = re.split(
            r"(?<=[.!?])[\"')\]]*\s+(?=[A-Z0-9\"'(\[])",
            re.sub(r"\s+", " ", line).strip(),
        )

        for part in parts:
            part = part.strip()
            if part:
                units.append(part)

    return units


def split_chunks(text: str, per_chunk: int = 2) -> List[str]:
    sentences = split_sentences(text)
    chunks: List[str] = []

    for index in range(0, len(sentences), per_chunk):
        chunk = " ".join(
            sentences[index:index + per_chunk]
        ).strip()
        if chunk:
            chunks.append(chunk)

    return chunks


def build_documents(
    attack_patterns: Sequence[Dict[str, Any]],
    config: Dict[str, Any],
    legacy_desc_limit: int = 1200,
) -> Tuple[List[str], List[Dict[str, Any]]]:
    documents: List[str] = []
    metadata: List[Dict[str, Any]] = []

    mode = config["mode"]
    fields = config["fields"]

    for obj in attack_patterns:
        values = field_values(obj)
        external_id = values["external_id"]
        name = values["name"]

        if mode == "separate":
            for field in fields:
                text = values.get(field, "").strip()
                if not text:
                    continue

                documents.append(text)
                metadata.append(
                    {
                        "object_id": obj.get("id"),
                        "external_id": external_id,
                        "name": name,
                        "field": field,
                    }
                )

        elif mode == "composite":
            desc = values["description"][:legacy_desc_limit]

            text = (
                f"{external_id} {name}. "
                f"{desc} "
                f"Tactics: {values['tactics']}. "
                f"Platforms: {values['platforms']}"
            ).strip()

            documents.append(text)
            metadata.append(
                {
                    "object_id": obj.get("id"),
                    "external_id": external_id,
                    "name": name,
                    "field": "composite",
                }
            )

        else:
            raise ValueError(f"Unsupported mode: {mode}")

    return documents, metadata


def encode(
    model: SentenceTransformer,
    texts: Sequence[str],
    batch_size: int,
) -> np.ndarray:
    vectors = model.encode(
        list(texts),
        batch_size=batch_size,
        show_progress_bar=True,
        normalize_embeddings=True,
    )
    return np.asarray(vectors, dtype=np.float32)


def retrieve(
    chunk_vectors: np.ndarray,
    doc_vectors: np.ndarray,
    metadata: Sequence[Dict[str, Any]],
    chunks: Sequence[str],
    top_k: int,
) -> List[Dict[str, Any]]:
    scores = np.matmul(chunk_vectors, doc_vectors.T)
    hits: List[Dict[str, Any]] = []

    for chunk_index in range(scores.shape[0]):
        row = scores[chunk_index]
        k = min(top_k, len(row))

        indices = np.argpartition(-row, kth=k - 1)[:k]
        indices = indices[np.argsort(-row[indices])]

        for rank, doc_index in enumerate(indices, start=1):
            doc_index = int(doc_index)
            meta = metadata[doc_index]

            hits.append(
                {
                    "chunk_index": chunk_index,
                    "rank": rank,
                    "similarity": float(row[doc_index]),
                    "query_chunk": chunks[chunk_index],
                    "object_id": meta.get("object_id"),
                    "external_id": meta.get("external_id"),
                    "name": meta.get("name"),
                    "matched_field": meta.get("field"),
                }
            )

    return hits


def aggregate_objects(
    hits: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    by_object: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for hit in hits:
        key = str(
            hit.get("object_id")
            or hit.get("external_id")
            or hit.get("name")
            or ""
        )

        if not key:
            continue

        if key not in by_object:
            by_object[key] = {
                "object_id": hit.get("object_id"),
                "external_id": hit.get("external_id"),
                "name": hit.get("name"),
                "best_similarity": hit.get("similarity"),
                "first_chunk": hit.get("chunk_index"),
                "first_rank": hit.get("rank"),
                "match_count": 1,
                "matches": [dict(hit)],
            }
            order.append(key)
            continue

        item = by_object[key]
        item["match_count"] += 1
        item["matches"].append(dict(hit))

        sim = hit.get("similarity")
        if (
            sim is not None
            and (
                item.get("best_similarity") is None
                or sim > item["best_similarity"]
            )
        ):
            item["best_similarity"] = sim

    return [by_object[key] for key in order]


def globally_rank_objects(
    aggregated: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    return sorted(
        aggregated,
        key=lambda item: float(
            item.get("best_similarity", float("-inf"))
        ),
        reverse=True,
    )


def expected_summary(
    aggregated: Sequence[Dict[str, Any]],
    global_ranked: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    first_seen_positions = {
        item.get("external_id"): index + 1
        for index, item in enumerate(aggregated)
    }

    global_positions = {
        item.get("external_id"): index + 1
        for index, item in enumerate(global_ranked)
    }

    result: Dict[str, Any] = {}

    for technique_id, name in FIGURE11_EXPECTED.items():
        matched = next(
            (
                item
                for item in aggregated
                if item.get("external_id") == technique_id
            ),
            None,
        )

        result[technique_id] = {
            "name": name,
            "retrieved_anywhere": matched is not None,
            "first_seen_position": first_seen_positions.get(technique_id),
            "global_similarity_position": global_positions.get(technique_id),
            "best_similarity": (
                matched.get("best_similarity")
                if matched
                else None
            ),
        }

    return result


def run_one_config(
    *,
    name: str,
    config: Dict[str, Any],
    attack_patterns: Sequence[Dict[str, Any]],
    chunks: Sequence[str],
    chunk_vectors: np.ndarray,
    model: SentenceTransformer,
    top_k: int,
    batch_size: int,
) -> Dict[str, Any]:
    print()
    print("=" * 78)
    print(f"CONFIG: {name}")
    print("=" * 78)

    documents, metadata = build_documents(
        attack_patterns,
        config,
    )

    print(f"[INFO] Vector documents: {len(documents)}")

    doc_vectors = encode(
        model,
        documents,
        batch_size=batch_size,
    )

    hits = retrieve(
        chunk_vectors=chunk_vectors,
        doc_vectors=doc_vectors,
        metadata=metadata,
        chunks=chunks,
        top_k=top_k,
    )

    aggregated = aggregate_objects(hits)
    global_ranked = globally_rank_objects(aggregated)

    first3 = aggregated[:3]
    global_top3 = global_ranked[:3]

    expected = expected_summary(
        aggregated,
        global_ranked,
    )

    print()
    print("[FIGURE-11 EXPECTED]")
    for technique_id, info in expected.items():
        print(
            f"  {technique_id} | "
            f"{info['name']} | "
            f"retrieved={info['retrieved_anywhere']} | "
            f"first_seen={info['first_seen_position']} | "
            f"global_rank={info['global_similarity_position']} | "
            f"best_similarity={info['best_similarity']}"
        )

    print()
    print("[FIRST 3 UNIQUE ATTACK-PATTERNS]")
    for index, item in enumerate(first3, start=1):
        print(
            f"  {index}. "
            f"{item.get('external_id')} | "
            f"{item.get('name')} | "
            f"best_similarity={item.get('best_similarity'):.4f}"
        )

    print()
    print("[GLOBAL BEST-SIMILARITY TOP 3]")
    for index, item in enumerate(global_top3, start=1):
        print(
            f"  {index}. "
            f"{item.get('external_id')} | "
            f"{item.get('name')} | "
            f"best_similarity={item.get('best_similarity'):.4f}"
        )

    expected_ids = set(FIGURE11_EXPECTED)
    first3_ids = {item.get("external_id") for item in first3}
    global_ids = {item.get("external_id") for item in global_top3}

    return {
        "config": name,
        "definition": config,
        "vector_document_count": len(documents),
        "chunk_count": len(chunks),
        "raw_hit_count": len(hits),
        "unique_object_count": len(aggregated),
        "figure11_expected": expected,
        "first3": first3,
        "global_top3": global_top3,
        "first3_exact_match_count": len(expected_ids & first3_ids),
        "global_top3_exact_match_count": len(expected_ids & global_ids),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Compare possible MITRE ATT&CK field-set configurations "
            "against the same CTI report and Figure 11."
        )
    )

    parser.add_argument(
        "--attack",
        default="enterprise-attack-18.1.json",
        help="MITRE ATT&CK Enterprise JSON path.",
    )

    parser.add_argument(
        "--file",
        default=r"data\thesis_report.txt",
        help="CTI report path.",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=3,
        help="Top-k vector documents per 2-sentence chunk.",
    )

    parser.add_argument(
        "--batch-size",
        type=int,
        default=64,
        help="SentenceTransformer embedding batch size.",
    )

    parser.add_argument(
        "--only",
        default="",
        help="Optional comma-separated config names to run.",
    )

    parser.add_argument(
        "--output",
        default=r"output\fieldset_comparison.json",
        help="JSON result path.",
    )

    args = parser.parse_args()

    attack_path = Path(args.attack).resolve()
    report_path = Path(args.file).resolve()
    output_path = Path(args.output).resolve()

    if not attack_path.exists():
        raise FileNotFoundError(
            f"ATT&CK file not found: {attack_path}"
        )

    if not report_path.exists():
        raise FileNotFoundError(
            f"CTI report not found: {report_path}"
        )

    print(f"[LOAD] ATT&CK: {attack_path}")
    attack_patterns = load_attack_patterns(attack_path)
    print(f"[LOAD] Active attack-patterns: {len(attack_patterns)}")

    report_text = report_path.read_text(
        encoding="utf-8",
        errors="replace",
    )

    chunks = split_chunks(
        report_text,
        per_chunk=2,
    )

    print(f"[LOAD] CTI chunks (2 sentences): {len(chunks)}")

    print(f"[LOAD] Embedding model: {MODEL_NAME}")
    model = SentenceTransformer(MODEL_NAME)

    print("[EMBED] Encoding CTI chunks once...")
    chunk_vectors = encode(
        model,
        chunks,
        batch_size=args.batch_size,
    )

    selected = FIELDSET_CONFIGS

    if args.only.strip():
        requested = {
            value.strip()
            for value in args.only.split(",")
            if value.strip()
        }

        unknown = requested - set(FIELDSET_CONFIGS)
        if unknown:
            raise ValueError(
                "Unknown configuration(s): "
                + ", ".join(sorted(unknown))
            )

        selected = {
            key: value
            for key, value in FIELDSET_CONFIGS.items()
            if key in requested
        }

    results = []

    for name, config in selected.items():
        result = run_one_config(
            name=name,
            config=config,
            attack_patterns=attack_patterns,
            chunks=chunks,
            chunk_vectors=chunk_vectors,
            model=model,
            top_k=args.top_k,
            batch_size=args.batch_size,
        )
        results.append(result)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    payload = {
        "embedding_model": MODEL_NAME,
        "report": str(report_path),
        "attack_file": str(attack_path),
        "top_k_per_chunk": args.top_k,
        "chunk_count": len(chunks),
        "figure11_expected": FIGURE11_EXPECTED,
        "results": results,
    }

    output_path.write_text(
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("=" * 78)
    print("COMPARISON SUMMARY")
    print("=" * 78)

    for item in results:
        print(
            f"{item['config']:<48} "
            f"first3_match={item['first3_exact_match_count']}/3 | "
            f"global_top3_match={item['global_top3_exact_match_count']}/3"
        )

    print()
    print(f"[OK] Saved: {output_path}")


if __name__ == "__main__":
    main()
