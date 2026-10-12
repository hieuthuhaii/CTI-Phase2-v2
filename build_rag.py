import json
from collections import Counter
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

# ==========================
# CONFIG
# ==========================
BASE_DIR = Path(__file__).resolve().parent
INPUT_DIR = BASE_DIR / "attack_rag_db"
DB_DIR = BASE_DIR / "mitre_chroma"

MODEL_NAME = "all-MiniLM-L6-v2"
COLLECTION_NAME = "mitre"

# Table-5-oriented setup:
# - sourcebuild.py already creates ONE document per selected MITRE field.
# - this script embeds each field document independently.
# - cosine is used explicitly for semantic similarity.
CHROMA_SPACE = "cosine"
NORMALIZE_EMBEDDINGS = True

# SentenceTransformer encoding batch size and Chroma insertion batch size.
EMBED_BATCH_SIZE = 64
CHROMA_BATCH_SIZE = 1000

# Recreate only the target collection. Other collections in the same
# persistent Chroma directory are left untouched.
RESET_COLLECTION = True

# ---------------------------------------------------------------------------
# Field-side token safety (mirror of the token-aware chunking in rag.py)
# SentenceTransformer silently truncates every input to max_seq_length tokens
# (256 for all-MiniLM-L6-v2). The old sourcebuild.py capped descriptions at 1200
# CHARACTERS, which is not 1200 tokens: on the 21 real chunks the tokenizer gave
# 4.24 chars/token, so ~23% of attack-pattern descriptions (10-46% depending on
# tokenizer variance) exceeded the limit and lost their tail without any warning.
# Here every field text is counted with the real tokenizer and, if too long, cut
# at a SENTENCE boundary so the stored document is exactly what was embedded.
# ---------------------------------------------------------------------------
FIT_FIELDS_TO_MODEL = True
FIELD_TOKEN_MARGIN = 0   # tokens kept free below max_seq_length (count already includes [CLS]/[SEP])

# What to do with a field text that does not fit the model window:
#   "segment"  keep ALL of it: split at sentence boundaries into balanced
#              segments, each its own vector (object_id::field::seg0, ::seg1 ...)
#              with metadata.segment_index / segment_count. Retrieval still maps
#              every segment back to metadata.object_id and deduplicates there.
#   "truncate" keep only the leading sentences that fit (the tail is lost).
#              Ablation baseline ONLY: "segment" never falls back to it.
LONG_FIELD_MODE = "segment"


# ==========================
# HELPERS
# ==========================
def safe_metadata(meta: dict, file_name: str) -> dict:
    """
    Convert metadata to Chroma-compatible scalar values.

    Important fields produced by the new sourcebuild.py are preserved:
      - id          : unique FIELD/vector id
      - object_id   : original MITRE STIX object id
      - type        : attack-pattern / malware / intrusion-set / tool / relationship
      - field_name  : name / description / tactics / ...

    Lists such as tactics/platforms/aliases are stored as comma-separated
    strings because Chroma metadata must use scalar values on many versions.
    """
    if not isinstance(meta, dict):
        meta = {}

    clean = {}

    for key, value in meta.items():
        if value is None:
            continue

        if isinstance(value, list):
            if not value:
                continue
            clean[key] = ", ".join(str(x) for x in value)

        elif isinstance(value, (str, int, float, bool)):
            clean[key] = value

        else:
            clean[key] = str(value)

    # Force the fields needed by rag.py for field -> original-object mapping.
    clean["source_file"] = file_name
    clean["type"] = str(clean.get("type", "unknown"))
    clean["field_name"] = str(clean.get("field_name", "unknown"))
    clean["object_id"] = str(clean.get("object_id", ""))
    clean["doc_name"] = str(clean.get("name", file_name))

    return clean


def validate_field_record(obj: dict, file_path: Path):
    """
    Validate the minimum structure expected from the field-level sourcebuild.py.

    Returns:
        (text, clean_metadata, vector_id)
    """
    if not isinstance(obj, dict):
        raise ValueError("record is not a JSON object")

    text = str(obj.get("text", "")).strip()
    if not text:
        raise ValueError("missing/empty 'text'")

    raw_meta = obj.get("metadata", {})
    if not isinstance(raw_meta, dict):
        raise ValueError("'metadata' is not an object")

    clean_meta = safe_metadata(raw_meta, file_path.name)

    vector_id = str(raw_meta.get("id", "")).strip()
    object_id = str(raw_meta.get("object_id", "")).strip()
    field_name = str(raw_meta.get("field_name", "")).strip()

    if not vector_id:
        raise ValueError("missing metadata.id (unique field/vector id)")

    if not object_id:
        raise ValueError("missing metadata.object_id (original MITRE object id)")

    if not field_name:
        raise ValueError("missing metadata.field_name")

    return text, clean_meta, vector_id


def load_field_documents(input_dir: Path):
    """
    Read all field-level JSON documents generated by sourcebuild.py.

    One JSON file = one semantic field = one embedding vector.
    """
    if not input_dir.exists():
        raise FileNotFoundError(
            f"Input directory not found: {input_dir}\n"
            "Run sourcebuild.py first."
        )

    docs = []
    metas = []
    ids = []

    seen_ids = set()
    type_stats = Counter()
    field_stats = Counter()
    error_count = 0

    files = sorted(
        p for p in input_dir.rglob("*.json")
        if p.name != "summary.json"
    )

    for path in files:
        try:
            with path.open("r", encoding="utf-8") as f:
                obj = json.load(f)

            text, meta, vector_id = validate_field_record(obj, path)

            if vector_id in seen_ids:
                raise ValueError(f"duplicate metadata.id: {vector_id}")

            seen_ids.add(vector_id)
            docs.append(text)
            metas.append(meta)
            ids.append(vector_id)

            object_type = meta.get("type", "unknown")
            field_name = meta.get("field_name", "unknown")
            type_stats[object_type] += 1
            field_stats[f"{object_type}.{field_name}"] += 1

        except Exception as exc:
            error_count += 1
            print(f"[ERROR] {path}: {exc}")

    return docs, metas, ids, type_stats, field_stats, error_count


def recreate_collection(client):
    """Create a clean cosine collection for the field-level MITRE vectors."""
    if RESET_COLLECTION:
        try:
            client.delete_collection(COLLECTION_NAME)
            print(f"[CHROMA] Deleted old collection: {COLLECTION_NAME}")
        except Exception:
            # Collection may not exist yet.
            pass

    try:
        collection = client.create_collection(
            name=COLLECTION_NAME,
            metadata={
                "hnsw:space": CHROMA_SPACE,
                "embedding_model": MODEL_NAME,
                "embedding_strategy": "field-level",
                "dedup_key": "object_id",
            },
        )
    except Exception:
        if RESET_COLLECTION:
            raise
        collection = client.get_collection(COLLECTION_NAME)

    return collection


# ==========================
# MAIN
# ==========================
# ==========================
# TOKEN-AWARE FIELD FITTING
# ==========================
import re

_FIT_ABBR_SENTINEL = "\u0001"
_FIT_ABBR_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:e\.g|i\.e|etc|vs|Mr|Mrs|Ms|Dr|Prof|Fig|Inc|Ltd)\."
    r"|(?<![A-Za-z0-9])No\.(?=\s*\d)"
)


def _split_sentences_for_fit(text):
    """Sentence split that does not break on common abbreviations (e.g., i.e., Inc.)."""
    protected = _FIT_ABBR_RE.sub(lambda m: m.group(0)[:-1] + _FIT_ABBR_SENTINEL, text)
    protected = re.sub(
        r'([.!?]+["\'\u201d\u2019)\]]*)\s+(?=(?:["\'\u201c\u2018(\[]*)[A-Z0-9])',
        r"\1\n",
        protected,
    )
    return [
        part.replace(_FIT_ABBR_SENTINEL, ".").strip()
        for part in protected.split("\n")
        if part.strip()
    ]


def count_model_tokens(model, text):
    """Exact token count (with special tokens) using the embedding model's tokenizer."""
    encoded = model.tokenizer(
        str(text or ""),
        add_special_tokens=True,
        truncation=False,
        return_attention_mask=False,
        return_token_type_ids=False,
    )
    return len(encoded["input_ids"])


def fit_text_to_model(model, text, limit):
    """
    Return (fitted_text, token_count, mode, original_token_count).

    mode: "none"      text already fits
          "sentences" cut after the last whole sentence that fits
          "words"     the first sentence alone is too long: cut on a word boundary
    """
    original = count_model_tokens(model, text)
    if original <= limit:
        return text, original, "none", original

    kept = []
    for sentence in _split_sentences_for_fit(text):
        candidate = " ".join(kept + [sentence])
        if count_model_tokens(model, candidate) <= limit:
            kept.append(sentence)
        else:
            break

    if kept:
        fitted = " ".join(kept)
        return fitted, count_model_tokens(model, fitted), "sentences", original

    words = text.split()
    low, high, best = 1, len(words), 1
    while low <= high:
        middle = (low + high) // 2
        if count_model_tokens(model, " ".join(words[:middle])) <= limit:
            best, low = middle, middle + 1
        else:
            high = middle - 1
    fitted = " ".join(words[:best])
    return fitted, count_model_tokens(model, fitted), "words", original


def _greedy_pack(counts, cap):
    """Contiguous groups of sentence indices whose token sums stay <= cap."""
    groups, current, used = [], [], 0
    for index, tokens in enumerate(counts):
        if current and used + tokens > cap:
            groups.append(current)
            current, used = [], 0
        current.append(index)
        used += tokens
    if current:
        groups.append(current)
    return groups


def _balanced_pack(counts, cap):
    """
    Same number of segments as greedy packing, but with the smallest possible
    largest segment. Greedy packing fills early segments to the brim and leaves
    a tiny orphan tail (a 13-token vector matches almost anything sharply);
    on the MITRE descriptions it produced 41 segments under 40 tokens, balanced
    packing produced none.
    """
    segment_count = len(_greedy_pack(counts, cap))
    low, high = max(counts), cap
    while low < high:
        middle = (low + high) // 2
        if len(_greedy_pack(counts, middle)) <= segment_count:
            high = middle
        else:
            low = middle + 1
    return _greedy_pack(counts, low)


# Counters for the build report (reset by prepare_documents).
_SEGMENT_EVENTS = Counter()


def _count_without_special(model, text):
    return count_model_tokens(model, text) - 2


def _slice_unbroken_text(model, text, cap):
    """
    Split ONE unbroken string (no whitespace: a base64 blob, a very long path,
    a run of hex) into pieces of at most `cap` tokens whose concatenation is
    EXACTLY `text`.

    This is tokenizer-id slicing translated back to the original characters via
    the tokenizer's offset mapping. Decoding ids is not used: the uncased
    MiniLM tokenizer would return lower-cased, re-spaced text, i.e. different
    content. Slow tokenizers without offsets fall back to character slicing.
    Nothing is ever dropped.
    """
    if len(text) <= 1 or _count_without_special(model, text) <= cap:
        return [text]

    cap = max(1, cap)
    boundaries = None
    try:
        encoded = model.tokenizer(
            text,
            add_special_tokens=False,
            truncation=False,
            return_offsets_mapping=True,
            return_attention_mask=False,
            return_token_type_ids=False,
        )
        offsets = encoded["offset_mapping"]
        if offsets and len(offsets) == len(encoded["input_ids"]):
            starts = [0] + [offsets[i][0] for i in range(cap, len(offsets), cap)] + [len(text)]
            if all(a < b for a, b in zip(starts, starts[1:])):
                boundaries = starts
    except Exception:
        boundaries = None

    if boundaries is None:
        total = max(1, _count_without_special(model, text))
        pieces_needed = max(2, -(-total // cap))
        step = max(1, -(-len(text) // pieces_needed))
        boundaries = list(range(0, len(text), step)) + [len(text)]

    pieces = []
    for start, end in zip(boundaries, boundaries[1:]):
        piece = text[start:end]
        if _count_without_special(model, piece) <= cap:
            pieces.append(piece)
        elif len(piece) <= 1:
            pieces.append(piece)          # a single character cannot be split further
        else:
            # Re-tokenising a piece can differ at its edges: cut it again, smaller.
            _SEGMENT_EVENTS["slices_retried"] += 1
            pieces.extend(_slice_unbroken_text(model, piece, max(1, cap - max(1, cap // 8))))
    return pieces


def _split_oversized_unit(model, unit, cap):
    """
    One sentence longer than the window, split WITHOUT dropping anything:
      1. on word boundaries;
      2. a single word still longer than the window -> tokenizer slicing.
    """
    pieces, current = [], []

    def flush():
        if current:
            pieces.append(" ".join(current))
            current.clear()

    for word in unit.split():
        if _count_without_special(model, word) > cap:
            flush()
            _SEGMENT_EVENTS["unbroken_runs_sliced"] += 1
            pieces.extend(_slice_unbroken_text(model, word, cap))
            continue

        candidate = " ".join(current + [word])
        if current and _count_without_special(model, candidate) > cap:
            flush()
        current.append(word)

    flush()
    _SEGMENT_EVENTS["sentences_split_by_words"] += 1
    return pieces


def segment_text_to_model(model, text, limit):
    """
    Return (segments, mode, original_token_count) with NO information loss:

        original field == segment 0 + segment 1 + ... + segment N
        (whitespace aside; verified by prepare_documents)

    mode: "none"      the text fits one vector
          "segmented" split into balanced segments

    Order of splitting: sentence boundaries; a sentence that is still too long
    -> word boundaries; a word that is still too long -> tokenizer slicing.
    There is no truncating fallback anywhere in this function.
    """
    original = count_model_tokens(model, text)
    if original <= limit:
        return [text], "none", original

    cap = limit - 2   # sentence counts below exclude [CLS]/[SEP]
    while cap >= 1:
        units = []
        for sentence in _split_sentences_for_fit(text):
            if _count_without_special(model, sentence) <= cap:
                units.append(sentence)
            else:
                units.extend(_split_oversized_unit(model, sentence, cap))

        counts = [_count_without_special(model, unit) for unit in units]
        groups = _balanced_pack(counts, cap)
        segments = [" ".join(units[i] for i in group) for group in groups]

        if all(count_model_tokens(model, segment) <= limit for segment in segments):
            return segments, ("segmented" if len(segments) > 1 else "none"), original

        # The tokenizer joined units differently than the sum of their parts:
        # leave more room and re-pack. Every pass keeps ALL the text.
        _SEGMENT_EVENTS["repacked"] += 1
        cap -= 4

    raise ValueError("Cannot segment text into the model window without loss")


def prepare_documents(model, docs, metas, ids):
    """
    Make every vector fit the model window.

    LONG_FIELD_MODE == "segment"  : over-long fields become several vectors
    LONG_FIELD_MODE == "truncate" : over-long fields keep their leading sentences
    Returns (docs, metas, ids, report); the lists can be longer than the input.
    """
    if LONG_FIELD_MODE not in {"segment", "truncate"}:
        raise ValueError(f"Unknown LONG_FIELD_MODE: {LONG_FIELD_MODE!r}")

    max_len = int(getattr(model, "max_seq_length", 256) or 256)
    limit = max(32, max_len - FIELD_TOKEN_MARGIN)
    _SEGMENT_EVENTS.clear()

    out_docs, out_metas, out_ids = [], [], []
    by_field = Counter()
    segment_tokens = []
    created = 0
    segmented_fields = 0
    word_cut = 0
    removed = []

    for text, meta, vector_id in zip(docs, metas, ids):
        if LONG_FIELD_MODE == "segment":
            segments, mode, original = segment_text_to_model(model, text, limit)
        else:
            fitted, _, mode, original = fit_text_to_model(model, text, limit)
            segments = [fitted]
            if mode == "sentences":
                removed.append(original - count_model_tokens(model, fitted))

        if LONG_FIELD_MODE == "segment":
            # Hard guarantee: stop the build rather than silently lose text.
            if re.sub(r"\s+", "", "".join(segments)) != re.sub(r"\s+", "", text):
                raise ValueError(f"Segmentation changed the content of {vector_id}")

        count = len(segments)
        if mode == "segmented":
            segmented_fields += 1
            created += count - 1
            by_field[f"{meta.get('type')}.{meta.get('field_name')}"] += 1
        elif mode == "words":
            word_cut += 1
        elif mode == "sentences":
            by_field[f"{meta.get('type')}.{meta.get('field_name')}"] += 1

        for index, segment in enumerate(segments):
            tokens = count_model_tokens(model, segment)
            new_meta = dict(meta)
            new_meta["embed_tokens"] = int(tokens)
            new_meta["text_fit"] = mode
            new_meta["segment_index"] = index
            new_meta["segment_count"] = count
            new_id = vector_id if count == 1 else f"{vector_id}::seg{index}"
            new_meta["id"] = new_id

            if mode == "segmented":
                segment_tokens.append(tokens)

            out_docs.append(segment)
            out_metas.append(new_meta)
            out_ids.append(new_id)

    if len(out_ids) != len(set(out_ids)):
        raise ValueError("Segmentation produced duplicate vector ids")

    report = {
        "long_field_mode": LONG_FIELD_MODE,
        "model_max_seq_length": max_len,
        "token_limit_used": limit,
        "documents_in": len(docs),
        "vectors_out": len(out_docs),
        "fields_segmented" if LONG_FIELD_MODE == "segment" else "fields_truncated": (
            segmented_fields if LONG_FIELD_MODE == "segment" else sum(by_field.values())
        ),
        "extra_vectors_from_segmentation": created,
        "fields_cut_at_word_boundary": word_cut,
        "sentences_split_by_words": _SEGMENT_EVENTS["sentences_split_by_words"],
        "unbroken_runs_sliced": _SEGMENT_EVENTS["unbroken_runs_sliced"],
        "repack_passes": _SEGMENT_EVENTS["repacked"],
        "content_loss_check": "passed" if LONG_FIELD_MODE == "segment" else "not applicable (truncate mode)",
        "by_field": dict(by_field),
    }
    if segment_tokens:
        report["segment_tokens_min"] = min(segment_tokens)
        report["segment_tokens_mean"] = round(sum(segment_tokens) / len(segment_tokens), 1)
        report["segment_tokens_max"] = max(segment_tokens)
    if removed:
        report["mean_tokens_removed"] = round(sum(removed) / len(removed), 1)
        report["max_tokens_removed"] = max(removed)
    return out_docs, out_metas, out_ids, report


def main():
    print("=" * 70)
    print("MITRE ATT&CK FIELD-LEVEL VECTOR DATABASE BUILDER")
    print("=" * 70)
    print(f"[CONFIG] input_dir             : {INPUT_DIR}")
    print(f"[CONFIG] db_dir                : {DB_DIR}")
    print(f"[CONFIG] collection            : {COLLECTION_NAME}")
    print(f"[CONFIG] model                 : {MODEL_NAME}")
    print(f"[CONFIG] distance              : {CHROMA_SPACE}")
    print(f"[CONFIG] normalize_embeddings  : {NORMALIZE_EMBEDDINGS}")

    # --------------------------
    # LOAD FIELD DOCUMENTS
    # --------------------------
    print("\n[1/4] Loading field-level documents...")
    docs, metas, ids, type_stats, field_stats, error_count = load_field_documents(
        INPUT_DIR
    )

    total = len(docs)
    print(f"[INFO] loaded field documents : {total}")
    print(f"[INFO] invalid/error files     : {error_count}")

    if total == 0:
        raise RuntimeError(
            "No valid field-level documents were loaded. "
            "Run the new sourcebuild.py first and inspect attack_rag_db/."
        )

    print("\n[INFO] field documents by object type:")
    for key in sorted(type_stats):
        print(f"  - {key}: {type_stats[key]}")

    print("\n[INFO] field documents by field:")
    for key in sorted(field_stats):
        print(f"  - {key}: {field_stats[key]}")

    # --------------------------
    # LOAD EMBEDDING MODEL
    # --------------------------
    print("\n[2/4] Loading embedding model...")
    model = SentenceTransformer(MODEL_NAME)

    # --------------------------
    # FIT FIELD TEXT TO THE MODEL WINDOW (no silent truncation)
    # --------------------------
    if FIT_FIELDS_TO_MODEL:
        docs, metas, ids, fit_report = prepare_documents(model, docs, metas, ids)
        total = len(docs)
        print("\n[FIT] field text vs model window")
        for key, value in fit_report.items():
            print(f"  - {key}: {value}")
        DB_DIR.mkdir(parents=True, exist_ok=True)
        with (DB_DIR / "fit_report.json").open("w", encoding="utf-8") as fw:
            json.dump(fit_report, fw, ensure_ascii=False, indent=2)

    # --------------------------
    # CREATE CHROMA COLLECTION
    # --------------------------
    print("\n[3/4] Preparing Chroma collection...")
    DB_DIR.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(DB_DIR))
    collection = recreate_collection(client)

    # --------------------------
    # EMBED + SAVE IN BATCHES
    # --------------------------
    print("\n[4/4] Embedding and saving field vectors...")

    for start in range(0, total, CHROMA_BATCH_SIZE):
        end = min(start + CHROMA_BATCH_SIZE, total)
        batch_docs = docs[start:end]
        batch_metas = metas[start:end]
        batch_ids = ids[start:end]

        embeddings = model.encode(
            batch_docs,
            batch_size=EMBED_BATCH_SIZE,
            show_progress_bar=False,
            normalize_embeddings=NORMALIZE_EMBEDDINGS,
        ).tolist()

        collection.add(
            ids=batch_ids,
            documents=batch_docs,
            metadatas=batch_metas,
            embeddings=embeddings,
        )

        print(f"[SAVE] {end}/{total}")

    saved = collection.count()

    print("\n" + "=" * 70)
    print("DONE")
    print("=" * 70)
    print(f"[DONE] field vectors saved : {saved}")
    print(f"[DONE] collection          : {COLLECTION_NAME}")
    print(f"[DONE] database            : {DB_DIR}")
    print(f"[DONE] embedding strategy  : field-level")
    print(f"[DONE] retrieval dedup key : metadata.object_id")

    if saved != total:
        print(
            f"[WARN] collection.count()={saved} differs from loaded docs={total}. "
            "Inspect Chroma output before continuing."
        )


if __name__ == "__main__":
    main()
