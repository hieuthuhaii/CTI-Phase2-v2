import json
import re
from collections import Counter, OrderedDict
from pathlib import Path

# =====================================
# CONFIG
# =====================================
BASE_DIR = Path(__file__).resolve().parent
CHROMA_DIR = BASE_DIR / "ab_test" / "mitre_chroma_mask"
MITRE_RAW_FILE = BASE_DIR / "enterprise-attack-18.1.json"

MODEL_NAME = "all-MiniLM-L6-v2"
COLLECTION_NAME = "mitre"

# Table 5: CTI report is split into chunks of two sentences and each chunk
# retrieves the Top-k most semantically similar FIELD vectors.
SENTENCES_PER_CHUNK = 2
DEFAULT_TOP_K = 3

# build_rag.py uses normalized embeddings + cosine distance.
NORMALIZE_EMBEDDINGS = True

# Chunk safety. all-MiniLM-L6-v2 commonly exposes max_seq_length=256.
# We read the actual value from the loaded model and keep a small margin so a
# CTI chunk is never silently truncated by the embedding model.
TOKEN_SAFETY_MARGIN = 16

# Known extraction wrapper lines that are pipeline metadata rather than CTI.
# Only these explicit wrappers are removed; normal article headings are kept.
WRAPPER_LINE_RE = re.compile(
    r"^\s*=+\s*(?:EXTRACTED_TEXT|RAW_TEXT|ARTICLE_TEXT|CTI_TEXT)\s*=+\s*$",
    re.IGNORECASE,
)

# Bullet/list markers are treated as sentence-like semantic units. This keeps
# long capability lists from collapsing into one oversized pseudo-sentence.
BULLET_LINE_RE = re.compile(
    r"^\s*(?:[-*•▪◦]|(?:\d+|[A-Za-z])[.)])\s+"
)

# Common abbreviations protected during regex sentence splitting. The dots are
# temporarily masked so constructs such as "e.g. PowerShell" are not split.
COMMON_ABBREVIATIONS = (
    "e.g.", "i.e.", "etc.", "Mr.", "Mrs.", "Ms.", "Dr.", "Prof.",
    "Fig.", "No.", "vs.", "Inc.", "Ltd.",
)

# Implementation extension on top of Table 5:
# if a directly retrieved original object is a STIX relationship, follow
# relationship.target_ref and add the target to the candidate pool ONLY when it
# is an attack-pattern (relationship -> technique). source_ref is deliberately
# NOT expanded: sources are groups, malware, tools, campaigns or defensive
# objects, which say nothing about the report being analysed. Final
# deduplication is still performed by original object ID.
RESOLVE_RELATIONSHIP_REFS = True

# Type a relationship's target_ref must have to be added to the pool.
RESOLVE_TARGET_TYPE = "attack-pattern"

# ---------------------------------------------------------------------------
# Retrieval controls (diagnosed on thesis_report.txt: 54/63 hits were
# relationships, only 2 were attack-patterns, and low-information chunks still
# produced techniques)
# ---------------------------------------------------------------------------
# Minimum cosine similarity for a field hit to be kept. Top-k always returns k
# results, even for chunks with nothing ATT&CK-like ("videos were taken down",
# sim 0.22-0.32), and relationship resolution then turns those junk hits into
# techniques. The diagnostic run was clearly bimodal: junk hits <= 0.32, real
# hits >= 0.51. None = keep every top-k hit (pure Table 5).
MIN_FIELD_SIMILARITY = None

# Searchable fields per object type. Only listed types are restricted; others
# can match any field. A relationship's source_name / target_name /
# relationship_type vectors are short strings repeated thousands of times
# ("uses" x 17,270) and produce exact similarity ties, so hits on them are
# arbitrary (chunk 17 returned three random techniques at an identical 0.216).
RETRIEVAL_FIELDS_BY_TYPE = {"relationship": {"description"}}

# "mixed": Table 5 - one query over the whole collection, top-k per chunk.
# "typed": one query per type in TYPED_RETRIEVAL_TYPES, top-k each, so ATT&CK
#          techniques cannot be crowded out by relationship descriptions.
RETRIEVAL_MODE = "mixed"

# Segment-aware retrieval. A long MITRE field is stored as several segment
# vectors (object::field::seg0, seg1, ...). Top-k must count FIELDS, not
# vectors: three raw hits could all be segments of one field, leaving a single
# field. So each query fetches more raw vectors, collapses them by
# (object_id, field_name) keeping the best segment, then keeps the Top-k unique
# fields. If the first fetch yields fewer than k unique fields it is widened.
SEGMENT_CANDIDATE_MULTIPLIER = 10
SEGMENT_CANDIDATE_MIN = 30
SEGMENT_CANDIDATE_MAX = 400
TYPED_RETRIEVAL_TYPES = ("attack-pattern", "relationship")

# MITRE relationship types allowed to trigger resolution.
#   "uses"            procedure examples of attacker behaviour, written like CTI
#                     prose (16k relationships) -> the reason resolution helps
#   "mitigates"       defensive advice, not evidence of attacker behaviour
#   "detects"         no description, name-only vectors
#   "subtechnique-of" no description, name-only vectors
#   "revoked-by"      versioning link
# None = allow every type.
RESOLVE_RELATIONSHIP_TYPES = {"uses"}

# ---------------------------------------------------------------------------
# Compact LLM context
# ---------------------------------------------------------------------------
# The LLM does not need STIX bookkeeping (created, modified, citations,
# external_references, relationship metadata). Every candidate is reduced to the
# few fields it can actually use, and the whole context obeys a size budget.
#
# Budget (characters, ~3.6 chars/token). With num_ctx=24576 the prompt template
# (~4k tokens), the report (~2-4k), the schema (~1k) and the output (6k) leave
# roughly 28k chars for retrieval context; 24k keeps a margin. Change it with
# CONTEXT_MAX_CHARS or per call: retrieve_context(text, max_chars=...).
CONTEXT_MAX_CHARS = 24000
CONTEXT_DEFINITION_CHARS = 200           # leading sentence(s) of the ATT&CK definition
CONTEXT_EVIDENCE_CHARS = 160             # snippet of the CTI report that matched
CONTEXT_PROCEDURE_CHARS = 170            # relationship (procedure example) text
CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 1

# Named actors in MITRE procedure examples ("FIN7 has used ...") are masked:
# they say nothing about the report and invite hallucinated threat-actor,
# malware or campaign objects.
CONTEXT_MASK_SOURCE = True

# IMPORTANT:
# Top-k applies to FIELD retrieval PER CHUNK, not to the final number of
# ATT&CK techniques/entities/relationships in the report.


# =====================================
# SAFE IMPORT
# =====================================
try:
    import chromadb
    from sentence_transformers import SentenceTransformer
except Exception as exc:
    print("[RAG ERROR] Missing package:", exc)
    print("Install:")
    print("python -m pip install chromadb sentence-transformers")
    raise


# =====================================
# LAZY-LOADED GLOBAL STATE
# =====================================
_model = None
_collection = None
_object_index = None
_name_index = None
_ready_announced = False


def _load_mitre_objects():
    """
    Load the ORIGINAL MITRE ATT&CK STIX bundle and build indexes by object id.

    Field vectors in Chroma contain metadata.object_id. After retrieval, that
    object_id is mapped back to the original MITRE object, matching the flow
    described in Table 5.
    """
    if not MITRE_RAW_FILE.exists():
        raise FileNotFoundError(
            f"MITRE raw file not found: {MITRE_RAW_FILE}\n"
            "Place enterprise-attack-18.1.json next to rag.py."
        )

    with MITRE_RAW_FILE.open("r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects", [])
    object_index = {}
    name_index = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue

        object_id = str(obj.get("id", "")).strip()
        if not object_id:
            continue

        object_index[object_id] = obj

        object_name = str(obj.get("name", "")).strip()
        if object_name:
            name_index[object_id] = object_name

    return object_index, name_index


def _ensure_model_ready():
    """Load the embedding model once (needed by token-aware chunking)."""
    global _model

    if _model is None:
        print("[RAG] Loading embedding model...")
        _model = SentenceTransformer(MODEL_NAME)


def _ensure_ready():
    """Load embedding model, Chroma collection and raw MITRE objects once."""
    global _collection, _object_index, _name_index, _ready_announced

    _ensure_model_ready()

    if _collection is None:
        print("[RAG] Loading Chroma DB...")
        client = chromadb.PersistentClient(path=str(CHROMA_DIR))
        _collection = client.get_collection(COLLECTION_NAME)

        metadata = getattr(_collection, "metadata", None) or {}
        strategy = metadata.get("embedding_strategy")
        if strategy and strategy != "field-level":
            print(
                f"[RAG WARN] Chroma collection reports embedding_strategy={strategy!r}; "
                "expected 'field-level'. Re-run sourcebuild.py and build_rag.py."
            )

    if _object_index is None or _name_index is None:
        print("[RAG] Loading original MITRE ATT&CK objects...")
        _object_index, _name_index = _load_mitre_objects()

    if not _ready_announced:
        print("[RAG] Ready.")
        _ready_announced = True


# =====================================
# TEXT / MITRE HELPERS
# =====================================
def clean_cti_text(text):
    """
    Normalize CTI text before sentence segmentation.

    The function deliberately performs only conservative cleanup:
      - normalize line endings / remove UTF-8 BOM
      - remove known extraction wrapper lines such as ===== EXTRACTED_TEXT =====
      - preserve normal article headings and bullet/list structure
      - collapse excessive blank lines
    """
    text = str(text or "").replace("\ufeff", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    cleaned_lines = []
    for line in text.split("\n"):
        if WRAPPER_LINE_RE.match(line):
            continue
        cleaned_lines.append(line.rstrip())

    cleaned = "\n".join(cleaned_lines).strip()
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned


# The dot of a protected abbreviation is swapped for a private sentinel char and
# swapped back afterwards, so the original text is never altered. Matching is
# case-sensitive and anchored to a word start: the old case-insensitive,
# unanchored version also matched the tail of ordinary words ("systems." ->
# "Ms.", "config." -> "Fig."), which blocked sentence splits and rewrote the
# word as "systeMs." / "conFig.".
_ABBR_SENTINEL = "\u0001"
_ABBREVIATION_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:e\.g|i\.e|etc|vs|Mr|Mrs|Ms|Dr|Prof|Fig|Inc|Ltd)\."
    r"|(?<![A-Za-z0-9])No\.(?=\s*\d)"
)


def _protect_abbreviations(text):
    """Mask the final period of common abbreviations (text is otherwise unchanged)."""
    return _ABBREVIATION_RE.sub(
        lambda m: m.group(0)[:-1] + _ABBR_SENTINEL,
        text,
    )


def _restore_abbreviations(text):
    return text.replace(_ABBR_SENTINEL, ".")


def _split_prose_sentences(text):
    """
    Split prose into sentence-like units while supporting closing quotes/brackets.

    Unlike the legacy regex `(?<=[.!?])\\s+`, this correctly splits examples
    such as:
        ... using "mshta.exe." To establish persistence, ...
    because the sentence-ending quote is consumed with the punctuation.
    """
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    if not text:
        return []

    protected = _protect_abbreviations(text)

    # Keep sentence-ending punctuation/closing quote in the left sentence and
    # insert a sentinel at the following whitespace boundary.
    protected = re.sub(
        r"([.!?]+[\"'”’）)\]]*)\s+",
        r"\1<SENTENCE_BREAK>",
        protected,
    )

    parts = []
    for part in protected.split("<SENTENCE_BREAK>"):
        part = _restore_abbreviations(part).strip()
        if part:
            parts.append(part)

    return parts


# Lower-case words that stay lower-case inside a Title Case heading.
_TITLE_SMALL_WORDS = {
    "a", "an", "and", "as", "at", "by", "for", "from", "in", "into", "of",
    "on", "or", "the", "to", "via", "vs", "with",
}

# Lines that are IoCs/artifacts (IP, hash, URL, domain, file name, defanged
# indicator) must never be mistaken for a heading.
_ARTIFACT_LINE_RE = re.compile(
    r"https?://|hxxps?://|\[\.\]"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b[a-fA-F0-9]{32,64}\b"
    r"|\b[\w-]+\.(?:exe|dll|sys|ps1|cmd|bat|vbs|js|lnk|zip|msi|com|net|org|ru|cn|io)\b",
    re.IGNORECASE,
)


def _looks_like_short_heading(line):
    """
    Conservative heading heuristic; a heading is attached to the next sentence.

    A short line with no final punctuation is NOT enough: hard-wrapped sentence
    fragments, lead-in clauses and IoC lines look the same. A line counts as a
    heading only if it also looks like a Title Case / ALL CAPS title:
      - does not start in lower case (that is a continuation line)
      - does not end with a comma/semicolon (the clause continues)
      - contains no artifact (IP, hash, URL, domain, file name)
      - at least 60% of its content words are capitalised
    Sentence-case headings are intentionally not detected: they stay in the
    prose and merge into the next sentence, which is harmless.
    """
    line = str(line or "").strip()
    if not line or BULLET_LINE_RE.match(line):
        return False
    if len(line) > 120:
        return False
    if re.search(r"[.!?][\"'”’）)\]]*$", line):
        return False
    if re.search(r"[,;]$", line):
        return False
    if not line[0].isupper():
        return False
    if _ARTIFACT_LINE_RE.search(line):
        return False

    words = re.findall(r"[A-Za-z][A-Za-z0-9'’_-]*", line)
    if not words or len(words) > 14:
        return False
    if words[-1].lower() in _TITLE_SMALL_WORDS:
        return False

    content = [w for w in words if w.lower() not in _TITLE_SMALL_WORDS] or words
    capitalised = sum(1 for w in content if w[0].isupper())
    return capitalised / len(content) >= 0.6


_ARTIFACT_TOKEN_RE = re.compile(
    r"^(?:hxxps?://\S+|https?://\S+|\S*\[\.\]\S*"
    r"|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?"
    r"|[a-fA-F0-9]{32,64}"
    r"|[\w-]+(?:\.[\w-]+)+(?:/\S*)?)$",
    re.IGNORECASE,
)


def _is_artifact_only_line(line):
    """
    True for a line that is just IoC(s) (IP, hash, domain, URL, file name),
    optionally with one label word ("MD5:", "C2"). Such lines carry no ATT&CK
    semantics and have no sentence punctuation, so they must not be glued to the
    surrounding prose.
    """
    line = str(line or "").strip()
    if not line or len(line) > 300 or BULLET_LINE_RE.match(line):
        return False

    artifacts = 0
    words = 0
    for raw in line.split():
        token = raw.strip(",;:()[]{}\"'“”‘’")
        if not token:
            continue
        if _ARTIFACT_TOKEN_RE.match(token):
            artifacts += 1
        elif re.fullmatch(r"[A-Za-z]{2,}", token):
            words += 1

    return artifacts >= 1 and words <= 1


def _extract_sentence_units(text):
    """
    Convert cleaned article text into sentence-like semantic units.

    Bullet/list items are explicit units. A short heading without terminal
    punctuation is prefixed to the next prose sentence rather than queried as a
    standalone chunk.
    """
    text = clean_cti_text(text)
    if not text:
        return []

    units = []
    prose_buffer = []
    pending_heading = None

    def flush_prose():
        nonlocal prose_buffer, pending_heading
        if not prose_buffer:
            return

        block = " ".join(x.strip() for x in prose_buffer if x.strip()).strip()
        prose_buffer = []
        if not block:
            return

        sentences = _split_prose_sentences(block)
        if pending_heading and sentences:
            sentences[0] = f"{pending_heading}: {sentences[0]}"
            pending_heading = None

        units.extend(sentences)

    for raw_line in text.split("\n"):
        line = raw_line.strip()

        if not line:
            flush_prose()
            continue

        bullet_match = BULLET_LINE_RE.match(raw_line)
        if bullet_match:
            flush_prose()
            bullet_text = BULLET_LINE_RE.sub("", raw_line, count=1).strip()
            bullet_sentences = _split_prose_sentences(bullet_text)
            if not bullet_sentences and bullet_text:
                bullet_sentences = [bullet_text]

            # Treat an unpunctuated list item as a sentence-like semantic unit.
            for sentence in bullet_sentences:
                sentence = sentence.strip()
                if sentence and not re.search(r"[.!?][\"'”’）)\]]*$", sentence):
                    sentence += "."
                if pending_heading:
                    sentence = f"{pending_heading}: {sentence}"
                    pending_heading = None
                if sentence:
                    units.append(sentence)
            continue

        if _is_artifact_only_line(line):
            flush_prose()
            if pending_heading:
                line = f"{pending_heading}: {line}"
                pending_heading = None
            units.append(line)
            continue

        if _looks_like_short_heading(line):
            flush_prose()
            if pending_heading:
                # Preserve an earlier unmatched heading instead of dropping it.
                units.append(pending_heading)
            pending_heading = line
            continue

        prose_buffer.append(line)

    flush_prose()

    if pending_heading:
        units.append(pending_heading)

    return units


def _model_max_seq_length():
    _ensure_model_ready()
    try:
        value = int(getattr(_model, "max_seq_length", 256) or 256)
    except (TypeError, ValueError):
        value = 256
    return max(value, 32)


def _safe_chunk_token_limit():
    max_len = _model_max_seq_length()
    # Keep the configured margin, but never reduce a short model below 32 tokens.
    return max(32, max_len - min(TOKEN_SAFETY_MARGIN, max_len // 4))


def _count_model_tokens(text):
    """Count tokens exactly with the tokenizer used by the embedding model."""
    _ensure_model_ready()
    encoded = _model.tokenizer(
        str(text or ""),
        add_special_tokens=True,
        truncation=False,
        return_attention_mask=False,
        return_token_type_ids=False,
    )
    input_ids = encoded.get("input_ids", [])
    return len(input_ids)


def _split_oversized_unit(unit, token_limit):
    """
    Split one sentence-like unit only when it cannot fit into the model safely.

    This is a safety fallback, not the normal chunking strategy. It preserves
    Table 5's two-sentence grouping whenever possible, while preventing silent
    MiniLM truncation for unusually long sentences or bullet items.
    """
    unit = str(unit or "").strip()
    if not unit:
        return []

    if _count_model_tokens(unit) <= token_limit:
        return [unit]

    words = unit.split()
    if not words:
        return []

    segments = []
    current = []

    for word in words:
        candidate = " ".join(current + [word]).strip()

        if current and _count_model_tokens(candidate) > token_limit:
            segments.append(" ".join(current).strip())
            current = [word]
        else:
            current.append(word)

        # Extremely long single token/word: fall back to tokenizer-id slicing.
        if len(current) == 1 and _count_model_tokens(current[0]) > token_limit:
            token_ids = _model.tokenizer.encode(
                current[0],
                add_special_tokens=False,
                truncation=False,
            )
            # Reserve a couple positions for model special tokens.
            payload_limit = max(8, token_limit - 2)
            for i in range(0, len(token_ids), payload_limit):
                piece = _model.tokenizer.decode(
                    token_ids[i:i + payload_limit],
                    skip_special_tokens=True,
                    clean_up_tokenization_spaces=False,
                ).strip()
                if piece:
                    segments.append(piece)
            current = []

    if current:
        segments.append(" ".join(current).strip())

    return [segment for segment in segments if segment]


def split_cti_chunks(text, sentences_per_chunk=SENTENCES_PER_CHUNK):
    """
    Split a CTI article into token-safe chunks of up to two sentence-like units.

    Normal path (Table 5):
        2 sentences -> 1 chunk

    Safety fallback:
        - bullets count as sentence-like semantic units
        - if two units exceed MiniLM's safe token limit, they are not forced
          together
        - if a single unit itself exceeds the safe token limit, only that unit is
          split into smaller token-safe segments
    """
    if sentences_per_chunk < 1:
        raise ValueError("sentences_per_chunk must be >= 1")

    _ensure_model_ready()

    units = _extract_sentence_units(text)
    if not units:
        return []

    token_limit = _safe_chunk_token_limit()

    safe_units = []
    for unit in units:
        safe_units.extend(_split_oversized_unit(unit, token_limit))

    chunks = []
    current_units = []

    for unit in safe_units:
        if not current_units:
            current_units = [unit]
            continue

        candidate_units = current_units + [unit]
        candidate_text = " ".join(candidate_units).strip()

        if (
            len(candidate_units) <= sentences_per_chunk
            and _count_model_tokens(candidate_text) <= token_limit
        ):
            current_units = candidate_units
        else:
            chunks.append(" ".join(current_units).strip())
            current_units = [unit]

    if current_units:
        chunks.append(" ".join(current_units).strip())

    return [chunk for chunk in chunks if chunk]


def get_external_id(obj):
    """Return the first ATT&CK external_id from an original MITRE object."""
    if not isinstance(obj, dict):
        return ""

    for ref in obj.get("external_references", []) or []:
        if isinstance(ref, dict) and ref.get("external_id"):
            return str(ref["external_id"])

    return ""


def _cosine_similarity_from_distance(distance):
    """Convert Chroma cosine distance to an intuitive similarity value."""
    if distance is None:
        return None

    try:
        return 1.0 - float(distance)
    except (TypeError, ValueError):
        return None


# =====================================
# FIELD-LEVEL RETRIEVAL
# =====================================
def _field_clause(fields):
    fields = sorted(fields)
    if len(fields) == 1:
        return {"field_name": {"$eq": fields[0]}}
    return {"field_name": {"$in": fields}}


def _build_where(object_type=None):
    """
    Chroma where-filter combining an optional type constraint with the
    per-type searchable-field restrictions in RETRIEVAL_FIELDS_BY_TYPE.
    Returns None when no filtering is needed.
    """
    restricted = {t: f for t, f in (RETRIEVAL_FIELDS_BY_TYPE or {}).items() if f}

    if object_type is not None:
        clauses = [{"type": {"$eq": object_type}}]
        if object_type in restricted:
            clauses.append(_field_clause(restricted[object_type]))
        return clauses[0] if len(clauses) == 1 else {"$and": clauses}

    if not restricted:
        return None

    # Unrestricted types, OR a restricted type limited to its allowed fields.
    alternatives = [{"type": {"$nin": sorted(restricted)}}]
    for restricted_type, fields in sorted(restricted.items()):
        alternatives.append({
            "$and": [
                {"type": {"$eq": restricted_type}},
                _field_clause(fields),
            ]
        })
    return {"$or": alternatives}


def _hit_similarity(hit):
    value = hit.get("similarity")
    return value if value is not None else float("-inf")


def _field_key(hit):
    """(object_id, field_name); a vector without them is its own field."""
    metadata = hit.get("metadata") or {}
    object_id = metadata.get("object_id")
    field_name = metadata.get("field_name")
    if object_id and field_name:
        return (object_id, field_name)
    return ("vector", hit.get("vector_id", ""))


def collapse_segments_to_unique_fields(hits, top_k=None):
    """
    Collapse segment vectors into unique fields, then keep the Top-k.

        A.description::seg0 0.83
        A.description::seg1 0.80      ->   A.description 0.83
        B.description       0.77           B.description 0.77
        A.description::seg2 0.75           C.name        0.72
        C.name              0.72

    The kept hit of each field is its best-scoring segment. Ordering is by
    similarity descending, ties broken deterministically. top_k=None returns
    every unique field.
    """
    best = {}
    seen = Counter()

    for hit in hits:
        key = _field_key(hit)
        seen[key] += 1
        current = best.get(key)
        if current is None or _hit_similarity(hit) > _hit_similarity(current):
            best[key] = hit

    rows = []
    for key, hit in best.items():
        row = dict(hit)
        row["segments_collapsed"] = seen[key]
        rows.append(row)

    def sort_key(row):
        metadata = row.get("metadata") or {}
        return (
            -_hit_similarity(row),
            str(metadata.get("object_id", "")),
            str(metadata.get("field_name", "")),
            metadata.get("segment_index") or 0,
        )

    rows.sort(key=sort_key)
    return rows if top_k is None else rows[:top_k]


# Exact (brute-force) rows per where-filter, built lazily and only if needed.
_exact_cache = {}


def _count_matching(where, cap):
    """How many vectors match `where` (counted up to `cap`)."""
    if where is None:
        return _collection.count()
    return len(_collection.get(where=where, include=[], limit=cap).get("ids") or [])


def _exact_raw_hits(query_embedding, n_results, where):
    """
    Exact cosine ranking over the vectors matching `where`.

    Used only when Chroma returns FEWER hits than requested although more
    matching vectors exist. Chroma's HNSW search with a selective metadata
    filter can under-deliver; observed here: 0 hits for a type filter that
    matches 3,455 vectors. Without this, a fetch that merely came up short would
    be mistaken for "no more results" and the chunk would silently lose its hits.
    """
    import numpy as np

    key = json.dumps(where, sort_keys=True, default=str) if where is not None else "<all>"
    cached = _exact_cache.get(key)
    if cached is None:
        data = _collection.get(
            where=where,
            include=["documents", "metadatas", "embeddings"],
        )
        matrix = np.asarray(data["embeddings"], dtype=np.float32)
        norms = np.linalg.norm(matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        cached = (
            data["ids"],
            data["documents"],
            data["metadatas"],
            matrix / norms,
        )
        _exact_cache[key] = cached

    ids, documents, metadatas, matrix = cached
    query = np.asarray(query_embedding[0], dtype=np.float32)
    query = query / (np.linalg.norm(query) or 1.0)
    similarities = matrix @ query

    rows = []
    for i in np.argsort(-similarities)[:n_results]:
        metadata = metadatas[i] if isinstance(metadatas[i], dict) else {}
        rows.append({
            "vector_id": ids[i],
            "text": documents[i],
            "metadata": metadata,
            "distance": float(1.0 - similarities[i]),
            "similarity": float(similarities[i]),
        })
    return rows


def _fetch_raw_hits(query_embedding, n_results, where, fetch_stats=None):
    query_kwargs = {
        "query_embeddings": query_embedding,
        "n_results": n_results,
        "include": ["documents", "metadatas", "distances"],
    }
    if where is not None:
        query_kwargs["where"] = where

    result = _collection.query(**query_kwargs)

    documents = (result.get("documents") or [[]])[0]
    metadatas = (result.get("metadatas") or [[]])[0]
    distances = (result.get("distances") or [[]])[0]
    ids = (result.get("ids") or [[]])[0]

    rows = []
    total = max(len(documents), len(metadatas), len(ids))

    for i in range(total):
        document = documents[i] if i < len(documents) else ""
        metadata = metadatas[i] if i < len(metadatas) else {}
        distance = distances[i] if i < len(distances) else None
        vector_id = ids[i] if i < len(ids) else ""

        metadata = metadata if isinstance(metadata, dict) else {}

        rows.append({
            "vector_id": vector_id,
            "text": document,
            "metadata": metadata,
            "distance": distance,
            "similarity": _cosine_similarity_from_distance(distance),
        })

    if len(rows) < n_results and _count_matching(where, n_results) > len(rows):
        # Fewer than requested although more matching vectors exist: the ANN
        # search under-delivered. Rank the filtered subset exactly instead.
        if fetch_stats is not None:
            fetch_stats["exact_fallback_queries"] = (
                fetch_stats.get("exact_fallback_queries", 0) + 1
            )
        rows = _exact_raw_hits(query_embedding, n_results, where)

    return rows


def chroma_query(chunk_text, top_k=DEFAULT_TOP_K, object_type=None, fetch_stats=None):
    """
    Embed ONE CTI chunk and return its Top-k UNIQUE FIELDS from Chroma.

    one result == one MITRE field (the best-scoring segment of that field)
    top_k applies PER CHUNK (and per type when object_type is given)

    Raw segment vectors are fetched first (more than k), collapsed by
    (object_id, field_name), and only then cut to k fields. The fetch is widened
    until k unique fields are available or the index/filter is exhausted, so the
    result is exactly the Top-k fields of the full ranking.
    """
    _ensure_ready()

    if top_k < 1:
        raise ValueError("top_k must be >= 1")

    query_embedding = _model.encode(
        [chunk_text],
        normalize_embeddings=NORMALIZE_EMBEDDINGS,
    ).tolist()
    where = _build_where(object_type)

    raw_k = max(top_k * SEGMENT_CANDIDATE_MULTIPLIER, SEGMENT_CANDIDATE_MIN)
    raw_k = min(raw_k, SEGMENT_CANDIDATE_MAX)

    while True:
        raw_hits = _fetch_raw_hits(query_embedding, raw_k, where, fetch_stats)
        unique_fields = collapse_segments_to_unique_fields(raw_hits, None)

        if fetch_stats is not None:
            fetch_stats["raw_vectors_fetched"] = (
                fetch_stats.get("raw_vectors_fetched", 0) + len(raw_hits)
            )

        exhausted = len(raw_hits) < raw_k
        if len(unique_fields) >= top_k or exhausted or raw_k >= SEGMENT_CANDIDATE_MAX:
            break

        raw_k = min(raw_k * 2, SEGMENT_CANDIDATE_MAX)
        if fetch_stats is not None:
            fetch_stats["widened_queries"] = fetch_stats.get("widened_queries", 0) + 1

    return unique_fields[:top_k]


def retrieve_field_hits(text, top_k=DEFAULT_TOP_K, stats=None):
    """
    Retrieve Top-k FIELD hits for every two-sentence CTI chunk.

    Each hit keeps provenance: chunk, rank, field, similarity and object_id.
    Hits below MIN_FIELD_SIMILARITY are dropped (and counted in `stats`).
    """
    # Load once before chunking so the exact embedding tokenizer can enforce
    # the model token limit and prevent silent truncation.
    _ensure_ready()
    chunks = split_cti_chunks(text, SENTENCES_PER_CHUNK)

    if stats is None:
        stats = {}
    stats.update({
        "retrieval_mode": RETRIEVAL_MODE,
        "min_field_similarity": MIN_FIELD_SIMILARITY,
        "raw_hits": 0,
        "dropped_below_similarity": 0,
        "chunks_without_hits": 0,
        "raw_vectors_fetched": 0,
        "widened_queries": 0,
        "exact_fallback_queries": 0,
        "collapsed_segment_vectors": 0,
    })

    if RETRIEVAL_MODE == "typed":
        query_types = list(TYPED_RETRIEVAL_TYPES)
    elif RETRIEVAL_MODE == "mixed":
        query_types = [None]
    else:
        raise ValueError(f"Unknown RETRIEVAL_MODE: {RETRIEVAL_MODE!r}")

    all_hits = []

    for chunk_index, chunk_text in enumerate(chunks, start=1):
        kept_for_chunk = 0

        for query_type in query_types:
            hits = chroma_query(
                chunk_text,
                top_k=top_k,
                object_type=query_type,
                fetch_stats=stats,
            )
            stats["collapsed_segment_vectors"] += sum(
                h.get("segments_collapsed", 1) - 1 for h in hits
            )

            for rank, hit in enumerate(hits, start=1):
                stats["raw_hits"] += 1
                similarity = hit.get("similarity")

                if (
                    MIN_FIELD_SIMILARITY is not None
                    and similarity is not None
                    and similarity < MIN_FIELD_SIMILARITY
                ):
                    stats["dropped_below_similarity"] += 1
                    continue

                hit = dict(hit)
                hit["chunk_index"] = chunk_index
                hit["chunk_text"] = chunk_text
                hit["rank"] = rank
                hit["query_type"] = query_type or "all"
                all_hits.append(hit)
                kept_for_chunk += 1

        if kept_for_chunk == 0:
            stats["chunks_without_hits"] += 1

    return chunks, all_hits


# =====================================
# FIELD -> ORIGINAL OBJECT + DEDUP
# =====================================
def deduplicate_by_object_id(field_hits):
    """
    Map FIELD hits to original MITRE objects and deduplicate by object_id.

    Table 5:
        Top-k fields/chunk -> original object

    Implementation extension:
        deduplicate original object_id across the whole report
    """
    _ensure_ready()

    candidates = OrderedDict()

    for hit in field_hits:
        metadata = hit.get("metadata", {}) or {}
        object_id = str(metadata.get("object_id", "")).strip()

        if not object_id:
            # Ignore malformed/legacy records that do not have field-level
            # metadata.object_id.
            continue

        field_name = str(metadata.get("field_name", "unknown")).strip() or "unknown"
        similarity = hit.get("similarity")
        chunk_index = hit.get("chunk_index")

        if object_id not in candidates:
            original_object = _object_index.get(object_id)

            candidates[object_id] = {
                "object_id": object_id,
                "type": metadata.get("type", "unknown"),
                "name": metadata.get("name") or metadata.get("doc_name") or "",
                "original_object": original_object,
                "matched_fields": [],
                "matched_chunks": [],
                "field_hits": [],
                "hit_count": 0,
                "best_similarity": None,
                "retrieval_modes": ["direct_field_match"],
                "resolved_via_relationships": [],
            }

        candidate = candidates[object_id]
        candidate["hit_count"] += 1

        if "direct_field_match" not in candidate["retrieval_modes"]:
            candidate["retrieval_modes"].append("direct_field_match")

        if field_name not in candidate["matched_fields"]:
            candidate["matched_fields"].append(field_name)

        if chunk_index is not None and chunk_index not in candidate["matched_chunks"]:
            candidate["matched_chunks"].append(chunk_index)

        candidate["field_hits"].append({
            "chunk_index": chunk_index,
            "rank": hit.get("rank"),
            "field_name": field_name,
            "field_text": hit.get("text", ""),
            "segment_index": metadata.get("segment_index"),
            "segment_count": metadata.get("segment_count"),
            "segments_collapsed": hit.get("segments_collapsed", 1),
            "similarity": similarity,
            "distance": hit.get("distance"),
            "vector_id": hit.get("vector_id", ""),
        })

        if similarity is not None:
            current_best = candidate.get("best_similarity")
            if current_best is None or similarity > current_best:
                candidate["best_similarity"] = similarity

    return list(candidates.values())


# =====================================
# RELATIONSHIP -> RELATED ORIGINAL OBJECTS
# =====================================
def _relationship_resolution_record(relationship_candidate, role, related_object_id):
    """Build provenance showing why an object was added through a relationship."""
    rel_obj = relationship_candidate.get("original_object") or {}

    return {
        "relationship_id": relationship_candidate.get("object_id"),
        "relationship_type": rel_obj.get("relationship_type"),
        "role": role,  # source_ref or target_ref
        "related_object_id": related_object_id,
        "matched_chunks": list(relationship_candidate.get("matched_chunks", [])),
        "relationship_best_similarity": relationship_candidate.get("best_similarity"),
    }


def resolve_relationship_references(candidates, stats=None):
    """
    Resolve relationship.target_ref -> attack-pattern for directly retrieved
    relationship objects.

    Why:
      A relationship.description can be the most semantically similar field to a
      CTI chunk (e.g. "FIN7 ... used a PowerShell script to retrieve a payload").
      The direct hit is then the relationship, while the technique it points to
      (target_ref -> T1059.001 PowerShell) is the context actually needed.

    Behavior:
      1. Start with the already deduplicated direct candidates.
      2. For every DIRECT relationship candidate, read target_ref only.
      3. Add the target when it is a live attack-pattern (not revoked or
         deprecated) and, if configured, the relationship type is allowed.
      4. Deduplicate again by original object ID.
      5. Preserve provenance in resolved_via_relationships.

    source_ref is never expanded and there is no recursive expansion, so the
    pool cannot grow with groups/malware/campaigns or chains of relationships.

    `stats` (optional dict) is filled with counters for evaluation.
    """
    _ensure_ready()

    if stats is None:
        stats = {}
    for key in (
        "relationships_examined",
        "targets_added",
        "targets_already_in_pool",
        "skipped_relationship_type",
        "skipped_target_missing",
        "skipped_target_not_attack_pattern",
        "skipped_target_revoked_or_deprecated",
    ):
        stats.setdefault(key, 0)
    stats.setdefault("resolved_by_relationship_type", {})

    merged = OrderedDict((c["object_id"], c) for c in candidates)

    # Snapshot prevents newly added objects from triggering recursive expansion.
    direct_candidates = list(candidates)

    for relationship_candidate in direct_candidates:
        if relationship_candidate.get("type") != "relationship":
            continue

        rel_obj = relationship_candidate.get("original_object")
        if not isinstance(rel_obj, dict):
            continue

        stats["relationships_examined"] += 1
        relationship_type = rel_obj.get("relationship_type")

        if (
            RESOLVE_RELATIONSHIP_TYPES is not None
            and relationship_type not in RESOLVE_RELATIONSHIP_TYPES
        ):
            stats["skipped_relationship_type"] += 1
            continue

        target_id = str(rel_obj.get("target_ref", "")).strip()
        target_object = _object_index.get(target_id) if target_id else None
        if not isinstance(target_object, dict):
            stats["skipped_target_missing"] += 1
            continue

        if target_object.get("type") != RESOLVE_TARGET_TYPE:
            stats["skipped_target_not_attack_pattern"] += 1
            continue

        # Revoked/deprecated ATT&CK content is not indexed, but a live
        # relationship may still point at it. Never resurrect it.
        if (
            target_object.get("revoked") is True
            or target_object.get("x_mitre_deprecated") is True
        ):
            stats["skipped_target_revoked_or_deprecated"] += 1
            continue

        by_type = stats["resolved_by_relationship_type"]
        by_type[relationship_type] = by_type.get(relationship_type, 0) + 1

        resolution = _relationship_resolution_record(
            relationship_candidate,
            "target_ref",
            target_id,
        )

        if target_id not in merged:
            stats["targets_added"] += 1
            merged[target_id] = {
                "object_id": target_id,
                "type": target_object.get("type", "unknown"),
                "name": target_object.get("name", ""),
                "original_object": target_object,
                "matched_fields": [],
                # Inherit chunk provenance from the relationship that caused
                # this target to be included.
                "matched_chunks": list(relationship_candidate.get("matched_chunks", [])),
                "field_hits": [],
                # This object was not itself a direct field hit.
                "hit_count": 0,
                "best_similarity": None,
                "retrieval_modes": ["relationship_resolution"],
                "resolved_via_relationships": [resolution],
            }
        else:
            stats["targets_already_in_pool"] += 1
            related_candidate = merged[target_id]

            if "relationship_resolution" not in related_candidate["retrieval_modes"]:
                related_candidate["retrieval_modes"].append("relationship_resolution")

            for chunk_index in relationship_candidate.get("matched_chunks", []):
                if chunk_index not in related_candidate["matched_chunks"]:
                    related_candidate["matched_chunks"].append(chunk_index)

            if resolution not in related_candidate["resolved_via_relationships"]:
                related_candidate["resolved_via_relationships"].append(resolution)

    return list(merged.values())


# =====================================
# ORIGINAL OBJECT -> LLM CONTEXT
# =====================================
def _compact_original_object(obj):
    """
    Return sufficient semantic context from the ORIGINAL MITRE object.

    Administrative fields that do not help semantic reasoning are intentionally
    omitted to keep the LLM context smaller.
    """
    if not isinstance(obj, dict):
        return None

    object_type = obj.get("type", "unknown")

    out = {
        "type": object_type,
        "id": obj.get("id"),
    }

    external_id = get_external_id(obj)
    if external_id:
        out["external_id"] = external_id

    for key in ("name", "description"):
        value = obj.get(key)
        if value not in (None, "", []):
            out[key] = value

    if object_type == "attack-pattern":
        for key in ("kill_chain_phases", "x_mitre_platforms"):
            value = obj.get(key)
            if value not in (None, "", []):
                out[key] = value

    elif object_type in {"malware", "intrusion-set", "tool"}:
        for key in ("aliases", "x_mitre_aliases", "x_mitre_platforms"):
            value = obj.get(key)
            if value not in (None, "", []):
                out[key] = value

    elif object_type == "relationship":
        for key in ("relationship_type", "source_ref", "target_ref"):
            value = obj.get(key)
            if value not in (None, "", []):
                out[key] = value

        source_ref = obj.get("source_ref")
        target_ref = obj.get("target_ref")

        if source_ref and source_ref in _name_index:
            out["source_name"] = _name_index[source_ref]
        if target_ref and target_ref in _name_index:
            out["target_name"] = _name_index[target_ref]

    # Keep concise external reference identity only.
    refs = []
    for ref in obj.get("external_references", []) or []:
        if not isinstance(ref, dict):
            continue

        compact_ref = {}
        if ref.get("source_name"):
            compact_ref["source_name"] = ref["source_name"]
        if ref.get("external_id"):
            compact_ref["external_id"] = ref["external_id"]

        if compact_ref:
            refs.append(compact_ref)

    if refs:
        out["external_references"] = refs

    return out


def build_llm_candidate(candidate):
    """Build one deduplicated candidate plus retrieval provenance for the LLM."""
    original_object = candidate.get("original_object")
    context_object = _compact_original_object(original_object)

    if context_object is None:
        context_object = {
            "type": candidate.get("type", "unknown"),
            "id": candidate.get("object_id"),
            "name": candidate.get("name", ""),
        }

    retrieval = {
        "retrieval_modes": candidate.get("retrieval_modes", []),
        "matched_fields": candidate.get("matched_fields", []),
        "matched_chunks": candidate.get("matched_chunks", []),
        "direct_field_hit_count": candidate.get("hit_count", 0),
        "best_similarity": candidate.get("best_similarity"),
    }

    resolved = candidate.get("resolved_via_relationships", [])
    if resolved:
        retrieval["resolved_via_relationships"] = resolved

    return {
        "retrieval": retrieval,
        "object": context_object,
    }


# =====================================
# CLASSIFY + FORMAT
# =====================================
def classify_candidates(candidates):
    """Split final unique original objects into context sections."""
    attack_patterns = []
    entities = []
    relationships = []

    for candidate in candidates:
        object_type = candidate.get("type", "")
        item = build_llm_candidate(candidate)

        if object_type == "attack-pattern":
            attack_patterns.append(item)
        elif object_type == "relationship":
            relationships.append(item)
        else:
            entities.append(item)

    return attack_patterns, entities, relationships


def format_items(items):
    if not items:
        return "[]"

    return "\n".join(
        json.dumps(item, ensure_ascii=False)
        for item in items
    )


# =====================================
# COMPACT CONTEXT (what the LLM actually sees)
# =====================================
_CONTEXT_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "have", "has", "had",
    "are", "was", "were", "been", "being", "can", "may", "also", "such", "into",
    "which", "their", "them", "they", "its", "use", "used", "uses", "using",
    "other", "than", "then", "when", "where", "while", "will", "would", "could",
    "should", "not", "but", "any", "all", "one", "two", "via", "per", "each",
    "both", "more", "most", "some", "many", "these", "those", "there", "here",
    "adversary", "adversaries", "attacker", "attackers", "actor", "actors",
    "malware", "malicious", "threat", "perform", "performed", "include", "including",
}

_NEUTRAL_SOURCE_PHRASE = {
    "intrusion-set": "the threat group",
    "malware": "the malware",
    "tool": "the tool",
    "campaign": "the campaign",
}

_document_frequency = None
_document_count = 0


def _context_clean(text):
    """Markdown links -> anchor text; drop citations, HTML and bare URLs."""
    text = re.sub(r"\(Citation:.*?\)", " ", str(text or ""))
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)\s]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"https?://\S+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _truncate_words(text, limit):
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:-")
    return cut + "..."


def _leading_sentences(text, limit):
    """First whole sentence(s) up to `limit` characters (first one is truncated if needed)."""
    sentences = _split_prose_sentences(text)
    if not sentences:
        return ""
    kept = sentences[0]
    for sentence in sentences[1:]:
        candidate = kept + " " + sentence
        if len(candidate) > limit:
            break
        kept = candidate
    return _truncate_words(kept, limit)


def _mask_actor_mentions(raw_text, source_object):
    """
    Hide named actors in a MITRE procedure example before it reaches the LLM.

    - the relationship's own source (found by its external id inside the link
      URL, never by name) becomes "the malware" / "the threat group" / ...;
    - any other linked group or campaign becomes "a threat group" / "a campaign";
    - links to techniques, software and mitigations keep their anchor text;
    - a source mentioned in plain text is masked only when its name is long
      enough (>= 5 characters) not to damage ordinary words.
    """
    raw = str(raw_text or "")
    source_id = get_external_id(source_object) if isinstance(source_object, dict) else ""
    source_type = (source_object or {}).get("type") if isinstance(source_object, dict) else None
    neutral = _NEUTRAL_SOURCE_PHRASE.get(source_type, "the actor")

    def sentence_start(position):
        before = raw[:position].rstrip()
        return (not before) or before.endswith((".", "!", "?", ":"))

    def cap(phrase, position):
        return phrase[0].upper() + phrase[1:] if sentence_start(position) else phrase

    def replace(match):
        anchor, url = match.group(1), match.group(2)
        if source_id and re.search(r"/" + re.escape(source_id) + r"(?:/|$)", url):
            return cap(neutral, match.start())
        if "/groups/" in url:
            return cap("a threat group", match.start())
        if "/campaigns/" in url:
            return cap("a campaign", match.start())
        return anchor

    masked = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]*)\)", replace, raw)

    name = str((source_object or {}).get("name") or "") if isinstance(source_object, dict) else ""
    if len(name) >= 5:
        masked = re.sub(
            r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])",
            neutral,
            masked,
        )
    return masked


def _build_document_frequency():
    """Document frequency of tokens over ATT&CK technique descriptions (for evidence weighting)."""
    global _document_frequency, _document_count
    if _document_frequency is not None:
        return
    frequency = Counter()
    count = 0
    for obj in (_object_index or {}).values():
        if isinstance(obj, dict) and obj.get("type") == "attack-pattern":
            tokens = set(_evidence_tokens(_context_clean(obj.get("description"))))
            frequency.update(tokens)
            count += 1
    _document_frequency, _document_count = frequency, max(count, 1)


def _evidence_tokens(text):
    """Distinct normalised content tokens ('mshta.exe', 'scheduled', 'task' ...)."""
    tokens = set()
    for token in re.findall(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", str(text or "").lower()):
        if token in _CONTEXT_STOPWORDS:
            continue
        if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
            token = token[:-1]
        if len(token) >= 3 and token not in _CONTEXT_STOPWORDS:
            tokens.add(token)
    return tokens


def _token_weight(token):
    """Rare tokens weigh more (IDF over technique descriptions)."""
    import math

    _build_document_frequency()
    df = (_document_frequency or {}).get(token, 0)
    return math.log(1.0 + _document_count / (1.0 + df)) + (0.5 if ("." in token or any(c.isdigit() for c in token)) else 0.0)


def _word_token(word):
    tokens = _evidence_tokens(word)
    return next(iter(tokens), "")


def _best_evidence(chunk_text, reference_text, max_chars):
    """
    A verbatim snippet of the CTI chunk that best explains why it matched.

    1. pick the sentence of the chunk that shares the most (rare) tokens with
       the matched ATT&CK text (the technique field or the procedure example);
    2. if that sentence is longer than max_chars, keep the window of words
       around the strongest overlap.
    The snippet is always a contiguous piece of the original sentence.
    """
    sentences = _split_prose_sentences(chunk_text)
    if not sentences:
        return ""

    reference = _evidence_tokens(reference_text)
    weights = {token: _token_weight(token) for token in reference}

    def sentence_score(sentence):
        return sum(weights[t] for t in _evidence_tokens(sentence) if t in weights)

    best = max(range(len(sentences)), key=lambda i: (sentence_score(sentences[i]), -i))
    sentence = sentences[best]

    if len(sentence) <= max_chars:
        return sentence

    words = sentence.split()
    word_weight = [weights.get(_word_token(w), 0.0) for w in words]
    best_window, best_score = (0, 0), -1.0

    for start in range(len(words)):
        length, score, end = 0, 0.0, start
        while end < len(words):
            added = len(words[end]) + (1 if end > start else 0)
            if length + added > max_chars:
                break
            length += added
            score += word_weight[end]
            end += 1
        if end > start and score > best_score + 1e-9:
            best_score, best_window = score, (start, end)

    start, end = best_window
    snippet = " ".join(words[start:end])
    return ("..." if start > 0 else "") + snippet + ("..." if end < len(words) else "")


def _best_field_hit(candidate):
    hits = [h for h in candidate.get("field_hits", []) if h.get("similarity") is not None]
    return max(hits, key=lambda h: h["similarity"]) if hits else None


def _chunk_text(chunks, chunk_index):
    if isinstance(chunk_index, int) and 1 <= chunk_index <= len(chunks):
        return chunks[chunk_index - 1]
    return ""


def _dump_line(item):
    return json.dumps(item, ensure_ascii=False, separators=(",", ":"))


_CONTEXT_HEADER = (
    "[RAG GROUNDING RULES]\n"
    "ATT&CK entries below are retrieval CANDIDATES; similarity is not evidence.\n"
    "Create an attack-pattern only if the ORIGINAL CTI REPORT itself shows the behaviour. "
    "Never create threat actors, malware, tools or campaigns from this context.\n"
    "via=direct: the report text matched the technique's own definition. "
    "via=relationship: it matched an ATT&CK procedure example that uses the technique (weaker, contextual). "
    "source_name is masked on purpose."
)


def build_compact_context(details, max_chars=None):
    """
    Build the compact, budgeted context from a retrieve_context_details() result.

    Returns (context_text, info). `info` reports what was kept and what had to
    be dropped to respect the budget.
    """
    budget = CONTEXT_MAX_CHARS if max_chars is None else int(max_chars)
    chunks = details.get("chunks", [])
    candidates = details.get("candidates", [])
    by_id = {c.get("object_id"): c for c in candidates}

    # ---- attack-patterns
    techniques = []
    for candidate in candidates:
        obj = candidate.get("original_object")
        if candidate.get("type") != "attack-pattern" or not isinstance(obj, dict):
            continue
        technique_id = get_external_id(obj)
        if not technique_id:
            continue

        direct_hit = _best_field_hit(candidate)
        records = [
            r for r in candidate.get("resolved_via_relationships", [])
            if r.get("relationship_best_similarity") is not None
        ]
        rel_record = max(records, key=lambda r: r["relationship_best_similarity"]) if records else None
        rel_candidate = by_id.get(rel_record.get("relationship_id")) if rel_record else None
        rel_hit = _best_field_hit(rel_candidate) if rel_candidate else None

        if direct_hit and (rel_hit or records):
            via = "both"
        elif direct_hit:
            via = "direct"
        else:
            via = "relationship"

        if direct_hit:
            hit, field = direct_hit, direct_hit.get("field_name") or "description"
            reference = direct_hit.get("field_text", "")
        elif rel_hit:
            hit, field = rel_hit, "relationship.description"
            reference = _context_clean(((rel_candidate or {}).get("original_object") or {}).get("description"))
        else:
            continue

        chunk_index = hit.get("chunk_index")
        techniques.append({
            "rank_key": (0 if via in ("direct", "both") else 1, -(hit.get("similarity") or 0.0), technique_id),
            "object_id": candidate.get("object_id"),
            "item": {
                "type": "attack-pattern",
                "technique_id": technique_id,
                "name": obj.get("name", ""),
                "via": via,
                "matched_chunk": chunk_index,
                "matched_field": field,
                "similarity": round(float(hit.get("similarity") or 0.0), 3),
                "evidence": _best_evidence(_chunk_text(chunks, chunk_index), reference, CONTEXT_EVIDENCE_CHARS),
                "definition": _leading_sentences(_context_clean(obj.get("description")), CONTEXT_DEFINITION_CHARS),
            },
        })
    techniques.sort(key=lambda t: t["rank_key"])

    # ---- relationships: procedure examples per target technique
    procedures = {}
    for candidate in candidates:
        rel = candidate.get("original_object")
        if candidate.get("type") != "relationship" or not isinstance(rel, dict):
            continue
        if rel.get("relationship_type") not in (RESOLVE_RELATIONSHIP_TYPES or {rel.get("relationship_type")}):
            continue
        target = _object_index.get(rel.get("target_ref", ""))
        if not isinstance(target, dict) or target.get("type") != "attack-pattern":
            continue
        hit = _best_field_hit(candidate)
        if not hit:
            continue

        source = _object_index.get(rel.get("source_ref", ""))
        description = rel.get("description", "")
        if CONTEXT_MASK_SOURCE:
            description = _mask_actor_mentions(description, source)

        procedures.setdefault(rel.get("target_ref"), []).append({
            "type": "relationship",
            "source_name": "[MASKED]" if CONTEXT_MASK_SOURCE else (source or {}).get("name", ""),
            "target_technique": get_external_id(target),
            "relationship_type": rel.get("relationship_type"),
            "matched_chunk": hit.get("chunk_index"),
            "similarity": round(float(hit.get("similarity") or 0.0), 3),
            "procedure": _leading_sentences(_context_clean(description), CONTEXT_PROCEDURE_CHARS),
        })

    for target_id, rows in procedures.items():
        rows.sort(key=lambda r: -r["similarity"])
        procedures[target_id] = rows[:CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE]

    # ---- budget: techniques in rank order, each with its procedure example(s).
    # A technique that does not fit together with its examples is still kept
    # without them if the technique line alone fits; the first one that does not
    # fit at all ends the list, so the context is always the top of the ranking.
    overhead = len(_CONTEXT_HEADER) + len("\n\n[ATTACK PATTERNS]\n\n\n[RELATIONSHIPS]\n") + 160
    remaining = max(budget - overhead, 0)

    kept_techniques, kept_relationships = [], []
    used_ap = used_rel = 0
    for entry in techniques:
        ap_size = len(_dump_line(entry["item"])) + 1
        rows = procedures.get(entry["object_id"], [])
        rel_size = sum(len(_dump_line(r)) + 1 for r in rows)

        if used_ap + used_rel + ap_size + rel_size <= remaining:
            kept_techniques.append(entry)
            kept_relationships.extend(rows)
            used_ap, used_rel = used_ap + ap_size, used_rel + rel_size
        elif used_ap + used_rel + ap_size <= remaining:
            kept_techniques.append(entry)
            used_ap += ap_size
        else:
            break

    used, rel_used = used_ap, used_rel

    total_procedures = sum(len(rows) for rows in procedures.values())
    omitted_techniques = [t["item"]["technique_id"] for t in techniques[len(kept_techniques):]]
    omitted_procedures = total_procedures - len(kept_relationships)

    note = ""
    if omitted_techniques or omitted_procedures > 0:
        note = (
            f"\n\n[CONTEXT NOTE] {len(omitted_techniques)} lower-ranked candidate technique(s) and "
            f"{max(omitted_procedures, 0)} procedure example(s) were omitted to fit the size budget."
        )

    context = (
        f"{_CONTEXT_HEADER}\n\n"
        f"[ATTACK PATTERNS]\n{chr(10).join(_dump_line(t['item']) for t in kept_techniques) or '[]'}\n\n"
        f"[RELATIONSHIPS]\n{chr(10).join(_dump_line(r) for r in kept_relationships) or '[]'}"
        f"{note}"
    )

    info = {
        "max_chars": budget,
        "used_chars": len(context),
        "within_budget": len(context) <= budget,
        "techniques_total": len(techniques),
        "techniques_included": len(kept_techniques),
        "techniques_omitted": omitted_techniques,
        "procedures_total": total_procedures,
        "procedures_included": len(kept_relationships),
        "attack_pattern_chars": used,
        "relationship_chars": rel_used,
    }
    return context, info


# =====================================
# PUBLIC API
# =====================================
def retrieve_context_details(text, top_k=DEFAULT_TOP_K):
    """
    Structured retrieval result for debugging/evaluation.

    Returns both direct field-level retrieval and the final candidate pool after
    optional relationship reference resolution.
    """
    retrieval_stats = {}
    chunks, field_hits = retrieve_field_hits(text, top_k=top_k, stats=retrieval_stats)

    direct_candidates = deduplicate_by_object_id(field_hits)

    resolution_stats = {}
    if RESOLVE_RELATIONSHIP_REFS:
        candidates = resolve_relationship_references(
            direct_candidates,
            stats=resolution_stats,
        )
    else:
        candidates = direct_candidates

    attack_patterns, entities, relationships = classify_candidates(candidates)

    chunk_token_counts = [_count_model_tokens(chunk) for chunk in chunks]

    return {
        "top_k_fields_per_chunk": top_k,
        "sentences_per_chunk": SENTENCES_PER_CHUNK,
        "model_max_seq_length": _model_max_seq_length(),
        "safe_chunk_token_limit": _safe_chunk_token_limit(),
        "chunk_token_counts": chunk_token_counts,
        "relationship_reference_resolution": RESOLVE_RELATIONSHIP_REFS,
        "relationship_resolution_mode": (
            f"target_ref -> {RESOLVE_TARGET_TYPE}" if RESOLVE_RELATIONSHIP_REFS else "off"
        ),
        "relationship_resolution_stats": resolution_stats,
        "retrieval_stats": retrieval_stats,
        "chunks": chunks,
        "field_hits": field_hits,
        "direct_unique_object_count": len(direct_candidates),
        "unique_object_count": len(candidates),
        "direct_candidates": direct_candidates,
        "candidates": candidates,
        "attack_patterns": attack_patterns,
        "entities": entities,
        "relationships": relationships,
    }


def retrieve_context_verbose(text, top_k=DEFAULT_TOP_K):
    """
    Legacy format: whole original MITRE objects with full provenance.

    Kept for debugging and comparison only; it is several times larger than the
    compact context and exceeds a typical num_ctx.
    """
    details = retrieve_context_details(text, top_k=top_k)

    context = f"""
[RAG GROUNDING RULES]
The MITRE ATT&CK entries below are retrieval candidates for supporting context only.
Do NOT claim that a technique/entity/relationship occurred merely because it was retrieved.
Validate each candidate against evidence in the ORIGINAL CTI REPORT before creating STIX objects or relationships.
Top-k applies to FIELD retrieval per CTI chunk, not to the final number of ATT&CK techniques.
Objects marked retrieval_mode=relationship_resolution were added because a directly retrieved MITRE relationship pointed to them through target_ref; they are contextual candidates, not proof that the behavior occurred.

[ATTACK PATTERNS]
{format_items(details['attack_patterns'])}

[ENTITIES]
{format_items(details['entities'])}

[RELATIONSHIPS]
{format_items(details['relationships'])}
"""
    return context.strip()


def retrieve_context_with_info(text, top_k=DEFAULT_TOP_K, max_chars=None):
    """Compact, budgeted context plus a report of what was kept or dropped."""
    details = retrieve_context_details(text, top_k=top_k)
    return build_compact_context(details, max_chars=max_chars)


def retrieve_context(text, top_k=DEFAULT_TOP_K, max_chars=None):
    """
    Main compatibility function used by the existing pipeline.

    Flow:
      CTI report
        -> two-sentence chunks
        -> Top-k FIELD retrieval per chunk
        -> field metadata.object_id -> original MITRE object
        -> deduplicate object_id across the whole report
        -> relationship target_ref -> attack-pattern (resolution)
        -> compact candidates (id, name, evidence, definition, procedure)
        -> ranked and cut to a character budget

    IMPORTANT:
      top_k=3 means Top-3 FIELDS PER CHUNK, not Top-3 techniques per report.
      Use retrieve_context_with_info() to see what the budget dropped.
    """
    context, _info = retrieve_context_with_info(text, top_k=top_k, max_chars=max_chars)
    return context


if __name__ == "__main__":
    # python rag.py "The malware executed PowerShell commands."
    # python rag.py --file data/thesis_report.txt [--info] [--max-chars 24000] [--verbose]
    import argparse

    parser = argparse.ArgumentParser(description="MITRE ATT&CK retrieval -> compact LLM context")
    parser.add_argument("text", nargs="*", help="CTI text (or use --file)")
    parser.add_argument("--file", help="Path to a CTI report .txt file")
    parser.add_argument("--top-k", type=int, default=DEFAULT_TOP_K)
    parser.add_argument("--max-chars", type=int, default=None, help="context budget in characters")
    parser.add_argument("--info", action="store_true", help="print the budget report instead of the context")
    parser.add_argument("--verbose", action="store_true", help="legacy full-object context")
    args = parser.parse_args()

    if args.file:
        report_text = Path(args.file).read_text(encoding="utf-8")
    else:
        report_text = " ".join(args.text).strip()

    if not report_text:
        print(
            "rag.py is ready. Import retrieve_context(text, top_k=3) from your pipeline, "
            "or run: python rag.py --file report.txt --info"
        )
    elif args.verbose:
        print(retrieve_context_verbose(report_text, top_k=args.top_k))
    else:
        context_text, context_info = retrieve_context_with_info(
            report_text, top_k=args.top_k, max_chars=args.max_chars
        )
        if args.info:
            print(json.dumps(context_info, indent=2, ensure_ascii=False))
        else:
            print(context_text)
