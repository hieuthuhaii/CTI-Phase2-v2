import json
import re
import shutil
from collections import Counter
from pathlib import Path

# =========================
# CONFIG
# =========================
# Paths are anchored to this file, not to the current working directory, so
# "python C:\\CTI-Phase2\\sourcebuild.py" reads/writes the right folder from anywhere.
BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "enterprise-attack-18.1.json"
OUTPUT_DIR = BASE_DIR / "attack_rag_db"

# Object types used by the RAG knowledge base.
KEEP_TYPES = {
    "attack-pattern",
    "malware",
    "intrusion-set",
    "tool",
    "relationship",
}

# No character cap: 1200 characters is NOT a token budget (the real ratio is about
# 4.2 chars/token, so 1200 chars is ~285 tokens > the 256-token model window) and
# the cap cut 219 of 221 long descriptions in the middle of a sentence. Token-aware,
# sentence-boundary fitting is done in build_rag.py, where the tokenizer exists.
MAX_DESC = None

# Rebuild attack_rag_db from scratch so legacy composite documents are not
# mixed with the new field-level documents.
RESET_OUTPUT = True

# ---------------------------------------------------------------------------
# Relationship indexing
# Diagnosed on thesis_report.txt: relationship vectors were 91% of the index
# (77,799 of 85,810) and 82% of all hits. Only `description` ever produced a
# useful hit (it is a CTI-style example sentence); source_name, target_name and
# relationship_type are short strings repeated thousands of times (exact
# similarity ties), and the other relationship types are not used downstream.
# ---------------------------------------------------------------------------
# Relationship types to index. None = every type.
KEEP_RELATIONSHIP_TYPES = {"uses"}

# Target object types to index. None = any. Matches rag.py's resolution rule
# (relationship -> attack-pattern), so everything indexed can actually be used.
RELATIONSHIP_TARGET_TYPES = {"attack-pattern"}

# Fields embedded for a relationship. Names, type and refs still travel in the
# metadata for provenance; they are just not separate vectors.
RELATIONSHIP_FIELDS = ("description",)

# EXPERIMENT, OFF in the baseline: it rewrites the field text before embedding,
# which departs from "important field -> vectorize field" (Table 5). Turn it on
# only as an ablation, after rebuilding and testing with it OFF.
# Replace the mention of the SOURCE (group / malware / tool / campaign) inside
# the relationship description with a neutral phrase before embedding. In the
# diagnostic run one source dominated the top-3: CSPY Downloader filled all
# three hits of a "Download an executable..." chunk with T1112 / T1053.005 /
# T1548.002 (none supported by the chunk), and GuLoader supplied ~12 of 63 hits
# across five chunks. The match was driven by the actor's name, not by behaviour.
# The original description is untouched in the raw object returned to the LLM.
MASK_RELATIONSHIP_SOURCE = False

SOURCE_NEUTRAL_PHRASE = {
    "intrusion-set": "the threat group",
    "malware": "the malware",
    "tool": "the tool",
    "campaign": "the campaign",
}


# =========================
# HELPERS
# =========================
def clean_text(text):
    """Normalize text before embedding while preserving semantic content."""
    if text is None:
        return ""

    text = str(text)
    text = re.sub(r"\(Citation:.*?\)", " ", text)
    # Markdown link -> anchor text. This must run BEFORE bare-URL removal:
    # stripping "https?://\S+" first also ate the closing ")" and left dangling
    # "[FIN7](" fragments in 87% of the embedded descriptions.
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)\s]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", " ", text)          # remove HTML tags
    text = re.sub(r"https?://\S+", " ", text)     # remove remaining bare URLs
    text = re.sub(r"\s+", " ", text).strip()
    return text


def get_external_id(obj):
    """Return the first ATT&CK external_id, e.g. T1059.001/G0007/S0154."""
    for ref in obj.get("external_references", []):
        if ref.get("external_id"):
            return str(ref["external_id"])
    return ""


def get_tactics(obj):
    """Convert kill_chain_phases to readable tactic names."""
    vals = []
    for phase in obj.get("kill_chain_phases", []):
        phase_name = phase.get("phase_name")
        if phase_name:
            vals.append(phase_name.replace("-", " ").title())
    return vals


def safe_name(value):
    value = value or "unknown"
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", str(value))[:220]


def unique_strings(values):
    """Return non-empty strings in original order without duplicates."""
    seen = set()
    output = []

    for value in values or []:
        value = clean_text(value)
        if not value or value in seen:
            continue
        seen.add(value)
        output.append(value)

    return output


def make_field_doc(obj, field_name, text, extra_metadata=None):
    """
    Build ONE field-level embedding document.

    Important:
      - metadata['id'] is a unique vector/document id.
      - metadata['object_id'] is the original MITRE STIX object id.
      - rag.py can later deduplicate/map results by object_id.
    """
    text = clean_text(text)
    if not text:
        return None

    object_id = str(obj.get("id", "")).strip()
    object_type = str(obj.get("type", "unknown")).strip()
    object_name = clean_text(obj.get("name", ""))
    external_id = get_external_id(obj)

    if not object_id:
        return None

    vector_id = f"{object_id}::{field_name}"

    metadata = {
        "id": vector_id,
        "object_id": object_id,
        "type": object_type,
        "field_name": field_name,
        "name": object_name,
        "external_id": external_id,
    }

    if object_type == "attack-pattern":
        metadata["technique_id"] = external_id

    if extra_metadata:
        metadata.update(extra_metadata)

    return {
        "text": text,
        "metadata": metadata,
    }


# =========================
# FIELD-LEVEL BUILDERS
# =========================
def build_attack_pattern_fields(obj):
    """
    Table-5 style field-level documents for ATT&CK attack-pattern objects.

    Each selected field becomes its own document/vector:
      external_id, name, description, tactics, platforms
    """
    docs = []

    external_id = get_external_id(obj)
    name = obj.get("name", "")
    desc = clean_text(obj.get("description", ""))[:MAX_DESC]
    tactics = unique_strings(get_tactics(obj))
    platforms = unique_strings(obj.get("x_mitre_platforms", []))

    common_meta = {
        "tactics": tactics,
        "platforms": platforms,
    }

    candidates = [
        ("external_id", external_id),
        ("name", name),
        ("description", desc),
        ("tactics", ", ".join(tactics)),
        ("platforms", ", ".join(platforms)),
    ]

    for field_name, value in candidates:
        doc = make_field_doc(obj, field_name, value, common_meta)
        if doc:
            docs.append(doc)

    return docs


def build_named_fields(obj, object_type):
    """
    Field-level documents for malware, intrusion-set and tool objects.

    Selected fields:
      external_id, name, aliases, description, platforms
    """
    docs = []

    external_id = get_external_id(obj)
    name = obj.get("name", "")
    aliases = unique_strings(
        obj.get("aliases", []) or obj.get("x_mitre_aliases", [])
    )
    desc = clean_text(obj.get("description", ""))[:MAX_DESC]
    platforms = unique_strings(obj.get("x_mitre_platforms", []))

    common_meta = {
        "aliases": aliases,
        "platforms": platforms,
    }

    candidates = [
        ("external_id", external_id),
        ("name", name),
        ("aliases", ", ".join(aliases)),
        ("description", desc),
        ("platforms", ", ".join(platforms)),
    ]

    for field_name, value in candidates:
        doc = make_field_doc(obj, field_name, value, common_meta)
        if doc:
            # Keep the selected object type explicit in metadata.
            doc["metadata"]["type"] = object_type
            docs.append(doc)

    return docs


def mask_source_mention(raw_description, source_obj):
    """
    Replace the markdown link that points to the relationship's SOURCE object
    with a neutral phrase ("the threat group", "the malware", ...).

    The source is located exactly by the external id inside the link URL
    (https://attack.mitre.org/groups/G0046), never by name, so a tool called
    "at" or "net" cannot damage ordinary words. Descriptions that mention the
    source without a link are left unchanged.
    """
    raw = str(raw_description or "")
    external_id = get_external_id(source_obj or {})
    if not raw or not external_id:
        return raw

    phrase = SOURCE_NEUTRAL_PHRASE.get((source_obj or {}).get("type"), "the actor")
    pattern = re.compile(
        r"\[[^\]]+\]\(https?://[^)\s]*" + re.escape(external_id) + r"[^)\s]*\)"
    )

    def replace(match):
        before = raw[:match.start()].rstrip()
        starts_sentence = (not before) or before.endswith((".", "!", "?", ":"))
        return phrase[0].upper() + phrase[1:] if starts_sentence else phrase

    return pattern.sub(replace, raw)


def build_relationship_fields(obj, id2name, id2obj=None):
    """
    Field-level documents for relationship objects.

    Only RELATIONSHIP_FIELDS are embedded (default: description). Relationship
    types / target types outside KEEP_RELATIONSHIP_TYPES /
    RELATIONSHIP_TARGET_TYPES are not indexed at all. source_ref/target_ref,
    names and relationship_type stay in metadata for provenance and for exact
    reconstruction of the original relationship object later.
    """
    id2obj = id2obj or {}

    source_ref = str(obj.get("source_ref", ""))
    target_ref = str(obj.get("target_ref", ""))
    relationship_type = clean_text(obj.get("relationship_type", ""))

    if (
        KEEP_RELATIONSHIP_TYPES is not None
        and relationship_type not in KEEP_RELATIONSHIP_TYPES
    ):
        return []

    source_obj = id2obj.get(source_ref)
    target_obj = id2obj.get(target_ref)

    if RELATIONSHIP_TARGET_TYPES is not None:
        if not target_obj or target_obj.get("type") not in RELATIONSHIP_TARGET_TYPES:
            return []

    source_name = clean_text(id2name.get(source_ref, source_ref))
    target_name = clean_text(id2name.get(target_ref, target_ref))

    raw_description = obj.get("description", "") or ""
    if MASK_RELATIONSHIP_SOURCE:
        raw_description = mask_source_mention(raw_description, source_obj)
    desc = clean_text(raw_description)[:MAX_DESC]

    common_meta = {
        "relationship_type": relationship_type,
        "source_ref": source_ref,
        "target_ref": target_ref,
        "source_name": source_name,
        "target_name": target_name,
    }

    available = {
        "source_name": source_name,
        "relationship_type": relationship_type,
        "target_name": target_name,
        "description": desc,
    }

    docs = []
    for field_name in RELATIONSHIP_FIELDS:
        doc = make_field_doc(obj, field_name, available.get(field_name, ""), common_meta)
        if doc:
            docs.append(doc)

    return docs


# =========================
# MAIN
# =========================
def main():
    input_path = INPUT_FILE
    output_path = OUTPUT_DIR

    if not input_path.exists():
        raise FileNotFoundError(f"MITRE input file not found: {input_path.resolve()}")

    if RESET_OUTPUT and output_path.exists():
        shutil.rmtree(output_path)

    output_path.mkdir(parents=True, exist_ok=True)

    with input_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects", [])

    # Resolve STIX refs to human-readable names for relationship fields.
    id2name = {}
    id2obj = {}
    for obj in objects:
        object_id = obj.get("id")
        object_name = obj.get("name")
        if object_id:
            id2obj[object_id] = obj
        if object_id and object_name:
            id2name[object_id] = object_name

    object_stats = Counter()
    field_stats = Counter()
    field_name_stats = Counter()

    total_objects_saved = 0
    total_field_documents = 0

    for obj in objects:
        # Do not index revoked/deprecated ATT&CK content.
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        object_type = obj.get("type")
        if object_type not in KEEP_TYPES:
            continue

        try:
            if object_type == "attack-pattern":
                field_docs = build_attack_pattern_fields(obj)

            elif object_type in {"malware", "intrusion-set", "tool"}:
                field_docs = build_named_fields(obj, object_type)

            elif object_type == "relationship":
                field_docs = build_relationship_fields(obj, id2name, id2obj)

            else:
                field_docs = []

            if not field_docs:
                continue

            type_dir = output_path / object_type
            type_dir.mkdir(parents=True, exist_ok=True)

            object_id = str(obj.get("id", "unknown"))

            for doc in field_docs:
                field_name = doc["metadata"]["field_name"]
                vector_id = doc["metadata"]["id"]

                # Use original object id + field name, not object name, so
                # documents cannot overwrite one another because of duplicate names.
                file_name = safe_name(vector_id) + ".json"

                with (type_dir / file_name).open("w", encoding="utf-8") as fw:
                    json.dump(doc, fw, ensure_ascii=False, indent=2)

                field_stats[object_type] += 1
                field_name_stats[f"{object_type}.{field_name}"] += 1
                total_field_documents += 1

            object_stats[object_type] += 1
            total_objects_saved += 1

        except Exception as e:
            print("ERROR:", obj.get("id"), e)

    summary = {
        "input": str(INPUT_FILE),
        "output": str(OUTPUT_DIR),
        "embedding_strategy": "field-level",
        "dedup_key_for_retrieval": "metadata.object_id",
        "relationship_indexing": {
            "keep_relationship_types": sorted(KEEP_RELATIONSHIP_TYPES) if KEEP_RELATIONSHIP_TYPES else None,
            "target_types": sorted(RELATIONSHIP_TARGET_TYPES) if RELATIONSHIP_TARGET_TYPES else None,
            "embedded_fields": list(RELATIONSHIP_FIELDS),
            "mask_source": MASK_RELATIONSHIP_SOURCE,
        },
        "total_objects_saved": total_objects_saved,
        "total_field_documents": total_field_documents,
        "objects_by_type": dict(object_stats),
        "field_documents_by_type": dict(field_stats),
        "field_documents_by_field": dict(field_name_stats),
    }

    with (output_path / "summary.json").open("w", encoding="utf-8") as fw:
        json.dump(summary, fw, ensure_ascii=False, indent=2)

    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
