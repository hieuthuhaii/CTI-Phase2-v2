from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import unicodedata
import uuid
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple


# ============================================================
# DETERMINISTIC STIX IDENTIFIERS
# ============================================================
#
# The same logical input yields the same STIX ID:
#   STIX ID = "<type>--" + UUIDv5(PROJECT_NAMESPACE, stable key)
#
# Stable keys (see stable_key()):
#   attack-pattern   ATT&CK external id            attack-pattern|mitre-attack|T1059.001
#   named SDOs       type + normalized name        malware|name|countloader
#   indicator        pattern_type + pattern        indicator|stix|[file:name = 'x.exe']
#   report           hash of the source report     report|source|sha256:...
#   relationship     type + final source + target  relationship|uses|malware--...|attack-pattern--...
#   bundle           sorted final object IDs
#   anything else    hash of the object content (id/timestamps excluded)
#
# STIX 2.1 requires RFC 4122 UUIDs; it recommends UUIDv4 for SDOs/SROs and UUIDv5
# for SCOs.  UUIDv5 for SDOs is a deliberate choice for reproducibility: the same
# entity extracted from different reports or runs gets the same ID (and is
# therefore treated as versions of one object by STIX consumers).
#
# Change PROJECT_NAMESPACE only on purpose: every generated ID depends on it.
PROJECT_NAMESPACE = uuid.UUID(
    os.getenv("STIX_ID_NAMESPACE", "e904e755-33c0-4e31-a541-c777fdeb2860")
)

# Any RFC 4122 UUID (versions 1-8, variant 10xx).  Deterministic IDs are v5;
# IDs produced by older runs of this module are v4 and remain valid.
UUID_PATTERN = (
    r"[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-"
    r"[0-9a-fA-F]{12}"
)
# Kept for backward compatibility (older callers / documentation).
UUID4_PATTERN = (
    r"[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"4[0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-"
    r"[0-9a-fA-F]{12}"
)

UUID_RE = re.compile(rf"^{UUID_PATTERN}$")
UUID4_RE = re.compile(rf"^{UUID4_PATTERN}$")
BUNDLE_ID_RE = re.compile(rf"^bundle--{UUID_PATTERN}$")
STIX_ID_RE = re.compile(
    rf"^(?P<type>[a-z][a-z0-9-]*)--(?P<uuid>{UUID_PATTERN})$"
)
OBJECT_TYPE_RE = re.compile(r"^[a-z][a-z0-9-]*$")

from stix_profile import PREDEFINED_MARKING_IDS, PROJECT_OBJECT_TYPES, is_external_object  # noqa: E402

# marking-definition IDs are never regenerated (predefined TLP IDs are fixed by
# the STIX specification; custom markings keep the ID their producer gave them).
KEEP_ID_TYPES = {"marking-definition"}

# SDO types whose identity is their name.
NAMED_TYPES = {
    "malware",
    "threat-actor",
    "campaign",
    "tool",
    "infrastructure",
    "intrusion-set",
    "identity",
    "location",
    "vulnerability",
}

# Fields that never contribute to an object's identity.
_VOLATILE_FIELDS = {
    "id", "created", "modified", "object_refs",
    # run-time timestamps written by the draft builder
    "published", "valid_from", "valid_until",
}


class STIXIDError(ValueError):
    pass


class DuplicateObjectIDError(STIXIDError):
    pass


class InvalidObjectTypeError(STIXIDError):
    pass


# ============================================================
# KEYS AND ID CONSTRUCTION
# ============================================================

def _norm_name(value: Any) -> str:
    """Case-, width- and whitespace-insensitive form of a name."""
    text = unicodedata.normalize("NFKC", str(value or ""))
    text = text.strip().strip("\"'“”‘’").strip()
    return re.sub(r"\s+", " ", text).casefold()


def _norm_pattern(value: Any) -> str:
    """STIX pattern with whitespace normalized (values keep their case)."""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", str(value or ""))).strip()


def _content_hash(obj: Mapping[str, Any]) -> str:
    identity = {k: v for k, v in obj.items() if k not in _VOLATILE_FIELDS}
    canonical = json.dumps(identity, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def report_key_from_text(report_text: str) -> str:
    """Stable key of a source report: SHA-256 of its whitespace-normalized text."""
    normalized = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", report_text or "")).strip()
    return "sha256:" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _attack_external_id(obj: Mapping[str, Any]) -> str:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"]).strip().upper()
    return ""


def stable_key(
    obj: Mapping[str, Any],
    *,
    report_key: Optional[str] = None,
    resolved_refs: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """
    Identity key of one STIX object, or None when the type has no natural key
    (the caller then preserves a valid existing ID or hashes the content).

    resolved_refs maps draft IDs to final IDs; relationships use it so their key
    is built from the FINAL (deterministic) endpoint IDs.
    """
    object_type = str(obj.get("type") or "").strip()

    if object_type == "attack-pattern":
        external_id = _attack_external_id(obj)
        if external_id:
            return f"attack-pattern|mitre-attack|{external_id}"
        name = _norm_name(obj.get("name"))
        return f"attack-pattern|name|{name}" if name else None

    if object_type in NAMED_TYPES:
        name = _norm_name(obj.get("name"))
        return f"{object_type}|name|{name}" if name else None

    if object_type == "indicator":
        pattern = _norm_pattern(obj.get("pattern"))
        if not pattern:
            return None
        return f"indicator|{_norm_name(obj.get('pattern_type') or 'stix')}|{pattern}"

    if object_type == "report":
        return f"report|source|{report_key}" if report_key else None

    if object_type == "relationship":
        refs = resolved_refs or {}
        source = refs.get(obj.get("source_ref"), obj.get("source_ref"))
        target = refs.get(obj.get("target_ref"), obj.get("target_ref"))
        rel_type = _norm_name(obj.get("relationship_type"))
        if not (source and target and rel_type):
            return None
        return f"relationship|{rel_type}|{source}|{target}"

    return None


def deterministic_id(object_type: str, key: str) -> str:
    return f"{object_type}--{uuid.uuid5(PROJECT_NAMESPACE, key)}"


def new_uuid4() -> str:
    """Random UUIDv4 (kept for callers that explicitly need a fresh random ID)."""
    return str(uuid.uuid4())


def make_bundle_id(object_ids: Optional[List[str]] = None) -> str:
    """Deterministic bundle ID from its object IDs (random only when none are given)."""
    if object_ids is None:
        return f"bundle--{new_uuid4()}"
    return deterministic_id("bundle", "bundle|" + "|".join(sorted(object_ids)))


def make_stix_id(object_type: str, key: Optional[str] = None) -> str:
    if not isinstance(object_type, str):
        raise InvalidObjectTypeError(
            f"Object type must be a string, got {type(object_type).__name__}"
        )

    object_type = object_type.strip()

    if not OBJECT_TYPE_RE.fullmatch(object_type):
        raise InvalidObjectTypeError(
            f"Invalid STIX object type: {object_type!r}"
        )

    if key is None:
        return f"{object_type}--{new_uuid4()}"
    return deterministic_id(object_type, key)


def is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def is_valid_uuid4(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID4_RE.fullmatch(value))


def is_valid_bundle_id(value: Any) -> bool:
    return isinstance(value, str) and bool(BUNDLE_ID_RE.fullmatch(value))


def is_valid_stix_id(
    value: Any,
    expected_type: Optional[str] = None,
) -> bool:
    if not isinstance(value, str):
        return False

    match = STIX_ID_RE.fullmatch(value)
    if not match:
        return False

    if expected_type is not None:
        return match.group("type") == expected_type

    return True


def _require_bundle_shape(stix: Any) -> None:
    if not isinstance(stix, dict):
        raise TypeError("STIX bundle must be a dictionary.")

    if stix.get("type") != "bundle":
        raise STIXIDError("Top-level type must be 'bundle'.")

    objects = stix.get("objects")

    if not isinstance(objects, list):
        raise STIXIDError("Bundle must contain an 'objects' array.")

    for index, obj in enumerate(objects):
        if not isinstance(obj, dict):
            raise STIXIDError(
                f"objects[{index}] must be a JSON object."
            )


def _get_object_type(
    obj: Mapping[str, Any],
    index: int,
    *,
    allowed_types: Optional[set[str]],
) -> str:
    object_type = obj.get("type")

    if not isinstance(object_type, str):
        raise InvalidObjectTypeError(
            f"objects[{index}] has no valid type string."
        )

    object_type = object_type.strip()

    if not OBJECT_TYPE_RE.fullmatch(object_type):
        raise InvalidObjectTypeError(
            f"objects[{index}] has invalid type: {object_type!r}"
        )

    if allowed_types is not None and object_type not in allowed_types:
        raise InvalidObjectTypeError(
            f"objects[{index}] type {object_type!r} "
            "is outside the project allowlist."
        )

    return object_type


def _build_id_plan(
    stix: Mapping[str, Any],
    *,
    preserve_valid_ids: bool,
    strict_duplicates: bool,
    allowed_types: Optional[set[str]],
    report_key: Optional[str],
) -> Tuple[List[str], Dict[str, str]]:
    """
    Build ALL final object IDs before mutating any object.

    Pass 1: every non-relationship object.  Pass 2: relationships, keyed by
    their FINAL endpoint IDs.  An object without a natural key keeps its valid
    existing ID when preserve_valid_ids is set; otherwise its content is hashed.
    Returns (final ID per object, old ID -> final ID).
    """
    objects = stix["objects"]
    final_ids: List[Optional[str]] = [None] * len(objects)
    id_map: Dict[str, str] = {}
    seen: Dict[str, int] = {}
    types: List[str] = []

    for index, obj in enumerate(objects):
        types.append(_get_object_type(obj, index, allowed_types=allowed_types))
        raw = obj.get("id")
        old_id = raw.strip() if isinstance(raw, str) and raw.strip() else None
        if old_id is not None:
            if old_id in seen and strict_duplicates:
                raise DuplicateObjectIDError(
                    f"Duplicate object ID {old_id!r} at "
                    f"objects[{seen[old_id]}] and objects[{index}]. "
                    "Reference mapping is ambiguous."
                )
            seen.setdefault(old_id, index)

    def assign(index: int, key: Optional[str]) -> None:
        obj, object_type = objects[index], types[index]
        raw = obj.get("id")
        old_id = raw.strip() if isinstance(raw, str) and raw.strip() else None
        if (object_type in KEEP_ID_TYPES or is_external_object(obj)) and old_id and is_valid_stix_id(
            old_id, expected_type=object_type
        ):
            new_id = old_id
        elif key is not None:
            new_id = deterministic_id(object_type, key)
        elif preserve_valid_ids and old_id and is_valid_stix_id(old_id, expected_type=object_type):
            new_id = old_id
        else:
            new_id = deterministic_id(object_type, f"{object_type}|content|{_content_hash(obj)}")
        final_ids[index] = new_id
        if old_id is not None:
            id_map.setdefault(old_id, new_id)

    for index, obj in enumerate(objects):
        if types[index] != "relationship":
            assign(index, stable_key(obj, report_key=report_key))
    for index, obj in enumerate(objects):
        if types[index] == "relationship":
            assign(index, stable_key(obj, resolved_refs=id_map))

    return [str(i) for i in final_ids], id_map


def _rewrite_reference_fields(
    value: Any,
    id_map: Mapping[str, str],
) -> Any:
    """
    Recursively rewrite STIX *_ref and *_refs fields.
    Covers source_ref, target_ref, object_refs and common STIX references.
    Duplicate entries created by merging are removed from *_refs lists.
    """
    if isinstance(value, list):
        return [
            _rewrite_reference_fields(item, id_map)
            for item in value
        ]

    if not isinstance(value, dict):
        return value

    rewritten: Dict[str, Any] = {}

    for key, item in value.items():
        if key.endswith("_ref"):
            if isinstance(item, str):
                rewritten[key] = id_map.get(item, item)
            else:
                rewritten[key] = item
            continue

        if key.endswith("_refs"):
            if isinstance(item, list):
                refs = [
                    id_map.get(ref, ref)
                    if isinstance(ref, str)
                    else ref
                    for ref in item
                ]
                deduped: List[Any] = []
                for ref in refs:
                    if not (isinstance(ref, str) and ref in deduped):
                        deduped.append(ref)
                rewritten[key] = deduped
            else:
                rewritten[key] = item
            continue

        rewritten[key] = _rewrite_reference_fields(item, id_map)

    return rewritten


def repair_ids_with_report(
    stix: Dict[str, Any],
    *,
    report_key: Optional[str] = None,
    preserve_valid_ids: bool = True,
    strict_duplicates: bool = True,
    strict_project_types: bool = True,
    merge_same_entity: bool = True,
    in_place: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, str], Dict[str, Any]]:
    """
    Assign deterministic UUIDv5 IDs and rewrite every reference.

    report_key: stable key of the SOURCE report (report_key_from_text(text)).
      Without it a report object keeps its valid existing ID (or is hashed).
    merge_same_entity: two objects that resolve to the same ID represent the
      same entity; the later one is dropped and its references point to the
      first.  With False this raises STIXIDError instead.

    Returns (bundle, old_id -> new_id, report) where report lists the merges.
    Applying it again to its own output returns the same IDs (idempotent).
    """
    _require_bundle_shape(stix)

    target = stix if in_place else copy.deepcopy(stix)

    allowed_types = (
        PROJECT_OBJECT_TYPES
        if strict_project_types
        else None
    )

    final_ids, id_map = _build_id_plan(
        target,
        preserve_valid_ids=preserve_valid_ids,
        strict_duplicates=strict_duplicates,
        allowed_types=allowed_types,
        report_key=report_key,
    )

    kept: List[Dict[str, Any]] = []
    first_index: Dict[str, int] = {}
    merged: List[Dict[str, Any]] = []
    for index, (obj, new_id) in enumerate(zip(target["objects"], final_ids)):
        if new_id in first_index:
            if not merge_same_entity:
                raise STIXIDError(
                    f"objects[{first_index[new_id]}] and objects[{index}] resolve to the same "
                    f"deterministic ID {new_id}."
                )
            merged.append({"dropped_index": index, "kept_index": first_index[new_id],
                           "dropped_id": obj.get("id"), "id": new_id})
            continue
        first_index[new_id] = index
        obj["id"] = new_id
        kept.append(obj)
    target["objects"] = kept

    target["type"] = "bundle"
    target.setdefault("spec_version", "2.1")
    target = _rewrite_reference_fields(target, id_map)
    target["id"] = make_bundle_id([obj["id"] for obj in target["objects"]])

    ok, errors = validate_id_integrity(
        target,
        strict_project_types=strict_project_types,
        check_dangling_refs=False,
    )

    if not ok:
        raise STIXIDError(
            "ID normalization produced an invalid state:\n- "
            + "\n- ".join(errors)
        )

    return target, id_map, {"namespace": str(PROJECT_NAMESPACE), "report_key": report_key, "merged": merged}


def repair_ids_with_map(
    stix: Dict[str, Any],
    *,
    report_key: Optional[str] = None,
    preserve_valid_ids: bool = True,
    strict_duplicates: bool = True,
    strict_project_types: bool = True,
    in_place: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """
    Backward-compatible API: deterministic IDs + reference rewrite.

    The full old_id -> new_id map is created BEFORE IDs are changed.
    """
    bundle, id_map, _ = repair_ids_with_report(
        stix,
        report_key=report_key,
        preserve_valid_ids=preserve_valid_ids,
        strict_duplicates=strict_duplicates,
        strict_project_types=strict_project_types,
        in_place=in_place,
    )
    return bundle, id_map


def repair_ids(
    stix: Dict[str, Any],
    *,
    report_key: Optional[str] = None,
    preserve_valid_ids: bool = True,
    strict_duplicates: bool = True,
    strict_project_types: bool = True,
    in_place: bool = False,
) -> Dict[str, Any]:
    """
    Backward-compatible API used by pipeline.py.

    IMPORTANT:
    After using this implementation, do NOT call a second ID generator
    such as fix_ids(). This function already performs ID generation and
    reference rewriting in one pass.
    """
    normalized, _ = repair_ids_with_map(
        stix,
        report_key=report_key,
        preserve_valid_ids=preserve_valid_ids,
        strict_duplicates=strict_duplicates,
        strict_project_types=strict_project_types,
        in_place=in_place,
    )
    return normalized


def _collect_reference_values(
    value: Any,
    *,
    path: str = "$",
) -> List[Tuple[str, str]]:
    refs: List[Tuple[str, str]] = []

    if isinstance(value, list):
        for index, item in enumerate(value):
            refs.extend(
                _collect_reference_values(
                    item,
                    path=f"{path}[{index}]",
                )
            )
        return refs

    if not isinstance(value, dict):
        return refs

    for key, item in value.items():
        current = f"{path}.{key}"

        if key.endswith("_ref"):
            if isinstance(item, str):
                refs.append((current, item))
            continue

        if key.endswith("_refs"):
            if isinstance(item, list):
                for index, ref in enumerate(item):
                    if isinstance(ref, str):
                        refs.append(
                            (f"{current}[{index}]", ref)
                        )
            continue

        refs.extend(
            _collect_reference_values(
                item,
                path=current,
            )
        )

    return refs


def validate_id_integrity(
    stix: Dict[str, Any],
    *,
    strict_project_types: bool = True,
    check_dangling_refs: bool = True,
) -> Tuple[bool, List[str]]:
    """
    ID/reference integrity check only.
    Not a replacement for Golden Schema or full STIX validation.
    Accepts any RFC 4122 UUID (deterministic v5 or legacy v4).
    """
    errors: List[str] = []

    try:
        _require_bundle_shape(stix)
    except Exception as exc:
        return False, [str(exc)]

    if not is_valid_bundle_id(stix.get("id")):
        errors.append(
            f"Invalid bundle UUID ID: {stix.get('id')!r}"
        )

    allowed_types = (
        PROJECT_OBJECT_TYPES
        if strict_project_types
        else None
    )

    object_ids: List[str] = []

    for index, obj in enumerate(stix["objects"]):
        try:
            object_type = _get_object_type(
                obj,
                index,
                allowed_types=allowed_types,
            )
        except Exception as exc:
            errors.append(str(exc))
            continue

        object_id = obj.get("id")

        if not is_valid_stix_id(
            object_id,
            expected_type=object_type,
        ):
            errors.append(
                f"objects[{index}] has invalid ID "
                f"for type {object_type!r}: {object_id!r}"
            )
        elif isinstance(object_id, str):
            object_ids.append(object_id)

    seen = set()
    for object_id in object_ids:
        if object_id in seen:
            errors.append(
                f"Duplicate final object ID: {object_id}"
            )
        seen.add(object_id)

    if check_dangling_refs:
        valid_ids = set(object_ids)

        for path, ref in _collect_reference_values(stix):
            # Predefined TLP markings may be referenced without being embedded.
            if ref not in valid_ids and ref not in PREDEFINED_MARKING_IDS:
                errors.append(
                    f"Dangling reference at {path}: {ref!r}"
                )

    return len(errors) == 0, errors


def _load_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Input JSON not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError("Input JSON root must be an object.")

    return data


def _save_json_file(
    path: Path,
    data: Dict[str, Any],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as f:
        json.dump(
            data,
            f,
            ensure_ascii=False,
            indent=2,
        )
        f.write("\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Assign deterministic UUIDv5 STIX IDs (same entity -> same ID) "
            "while preserving object references."
        )
    )

    parser.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Input STIX draft JSON.",
    )

    parser.add_argument(
        "--report-file",
        type=Path,
        help="Source CTI report text; its hash keys the report object ID.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output path.",
    )

    parser.add_argument(
        "--replace-all",
        action="store_true",
        help="Do not keep existing valid IDs for objects without a natural key.",
    )

    parser.add_argument(
        "--allow-extra-types",
        action="store_true",
        help="Allow valid STIX object types outside the project allowlist.",
    )

    parser.add_argument(
        "--skip-dangling-ref-check",
        action="store_true",
        help="Skip the final dangling-reference integrity check.",
    )

    return parser


def main() -> None:
    args = build_arg_parser().parse_args()

    source = _load_json_file(args.file.resolve())
    report_key = None
    if args.report_file:
        report_key = report_key_from_text(
            args.report_file.read_text(encoding="utf-8", errors="replace")
        )

    normalized, id_map, info = repair_ids_with_report(
        source,
        report_key=report_key,
        preserve_valid_ids=not args.replace_all,
        strict_duplicates=True,
        strict_project_types=not args.allow_extra_types,
        in_place=False,
    )

    print("========== ID MAPPING ==========")

    if id_map:
        for old_id, new_id in id_map.items():
            status = "preserved" if old_id == new_id else "replaced"
            print(f"{old_id} -> {new_id} [{status}]")
    else:
        print("(No input IDs available to map.)")

    for merge in info["merged"]:
        print(f"[MERGED] {merge['dropped_id']} -> {merge['id']} (same entity as objects[{merge['kept_index']}])")

    ok, errors = validate_id_integrity(
        normalized,
        strict_project_types=not args.allow_extra_types,
        check_dangling_refs=not args.skip_dangling_ref_check,
    )

    print()
    print("========== ID INTEGRITY ==========")

    if ok:
        print(
            "[OK] IDs are valid deterministic UUIDs, unique, "
            "and checked references are resolvable."
        )
    else:
        print(
            "[WARN] ID normalization completed, "
            "but integrity issues remain:"
        )
        for error in errors:
            print(f"  - {error}")

    if args.output:
        output_path = args.output.resolve()
        _save_json_file(output_path, normalized)

        print()
        print(f"[OK] Saved: {output_path}")
    else:
        print()
        print("========== NORMALIZED BUNDLE ==========")
        print(
            json.dumps(
                normalized,
                ensure_ascii=False,
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
