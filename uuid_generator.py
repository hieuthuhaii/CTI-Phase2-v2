from __future__ import annotations

import argparse
import copy
import json
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple


UUID4_PATTERN = (
    r"[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"4[0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-"
    r"[0-9a-fA-F]{12}"
)

UUID4_RE = re.compile(rf"^{UUID4_PATTERN}$")
BUNDLE_ID_RE = re.compile(rf"^bundle--{UUID4_PATTERN}$")
STIX_ID_RE = re.compile(
    rf"^(?P<type>[a-z][a-z0-9-]*)--(?P<uuid>{UUID4_PATTERN})$"
)
OBJECT_TYPE_RE = re.compile(r"^[a-z][a-z0-9-]*$")

PROJECT_OBJECT_TYPES = {
    "report",
    "malware",
    "threat-actor",
    "indicator",
    "attack-pattern",
    "relationship",
    "infrastructure",
    "campaign",
    "tool",
}


class STIXIDError(ValueError):
    pass


class DuplicateObjectIDError(STIXIDError):
    pass


class InvalidObjectTypeError(STIXIDError):
    pass


def new_uuid4() -> str:
    return str(uuid.uuid4())


def make_bundle_id() -> str:
    return f"bundle--{new_uuid4()}"


def make_stix_id(object_type: str) -> str:
    if not isinstance(object_type, str):
        raise InvalidObjectTypeError(
            f"Object type must be a string, got {type(object_type).__name__}"
        )

    object_type = object_type.strip()

    if not OBJECT_TYPE_RE.fullmatch(object_type):
        raise InvalidObjectTypeError(
            f"Invalid STIX object type: {object_type!r}"
        )

    return f"{object_type}--{new_uuid4()}"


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
) -> Tuple[List[Tuple[Optional[str], str]], Dict[str, str]]:
    """
    Build ALL final object IDs before mutating any object.
    This preserves reference integrity.
    """
    plans: List[Tuple[Optional[str], str]] = []
    id_map: Dict[str, str] = {}
    seen: Dict[str, int] = {}

    for index, obj in enumerate(stix["objects"]):
        object_type = _get_object_type(
            obj,
            index,
            allowed_types=allowed_types,
        )

        raw_old_id = obj.get("id")
        old_id: Optional[str] = None

        if isinstance(raw_old_id, str):
            raw_old_id = raw_old_id.strip()
            if raw_old_id:
                old_id = raw_old_id

        if old_id is not None:
            if old_id in seen and strict_duplicates:
                raise DuplicateObjectIDError(
                    f"Duplicate object ID {old_id!r} at "
                    f"objects[{seen[old_id]}] and objects[{index}]. "
                    "Reference mapping is ambiguous."
                )
            seen.setdefault(old_id, index)

        if (
            preserve_valid_ids
            and old_id is not None
            and is_valid_stix_id(old_id, expected_type=object_type)
        ):
            new_id = old_id
        else:
            new_id = make_stix_id(object_type)

        plans.append((old_id, new_id))

        if old_id is not None:
            id_map.setdefault(old_id, new_id)

    final_ids = [new_id for _, new_id in plans]

    if len(final_ids) != len(set(final_ids)):
        raise STIXIDError("Generated duplicate final STIX IDs.")

    return plans, id_map


def _rewrite_reference_fields(
    value: Any,
    id_map: Mapping[str, str],
) -> Any:
    """
    Recursively rewrite STIX *_ref and *_refs fields.
    Covers source_ref, target_ref, object_refs and common STIX references.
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
                rewritten[key] = [
                    id_map.get(ref, ref)
                    if isinstance(ref, str)
                    else ref
                    for ref in item
                ]
            else:
                rewritten[key] = item
            continue

        rewritten[key] = _rewrite_reference_fields(item, id_map)

    return rewritten


def repair_ids_with_map(
    stix: Dict[str, Any],
    *,
    preserve_valid_ids: bool = True,
    strict_duplicates: bool = True,
    strict_project_types: bool = True,
    in_place: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """
    Replace placeholder/malformed IDs with UUIDv4 and update references safely.

    The full old_id -> new_id map is created BEFORE IDs are changed.
    """
    _require_bundle_shape(stix)

    target = stix if in_place else copy.deepcopy(stix)

    allowed_types = (
        PROJECT_OBJECT_TYPES
        if strict_project_types
        else None
    )

    plans, id_map = _build_id_plan(
        target,
        preserve_valid_ids=preserve_valid_ids,
        strict_duplicates=strict_duplicates,
        allowed_types=allowed_types,
    )

    if not (
        preserve_valid_ids
        and is_valid_bundle_id(target.get("id"))
    ):
        target["id"] = make_bundle_id()

    target["type"] = "bundle"
    target.setdefault("spec_version", "2.1")

    for obj, (_, new_id) in zip(target["objects"], plans):
        obj["id"] = new_id

    target = _rewrite_reference_fields(target, id_map)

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

    return target, id_map


def repair_ids(
    stix: Dict[str, Any],
    *,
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
    """
    errors: List[str] = []

    try:
        _require_bundle_shape(stix)
    except Exception as exc:
        return False, [str(exc)]

    if not is_valid_bundle_id(stix.get("id")):
        errors.append(
            f"Invalid bundle UUIDv4 ID: {stix.get('id')!r}"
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
            if ref not in valid_ids:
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
            "Normalize STIX placeholder IDs to UUIDv4 "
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
        "--output",
        type=Path,
        help="Optional output path.",
    )

    parser.add_argument(
        "--replace-all",
        action="store_true",
        help="Generate fresh UUIDv4 IDs even for already-valid IDs.",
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

    normalized, id_map = repair_ids_with_map(
        source,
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

    ok, errors = validate_id_integrity(
        normalized,
        strict_project_types=not args.allow_extra_types,
        check_dangling_refs=not args.skip_dangling_ref_check,
    )

    print()
    print("========== UUID INTEGRITY ==========")

    if ok:
        print(
            "[OK] IDs are valid UUIDv4, unique, "
            "and checked references are resolvable."
        )
    else:
        print(
            "[WARN] UUID normalization completed, "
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
