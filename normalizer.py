from __future__ import annotations

import argparse
import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from uuid_generator import validate_id_integrity


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ATTACK_FILE = BASE_DIR / "enterprise-attack-18.1.json"

from stix_profile import NO_MODIFIED_TYPES, NOT_IN_REPORT_REFS, PROJECT_OBJECT_TYPES, required_common_fields  # noqa: E402

COMMON_REQUIRED = {"type", "id", "spec_version", "created", "modified"}
TYPE_REQUIRED = {
    "report": {"name", "published", "report_types", "object_refs"},
    "malware": {"name", "is_family"},
    "indicator": {"pattern", "pattern_type", "valid_from"},
    "relationship": {"relationship_type", "source_ref", "target_ref"},
    "threat-actor": {"name"},
    "attack-pattern": {"name"},
    "infrastructure": {"name"},
    "campaign": {"name"},
    "tool": {"name"},
    "identity": {"name"},
}

RELATIONSHIP_DEFAULTS = {
    ("threat-actor", "malware"): "uses",
    ("malware", "infrastructure"): "communicates-with",
    ("indicator", "malware"): "indicates",
    ("malware", "malware"): "drops",
    ("malware", "attack-pattern"): "uses",
    ("campaign", "malware"): "uses",
    ("threat-actor", "campaign"): "attributed-to",
}

FILE_LIKE_RE = re.compile(
    r"(?i)\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|jar|lnk|scr|doc|docx|xls|xlsx|ppt|pptx|pdf|zip|rar)$"
)
MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)

PATTERN_EXTRACTORS: Sequence[Tuple[str, re.Pattern[str]]] = (
    ("IPv4", re.compile(r"^\[ipv4-addr:value\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
    ("Domain", re.compile(r"^\[domain-name:value\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
    ("URL", re.compile(r"^\[url:value\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
    ("File", re.compile(r"^\[file:name\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
    ("SHA-256", re.compile(r"^\[file:hashes\.'SHA-256'\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
    ("SHA-1", re.compile(r"^\[file:hashes\.'SHA-1'\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
    ("MD5", re.compile(r"^\[file:hashes\.MD5\s*=\s*'([^']+)'\]$", re.IGNORECASE)),
)


class NormalizationError(ValueError):
    pass


class NormalizationResult:
    def __init__(self, bundle: Dict[str, Any], changes: List[str], warnings: List[str]) -> None:
        self.bundle = bundle
        self.changes = changes
        self.warnings = warnings


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_timestamp(value: Any, fallback: str) -> str:
    if not isinstance(value, str) or not value.strip():
        return fallback

    raw = value.strip()
    parse_value = raw[:-1] + "+00:00" if raw.endswith("Z") else raw

    try:
        parsed = datetime.fromisoformat(parse_value)
    except ValueError:
        return fallback

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    parsed = parsed.astimezone(timezone.utc)
    if parsed.microsecond:
        return parsed.isoformat().replace("+00:00", "Z")

    return parsed.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def unique_preserve_order(values: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def get_object_type_from_id(ref: Any) -> Optional[str]:
    if not isinstance(ref, str) or "--" not in ref:
        return None
    object_type, _ = ref.split("--", 1)
    return object_type or None


def require_bundle_shape(bundle: Any) -> None:
    if not isinstance(bundle, dict):
        raise NormalizationError("Input STIX bundle must be a JSON object.")
    if bundle.get("type") != "bundle":
        raise NormalizationError("Top-level type must be 'bundle'.")
    if not isinstance(bundle.get("objects"), list):
        raise NormalizationError("Bundle must contain an 'objects' array.")
    for i, obj in enumerate(bundle["objects"]):
        if not isinstance(obj, dict):
            raise NormalizationError(f"objects[{i}] must be a JSON object.")


def get_attack_external_id(obj: Mapping[str, Any]) -> Optional[str]:
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None

    for ref in refs:
        if not isinstance(ref, dict):
            continue
        external_id = ref.get("external_id")
        if isinstance(external_id, str) and MITRE_TECHNIQUE_ID_RE.fullmatch(external_id.strip()):
            return external_id.strip().upper()

    return None


def load_attack_technique_names(attack_file: Path) -> Dict[str, str]:
    if not attack_file.exists():
        raise FileNotFoundError(f"MITRE ATT&CK file not found: {attack_file}")

    with attack_file.open("r", encoding="utf-8") as f:
        data = json.load(f)

    objects = data.get("objects")
    if not isinstance(objects, list):
        raise NormalizationError(f"Invalid ATT&CK bundle: no objects array in {attack_file}")

    mapping: Dict[str, str] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        name = obj.get("name")
        external_id = get_attack_external_id(obj)
        if isinstance(name, str) and name.strip() and external_id:
            mapping[external_id] = name.strip()

    return mapping


def flatten_nested_objects(bundle: Dict[str, Any], changes: List[str]) -> None:
    original = bundle["objects"]
    flattened: List[Dict[str, Any]] = []

    def visit(obj: Dict[str, Any]) -> None:
        nested = obj.pop("objects", None)
        flattened.append(obj)
        if nested is not None:
            if not isinstance(nested, list):
                raise NormalizationError("Nested 'objects' must be a list.")
            for child in nested:
                if not isinstance(child, dict):
                    raise NormalizationError("Nested objects list contains a non-object value.")
                visit(child)

    for obj in original:
        visit(obj)

    if len(flattened) != len(original):
        changes.append(f"Flattened nested objects: {len(original)} -> {len(flattened)}.")
    bundle["objects"] = flattened


def normalize_common_fields(bundle: Dict[str, Any], run_time: str, changes: List[str]) -> None:
    bundle["type"] = "bundle"
    if bundle.get("spec_version") != "2.1":
        bundle["spec_version"] = "2.1"
        changes.append("Set bundle.spec_version='2.1'.")

    for i, obj in enumerate(bundle["objects"]):
        object_type = obj.get("type")
        if not isinstance(object_type, str) or not object_type.strip():
            raise NormalizationError(f"objects[{i}] has no usable type.")

        object_type = object_type.strip()
        obj["type"] = object_type
        if object_type not in PROJECT_OBJECT_TYPES:
            raise NormalizationError(f"objects[{i}] uses unsupported project type {object_type!r}.")

        if obj.get("spec_version") != "2.1":
            obj["spec_version"] = "2.1"
            changes.append(f"{obj.get('id', f'objects[{i}]')}: set spec_version='2.1'.")

        old_created = obj.get("created")
        created = normalize_timestamp(old_created, run_time)
        obj["created"] = created
        if old_created != created:
            changes.append(f"{obj.get('id', f'objects[{i}]')}: normalized/filled created.")

        if object_type in NO_MODIFIED_TYPES:
            # STIX 2.1 marking-definition has no "modified" property.
            if obj.pop("modified", None) is not None:
                changes.append(f"{obj.get('id', f'objects[{i}]')}: removed modified (not a {object_type} property).")
            continue

        old_modified = obj.get("modified")
        modified = normalize_timestamp(old_modified, created)
        try:
            cdt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            mdt = datetime.fromisoformat(modified.replace("Z", "+00:00"))
            if mdt < cdt:
                modified = created
        except ValueError:
            modified = created

        obj["modified"] = modified
        if old_modified != modified:
            changes.append(f"{obj.get('id', f'objects[{i}]')}: normalized/filled modified.")


def normalize_report(report: Dict[str, Any], run_time: str, changes: List[str]) -> None:
    old = report.get("published")
    report["published"] = normalize_timestamp(old, report.get("created", run_time))
    if old != report["published"]:
        changes.append(f"{report['id']}: normalized/filled published.")

    name = report.get("name")
    if not isinstance(name, str) or not name.strip():
        report["name"] = "CTI Threat Report"
        changes.append(f"{report['id']}: filled generic report name.")
    else:
        report["name"] = name.strip()

    report_types = report.get("report_types")
    if not isinstance(report_types, list):
        report_types = []
    cleaned = unique_preserve_order(
        x.strip() for x in report_types if isinstance(x, str) and x.strip()
    )
    if not cleaned:
        cleaned = ["threat-report"]
    if cleaned != report.get("report_types"):
        report["report_types"] = cleaned
        changes.append(f"{report['id']}: normalized report_types.")

    if not isinstance(report.get("object_refs"), list):
        report["object_refs"] = []
        changes.append(f"{report['id']}: initialized object_refs.")


def derive_indicator_name(pattern: Any) -> Optional[str]:
    if not isinstance(pattern, str):
        return None
    stripped = pattern.strip()
    for label, regex in PATTERN_EXTRACTORS:
        match = regex.fullmatch(stripped)
        if match:
            return f"{label} Indicator: {match.group(1)}"
    return None


def normalize_indicator(indicator: Dict[str, Any], run_time: str, changes: List[str]) -> None:
    if indicator.get("pattern_type") != "stix":
        indicator["pattern_type"] = "stix"
        changes.append(f"{indicator['id']}: set pattern_type='stix'.")

    old = indicator.get("valid_from")
    indicator["valid_from"] = normalize_timestamp(old, indicator.get("created", run_time))
    if old != indicator["valid_from"]:
        changes.append(f"{indicator['id']}: normalized/filled valid_from.")

    name = indicator.get("name")
    if not isinstance(name, str) or not name.strip():
        derived = derive_indicator_name(indicator.get("pattern"))
        if derived:
            indicator["name"] = derived
            changes.append(f"{indicator['id']}: derived indicator name from pattern.")


def normalize_malware(malware: Dict[str, Any], changes: List[str], warnings: List[str]) -> None:
    if not isinstance(malware.get("is_family"), bool):
        malware["is_family"] = False
        changes.append(f"{malware['id']}: filled is_family=false.")

    name = malware.get("name")
    if isinstance(name, str):
        malware["name"] = name.strip()
        if FILE_LIKE_RE.search(name.strip()):
            warnings.append(
                f"{malware['id']}: malware name {name!r} looks like a filename. "
                "Structurally valid, but semantic review is recommended. "
                "The normalizer did not silently reclassify it."
            )


def normalize_attack_pattern(
    obj: Dict[str, Any],
    attack_names: Optional[Mapping[str, str]],
    changes: List[str],
    warnings: List[str],
) -> None:
    name = obj.get("name")
    if isinstance(name, str) and name.strip():
        obj["name"] = name.strip()
        return

    external_id = get_attack_external_id(obj)
    if external_id and attack_names:
        recovered = attack_names.get(external_id)
        if recovered:
            obj["name"] = recovered
            changes.append(
                f"{obj['id']}: recovered attack-pattern name {recovered!r} from MITRE ATT&CK {external_id}."
            )
            return

    warnings.append(
        f"{obj['id']}: attack-pattern has no name and could not be safely recovered from local ATT&CK data."
    )


def normalize_named_object(obj: Dict[str, Any], warnings: List[str]) -> None:
    name = obj.get("name")
    if isinstance(name, str) and name.strip():
        obj["name"] = name.strip()
    else:
        warnings.append(
            f"{obj['id']}: {obj.get('type')} object has no name; no safe deterministic source is available."
        )


def normalize_relationship_type(rel: Dict[str, Any], changes: List[str]) -> None:
    existing = rel.get("relationship_type")
    if isinstance(existing, str) and existing.strip():
        rel["relationship_type"] = existing.strip()
        return

    source_type = get_object_type_from_id(rel.get("source_ref"))
    target_type = get_object_type_from_id(rel.get("target_ref"))
    inferred = RELATIONSHIP_DEFAULTS.get((source_type, target_type), "related-to")
    rel["relationship_type"] = inferred
    changes.append(
        f"{rel['id']}: filled relationship_type={inferred!r} from endpoint types {source_type!r}->{target_type!r}."
    )


def filter_invalid_relationships(
    bundle: Dict[str, Any],
    changes: List[str],
    warnings: List[str],
    *,
    drop_invalid: bool,
) -> None:
    object_ids = {
        obj.get("id") for obj in bundle["objects"] if isinstance(obj.get("id"), str)
    }
    kept: List[Dict[str, Any]] = []

    for obj in bundle["objects"]:
        if obj.get("type") != "relationship":
            kept.append(obj)
            continue

        source_ref = obj.get("source_ref")
        target_ref = obj.get("target_ref")
        reasons: List[str] = []

        if not isinstance(source_ref, str):
            reasons.append("missing/non-string source_ref")
        elif source_ref not in object_ids:
            reasons.append(f"source_ref does not resolve: {source_ref}")

        if not isinstance(target_ref, str):
            reasons.append("missing/non-string target_ref")
        elif target_ref not in object_ids:
            reasons.append(f"target_ref does not resolve: {target_ref}")

        if isinstance(source_ref, str) and isinstance(target_ref, str) and source_ref == target_ref:
            reasons.append("self-referencing relationship")

        if reasons:
            message = f"{obj.get('id', '<relationship>')}: " + "; ".join(reasons)
            if drop_invalid:
                changes.append("Dropped invalid relationship: " + message)
                continue
            warnings.append("Invalid relationship retained: " + message)

        kept.append(obj)

    bundle["objects"] = kept


def get_single_report(bundle: Dict[str, Any]) -> Dict[str, Any]:
    reports = [obj for obj in bundle["objects"] if obj.get("type") == "report"]
    if len(reports) != 1:
        raise NormalizationError(
            "Project Golden STIX rules require exactly one report object; "
            f"found {len(reports)}."
        )
    return reports[0]


def rebuild_report_object_refs(
    bundle: Dict[str, Any], report: Dict[str, Any], changes: List[str]
) -> None:
    refs = unique_preserve_order(
        obj["id"]
        for obj in bundle["objects"]
        if obj.get("type") not in NOT_IN_REPORT_REFS and isinstance(obj.get("id"), str)
    )
    if report.get("object_refs") != refs:
        report["object_refs"] = refs
        changes.append(
            f"{report['id']}: rebuilt object_refs with {len(refs)} non-report object IDs."
        )


def check_required_fields(bundle: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    for i, obj in enumerate(bundle["objects"]):
        object_type = obj.get("type")
        required = required_common_fields(object_type) if isinstance(object_type, str) else set(COMMON_REQUIRED)
        required.update(TYPE_REQUIRED.get(object_type, set()))

        for field in sorted(required):
            if field not in obj:
                errors.append(f"objects[{i}] ({object_type}) missing field: {field}")
                continue
            value = obj[field]
            if value is None:
                errors.append(f"objects[{i}] ({object_type}) has null field: {field}")
            elif isinstance(value, str) and not value.strip():
                errors.append(f"objects[{i}] ({object_type}) has empty field: {field}")

    return errors


def semantic_lint(bundle: Dict[str, Any], warnings: List[str]) -> None:
    by_id = {
        obj.get("id"): obj
        for obj in bundle["objects"]
        if isinstance(obj.get("id"), str)
    }

    for obj in bundle["objects"]:
        if obj.get("type") != "relationship":
            continue

        source = by_id.get(obj.get("source_ref"))
        target = by_id.get(obj.get("target_ref"))
        if not source or not target:
            continue

        source_type = source.get("type")
        target_type = target.get("type")
        relation = obj.get("relationship_type")
        expected = RELATIONSHIP_DEFAULTS.get((source_type, target_type))

        if expected and relation != expected:
            warnings.append(
                f"{obj['id']}: relationship_type={relation!r} differs from project mapping "
                f"{source_type}->{target_type}={expected!r}. Preserved; semantic review recommended."
            )
        elif expected is None and relation != "related-to":
            warnings.append(
                f"{obj['id']}: {source_type}->{target_type} with type {relation!r} is outside "
                "the project's explicit relationship mapping table."
            )


def normalize_bundle(
    bundle: Dict[str, Any],
    *,
    attack_file: Optional[Path] = DEFAULT_ATTACK_FILE,
    drop_invalid_relationships: bool = True,
    strict_required_fields: bool = True,
    in_place: bool = False,
) -> NormalizationResult:
    """
    Deterministic Figure-14 post-processing.

    This function intentionally does NOT:
      - generate new UUIDs
      - delete or reclassify semantically questionable but structurally valid objects
      - invent CTI facts to satisfy required fields
    """
    require_bundle_shape(bundle)
    target = bundle if in_place else copy.deepcopy(bundle)
    changes: List[str] = []
    warnings: List[str] = []
    run_time = utc_now()

    # UUID generation must already have happened.
    ok, id_errors = validate_id_integrity(
        target,
        strict_project_types=True,
        check_dangling_refs=False,
    )
    if not ok:
        raise NormalizationError(
            "Input IDs are not ready for post-processing. Run uuid_generator.py first:\n- "
            + "\n- ".join(id_errors)
        )

    flatten_nested_objects(target, changes)
    normalize_common_fields(target, run_time, changes)
    report = get_single_report(target)

    need_attack_lookup = any(
        obj.get("type") == "attack-pattern"
        and (not isinstance(obj.get("name"), str) or not obj.get("name", "").strip())
        for obj in target["objects"]
    )

    attack_names: Optional[Dict[str, str]] = None
    if need_attack_lookup:
        if attack_file is not None and attack_file.exists():
            attack_names = load_attack_technique_names(attack_file)
        else:
            warnings.append(
                "At least one attack-pattern is missing a name, but the local MITRE ATT&CK file is unavailable."
            )

    for obj in target["objects"]:
        object_type = obj.get("type")
        if object_type == "report":
            normalize_report(obj, run_time, changes)
        elif object_type == "indicator":
            normalize_indicator(obj, run_time, changes)
        elif object_type == "malware":
            normalize_malware(obj, changes, warnings)
        elif object_type == "attack-pattern":
            normalize_attack_pattern(obj, attack_names, changes, warnings)
        elif object_type == "relationship":
            normalize_relationship_type(obj, changes)
        elif object_type in {"threat-actor", "infrastructure", "campaign", "tool"}:
            normalize_named_object(obj, warnings)

    filter_invalid_relationships(
        target,
        changes,
        warnings,
        drop_invalid=drop_invalid_relationships,
    )

    report = get_single_report(target)
    rebuild_report_object_refs(target, report, changes)
    semantic_lint(target, warnings)

    ok, id_errors = validate_id_integrity(
        target,
        strict_project_types=True,
        check_dangling_refs=True,
    )
    if not ok:
        raise NormalizationError(
            "Post-processing produced unresolved ID/reference issues:\n- "
            + "\n- ".join(id_errors)
        )

    required_errors = check_required_fields(target)
    if required_errors:
        message = (
            "Required-field issues remain after deterministic normalization:\n- "
            + "\n- ".join(required_errors)
        )
        if strict_required_fields:
            raise NormalizationError(message)
        warnings.append(message)

    return NormalizationResult(target, changes, warnings)


def load_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Input JSON not found: {path}")
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Input JSON root must be an object.")
    return data


def save_json_file(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Deterministically normalize UUID-normalized STIX into a Figure-14-style "
            "bundle before Golden Schema/full STIX validation."
        )
    )
    parser.add_argument("--file", type=Path, required=True, help="Input JSON produced by uuid_generator.py.")
    parser.add_argument("--output", type=Path, required=True, help="Output normalized STIX JSON.")
    parser.add_argument(
        "--attack-file",
        type=Path,
        default=DEFAULT_ATTACK_FILE,
        help="Local Enterprise ATT&CK JSON used only to recover missing attack-pattern names.",
    )
    parser.add_argument(
        "--keep-invalid-relationships",
        action="store_true",
        help="Keep dangling/self-referencing relationships as warnings instead of dropping them.",
    )
    parser.add_argument(
        "--allow-required-warnings",
        action="store_true",
        help="Write output even if deterministic normalization cannot safely fill every required field.",
    )
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    source_path = args.file.resolve()
    output_path = args.output.resolve()
    attack_file = args.attack_file.resolve()

    source = load_json_file(source_path)
    result = normalize_bundle(
        source,
        attack_file=attack_file,
        drop_invalid_relationships=not args.keep_invalid_relationships,
        strict_required_fields=not args.allow_required_warnings,
        in_place=False,
    )

    print("========== NORMALIZATION CHANGES ==========")
    if result.changes:
        for item in result.changes:
            print(f"[FIX] {item}")
    else:
        print("[OK] No deterministic changes were required.")

    print()
    print("========== SEMANTIC / QUALITY WARNINGS ==========")
    if result.warnings:
        for item in result.warnings:
            print(f"[WARN] {item}")
    else:
        print("[OK] No semantic lint warnings.")

    save_json_file(output_path, result.bundle)

    print()
    print("========== NORMALIZATION RESULT ==========")
    print(f"[OK] Objects: {len(result.bundle.get('objects', []))}")
    print(f"[OK] Saved: {output_path}")


if __name__ == "__main__":
    main()
