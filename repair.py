"""
repair.py

Controlled repair stage for the CTI -> STIX normalization pipeline.

Purpose
-------
Repair technically invalid STIX output AFTER validation, without silently
inventing threat intelligence.

Repair strategy
---------------
1. Deterministic repair first:
   - normalize/fix UUIDv4 IDs and references
   - repair a narrow set of common indicator-pattern syntax errors
   - reuse normalizer.py for safe structural completion
   - revalidate

2. Optional LLM repair only if deterministic repair is insufficient:
   - receives the exact validation errors
   - receives original report/entities/RAG context when available
   - may not add/remove STIX objects
   - may not change object IDs/types
   - may not rewrite existing factual names, ATT&CK references, or relationship
     endpoints
   - pattern changes must preserve the observable value
   - candidate is normalized and validated again before acceptance

3. If the output still fails validation, return it as unrepaired/invalid instead
   of pretending success.

This module intentionally does NOT use SerpAPI or arbitrary web enrichment by
default. External enrichment should be a separate provenance-aware stage.

Backward-compatible API
-----------------------
repair_json(broken_json, error_msg, context="") -> str

The old pipeline can continue importing this function. New code should prefer:
    repair_stix(...)
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import requests

from normalizer import (
    DEFAULT_ATTACK_FILE,
    normalize_bundle,
)
from uuid_generator import (
    DuplicateObjectIDError,
    repair_ids_with_map,
)
from validator import (
    DEFAULT_SCHEMA_PATH,
    ValidationReport,
    load_schema,
    validate_stix_detailed,
)


# ============================================================
# OLLAMA CONFIG
# ============================================================

OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/generate",
)

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "qwen2.5:7b",
)

OLLAMA_TIMEOUT = int(
    os.getenv(
        "OLLAMA_TIMEOUT",
        "900",
    )
)

OLLAMA_NUM_PREDICT = int(
    os.getenv(
        "OLLAMA_NUM_PREDICT",
        "2000",
    )
)


# ============================================================
# PROJECT PATHS / SAFE FIELD POLICY
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

SAFE_LLM_ADDED_FIELDS = {
    "spec_version",
    "created",
    "modified",
    "published",
    "report_types",
    "object_refs",
    "name",
    "pattern_type",
    "valid_from",
    "indicator_types",
    "is_family",
    "relationship_type",
}

IMMUTABLE_EXISTING_FACT_FIELDS = {
    "id",
    "type",
    "source_ref",
    "target_ref",
    "external_references",
}

PATTERN_ERROR_CODES = {
    "INVALID_PATTERN",
    "MISSING_PATTERN",
    "PATTERN_TYPE",
}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)

HEX_RE = re.compile(
    r"^[0-9A-Fa-f]+$"
)

FILE_LIKE_RE = re.compile(
    r"^[^<>:\"/\\|?*\x00-\x1f]+\.[A-Za-z0-9]{1,12}$"
)

OBJECT_PATH_RE = re.compile(
    r"^\$\.objects\[(\d+)\](?:\.([A-Za-z0-9_-]+))?$"
)


# ============================================================
# RESULT TYPES
# ============================================================

class RepairError(RuntimeError):
    """Base controlled-repair exception."""


class UnsafeRepairError(RepairError):
    """Raised when an LLM candidate attempts an unsafe semantic mutation."""


class UnrepairableConflictError(RepairError):
    """Raised for validation-policy conflicts which cannot be repaired safely."""


@dataclass
class RepairAction:
    stage: str
    action: str
    path: str = "$"
    before: Any = None
    after: Any = None


@dataclass
class RepairResult:
    bundle: Dict[str, Any]
    valid: bool
    repaired: bool
    used_llm: bool
    actions: List[RepairAction] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    validation: Optional[ValidationReport] = None
    llm_attempts: int = 0

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "valid": self.valid,
            "repaired": self.repaired,
            "used_llm": self.used_llm,
            "llm_attempts": self.llm_attempts,
            "actions": [
                asdict(item)
                for item in self.actions
            ],
            "warnings": list(
                self.warnings
            ),
            "validation": (
                self.validation.to_dict()
                if self.validation is not None
                else None
            ),
            "bundle": self.bundle,
        }

        return payload


# ============================================================
# STRICT JSON HELPERS
# ============================================================

class DuplicateJSONKeyError(ValueError):
    pass


def _reject_duplicate_keys(
    pairs: Sequence[Tuple[str, Any]],
) -> Dict[str, Any]:
    result: Dict[str, Any] = {}

    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError(
                f"Duplicate JSON key: {key!r}"
            )

        result[key] = value

    return result


def parse_json_strict(
    text: str,
) -> Dict[str, Any]:
    if not isinstance(
        text,
        str,
    ):
        raise TypeError(
            "Expected JSON text."
        )

    text = text.strip()

    if not text:
        raise ValueError(
            "Empty JSON response."
        )

    data = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
    )

    if not isinstance(
        data,
        dict,
    ):
        raise ValueError(
            "JSON root must be an object."
        )

    return data


def extract_json_object(
    text: str,
) -> Dict[str, Any]:
    """
    Extract exactly one balanced JSON object from a model response.

    Markdown fences are tolerated, but the extracted object must parse strictly
    and duplicate keys are rejected.
    """
    if not isinstance(
        text,
        str,
    ):
        raise TypeError(
            "Model response must be text."
        )

    stripped = text.strip()

    if stripped.startswith(
        "```"
    ):
        lines = stripped.splitlines()

        if lines:
            lines = lines[1:]

        if (
            lines
            and lines[-1].strip() == "```"
        ):
            lines = lines[:-1]

        stripped = "\n".join(
            lines
        ).strip()

    start = stripped.find(
        "{"
    )

    if start < 0:
        raise ValueError(
            "No JSON object start found in model response."
        )

    depth = 0
    in_string = False
    escaped = False

    for index in range(
        start,
        len(stripped),
    ):
        char = stripped[index]

        if in_string:
            if escaped:
                escaped = False
                continue

            if char == "\\":
                escaped = True
                continue

            if char == '"':
                in_string = False

            continue

        if char == '"':
            in_string = True
            continue

        if char == "{":
            depth += 1

        elif char == "}":
            depth -= 1

            if depth == 0:
                candidate = stripped[
                    start:index + 1
                ]

                return parse_json_strict(
                    candidate
                )

    raise ValueError(
        "No complete JSON object found in model response."
    )


def load_json_file(
    path: Path,
) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(
            f"JSON file not found: {path}"
        )

    text = path.read_text(
    encoding="utf-8-sig",
    )

    return parse_json_strict(
        text
    )


def save_json_file(
    path: Path,
    data: Any,
) -> None:
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        encoding="utf-8",
    ) as f:
        json.dump(
            data,
            f,
            ensure_ascii=False,
            indent=2,
        )
        f.write(
            "\n"
        )


# ============================================================
# VALIDATION ERROR HELPERS
# ============================================================

def validation_error_paths(
    validation: Optional[ValidationReport],
) -> Set[str]:
    if validation is None:
        return set()

    return {
        issue.path
        for issue in validation.errors
        if isinstance(
            issue.path,
            str,
        )
    }


def validation_error_codes(
    validation: Optional[ValidationReport],
) -> Set[str]:
    if validation is None:
        return set()

    return {
        issue.code
        for issue in validation.errors
        if issue.code
    }


def validation_error_text(
    validation: Optional[ValidationReport],
    fallback: str = "",
) -> str:
    if validation is None:
        return fallback

    return validation.to_text()


def detect_policy_conflict(
    validation: Optional[ValidationReport],
) -> Optional[str]:
    """
    Detect the known project-schema vs strict-STIX Bundle conflict.

    The project's Golden Schema requires bundle.spec_version, while the strict
    stix2 Bundle object rejects it. A repair cannot satisfy both simultaneously
    without changing the schema/policy, so do not mutate the intelligence bundle
    pretending this is a content defect.
    """
    if validation is None:
        return None

    messages = "\n".join(
        issue.message
        for issue in validation.errors
    )

    if (
        "Unexpected properties for Bundle" in messages
        and "spec_version" in messages
    ):
        return (
            "Validation policy conflict: project Golden Schema requires "
            "bundle.spec_version='2.1', while strict stix2 Bundle parsing rejects "
            "that top-level property. Use thesis-compatible allow_custom=True or "
            "change the project schema deliberately; do not auto-repair the CTI."
        )

    return None


# ============================================================
# INDICATOR PATTERN REPAIR
# ============================================================

def _normalize_smart_quotes(
    text: str,
) -> str:
    return (
        text
        .replace("\u2018", "'")
        .replace("\u2019", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
    )


def _unquote_rhs(
    value: str,
) -> str:
    value = value.strip()

    if (
        len(value) >= 2
        and value[0] == "'"
        and value[-1] == "'"
    ):
        return value[1:-1]

    if (
        len(value) >= 2
        and value[0] == '"'
        and value[-1] == '"'
    ):
        return value[1:-1]

    return value


def _quote_stix_string(
    value: str,
) -> str:
    escaped = (
        value
        .replace("\\", "\\\\")
        .replace("'", "\\'")
    )

    return (
        "'"
        + escaped
        + "'"
    )


def canonicalize_pattern_lhs(
    lhs: str,
) -> str:
    compact = re.sub(
        r"\s+",
        "",
        lhs,
    )

    lowered = compact.lower()

    mapping = {
        "ipv4-addr:value": "ipv4-addr:value",
        "domain-name:value": "domain-name:value",
        "url:value": "url:value",
        "file:name": "file:name",
        "file:hashes.md5": "file:hashes.MD5",
        "file:hashes.'md5'": "file:hashes.MD5",
        'file:hashes."md5"': "file:hashes.MD5",
        "file:hashes.sha1": "file:hashes.'SHA-1'",
        "file:hashes.sha-1": "file:hashes.'SHA-1'",
        "file:hashes.'sha-1'": "file:hashes.'SHA-1'",
        'file:hashes."sha-1"': "file:hashes.'SHA-1'",
        "file:hashes.sha256": "file:hashes.'SHA-256'",
        "file:hashes.sha-256": "file:hashes.'SHA-256'",
        "file:hashes.'sha-256'": "file:hashes.'SHA-256'",
        'file:hashes."sha-256"': "file:hashes.'SHA-256'",
    }

    return mapping.get(
        lowered,
        compact,
    )


def validate_observable_value(
    lhs: str,
    value: str,
) -> bool:
    if not value:
        return False

    if lhs == "ipv4-addr:value":
        # STIX 2.1 allows a single address or a CIDR block.
        try:
            if "/" in value:
                ipaddress.IPv4Network(value, strict=False)
            else:
                ipaddress.IPv4Address(value)
            return True

        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            return False

    if lhs == "domain-name:value":
        return bool(
            DOMAIN_RE.fullmatch(
                value
            )
        )

    if lhs == "url:value":
        parsed = urlparse(
            value
        )

        return (
            parsed.scheme.lower()
            in {
                "http",
                "https",
            }
            and bool(
                parsed.netloc
            )
        )

    if lhs == "file:name":
        return bool(
            FILE_LIKE_RE.fullmatch(
                value
            )
        )

    if lhs == "file:hashes.MD5":
        return (
            len(value) == 32
            and bool(
                HEX_RE.fullmatch(
                    value
                )
            )
        )

    if lhs == "file:hashes.'SHA-1'":
        return (
            len(value) == 40
            and bool(
                HEX_RE.fullmatch(
                    value
                )
            )
        )

    if lhs == "file:hashes.'SHA-256'":
        return (
            len(value) == 64
            and bool(
                HEX_RE.fullmatch(
                    value
                )
            )
        )

    return False


def parse_simple_pattern(
    pattern: Any,
) -> Optional[Tuple[str, str]]:
    if not isinstance(
        pattern,
        str,
    ):
        return None

    text = _normalize_smart_quotes(
        pattern.strip()
    )

    match = re.fullmatch(
        r"\[\s*(.+?)\s*=\s*(.+?)\s*\]",
        text,
    )

    if not match:
        return None

    lhs = canonicalize_pattern_lhs(
        match.group(1)
    )

    value = _unquote_rhs(
        match.group(2)
    ).strip()

    if not validate_observable_value(
        lhs,
        value,
    ):
        return None

    return (
        lhs,
        value,
    )


def canonical_simple_pattern(
    pattern: Any,
) -> Optional[str]:
    parsed = parse_simple_pattern(
        pattern
    )

    if parsed is None:
        return None

    lhs, value = parsed

    return (
        f"[{lhs} = "
        f"{_quote_stix_string(value)}]"
    )


def repair_indicator_patterns(
    bundle: Dict[str, Any],
    actions: List[RepairAction],
) -> None:
    objects = bundle.get(
        "objects",
        [],
    )

    if not isinstance(
        objects,
        list,
    ):
        return

    for index, obj in enumerate(
        objects
    ):
        if not isinstance(
            obj,
            dict,
        ):
            continue

        if obj.get(
            "type"
        ) != "indicator":
            continue

        old_pattern = obj.get(
            "pattern"
        )

        canonical = canonical_simple_pattern(
            old_pattern
        )

        if (
            canonical is not None
            and canonical != old_pattern
        ):
            obj["pattern"] = canonical

            actions.append(
                RepairAction(
                    stage="deterministic",
                    action="canonicalize_indicator_pattern",
                    path=f"$.objects[{index}].pattern",
                    before=old_pattern,
                    after=canonical,
                )
            )


# ============================================================
# SAFE DETERMINISTIC REPAIR
# ============================================================

def deterministic_repair(
    bundle: Dict[str, Any],
    *,
    attack_file: Optional[Path],
    actions: List[RepairAction],
    warnings: List[str],
) -> Dict[str, Any]:
    candidate = copy.deepcopy(
        bundle
    )

    # 1) UUID/reference repair.
    try:
        repaired_ids, id_map = repair_ids_with_map(
            candidate,
            preserve_valid_ids=True,
            strict_duplicates=True,
            strict_project_types=True,
            in_place=False,
        )

    except DuplicateObjectIDError as exc:
        raise RepairError(
            "Cannot safely repair duplicate STIX IDs because references are "
            f"ambiguous: {exc}"
        ) from exc

    for old_id, new_id in id_map.items():
        if old_id != new_id:
            actions.append(
                RepairAction(
                    stage="deterministic",
                    action="repair_uuid_or_reference",
                    path="$",
                    before=old_id,
                    after=new_id,
                )
            )

    candidate = repaired_ids

    # 2) Narrow deterministic pattern repair.
    repair_indicator_patterns(
        candidate,
        actions,
    )

    # 3) Reuse normalizer for safe structural completion.
    normalized = normalize_bundle(
        candidate,
        attack_file=attack_file,
        drop_invalid_relationships=True,
        strict_required_fields=False,
        in_place=False,
    )

    for item in normalized.changes:
        actions.append(
            RepairAction(
                stage="deterministic",
                action=item,
            )
        )

    warnings.extend(
        normalized.warnings
    )

    return normalized.bundle


# ============================================================
# LLM REPAIR SAFETY CHECKS
# ============================================================

def object_map(
    bundle: Mapping[str, Any],
) -> Dict[str, Dict[str, Any]]:
    objects = bundle.get(
        "objects",
        [],
    )

    if not isinstance(
        objects,
        list,
    ):
        raise UnsafeRepairError(
            "LLM candidate has no objects array."
        )

    result: Dict[str, Dict[str, Any]] = {}

    for obj in objects:
        if not isinstance(
            obj,
            dict,
        ):
            raise UnsafeRepairError(
                "LLM candidate contains a non-object STIX entry."
            )

        object_id = obj.get(
            "id"
        )

        if not isinstance(
            object_id,
            str,
        ):
            raise UnsafeRepairError(
                "LLM candidate contains an object without an ID."
            )

        if object_id in result:
            raise UnsafeRepairError(
                f"LLM candidate duplicated object ID {object_id!r}."
            )

        result[object_id] = obj

    return result


def _field_allowed_to_change(
    *,
    field_name: str,
    old_value: Any,
    error_codes: Set[str],
    error_paths: Set[str],
    object_index: int,
) -> bool:
    # Existing immutable intelligence fields must never be rewritten.
    if field_name in IMMUTABLE_EXISTING_FACT_FIELDS:
        return False

    # Empty/missing structural values may be filled.
    if old_value is None:
        return (
            field_name
            in SAFE_LLM_ADDED_FIELDS
        )

    if isinstance(
        old_value,
        str,
    ) and not old_value.strip():
        return (
            field_name
            in SAFE_LLM_ADDED_FIELDS
        )

    # Existing names are facts and may not be replaced.
    if field_name == "name":
        return False

    # Existing is_family is a semantic assertion.
    if field_name == "is_family":
        return False

    # Existing relationship_type is semantic.
    if field_name == "relationship_type":
        return False

    # Pattern may change only for an actual pattern validation problem.
    if field_name == "pattern":
        path = (
            f"$.objects[{object_index}].pattern"
        )

        return (
            bool(
                error_codes
                & PATTERN_ERROR_CODES
            )
            or path in error_paths
        )

    # Structural metadata may be corrected.
    return field_name in {
        "spec_version",
        "created",
        "modified",
        "published",
        "report_types",
        "object_refs",
        "pattern_type",
        "valid_from",
        "indicator_types",
    }


def verify_llm_candidate_safety(
    before: Dict[str, Any],
    after: Dict[str, Any],
    *,
    validation: Optional[ValidationReport],
) -> None:
    if after.get(
        "type"
    ) != "bundle":
        raise UnsafeRepairError(
            "LLM repair changed top-level type."
        )

    if after.get(
        "id"
    ) != before.get(
        "id"
    ):
        raise UnsafeRepairError(
            "LLM repair changed the bundle ID."
        )

    before_map = object_map(
        before
    )
    after_map = object_map(
        after
    )

    if set(
        before_map
    ) != set(
        after_map
    ):
        added = sorted(
            set(after_map)
            - set(before_map)
        )
        removed = sorted(
            set(before_map)
            - set(after_map)
        )

        raise UnsafeRepairError(
            "LLM repair attempted to add/remove STIX objects. "
            f"added={added}, removed={removed}"
        )

    error_codes = validation_error_codes(
        validation
    )
    error_paths = validation_error_paths(
        validation
    )

    before_objects = before.get(
        "objects",
        [],
    )

    index_by_id = {
        obj.get("id"): index
        for index, obj in enumerate(
            before_objects
        )
        if isinstance(
            obj,
            dict,
        )
    }

    for object_id, old_obj in before_map.items():
        new_obj = after_map[
            object_id
        ]

        if new_obj.get(
            "type"
        ) != old_obj.get(
            "type"
        ):
            raise UnsafeRepairError(
                f"LLM repair changed object type for {object_id}."
            )

        # Existing fields may not disappear.
        removed_fields = (
            set(old_obj)
            - set(new_obj)
        )

        if removed_fields:
            raise UnsafeRepairError(
                f"LLM repair removed existing fields from {object_id}: "
                f"{sorted(removed_fields)}"
            )

        object_index = index_by_id.get(
            object_id,
            0,
        )

        for field_name, old_value in old_obj.items():
            new_value = new_obj.get(
                field_name
            )

            if new_value == old_value:
                continue

            allowed = _field_allowed_to_change(
                field_name=field_name,
                old_value=old_value,
                error_codes=error_codes,
                error_paths=error_paths,
                object_index=object_index,
            )

            if not allowed:
                raise UnsafeRepairError(
                    f"LLM repair attempted an unsafe change: "
                    f"{object_id}.{field_name}: "
                    f"{old_value!r} -> {new_value!r}"
                )

            if field_name == "pattern":
                old_observable = parse_simple_pattern(
                    old_value
                )
                new_observable = parse_simple_pattern(
                    new_value
                )

                if (
                    old_observable is None
                    or new_observable is None
                    or old_observable[1]
                    != new_observable[1]
                ):
                    raise UnsafeRepairError(
                        f"LLM pattern repair changed or could not preserve "
                        f"the original observable value for {object_id}."
                    )

        # New fields are limited to structural project fields.
        added_fields = (
            set(new_obj)
            - set(old_obj)
        )

        unsafe_added = (
            added_fields
            - SAFE_LLM_ADDED_FIELDS
        )

        if unsafe_added:
            raise UnsafeRepairError(
                f"LLM repair added unsupported fields to {object_id}: "
                f"{sorted(unsafe_added)}"
            )


# ============================================================
# LLM PROMPT / CALL
# ============================================================

def build_repair_prompt(
    *,
    broken_json: Dict[str, Any],
    validation_text: str,
    report_text: str,
    entities: Optional[Dict[str, Any]],
    context: str,
) -> str:
    entities_json = json.dumps(
        entities or {},
        ensure_ascii=False,
        indent=2,
    )

    broken_json_text = json.dumps(
        broken_json,
        ensure_ascii=False,
        indent=2,
    )

    return f"""
You are a STRICT STIX 2.1 JSON REPAIR ENGINE.

TASK:
Repair ONLY the technical validation defects in the supplied STIX bundle.

EVIDENCE PRIORITY:
1. ORIGINAL CTI REPORT
2. VERIFIED EXTRACTED ENTITIES
3. MITRE ATT&CK / RAG CONTEXT
4. Existing STIX bundle

NON-NEGOTIABLE RULES:
- Return ONLY one valid JSON object.
- Do not use markdown.
- Do not add or remove STIX objects.
- Do not change any existing object ID.
- Do not change any existing object type.
- Do not change bundle.id.
- Do not invent malware, threat actors, campaigns, tools, domains, IPs,
  URLs, hashes, filenames, ATT&CK techniques, or relationships.
- Do not change an existing non-empty factual name.
- Do not change existing source_ref or target_ref.
- Do not change existing external_references.
- Do not change an existing is_family value.
- Do not change an existing relationship_type.
- Preserve all existing evidence unless a validator error specifically
  identifies that field as malformed.
- You may fill missing STRUCTURAL fields only when their value can be derived
  safely from the supplied evidence or STIX structure.
- For an invalid indicator pattern, repair SYNTAX ONLY. Preserve the exact
  observable value.
- If a missing semantic field cannot be supported by supplied evidence, leave
  it unchanged rather than inventing content.

VALIDATION ERRORS:
{validation_text}

ORIGINAL CTI REPORT:
{report_text}

VERIFIED EXTRACTED ENTITIES:
{entities_json}

MITRE ATT&CK / RAG CONTEXT:
{context}

BROKEN STIX JSON:
{broken_json_text}

Return the repaired JSON object only.
""".strip()


def call_ollama_repair(
    prompt: str,
) -> Dict[str, Any]:
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0,
                "num_predict": OLLAMA_NUM_PREDICT,
            },
        },
        timeout=OLLAMA_TIMEOUT,
    )

    response.raise_for_status()

    payload = response.json()

    raw_text = payload.get(
        "response",
        "",
    )

    if not isinstance(
        raw_text,
        str,
    ) or not raw_text.strip():
        raise RepairError(
            "Ollama returned an empty repair response."
        )

    return extract_json_object(
        raw_text
    )


# ============================================================
# MAIN CONTROLLED REPAIR
# ============================================================

def repair_stix(
    broken_json: Dict[str, Any],
    *,
    validation: Optional[ValidationReport] = None,
    schema: Optional[Dict[str, Any]] = None,
    report_text: str = "",
    entities: Optional[Dict[str, Any]] = None,
    context: str = "",
    attack_file: Optional[Path] = DEFAULT_ATTACK_FILE,
    allow_custom: bool = True,
    use_llm: bool = False,
    max_llm_attempts: int = 1,
) -> RepairResult:
    if not isinstance(
        broken_json,
        dict,
    ):
        raise TypeError(
            "broken_json must be a dictionary."
        )

    if max_llm_attempts < 0:
        raise ValueError(
            "max_llm_attempts must be >= 0."
        )

    if schema is None:
        schema = load_schema(
            DEFAULT_SCHEMA_PATH
        )

    if validation is None:
        validation = validate_stix_detailed(
            broken_json,
            schema,
            allow_custom=allow_custom,
        )

    if validation.valid:
        return RepairResult(
            bundle=copy.deepcopy(
                broken_json
            ),
            valid=True,
            repaired=False,
            used_llm=False,
            validation=validation,
            warnings=[
                "Input bundle is already valid; no repair was performed."
            ],
        )

    conflict = detect_policy_conflict(
        validation
    )

    if conflict:
        return RepairResult(
            bundle=copy.deepcopy(
                broken_json
            ),
            valid=False,
            repaired=False,
            used_llm=False,
            validation=validation,
            warnings=[
                conflict
            ],
        )

    original = copy.deepcopy(
        broken_json
    )
    actions: List[RepairAction] = []
    warnings: List[str] = []

    # --------------------------------------------------------
    # Pass 1: deterministic repair
    # --------------------------------------------------------
    try:
        deterministic = deterministic_repair(
            original,
            attack_file=attack_file,
            actions=actions,
            warnings=warnings,
        )

    except RepairError as exc:
        warnings.append(
            f"Deterministic repair refused unsafe or ambiguous repair: {exc}"
        )

        return RepairResult(
            bundle=original,
            valid=False,
            repaired=False,
            used_llm=False,
            actions=actions,
            warnings=warnings,
            validation=validation,
            llm_attempts=0,
        )


    deterministic_validation = validate_stix_detailed(
        deterministic,
        schema,
        allow_custom=allow_custom,
    )

    if deterministic_validation.valid:
        return RepairResult(
            bundle=deterministic,
            valid=True,
            repaired=(
                deterministic
                != original
            ),
            used_llm=False,
            actions=actions,
            warnings=warnings,
            validation=deterministic_validation,
        )

    # --------------------------------------------------------
    # Pass 2: optional constrained LLM repair
    # --------------------------------------------------------
    if (
        not use_llm
        or max_llm_attempts == 0
    ):
        warnings.append(
            "Deterministic repair was insufficient. "
            "LLM repair was not enabled."
        )

        return RepairResult(
            bundle=deterministic,
            valid=False,
            repaired=(
                deterministic
                != original
            ),
            used_llm=False,
            actions=actions,
            warnings=warnings,
            validation=deterministic_validation,
        )

    current = deterministic
    current_validation = deterministic_validation
    llm_attempts = 0

    for attempt in range(
        1,
        max_llm_attempts + 1,
    ):
        llm_attempts = attempt

        prompt = build_repair_prompt(
            broken_json=current,
            validation_text=validation_error_text(
                current_validation
            ),
            report_text=report_text,
            entities=entities,
            context=context,
        )

        try:
            llm_candidate = call_ollama_repair(
                prompt
            )

            verify_llm_candidate_safety(
                current,
                llm_candidate,
                validation=current_validation,
            )

        except UnsafeRepairError as exc:
            warnings.append(
                f"Rejected unsafe LLM repair attempt {attempt}: {exc}"
            )
            break

        except Exception as exc:
            warnings.append(
                f"LLM repair attempt {attempt} failed: "
                f"{type(exc).__name__}: {exc}"
            )
            break

        # Normalize the accepted constrained candidate before revalidation.
        post_actions: List[RepairAction] = []
        post_warnings: List[str] = []

        post_llm = deterministic_repair(
            llm_candidate,
            attack_file=attack_file,
            actions=post_actions,
            warnings=post_warnings,
        )

        post_validation = validate_stix_detailed(
            post_llm,
            schema,
            allow_custom=allow_custom,
        )

        actions.append(
            RepairAction(
                stage="llm",
                action=f"accepted_constrained_llm_candidate_attempt_{attempt}",
            )
        )
        actions.extend(
            post_actions
        )
        warnings.extend(
            post_warnings
        )

        current = post_llm
        current_validation = post_validation

        if post_validation.valid:
            return RepairResult(
                bundle=current,
                valid=True,
                repaired=True,
                used_llm=True,
                actions=actions,
                warnings=warnings,
                validation=current_validation,
                llm_attempts=llm_attempts,
            )

    warnings.append(
        "Repair attempts ended with validation errors remaining."
    )

    return RepairResult(
        bundle=current,
        valid=False,
        repaired=(
            current
            != original
        ),
        used_llm=(
            llm_attempts > 0
        ),
        actions=actions,
        warnings=warnings,
        validation=current_validation,
        llm_attempts=llm_attempts,
    )


# ============================================================
# BACKWARD-COMPATIBLE API
# ============================================================

def repair_json(
    broken_json: Dict[str, Any],
    error_msg: str,
    context: str = "",
) -> str:
    """
    Compatibility wrapper for the original pipeline.py.

    The original function always called the LLM. This replacement performs
    deterministic repair first and then allows ONE constrained LLM attempt.

    Because the legacy signature does not provide original report text/entities,
    the LLM is forbidden to add/remove objects or rewrite existing factual fields.
    """
    schema = load_schema(
        DEFAULT_SCHEMA_PATH
    )

    validation = validate_stix_detailed(
        broken_json,
        schema,
        allow_custom=True,
    )

    result = repair_stix(
        broken_json,
        validation=validation,
        schema=schema,
        context=context,
        attack_file=DEFAULT_ATTACK_FILE,
        allow_custom=True,
        use_llm=True,
        max_llm_attempts=1,
    )

    if not result.valid:
        detail = (
            result.validation.to_text()
            if result.validation is not None
            else error_msg
        )

        raise RepairError(
            "Controlled repair did not produce a valid STIX bundle.\n"
            + detail
        )

    return json.dumps(
        result.bundle,
        ensure_ascii=False,
    )


# ============================================================
# CLI HELPERS
# ============================================================

def load_optional_text(
    path: Optional[Path],
) -> str:
    if path is None:
        return ""

    if not path.exists():
        raise FileNotFoundError(
            f"Text file not found: {path}"
        )

    return path.read_text(
        encoding="utf-8",
    )


def load_optional_json(
    path: Optional[Path],
) -> Optional[Dict[str, Any]]:
    if path is None:
        return None

    return load_json_file(
        path
    )


def print_result(
    result: RepairResult,
) -> None:
    print(
        "========== REPAIR RESULT =========="
    )
    print(
        f"VALID        : {result.valid}"
    )
    print(
        f"REPAIRED     : {result.repaired}"
    )
    print(
        f"USED LLM     : {result.used_llm}"
    )
    print(
        f"LLM ATTEMPTS : {result.llm_attempts}"
    )

    print()
    print(
        "========== REPAIR ACTIONS =========="
    )

    if result.actions:
        for action in result.actions:
            print(
                f"[{action.stage}] {action.action} "
                f"{action.path}"
            )

            if (
                action.before is not None
                or action.after is not None
            ):
                print(
                    f"  before: {action.before}"
                )
                print(
                    f"  after : {action.after}"
                )

    else:
        print(
            "[OK] No mutations were required."
        )

    print()
    print(
        "========== REPAIR WARNINGS =========="
    )

    if result.warnings:
        for warning in result.warnings:
            print(
                f"[WARN] {warning}"
            )

    else:
        print(
            "[OK] No repair warnings."
        )

    if (
        result.validation is not None
        and not result.validation.valid
    ):
        print()
        print(
            "========== REMAINING VALIDATION ERRORS =========="
        )
        print(
            result.validation.to_text()
        )


# ============================================================
# CLI
# ============================================================

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Controlled deterministic-first repair for invalid normalized "
            "STIX JSON."
        )
    )

    parser.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Invalid normalized STIX JSON to repair.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Path for repaired STIX JSON.",
    )

    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="Golden STIX Schema path.",
    )

    parser.add_argument(
        "--attack-file",
        type=Path,
        default=DEFAULT_ATTACK_FILE,
        help="Local MITRE Enterprise ATT&CK STIX JSON.",
    )

    parser.add_argument(
        "--report-text",
        type=Path,
        help=(
            "Optional original CTI report (.txt) used only as LLM repair evidence."
        ),
    )

    parser.add_argument(
        "--entities",
        type=Path,
        help=(
            "Optional extracted-entities JSON used only as repair evidence."
        ),
    )

    parser.add_argument(
        "--context",
        type=Path,
        help=(
            "Optional RAG context text used only as repair evidence."
        ),
    )

    parser.add_argument(
        "--use-llm",
        action="store_true",
        help=(
            "After deterministic repair, allow constrained Ollama repair "
            "if validation still fails."
        ),
    )

    parser.add_argument(
        "--max-llm-attempts",
        type=int,
        default=1,
        help="Maximum constrained LLM attempts. Default: 1.",
    )

    parser.add_argument(
        "--strict-stix",
        action="store_true",
        help=(
            "Validate with allow_custom=False. "
            "Known project schema conflict may make strict mode unrepairable."
        ),
    )

    parser.add_argument(
        "--repair-report",
        type=Path,
        help="Optional JSON file containing repair actions and validation result.",
    )

    return parser


def main() -> None:
    args = build_arg_parser().parse_args()

    if args.max_llm_attempts < 0:
        raise SystemExit(
            "--max-llm-attempts must be >= 0"
        )

    source_path = args.file.resolve()
    output_path = args.output.resolve()
    schema_path = args.schema.resolve()
    attack_file = args.attack_file.resolve()

    broken_json = load_json_file(
        source_path
    )

    schema = load_schema(
        schema_path
    )

    report_text = load_optional_text(
        args.report_text.resolve()
        if args.report_text
        else None
    )

    entities = load_optional_json(
        args.entities.resolve()
        if args.entities
        else None
    )

    context = load_optional_text(
        args.context.resolve()
        if args.context
        else None
    )

    initial_validation = validate_stix_detailed(
        broken_json,
        schema,
        allow_custom=not args.strict_stix,
        source_file=str(
            source_path
        ),
    )

    result = repair_stix(
        broken_json,
        validation=initial_validation,
        schema=schema,
        report_text=report_text,
        entities=entities,
        context=context,
        attack_file=attack_file,
        allow_custom=not args.strict_stix,
        use_llm=args.use_llm,
        max_llm_attempts=args.max_llm_attempts,
    )

    print_result(
        result
    )

    # Always save the controlled result for inspection. The exit code tells
    # callers whether it is valid.
    save_json_file(
        output_path,
        result.bundle,
    )

    print()
    print(
        f"[OK] Repair output saved: {output_path}"
    )

    if args.repair_report:
        report_path = args.repair_report.resolve()

        save_json_file(
            report_path,
            result.to_dict(),
        )

        print(
            f"[OK] Repair report saved: {report_path}"
        )

    raise SystemExit(
        0
        if result.valid
        else 1
    )


if __name__ == "__main__":
    main()
