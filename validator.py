"""
validator.py

Layered validation for the CTI -> STIX pipeline.

Designed for the validation stage after:
    analyze_report.py
        -> uuid_generator.py
        -> normalizer.py
        -> validator.py

Validation layers
-----------------
1. Golden STIX JSON Schema validation
2. Project/STIX ID + reference integrity checks
3. Project-required field and report.object_refs checks
4. External stix2 library validation (STIX 2.1)
5. Explicit indicator-pattern validation
6. Non-fatal semantic/quality lint warnings

Important:
- This module NEVER auto-fills missing CTI using web search.
- This module NEVER deletes fields or rewrites intelligence semantics.
- Validation reports errors; repair belongs to a later repair stage.
- Default stix2 behavior uses allow_custom=True to match the thesis validation
  script style. Use --strict-stix to disable custom properties/objects.

Backward-compatible API
-----------------------
validate_stix(stix, schema) -> (bool, error_text)

This preserves compatibility with the existing pipeline.py.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from uuid_generator import validate_id_integrity


# ============================================================
# PATHS / PROJECT RULES
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_SCHEMA_PATH = (
    BASE_DIR
    / "schemas"
    / "stix_lite_schema.json"
)

from stix_profile import NOT_IN_REPORT_REFS, PROJECT_OBJECT_TYPES, required_common_fields  # noqa: E402

COMMON_REQUIRED = {
    "type",
    "id",
    "spec_version",
    "created",
    "modified",
}

# Required fields from the project's prompt/rules.
# Note: this is intentionally a little stricter than the minimal Golden Schema
# in places (e.g. indicator name), because the project prompt requires them.
TYPE_REQUIRED = {
    "report": {
        "name",
        "published",
        "report_types",
        "object_refs",
    },
    "malware": {
        "name",
        "is_family",
    },
    "threat-actor": {
        "name",
    },
    "identity": {
        "name",
    },
    "indicator": {
        "name",
        "pattern",
        "pattern_type",
        "valid_from",
    },
    "relationship": {
        "relationship_type",
        "source_ref",
        "target_ref",
    },
    "attack-pattern": {
        "name",
    },
    "infrastructure": {
        "name",
    },
    "campaign": {
        "name",
    },
    "tool": {
        "name",
    },
}

PROJECT_RELATIONSHIP_MAPPINGS = {
    ("threat-actor", "malware"): "uses",
    ("malware", "infrastructure"): "communicates-with",
    ("indicator", "malware"): "indicates",
    ("malware", "malware"): "drops",
    ("malware", "attack-pattern"): "uses",
    ("campaign", "malware"): "uses",
    ("threat-actor", "campaign"): "attributed-to",
}

FILE_LIKE_RE = re.compile(
    r"(?i)\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|jar|lnk|scr|"
    r"doc|docx|xls|xlsx|ppt|pptx|pdf|zip|rar)$"
)

MITRE_EXTERNAL_ID_RE = re.compile(
    r"^T\d{4}(?:\.\d{3})?$",
    re.IGNORECASE,
)


# ============================================================
# DATA CLASSES
# ============================================================

@dataclass
class ValidationIssue:
    layer: str
    severity: str
    message: str
    path: str = "$"
    code: str = ""


@dataclass
class ValidationReport:
    valid: bool = True
    file: Optional[str] = None
    allow_custom: bool = True

    schema_valid: Optional[bool] = None
    integrity_valid: Optional[bool] = None
    project_rules_valid: Optional[bool] = None
    stix2_valid: Optional[bool] = None
    patterns_valid: Optional[bool] = None

    object_count: int = 0
    indicator_count: int = 0
    relationship_count: int = 0

    errors: List[ValidationIssue] = field(
        default_factory=list
    )
    warnings: List[ValidationIssue] = field(
        default_factory=list
    )

    def add_error(
        self,
        *,
        layer: str,
        message: str,
        path: str = "$",
        code: str = "",
    ) -> None:
        self.errors.append(
            ValidationIssue(
                layer=layer,
                severity="error",
                message=message,
                path=path,
                code=code,
            )
        )
        self.valid = False

    def add_warning(
        self,
        *,
        layer: str,
        message: str,
        path: str = "$",
        code: str = "",
    ) -> None:
        self.warnings.append(
            ValidationIssue(
                layer=layer,
                severity="warning",
                message=message,
                path=path,
                code=code,
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        return data

    def to_text(self) -> str:
        lines: List[str] = []

        if self.file:
            lines.append(
                f"File: {self.file}"
            )

        lines.append(
            f"VALID: {self.valid}"
        )

        lines.append(
            "Layers: "
            f"schema={self.schema_valid}, "
            f"integrity={self.integrity_valid}, "
            f"project_rules={self.project_rules_valid}, "
            f"stix2={self.stix2_valid}, "
            f"patterns={self.patterns_valid}"
        )

        if self.errors:
            lines.append(
                "Errors:"
            )

            for issue in self.errors:
                code = (
                    f" [{issue.code}]"
                    if issue.code
                    else ""
                )

                lines.append(
                    f"- {issue.layer}{code} "
                    f"{issue.path}: {issue.message}"
                )

        if self.warnings:
            lines.append(
                "Warnings:"
            )

            for issue in self.warnings:
                code = (
                    f" [{issue.code}]"
                    if issue.code
                    else ""
                )

                lines.append(
                    f"- {issue.layer}{code} "
                    f"{issue.path}: {issue.message}"
                )

        return "\n".join(lines)


# ============================================================
# JSON LOADING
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


def load_json_file_strict(
    path: Path,
) -> Dict[str, Any]:
    """
    Load JSON while rejecting duplicate keys.

    Standard json.load silently keeps the last duplicate key, which can hide
    schema or STIX errors. Validation should fail closed instead.
    """
    if not path.exists():
        raise FileNotFoundError(
            f"JSON file not found: {path}"
        )

    with path.open(
        "r",
        encoding="utf-8-sig",
    ) as f:
        data = json.load(
            f,
            object_pairs_hook=_reject_duplicate_keys,
        )

    if not isinstance(data, dict):
        raise ValueError(
            "JSON root must be an object."
        )

    return data


def load_schema(
    path: Path = DEFAULT_SCHEMA_PATH,
) -> Dict[str, Any]:
    schema = load_json_file_strict(
        path
    )

    return schema


# ============================================================
# PATH / FORMAT HELPERS
# ============================================================

def json_path(
    parts: Iterable[Any],
) -> str:
    path = "$"

    for part in parts:
        if isinstance(part, int):
            path += f"[{part}]"

        else:
            text = str(part)

            if re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_-]*",
                text,
            ):
                path += f".{text}"
            else:
                escaped = text.replace(
                    "'",
                    "\\'",
                )
                path += f"['{escaped}']"

    return path


def value_present(
    obj: Mapping[str, Any],
    field_name: str,
) -> bool:
    if field_name not in obj:
        return False

    value = obj[field_name]

    if value is None:
        return False

    if isinstance(value, str):
        return bool(
            value.strip()
        )

    return True


def object_type_from_id(
    value: Any,
) -> Optional[str]:
    if not isinstance(value, str):
        return None

    if "--" not in value:
        return None

    object_type, _ = value.split(
        "--",
        1,
    )

    return object_type or None


# ============================================================
# GOLDEN JSON SCHEMA VALIDATION
# ============================================================

def _leaf_jsonschema_errors(
    error: Any,
) -> List[Any]:
    """
    For oneOf/allOf errors, expose leaf causes rather than only the generic
    parent message when useful.
    """
    contexts = getattr(
        error,
        "context",
        None,
    )

    if not contexts:
        return [
            error
        ]

    leaves: List[Any] = []

    for child in contexts:
        leaves.extend(
            _leaf_jsonschema_errors(
                child
            )
        )

    return leaves or [
        error
    ]


def validate_golden_schema(
    stix: Dict[str, Any],
    schema: Dict[str, Any],
    report: ValidationReport,
    *,
    max_errors: int = 50,
) -> None:
    try:
        from jsonschema import (
            Draft7Validator,
            FormatChecker,
            SchemaError,
        )

    except ImportError as exc:
        report.schema_valid = False
        report.add_error(
            layer="golden-schema",
            code="DEPENDENCY_MISSING",
            message=(
                "jsonschema is not installed. "
                "Install it with: pip install jsonschema"
            ),
        )
        return

    try:
        Draft7Validator.check_schema(
            schema
        )

    except SchemaError as exc:
        report.schema_valid = False
        report.add_error(
            layer="golden-schema",
            code="INVALID_SCHEMA",
            message=(
                f"Golden STIX Schema itself is invalid: {exc.message}"
            ),
            path=json_path(
                getattr(
                    exc,
                    "path",
                    [],
                )
            ),
        )
        return

    validator = Draft7Validator(
        schema,
        format_checker=FormatChecker(),
    )

    raw_errors = sorted(
        validator.iter_errors(stix),
        key=lambda item: (
            list(item.absolute_path),
            item.message,
        ),
    )

    if not raw_errors:
        report.schema_valid = True
        return

    report.schema_valid = False

    emitted = 0
    seen = set()

    for root_error in raw_errors:
        # oneOf can produce many branch-specific errors. Leaf errors are more
        # useful, but de-duplicate them aggressively.
        candidates = _leaf_jsonschema_errors(
            root_error
        )

        for error in candidates:
            path = json_path(
                error.absolute_path
            )

            key = (
                path,
                error.validator,
                error.message,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            report.add_error(
                layer="golden-schema",
                code=str(
                    error.validator or "SCHEMA"
                ).upper(),
                path=path,
                message=error.message,
            )

            emitted += 1

            if emitted >= max_errors:
                report.add_warning(
                    layer="golden-schema",
                    code="ERROR_LIMIT",
                    message=(
                        f"Schema error output truncated at "
                        f"{max_errors} errors."
                    ),
                )
                return


# ============================================================
# ID / REFERENCE INTEGRITY
# ============================================================

def validate_integrity(
    stix: Dict[str, Any],
    report: ValidationReport,
) -> None:
    try:
        ok, errors = validate_id_integrity(
            stix,
            strict_project_types=True,
            check_dangling_refs=True,
        )

    except Exception as exc:
        report.integrity_valid = False
        report.add_error(
            layer="id-reference-integrity",
            code="INTEGRITY_EXCEPTION",
            message=str(exc),
        )
        return

    report.integrity_valid = ok

    for message in errors:
        report.add_error(
            layer="id-reference-integrity",
            code="ID_OR_REFERENCE",
            message=message,
        )


# ============================================================
# PROJECT STRUCTURAL RULES
# ============================================================

def validate_project_rules(
    stix: Dict[str, Any],
    report: ValidationReport,
) -> None:
    errors_before = len(
        report.errors
    )

    if stix.get("type") != "bundle":
        report.add_error(
            layer="project-rules",
            code="TOP_LEVEL_TYPE",
            path="$.type",
            message="Top-level type must be 'bundle'.",
        )

    if stix.get("spec_version") != "2.1":
        report.add_error(
            layer="project-rules",
            code="SPEC_VERSION",
            path="$.spec_version",
            message=(
                "Project bundle spec_version must be '2.1'."
            ),
        )

    objects = stix.get(
        "objects"
    )

    if not isinstance(objects, list):
        report.add_error(
            layer="project-rules",
            code="OBJECTS_ARRAY",
            path="$.objects",
            message="'objects' must be an array.",
        )
        report.project_rules_valid = False
        return

    report.object_count = len(
        objects
    )

    report.indicator_count = sum(
        1
        for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") == "indicator"
    )

    report.relationship_count = sum(
        1
        for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") == "relationship"
    )

    reports: List[Tuple[int, Dict[str, Any]]] = []

    for index, obj in enumerate(
        objects
    ):
        path = f"$.objects[{index}]"

        if not isinstance(obj, dict):
            report.add_error(
                layer="project-rules",
                code="OBJECT_TYPE",
                path=path,
                message="Object entry must be a JSON object.",
            )
            continue

        object_type = obj.get(
            "type"
        )

        if object_type not in PROJECT_OBJECT_TYPES:
            report.add_error(
                layer="project-rules",
                code="UNSUPPORTED_OBJECT_TYPE",
                path=f"{path}.type",
                message=(
                    f"Unsupported project object type: {object_type!r}"
                ),
            )

        if object_type == "report":
            reports.append(
                (
                    index,
                    obj,
                )
            )

        if obj.get("spec_version") != "2.1":
            report.add_error(
                layer="project-rules",
                code="SPEC_VERSION",
                path=f"{path}.spec_version",
                message=(
                    "Every generated project object must use "
                    "spec_version='2.1'."
                ),
            )

        required = set(
            required_common_fields(object_type)
            if isinstance(object_type, str)
            else COMMON_REQUIRED
        )

        required.update(
            TYPE_REQUIRED.get(
                object_type,
                set(),
            )
        )

        for field_name in sorted(
            required
        ):
            if not value_present(
                obj,
                field_name,
            ):
                report.add_error(
                    layer="project-rules",
                    code="MISSING_REQUIRED",
                    path=f"{path}.{field_name}",
                    message=(
                        f"{object_type!r} object is missing required "
                        f"field {field_name!r} or it is empty."
                    ),
                )

        if object_type == "indicator":
            if obj.get("pattern_type") != "stix":
                report.add_error(
                    layer="project-rules",
                    code="PATTERN_TYPE",
                    path=f"{path}.pattern_type",
                    message=(
                        "Indicator pattern_type must be 'stix'."
                    ),
                )

        if object_type == "malware":
            if not isinstance(
                obj.get("is_family"),
                bool,
            ):
                report.add_error(
                    layer="project-rules",
                    code="IS_FAMILY_TYPE",
                    path=f"{path}.is_family",
                    message=(
                        "malware.is_family must be a boolean."
                    ),
                )

        if object_type == "relationship":
            source_ref = obj.get(
                "source_ref"
            )
            target_ref = obj.get(
                "target_ref"
            )

            if (
                isinstance(source_ref, str)
                and isinstance(target_ref, str)
                and source_ref == target_ref
            ):
                report.add_error(
                    layer="project-rules",
                    code="SELF_RELATIONSHIP",
                    path=path,
                    message=(
                        "Relationship source_ref and target_ref "
                        "must not reference the same object."
                    ),
                )

    if len(reports) != 1:
        report.add_error(
            layer="project-rules",
            code="REPORT_COUNT",
            path="$.objects",
            message=(
                f"Exactly one report object is required; "
                f"found {len(reports)}."
            ),
        )

    else:
        report_index, report_obj = reports[
            0
        ]

        if report_index != 0:
            report.add_error(
                layer="project-rules",
                code="REPORT_POSITION",
                path=f"$.objects[{report_index}]",
                message=(
                    "The project generation rules require the "
                    "report object to be first."
                ),
            )

        object_refs = report_obj.get(
            "object_refs"
        )

        expected_refs = [
            obj.get("id")
            for obj in objects
            if isinstance(obj, dict)
            and obj.get("type") not in NOT_IN_REPORT_REFS
            and isinstance(
                obj.get("id"),
                str,
            )
        ]

        if isinstance(
            object_refs,
            list,
        ):
            string_refs = [
                ref
                for ref in object_refs
                if isinstance(ref, str)
            ]

            if len(string_refs) != len(object_refs):
                report.add_error(
                    layer="project-rules",
                    code="OBJECT_REFS_TYPE",
                    path=(
                        f"$.objects[{report_index}].object_refs"
                    ),
                    message=(
                        "Every report.object_refs entry must be a string."
                    ),
                )

            if len(string_refs) != len(set(string_refs)):
                report.add_error(
                    layer="project-rules",
                    code="DUPLICATE_OBJECT_REFS",
                    path=(
                        f"$.objects[{report_index}].object_refs"
                    ),
                    message=(
                        "report.object_refs must not contain duplicates."
                    ),
                )

            if set(string_refs) != set(expected_refs):
                missing = [
                    item
                    for item in expected_refs
                    if item not in string_refs
                ]

                extra = [
                    item
                    for item in string_refs
                    if item not in expected_refs
                ]

                details: List[str] = []

                if missing:
                    details.append(
                        f"missing refs={missing}"
                    )

                if extra:
                    details.append(
                        f"unexpected refs={extra}"
                    )

                report.add_error(
                    layer="project-rules",
                    code="OBJECT_REFS_COVERAGE",
                    path=(
                        f"$.objects[{report_index}].object_refs"
                    ),
                    message=(
                        "report.object_refs must contain every "
                        "non-report object ID exactly once"
                        + (
                            ": "
                            + "; ".join(details)
                            if details
                            else ""
                        )
                    ),
                )

        else:
            report.add_error(
                layer="project-rules",
                code="OBJECT_REFS_ARRAY",
                path=(
                    f"$.objects[{report_index}].object_refs"
                ),
                message=(
                    "report.object_refs must be an array."
                ),
            )

    report.project_rules_valid = (
        len(report.errors)
        == errors_before
    )


# ============================================================
# STIX2 LIBRARY VALIDATION
# ============================================================

def _load_stix2_parse():
    try:
        from stix2 import parse
        return parse, None

    except ImportError:
        return None, (
            "The 'stix2' library is not installed. "
            "Install it with: pip install stix2"
        )


def validate_with_stix2(
    stix: Dict[str, Any],
    report: ValidationReport,
    *,
    allow_custom: bool,
) -> None:
    """
    Validate the complete bundle using the external stix2 library.

    allow_custom=True is the default because that matches the thesis-side
    validation script that called parse(..., allow_custom=True).
    """
    parse, dependency_error = _load_stix2_parse()

    if parse is None:
        report.stix2_valid = False
        report.add_error(
            layer="stix2-library",
            code="DEPENDENCY_MISSING",
            message=str(
                dependency_error
            ),
        )
        return

    try:
        parse(
            stix,
            version="2.1",
            allow_custom=allow_custom,
        )

    except Exception as exc:
        report.stix2_valid = False

        report.add_error(
            layer="stix2-library",
            code="STIX2_PARSE",
            message=(
                f"{type(exc).__name__}: {exc}"
            ),
        )
        return

    report.stix2_valid = True


# ============================================================
# EXPLICIT INDICATOR PATTERN VALIDATION
# ============================================================

def validate_indicator_patterns(
    stix: Dict[str, Any],
    report: ValidationReport,
    *,
    allow_custom: bool,
) -> None:
    """
    Validate each indicator individually through stix2.parse().

    This duplicates a small part of full-bundle validation intentionally:
    Figure-17-style failures need an exact indicator index/path instead of only
    a bundle-level exception.
    """
    parse, dependency_error = _load_stix2_parse()

    if parse is None:
        report.patterns_valid = False

        # The dependency error is already emitted by validate_with_stix2().
        if not any(
            issue.code == "DEPENDENCY_MISSING"
            and issue.layer == "stix2-library"
            for issue in report.errors
        ):
            report.add_error(
                layer="indicator-pattern",
                code="DEPENDENCY_MISSING",
                message=str(
                    dependency_error
                ),
            )

        return

    objects = stix.get(
        "objects",
        [],
    )

    failures = 0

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

        pattern = obj.get(
            "pattern"
        )

        path = (
            f"$.objects[{index}].pattern"
        )

        if not isinstance(
            pattern,
            str,
        ) or not pattern.strip():
            failures += 1

            report.add_error(
                layer="indicator-pattern",
                code="MISSING_PATTERN",
                path=path,
                message=(
                    "Indicator pattern must be a non-empty string."
                ),
            )

            continue

        try:
            parse(
                obj,
                version="2.1",
                allow_custom=allow_custom,
            )

        except Exception as exc:
            failures += 1

            report.add_error(
                layer="indicator-pattern",
                code="INVALID_PATTERN",
                path=path,
                message=(
                    f"Invalid STIX 2.1 indicator/pattern: "
                    f"{type(exc).__name__}: {exc}"
                ),
            )

    report.patterns_valid = (
        failures == 0
    )


# ============================================================
# NON-FATAL SEMANTIC / QUALITY LINT
# ============================================================

def get_attack_external_id(
    obj: Mapping[str, Any],
) -> Optional[str]:
    refs = obj.get(
        "external_references"
    )

    if not isinstance(refs, list):
        return None

    for ref in refs:
        if not isinstance(ref, dict):
            continue

        external_id = ref.get(
            "external_id"
        )

        if (
            isinstance(external_id, str)
            and MITRE_EXTERNAL_ID_RE.fullmatch(
                external_id.strip()
            )
        ):
            return external_id.strip().upper()

    return None


def semantic_lint(
    stix: Dict[str, Any],
    report: ValidationReport,
) -> None:
    """
    Emit warnings only.

    Technical STIX validity must be distinguished from factual CTI correctness.
    """
    objects = stix.get(
        "objects",
        [],
    )

    by_id = {
        obj.get("id"): obj
        for obj in objects
        if isinstance(obj, dict)
        and isinstance(
            obj.get("id"),
            str,
        )
    }

    for index, obj in enumerate(
        objects
    ):
        if not isinstance(
            obj,
            dict,
        ):
            continue

        object_type = obj.get(
            "type"
        )

        path = (
            f"$.objects[{index}]"
        )

        if object_type == "malware":
            name = obj.get(
                "name"
            )

            if (
                isinstance(name, str)
                and FILE_LIKE_RE.search(
                    name.strip()
                )
            ):
                report.add_warning(
                    layer="semantic-lint",
                    code="MALWARE_NAME_LOOKS_LIKE_FILE",
                    path=f"{path}.name",
                    message=(
                        f"Malware name {name!r} looks like a filename. "
                        "This can still be syntactically valid STIX, "
                        "but the source report should be reviewed to confirm "
                        "that it is truly a named malware object."
                    ),
                )

        elif object_type == "attack-pattern":
            external_id = get_attack_external_id(
                obj
            )

            if external_id is None:
                report.add_warning(
                    layer="semantic-lint",
                    code="NO_MITRE_EXTERNAL_ID",
                    path=path,
                    message=(
                        "Attack-pattern has no recognizable MITRE ATT&CK "
                        "external_id. This is not automatically invalid STIX."
                    ),
                )

        elif object_type == "relationship":
            source = by_id.get(
                obj.get("source_ref")
            )
            target = by_id.get(
                obj.get("target_ref")
            )

            if not source or not target:
                continue

            pair = (
                source.get("type"),
                target.get("type"),
            )

            relationship_type = obj.get(
                "relationship_type"
            )

            expected = (
                PROJECT_RELATIONSHIP_MAPPINGS.get(
                    pair
                )
            )

            if expected is not None:
                if relationship_type != expected:
                    report.add_warning(
                        layer="semantic-lint",
                        code="RELATIONSHIP_MAPPING",
                        path=(
                            f"{path}.relationship_type"
                        ),
                        message=(
                            f"Project mapping for {pair[0]} -> {pair[1]} "
                            f"is {expected!r}, but output uses "
                            f"{relationship_type!r}. "
                            "Preserved as a semantic warning."
                        ),
                    )

            elif relationship_type != "related-to":
                report.add_warning(
                    layer="semantic-lint",
                    code="UNMAPPED_RELATIONSHIP",
                    path=path,
                    message=(
                        f"Relationship {pair[0]} -> {pair[1]} with "
                        f"type {relationship_type!r} is outside the "
                        "project's explicit mapping table. "
                        "Review against the original report."
                    ),
                )


# ============================================================
# TOP-LEVEL VALIDATION
# ============================================================

def validate_stix_detailed(
    stix: Dict[str, Any],
    schema: Optional[Dict[str, Any]] = None,
    *,
    allow_custom: bool = True,
    source_file: Optional[str] = None,
) -> ValidationReport:
    """
    Run all technical validation layers and return a structured report.
    """
    result = ValidationReport(
        valid=True,
        file=source_file,
        allow_custom=allow_custom,
    )

    if not isinstance(
        stix,
        dict,
    ):
        result.add_error(
            layer="input",
            code="ROOT_TYPE",
            message=(
                "STIX input must be a dictionary / JSON object."
            ),
        )
        return result

    objects = stix.get(
        "objects"
    )

    if isinstance(
        objects,
        list,
    ):
        result.object_count = len(
            objects
        )
        result.indicator_count = sum(
            1
            for obj in objects
            if isinstance(obj, dict)
            and obj.get("type") == "indicator"
        )
        result.relationship_count = sum(
            1
            for obj in objects
            if isinstance(obj, dict)
            and obj.get("type") == "relationship"
        )

    if schema is None:
        try:
            schema = load_schema(
                DEFAULT_SCHEMA_PATH
            )

        except Exception as exc:
            result.schema_valid = False
            result.add_error(
                layer="golden-schema",
                code="SCHEMA_LOAD",
                message=(
                    f"Could not load Golden STIX Schema: "
                    f"{type(exc).__name__}: {exc}"
                ),
            )

    if schema is not None:
        validate_golden_schema(
            stix,
            schema,
            result,
        )

    validate_integrity(
        stix,
        result,
    )

    validate_project_rules(
        stix,
        result,
    )

    validate_with_stix2(
        stix,
        result,
        allow_custom=allow_custom,
    )

    validate_indicator_patterns(
        stix,
        result,
        allow_custom=allow_custom,
    )

    semantic_lint(
        stix,
        result,
    )

    result.valid = (
        len(result.errors) == 0
    )

    return result


def validate_stix(
    stix: Dict[str, Any],
    schema: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    """
    Backward-compatible API for existing pipeline.py.

    Old usage:
        valid, err = validate_stix(stix, schema)

    Returns:
        (True, "") on success
        (False, detailed_error_text) on failure

    Unlike the previous implementation, this function DOES NOT auto-fill fields,
    call SerpAPI, or mutate the supplied STIX.
    """
    result = validate_stix_detailed(
        stix,
        schema,
        allow_custom=True,
    )

    if result.valid:
        return True, ""

    return (
        False,
        result.to_text(),
    )


# ============================================================
# CLI PRESENTATION
# ============================================================

def print_validation_report(
    result: ValidationReport,
) -> None:
    title = (
        result.file
        if result.file
        else "<in-memory>"
    )

    status = (
        "VALID"
        if result.valid
        else "INVALID"
    )

    print(
        f"{title} -> {status}"
    )

    print(
        "  Golden Schema : "
        + (
            "PASS"
            if result.schema_valid is True
            else "FAIL"
            if result.schema_valid is False
            else "N/A"
        )
    )

    print(
        "  ID / Refs     : "
        + (
            "PASS"
            if result.integrity_valid is True
            else "FAIL"
            if result.integrity_valid is False
            else "N/A"
        )
    )

    print(
        "  Project Rules : "
        + (
            "PASS"
            if result.project_rules_valid is True
            else "FAIL"
            if result.project_rules_valid is False
            else "N/A"
        )
    )

    print(
        "  stix2 Library : "
        + (
            "PASS"
            if result.stix2_valid is True
            else "FAIL"
            if result.stix2_valid is False
            else "N/A"
        )
        + (
            " (allow_custom=True)"
            if result.allow_custom
            else " (strict custom=False)"
        )
    )

    print(
        "  Patterns      : "
        + (
            "PASS"
            if result.patterns_valid is True
            else "FAIL"
            if result.patterns_valid is False
            else "N/A"
        )
    )

    print(
        "  Objects       : "
        f"{result.object_count} "
        f"(indicators={result.indicator_count}, "
        f"relationships={result.relationship_count})"
    )

    if result.errors:
        print(
            "  Errors:"
        )

        for issue in result.errors:
            code = (
                f"[{issue.code}] "
                if issue.code
                else ""
            )

            print(
                f"    - {issue.layer} "
                f"{code}{issue.path}: "
                f"{issue.message}"
            )

    if result.warnings:
        print(
            "  Warnings:"
        )

        for issue in result.warnings:
            code = (
                f"[{issue.code}] "
                if issue.code
                else ""
            )

            print(
                f"    - {issue.layer} "
                f"{code}{issue.path}: "
                f"{issue.message}"
            )

    print(
        "-" * 80
    )


def save_json_report(
    path: Path,
    payload: Dict[str, Any],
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
            payload,
            f,
            ensure_ascii=False,
            indent=2,
        )
        f.write(
            "\n"
        )


# ============================================================
# FILE / FOLDER VALIDATION
# ============================================================

def validate_one_file(
    file_path: Path,
    schema: Dict[str, Any],
    *,
    allow_custom: bool,
) -> ValidationReport:
    try:
        data = load_json_file_strict(
            file_path
        )

    except Exception as exc:
        result = ValidationReport(
            valid=False,
            file=str(file_path),
            allow_custom=allow_custom,
        )

        result.add_error(
            layer="input-json",
            code="JSON_LOAD",
            message=(
                f"{type(exc).__name__}: {exc}"
            ),
        )

        return result

    return validate_stix_detailed(
        data,
        schema,
        allow_custom=allow_custom,
        source_file=str(file_path),
    )


def build_summary(
    results: Sequence[ValidationReport],
) -> Dict[str, Any]:
    total = len(
        results
    )

    valid_count = sum(
        1
        for item in results
        if item.valid
    )

    invalid_count = (
        total
        - valid_count
    )

    success_rate = (
        (valid_count / total) * 100.0
        if total
        else 0.0
    )

    return {
        "total": total,
        "valid": valid_count,
        "invalid": invalid_count,
        "success_rate_percent": round(
            success_rate,
            2,
        ),
        "files": [
            item.to_dict()
            for item in results
        ],
    }


# ============================================================
# CLI
# ============================================================

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate normalized CTI STIX JSON using the project's "
            "Golden Schema, ID/reference checks, project rules, "
            "and the external stix2 library."
        )
    )

    source = parser.add_mutually_exclusive_group(
        required=True
    )

    source.add_argument(
        "--file",
        type=Path,
        help="Validate one normalized STIX JSON file.",
    )

    source.add_argument(
        "--folder",
        type=Path,
        help="Validate a folder of normalized STIX JSON files.",
    )

    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="Golden STIX JSON Schema.",
    )

    parser.add_argument(
        "--glob",
        default="*_normalized.json",
        help=(
            "Filename glob used with --folder. "
            "Default: *_normalized.json"
        ),
    )

    parser.add_argument(
        "--strict-stix",
        action="store_true",
        help=(
            "Use stix2 with allow_custom=False. "
            "Default is thesis-compatible allow_custom=True."
        ),
    )

    parser.add_argument(
        "--report",
        type=Path,
        help=(
            "Optional JSON path for the detailed validation report."
        ),
    )

    return parser


def main() -> None:
    args = build_arg_parser().parse_args()

    schema_path = args.schema.resolve()

    try:
        schema = load_schema(
            schema_path
        )

    except Exception as exc:
        raise SystemExit(
            "Failed to load Golden STIX Schema "
            f"{schema_path}: {type(exc).__name__}: {exc}"
        )

    allow_custom = (
        not args.strict_stix
    )

    results: List[ValidationReport] = []

    print(
        "========== STIX 2.1 VALIDATION =========="
    )
    print(
        f"Schema: {schema_path}"
    )
    print(
        "stix2 mode: "
        + (
            "allow_custom=True (thesis-compatible)"
            if allow_custom
            else "allow_custom=False (strict)"
        )
    )
    print()

    if args.file:
        file_path = args.file.resolve()

        result = validate_one_file(
            file_path,
            schema,
            allow_custom=allow_custom,
        )

        results.append(
            result
        )

        print_validation_report(
            result
        )

    else:
        folder = args.folder.resolve()

        if not folder.exists():
            raise SystemExit(
                f"Folder not found: {folder}"
            )

        files = sorted(
            folder.glob(
                args.glob
            )
        )

        if not files:
            raise SystemExit(
                f"No files matched {args.glob!r} in {folder}"
            )

        for file_path in files:
            result = validate_one_file(
                file_path,
                schema,
                allow_custom=allow_custom,
            )

            results.append(
                result
            )

            print_validation_report(
                result
            )

    summary = build_summary(
        results
    )

    print()
    print(
        "========== VALIDATION SUMMARY =========="
    )
    print(
        f"TOTAL        : {summary['total']}"
    )
    print(
        f"VALID        : {summary['valid']}"
    )
    print(
        f"INVALID      : {summary['invalid']}"
    )
    print(
        f"SUCCESS RATE : "
        f"{summary['success_rate_percent']:.2f}%"
    )

    if args.report:
        report_path = args.report.resolve()

        save_json_report(
            report_path,
            summary,
        )

        print(
            f"[OK] Detailed report saved: {report_path}"
        )

    # Useful for scripts/CI:
    # 0 = all valid, 1 = one or more invalid.
    raise SystemExit(
        0
        if summary["invalid"] == 0
        else 1
    )


if __name__ == "__main__":
    main()
