"""
pipeline.py

Final integrated Phase-2 CTI normalization pipeline.

Flow
----
Raw CTI report
    -> Entity extraction
    -> MITRE ATT&CK RAG retrieval
    -> LLM initial STIX draft
    -> deterministic UUIDv5 IDs + reference rewrite
    -> Deterministic normalization/post-processing
    -> Layered validation
         -> VALID  -> final STIX
         -> INVALID
              -> controlled repair
                   -> deterministic repair first
                   -> optional constrained LLM repair
              -> independent re-validation
                   -> VALID_REPAIRED -> final STIX
                   -> INVALID_FINAL  -> preserve diagnostics

Design goals
------------
- No duplicate UUID-generation logic in pipeline.py.
- No silent JSON fixing.
- No automatic semantic mutation merely to make validation pass.
- Deterministic repair is enabled by default.
- LLM repair is opt-in (--repair-llm), maximum one attempt by default.
- A repaired candidate is independently validated again before becoming final.
- Invalid/failed runs never leave a stale *_stix.json from an older run.
- Intermediate artifacts are saved for thesis/debug reproducibility.
- TEST MODE supports:
      --draft-file       : bypass only analyze_report.py, then run UUID/normalize/validate/repair.
      --normalized-file  : inject a normalized STIX bundle directly into validation/repair.
  Both modes require --file and are disabled unless explicitly requested.
- Batch summary distinguishes:
      VALID_DIRECT
      VALID_REPAIRED
      INVALID_FINAL
      FAILED

Expected local modules
----------------------
entity_extractor.py
rag.py
analyze_report.py
uuid_generator.py
normalizer.py
validator.py
repair.py
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import tempfile
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from analyze_report import analyze_report
from entity_extractor import extract_entities
from normalizer import normalize_bundle
from rag import retrieve_context
from repair import repair_stix
from stix_versioning import REGISTRY_NAME, apply_versions, load_registry, save_registry
from uuid_generator import repair_ids_with_map, report_key_from_text
from validator import (
    ValidationReport,
    load_schema,
    validate_stix_detailed,
)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_INPUT_DIR = BASE_DIR / "data"
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"
DEFAULT_SCHEMA_PATH = BASE_DIR / "schemas" / "stix_lite_schema.json"
DEFAULT_ATTACK_FILE = BASE_DIR / "enterprise-attack-18.1.json"


# ============================================================
# STATUS CONSTANTS
# ============================================================

STATUS_VALID_DIRECT = "VALID_DIRECT"
STATUS_VALID_REPAIRED = "VALID_REPAIRED"
STATUS_INVALID_FINAL = "INVALID_FINAL"
STATUS_FAILED = "FAILED"


# ============================================================
# RESULT MODEL
# ============================================================

@dataclass
class PipelineResult:
    source_file: str
    stem: str

    status: str = STATUS_FAILED
    final_valid: Optional[bool] = None

    test_mode: bool = False
    injected_draft_file: Optional[str] = None
    injected_normalized_file: Optional[str] = None

    initial_valid: Optional[bool] = None
    repair_attempted: bool = False
    repair_success: bool = False
    repair_used_llm: bool = False
    repair_llm_attempts: int = 0

    object_count: int = 0
    indicator_count: int = 0
    relationship_count: int = 0

    entities_file: Optional[str] = None
    rag_file: Optional[str] = None
    draft_file: Optional[str] = None
    id_map_file: Optional[str] = None
    uuid_file: Optional[str] = None
    normalized_file: Optional[str] = None

    initial_validation_file: Optional[str] = None
    repaired_file: Optional[str] = None
    repair_report_file: Optional[str] = None
    final_validation_file: Optional[str] = None
    effective_validation_file: Optional[str] = None
    final_file: Optional[str] = None
    failure_file: Optional[str] = None

    warnings: List[str] = field(default_factory=list)
    error_stage: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ============================================================
# ERRORS
# ============================================================

class DuplicateJSONKeyError(ValueError):
    pass


class PipelineStageError(RuntimeError):
    def __init__(
        self,
        stage: str,
        message: str,
    ) -> None:
        super().__init__(
            message
        )
        self.stage = stage


# ============================================================
# STRICT JSON
# ============================================================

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


def parse_json_text_strict(
    text: str,
) -> Dict[str, Any]:
    """
    Strictly parse LLM JSON.

    No quote replacement, ast.literal_eval(), trailing-text stripping, or other
    silent repair is performed here. analyze_report.py is responsible for
    extracting the JSON response; malformed JSON remains observable.
    """
    if not isinstance(
        text,
        str,
    ):
        raise TypeError(
            "Expected JSON text."
        )

    stripped = text.strip()

    if not stripped:
        raise ValueError(
            "LLM returned an empty STIX draft."
        )

    data = json.loads(
        stripped,
        object_pairs_hook=_reject_duplicate_keys,
    )

    if not isinstance(
        data,
        dict,
    ):
        raise ValueError(
            "Initial STIX draft root must be a JSON object."
        )

    return data


def coerce_draft(
    value: Any,
) -> Dict[str, Any]:
    """
    analyze_report() currently returns JSON text, but accepting a dict makes the
    pipeline tolerant of a future implementation without weakening validation.
    """
    if isinstance(
        value,
        dict,
    ):
        return copy.deepcopy(
            value
        )

    if isinstance(
        value,
        str,
    ):
        return parse_json_text_strict(
            value
        )

    raise TypeError(
        "analyze_report() must return JSON text or a dictionary."
    )


def load_stix_json_file(
    path: Path,
) -> Dict[str, Any]:
    """
    Load a pre-built STIX JSON object for TEST MODE.

    - Accepts UTF-8 with or without BOM.
    - Rejects duplicate JSON keys.
    - Does not silently rewrite malformed JSON.
    """
    path = path.resolve()

    if not path.exists():
        raise FileNotFoundError(
            f"Injected STIX file not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Injected STIX path is not a file: {path}"
        )

    text = path.read_text(
        encoding="utf-8-sig",
    )

    data = parse_json_text_strict(
        text
    )

    return data


# ============================================================
# ATOMIC FILE I/O
# ============================================================

def _atomic_write_text(
    path: Path,
    text: str,
) -> None:
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temp_name: Optional[str] = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            delete=False,
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
        ) as temp_file:
            temp_file.write(
                text
            )
            temp_name = temp_file.name

        os.replace(
            temp_name,
            path,
        )

    finally:
        if (
            temp_name
            and os.path.exists(
                temp_name
            )
        ):
            try:
                os.unlink(
                    temp_name
                )
            except OSError:
                pass


def save_text(
    path: Path,
    text: str,
) -> None:
    _atomic_write_text(
        path,
        text,
    )


def save_json(
    path: Path,
    data: Any,
) -> None:
    payload = json.dumps(
        data,
        ensure_ascii=False,
        indent=2,
    ) + "\n"

    _atomic_write_text(
        path,
        payload,
    )


# ============================================================
# REPORT LOADING
# ============================================================

def load_report(
    path: Path,
) -> str:
    if not path.exists():
        raise FileNotFoundError(
            f"Input report not found: {path}"
        )

    suffix = path.suffix.lower()

    if suffix == ".txt":
        # utf-8-sig handles both normal UTF-8 and UTF-8 BOM.
        text = path.read_text(
            encoding="utf-8-sig",
        )

    elif suffix == ".json":
        with path.open(
            "r",
            encoding="utf-8-sig",
        ) as f:
            data = json.load(
                f,
                object_pairs_hook=_reject_duplicate_keys,
            )

        if not isinstance(
            data,
            dict,
        ):
            raise ValueError(
                "JSON report root must be an object."
            )

        text = ""

        for key in (
            "content",
            "report_text",
            "text",
            "article_content",
        ):
            value = data.get(
                key
            )

            if (
                isinstance(
                    value,
                    str,
                )
                and value.strip()
            ):
                text = value
                break

        if not text:
            raise ValueError(
                "JSON report has no usable report text. Expected one of: "
                "content, report_text, text, article_content."
            )

    else:
        raise ValueError(
            f"Unsupported input type: {suffix!r}. Use .txt or .json."
        )

    text = text.strip()

    if not text:
        raise ValueError(
            f"Input report is empty: {path}"
        )

    return text


# ============================================================
# DRAFT PREFLIGHT
# ============================================================

def flatten_draft_objects(
    bundle: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Defensive flattening before UUID generation.

    This supports an LLM draft which accidentally nests an "objects" list inside
    another STIX object. Flattening happens before UUID assignment so every final
    top-level object receives an ID exactly once.
    """
    if bundle.get(
        "type"
    ) != "bundle":
        raise ValueError(
            "Initial draft top-level type must be 'bundle'."
        )

    objects = bundle.get(
        "objects"
    )

    if not isinstance(
        objects,
        list,
    ):
        raise ValueError(
            "Initial STIX draft must contain an objects array."
        )

    flattened: List[Dict[str, Any]] = []

    def visit(
        obj: Any,
    ) -> None:
        if not isinstance(
            obj,
            dict,
        ):
            raise ValueError(
                "Every STIX object must be a JSON object."
            )

        current = copy.deepcopy(
            obj
        )

        nested = current.pop(
            "objects",
            None,
        )

        flattened.append(
            current
        )

        if nested is None:
            return

        if not isinstance(
            nested,
            list,
        ):
            raise ValueError(
                "Nested 'objects' field must be an array."
            )

        for child in nested:
            visit(
                child
            )

    for obj in objects:
        visit(
            obj
        )

    result = copy.deepcopy(
        bundle
    )
    result["objects"] = flattened

    return result


# ============================================================
# ARTIFACT PATHS / STALE CLEANUP
# ============================================================

def artifact_paths(
    output_dir: Path,
    stem: str,
) -> Dict[str, Path]:
    return {
        "entities": output_dir / f"{stem}_entities.json",
        "rag": output_dir / f"{stem}_rag.txt",
        "draft": output_dir / f"{stem}_draft.json",
        "id_map": output_dir / f"{stem}_id_map.json",
        "uuid": output_dir / f"{stem}_uuid.json",
        "normalized": output_dir / f"{stem}_normalized.json",

        "validation_initial": (
            output_dir
            / f"{stem}_validation_initial.json"
        ),

        "repaired": output_dir / f"{stem}_repaired.json",
        "repair_report": (
            output_dir
            / f"{stem}_repair_report.json"
        ),

        "validation_final": (
            output_dir
            / f"{stem}_validation_final.json"
        ),

        # Effective/final validation result. This keeps one predictable filename.
        "validation": output_dir / f"{stem}_validation.json",

        "final": output_dir / f"{stem}_stix.json",
        "failure": output_dir / f"{stem}_failure.json",
    }


def clear_stale_artifacts(
    paths: Dict[str, Path],
) -> int:
    """
    Remove only the known artifacts for this input stem.

    This prevents a stale *_stix.json from an older successful run from being
    mistaken for the result of a newer failed run.
    """
    removed = 0

    for path in paths.values():
        try:
            if path.exists():
                path.unlink()
                removed += 1

        except OSError as exc:
            raise RuntimeError(
                f"Could not remove stale artifact {path}: {exc}"
            ) from exc

    return removed


# ============================================================
# OUTPUT / DISPLAY
# ============================================================

def print_header(
    title: str,
) -> None:
    print()
    print(
        "=" * 76
    )
    print(
        title
    )
    print(
        "=" * 76
    )


def print_stage(
    number: int,
    title: str,
) -> None:
    print()
    print(
        f"[{number}] {title}"
    )


def layer_status(
    value: Optional[bool],
) -> str:
    if value is True:
        return "PASS"

    if value is False:
        return "FAIL"

    return "N/A"


def print_validation(
    title: str,
    validation: ValidationReport,
) -> None:
    print()
    print(
        f"========== {title} =========="
    )

    print(
        "Overall       : "
        + (
            "VALID"
            if validation.valid
            else "INVALID"
        )
    )

    print(
        f"Golden Schema : {layer_status(validation.schema_valid)}"
    )
    print(
        f"ID / Refs     : {layer_status(validation.integrity_valid)}"
    )
    print(
        f"Project Rules : {layer_status(validation.project_rules_valid)}"
    )
    print(
        "stix2 Library : "
        f"{layer_status(validation.stix2_valid)} "
        f"(allow_custom={validation.allow_custom})"
    )
    print(
        f"Patterns      : {layer_status(validation.patterns_valid)}"
    )

    if validation.errors:
        print(
            "Errors:"
        )

        for issue in validation.errors:
            code = (
                f" [{issue.code}]"
                if issue.code
                else ""
            )

            print(
                f"  - {issue.layer}{code} "
                f"{issue.path}: {issue.message}"
            )

    if validation.warnings:
        print(
            "Warnings:"
        )

        for issue in validation.warnings:
            code = (
                f" [{issue.code}]"
                if issue.code
                else ""
            )

            print(
                f"  - {issue.layer}{code} "
                f"{issue.path}: {issue.message}"
            )


# ============================================================
# FAILURE REPORTING
# ============================================================

def stamp_versions(
    bundle: Dict[str, Any],
    registry_path: Optional[Path],
    schema: Dict[str, Any],
    allow_custom: bool,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """
    Give a validated bundle the created/modified that STIX versioning requires for its
    deterministic ids (see stix_versioning.py). Returns the bundle and the registry to save
    once the bundle is written; (bundle, None) when versioning is off.
    """
    if registry_path is None:
        return bundle, None

    stamped, registry, notes = apply_versions(bundle, load_registry(registry_path))

    for note in notes:
        print(f"  [VERSION] {note}")

    check = validate_stix_detailed(stamped, schema, allow_custom=allow_custom)

    if not check.valid:
        raise PipelineStageError(
            "versioning",
            "registry created/modified made the validated bundle invalid.",
        )

    return stamped, registry


def save_failure_report(
    *,
    path: Path,
    source_file: Path,
    stage: str,
    exc: BaseException,
) -> None:
    payload = {
        "source_file": str(
            source_file
        ),
        "stage": stage,
        "error_type": type(
            exc
        ).__name__,
        "error": str(
            exc
        ),
        "traceback": traceback.format_exc(),
    }

    save_json(
        path,
        payload,
    )


# ============================================================
# ONE REPORT
# ============================================================

def run_pipeline(
    report_path: Path,
    *,
    schema: Dict[str, Any],
    output_dir: Path,
    attack_file: Path,
    top_k: int = 3,
    draft_file: Optional[Path] = None,
    normalized_file: Optional[Path] = None,
    allow_custom: bool = True,
    repair_enabled: bool = True,
    repair_llm: bool = False,
    max_llm_attempts: int = 1,
    save_intermediates: bool = True,
    print_traceback_on_error: bool = False,
    version_registry: bool = True,
) -> PipelineResult:
    report_path = report_path.resolve()
    output_dir = output_dir.resolve()
    attack_file = attack_file.resolve()

    if draft_file is not None:
        draft_file = draft_file.resolve()

    if normalized_file is not None:
        normalized_file = normalized_file.resolve()

    if (
        draft_file is not None
        and normalized_file is not None
    ):
        raise ValueError(
            "draft_file and normalized_file are mutually exclusive."
        )

    result = PipelineResult(
        source_file=str(
            report_path
        ),
        stem=report_path.stem,
    )

    if draft_file is not None:
        result.test_mode = True
        result.injected_draft_file = str(
            draft_file
        )

    if normalized_file is not None:
        result.test_mode = True
        result.injected_normalized_file = str(
            normalized_file
        )

    paths = artifact_paths(
        output_dir,
        report_path.stem,
    )

    # Normalized fixtures test validation/repair exactly as given, so they are not versioned.
    registry_path = (
        output_dir.resolve() / REGISTRY_NAME
        if version_registry and normalized_file is None
        else None
    )

    # An injected draft already carries its ATT&CK decisions: RAG would only be recomputed
    # and thrown away, so it is skipped and the earlier *_rag.txt is kept.
    injected = draft_file is not None or normalized_file is not None

    current_stage = "initialization"

    print_header(
        f"PROCESSING: {report_path.name}"
    )

    try:
        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        removed = clear_stale_artifacts(
            {
                key: path
                for key, path in paths.items()
                if not (injected and key == "rag")
            }
        )

        if removed:
            print(
                f"[INFO] Removed {removed} stale artifact(s) for this report."
            )

        # ----------------------------------------------------
        # Stage 1: Input
        # ----------------------------------------------------
        current_stage = "load-report"

        print_stage(
            1,
            "Loading CTI report...",
        )

        report_text = load_report(
            report_path
        )

        print(
            f"[OK] Characters: {len(report_text)}"
        )

        # ----------------------------------------------------
        # Stage 2: Entity extraction
        # ----------------------------------------------------
        current_stage = "entity-extraction"

        print_stage(
            2,
            "Extracting entities...",
        )

        entities = extract_entities(
            report_text
        )

        if not isinstance(
            entities,
            dict,
        ):
            raise PipelineStageError(
                current_stage,
                "extract_entities() must return a dictionary.",
            )

        print(
            json.dumps(
                entities,
                ensure_ascii=False,
                indent=2,
            )
        )

        if save_intermediates:
            save_json(
                paths["entities"],
                entities,
            )
            result.entities_file = str(
                paths["entities"]
            )

        # ----------------------------------------------------
        # Stage 3: RAG
        # ----------------------------------------------------
        current_stage = "rag-retrieval"

        print_stage(
            3,
            f"Retrieving MITRE ATT&CK context (top_k={top_k})...",
        )

        if injected:
            print(
                "[TEST MODE] RAG skipped: the injected draft/bundle already "
                "carries its ATT&CK decisions."
            )
            context = None

        else:
            context = retrieve_context(
                report_text,
                top_k=top_k,
            )

        if context is None:
            context = ""

        if not isinstance(
            context,
            str,
        ):
            context = str(
                context
            )

        print()
        print(
            "========== RAG CONTEXT =========="
        )
        print(
            context
        )

        if save_intermediates and not injected:
            save_text(
                paths["rag"],
                context,
            )
            result.rag_file = str(
                paths["rag"]
            )

        # ----------------------------------------------------
        # Stage 4-6: STIX construction or TEST injection
        # ----------------------------------------------------

        if normalized_file is not None:
            # ------------------------------------------------
            # TEST MODE B:
            # Inject a normalized STIX bundle directly into
            # validation/repair. This is the correct hook for
            # deterministic repair integration tests such as:
            #   - invalid pattern
            #   - missing required indicator pattern
            #   - duplicate IDs
            # because UUID/normalizer stages must NOT pre-fix
            # or reject the fixture before validation.
            # ------------------------------------------------
            current_stage = "normalized-test-injection"

            print_stage(
                4,
                "Loading NORMALIZED STIX test fixture...",
            )

            print()
            print(
                "========== TEST MODE: NORMALIZED INJECTION =========="
            )
            print(
                f"[TEST MODE] Using normalized file: {normalized_file}"
            )
            print(
                "[TEST MODE] analyze_report.py, UUID normalization, "
                "and normalizer.py are bypassed for this run."
            )
            print(
                "[TEST MODE] Validation -> repair -> final validation "
                "still run normally."
            )

            normalized = load_stix_json_file(
                normalized_file
            )

            save_json(
                paths["normalized"],
                normalized,
            )

            result.normalized_file = str(
                paths["normalized"]
            )

        else:
            # ------------------------------------------------
            # Stage 4: LLM draft or draft injection
            # ------------------------------------------------
            current_stage = "analyze-report"

            print_stage(
                4,
                "Generating INITIAL STIX draft...",
            )

            if draft_file is not None:
                print()
                print(
                    "========== TEST MODE: DRAFT INJECTION =========="
                )
                print(
                    f"[TEST MODE] Using draft file: {draft_file}"
                )
                print(
                    "[TEST MODE] analyze_report.py is bypassed for this run."
                )
                print(
                    "[TEST MODE] UUID normalization, normalizer, validator, "
                    "and repair still run normally."
                )

                draft = load_stix_json_file(
                    draft_file
                )

            else:
                draft_response = analyze_report(
                    report_text,
                    entities,
                    context,
                )

                draft = coerce_draft(
                    draft_response
                )

            draft = flatten_draft_objects(
                draft
            )

            print()
            print(
                "========== INITIAL STIX DRAFT =========="
            )
            print(
                json.dumps(
                    draft,
                    ensure_ascii=False,
                    indent=2,
                )
            )

            if save_intermediates:
                save_json(
                    paths["draft"],
                    draft,
                )
                result.draft_file = str(
                    paths["draft"]
                )

            # ------------------------------------------------
            # Stage 5: UUIDs + references
            # ------------------------------------------------
            current_stage = "uuid-normalization"

            print_stage(
                5,
                "Assigning deterministic UUIDv5 IDs and rewriting references...",
            )

            uuid_bundle, id_map = repair_ids_with_map(
                draft,
                report_key=report_key_from_text(report_text),
                preserve_valid_ids=True,
                strict_duplicates=True,
                strict_project_types=True,
                in_place=False,
            )

            print(
                "========== ID MAPPING =========="
            )

            if id_map:
                for old_id, new_id in id_map.items():
                    state = (
                        "preserved"
                        if old_id == new_id
                        else "replaced"
                    )

                    print(
                        f"{old_id} -> {new_id} [{state}]"
                    )

            else:
                print(
                    "(No source IDs were available to map.)"
                )

            if save_intermediates:
                save_json(
                    paths["id_map"],
                    id_map,
                )
                save_json(
                    paths["uuid"],
                    uuid_bundle,
                )

                result.id_map_file = str(
                    paths["id_map"]
                )
                result.uuid_file = str(
                    paths["uuid"]
                )

            # ------------------------------------------------
            # Stage 6: Safe normalization
            # ------------------------------------------------
            current_stage = "normalization"

            print_stage(
                6,
                "Running deterministic normalization/post-processing...",
            )

            # strict_required_fields=False allows validator.py to report
            # unresolved required fields so repair.py can make an explicit
            # controlled decision instead of normalizer.py aborting the run.
            normalized_result = normalize_bundle(
                uuid_bundle,
                attack_file=attack_file,
                drop_invalid_relationships=True,
                strict_required_fields=False,
                in_place=False,
            )

            normalized = normalized_result.bundle

            if normalized_result.changes:
                print(
                    "Normalization changes:"
                )

                for item in normalized_result.changes:
                    print(
                        f"  [FIX] {item}"
                    )

            if normalized_result.warnings:
                print(
                    "Normalization warnings:"
                )

                for item in normalized_result.warnings:
                    print(
                        f"  [WARN] {item}"
                    )
                    result.warnings.append(
                        item
                    )

            save_json(
                paths["normalized"],
                normalized,
            )

            result.normalized_file = str(
                paths["normalized"]
            )

        # ----------------------------------------------------
        # Stage 7: Initial Validation
        # ----------------------------------------------------
        current_stage = "initial-validation"

        print_stage(
            7,
            "Running layered STIX validation...",
        )

        initial_validation = validate_stix_detailed(
            normalized,
            schema,
            allow_custom=allow_custom,
            source_file=str(
                paths["normalized"]
            ),
        )

        result.initial_valid = initial_validation.valid

        result.object_count = initial_validation.object_count
        result.indicator_count = initial_validation.indicator_count
        result.relationship_count = initial_validation.relationship_count

        print_validation(
            "INITIAL VALIDATION",
            initial_validation,
        )

        save_json(
            paths["validation_initial"],
            initial_validation.to_dict(),
        )

        result.initial_validation_file = str(
            paths["validation_initial"]
        )

        # ----------------------------------------------------
        # Direct valid path
        # ----------------------------------------------------
        if initial_validation.valid:
            result.status = STATUS_VALID_DIRECT
            result.final_valid = True

            # Effective final validation is identical to initial validation.
            save_json(
                paths["validation_final"],
                initial_validation.to_dict(),
            )
            save_json(
                paths["validation"],
                initial_validation.to_dict(),
            )

            result.final_validation_file = str(
                paths["validation_final"]
            )
            result.effective_validation_file = str(
                paths["validation"]
            )

            current_stage = "finalize-direct"

            print_stage(
                8,
                "Validation passed directly; finalizing STIX...",
            )

            normalized, registry = stamp_versions(
                normalized, registry_path, schema, allow_custom,
            )

            save_json(
                paths["final"],
                normalized,
            )

            if registry is not None:
                save_registry(registry_path, registry)

            result.final_file = str(
                paths["final"]
            )

            print(
                f"[OK] VALID_DIRECT: {paths['final']}"
            )

            return result

        # ----------------------------------------------------
        # Repair disabled path
        # ----------------------------------------------------
        if not repair_enabled:
            result.status = STATUS_INVALID_FINAL
            result.final_valid = False

            save_json(
                paths["validation_final"],
                initial_validation.to_dict(),
            )
            save_json(
                paths["validation"],
                initial_validation.to_dict(),
            )

            result.final_validation_file = str(
                paths["validation_final"]
            )
            result.effective_validation_file = str(
                paths["validation"]
            )

            print_stage(
                8,
                "Initial validation failed; repair is disabled.",
            )

            print(
                "[INVALID_FINAL] Normalized STIX preserved for diagnosis."
            )

            return result

        # ----------------------------------------------------
        # Stage 8: Controlled Repair
        # ----------------------------------------------------
        current_stage = "controlled-repair"
        result.repair_attempted = True

        print_stage(
            8,
            "Initial validation failed; running controlled repair...",
        )

        print(
            "Repair mode:"
        )
        print(
            "  deterministic : enabled"
        )
        print(
            "  LLM           : "
            + (
                f"enabled (max_attempts={max_llm_attempts})"
                if repair_llm
                else "disabled"
            )
        )

        repair_result = repair_stix(
            normalized,
            validation=initial_validation,
            schema=schema,
            report_text=report_text,
            entities=entities,
            context=context,
            attack_file=attack_file,
            allow_custom=allow_custom,
            use_llm=repair_llm,
            max_llm_attempts=max_llm_attempts,
        )

        result.repair_used_llm = repair_result.used_llm
        result.repair_llm_attempts = repair_result.llm_attempts

        print()
        print(
            "========== REPAIR ACTIONS =========="
        )

        if repair_result.actions:
            for action in repair_result.actions:
                print(
                    f"[{action.stage}] {action.action} {action.path}"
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
                "[INFO] No repair mutation was accepted."
            )

        if repair_result.warnings:
            print()
            print(
                "========== REPAIR WARNINGS =========="
            )

            for warning in repair_result.warnings:
                print(
                    f"[WARN] {warning}"
                )
                result.warnings.append(
                    warning
                )

        repaired_bundle = repair_result.bundle

        save_json(
            paths["repaired"],
            repaired_bundle,
        )

        save_json(
            paths["repair_report"],
            repair_result.to_dict(),
        )

        result.repaired_file = str(
            paths["repaired"]
        )
        result.repair_report_file = str(
            paths["repair_report"]
        )

        # ----------------------------------------------------
        # Stage 9: Independent final validation
        # ----------------------------------------------------
        current_stage = "final-validation"

        print_stage(
            9,
            "Independently validating repaired candidate...",
        )

        # Do not trust repair_result.valid alone. Run the validator independently
        # once more before the repaired bundle is allowed to become final.
        final_validation = validate_stix_detailed(
            repaired_bundle,
            schema,
            allow_custom=allow_custom,
            source_file=str(
                paths["repaired"]
            ),
        )

        print_validation(
            "FINAL VALIDATION",
            final_validation,
        )

        save_json(
            paths["validation_final"],
            final_validation.to_dict(),
        )
        save_json(
            paths["validation"],
            final_validation.to_dict(),
        )

        result.final_validation_file = str(
            paths["validation_final"]
        )
        result.effective_validation_file = str(
            paths["validation"]
        )

        result.object_count = final_validation.object_count
        result.indicator_count = final_validation.indicator_count
        result.relationship_count = final_validation.relationship_count

        # ----------------------------------------------------
        # Stage 10: Finalization
        # ----------------------------------------------------
        current_stage = "finalize"

        print_stage(
            10,
            "Finalizing pipeline result...",
        )

        if final_validation.valid:
            result.status = STATUS_VALID_REPAIRED
            result.final_valid = True
            result.repair_success = True

            repaired_bundle, registry = stamp_versions(
                repaired_bundle, registry_path, schema, allow_custom,
            )

            save_json(
                paths["final"],
                repaired_bundle,
            )

            if registry is not None:
                save_registry(registry_path, registry)

            result.final_file = str(
                paths["final"]
            )

            print(
                f"[OK] VALID_REPAIRED: {paths['final']}"
            )

        else:
            result.status = STATUS_INVALID_FINAL
            result.final_valid = False
            result.repair_success = False

            # No final file is written. clear_stale_artifacts() already ensured
            # an old final file cannot survive this run.
            print(
                "[INVALID_FINAL] Repair did not produce a technically valid STIX bundle."
            )
            print(
                f"[INFO] Repaired candidate : {paths['repaired']}"
            )
            print(
                f"[INFO] Repair report      : {paths['repair_report']}"
            )
            print(
                f"[INFO] Validation report  : {paths['validation_final']}"
            )

        return result

    except Exception as exc:
        result.status = STATUS_FAILED
        result.final_valid = None
        result.error_stage = (
            exc.stage
            if isinstance(
                exc,
                PipelineStageError,
            )
            else current_stage
        )
        result.error = (
            f"{type(exc).__name__}: {exc}"
        )

        try:
            save_failure_report(
                path=paths["failure"],
                source_file=report_path,
                stage=result.error_stage,
                exc=exc,
            )
            result.failure_file = str(
                paths["failure"]
            )

        except Exception as failure_exc:
            result.warnings.append(
                "Could not write failure report: "
                f"{type(failure_exc).__name__}: {failure_exc}"
            )

        print()
        print(
            "========== PIPELINE ERROR =========="
        )
        print(
            f"Stage : {result.error_stage}"
        )
        print(
            f"Error : {result.error}"
        )

        if print_traceback_on_error:
            traceback.print_exc()

        return result


# ============================================================
# INPUT DISCOVERY
# ============================================================

def discover_reports(
    folder: Path,
    pattern: Optional[str] = None,
) -> List[Path]:
    folder = folder.resolve()

    if not folder.exists():
        raise FileNotFoundError(
            f"Input folder not found: {folder}"
        )

    if not folder.is_dir():
        raise NotADirectoryError(
            f"Input path is not a directory: {folder}"
        )

    if pattern:
        candidates = list(
            folder.glob(
                pattern
            )
        )

    else:
        candidates = (
            list(
                folder.glob(
                    "*.txt"
                )
            )
            + list(
                folder.glob(
                    "*.json"
                )
            )
        )

    files = [
        path.resolve()
        for path in candidates
        if path.is_file()
        and path.suffix.lower()
        in {
            ".txt",
            ".json",
        }
    ]

    return sorted(
        set(
            files
        ),
        key=lambda item: item.name.lower(),
    )


# ============================================================
# BATCH SUMMARY
# ============================================================

def build_pipeline_summary(
    results: Sequence[PipelineResult],
) -> Dict[str, Any]:
    total = len(
        results
    )

    valid_direct = sum(
        1
        for item in results
        if item.status == STATUS_VALID_DIRECT
    )

    valid_repaired = sum(
        1
        for item in results
        if item.status == STATUS_VALID_REPAIRED
    )

    invalid_final = sum(
        1
        for item in results
        if item.status == STATUS_INVALID_FINAL
    )

    failed = sum(
        1
        for item in results
        if item.status == STATUS_FAILED
    )

    successful = (
        valid_direct
        + valid_repaired
    )

    validation_evaluated = (
        successful
        + invalid_final
    )

    overall_success_rate = (
        successful
        / total
        * 100.0
        if total
        else 0.0
    )

    validation_success_rate = (
        successful
        / validation_evaluated
        * 100.0
        if validation_evaluated
        else 0.0
    )

    repaired_with_llm = sum(
        1
        for item in results
        if (
            item.status == STATUS_VALID_REPAIRED
            and item.repair_used_llm
        )
    )

    repaired_deterministically = (
        valid_repaired
        - repaired_with_llm
    )

    return {
        "total_reports": total,
        "valid_direct": valid_direct,
        "valid_repaired": valid_repaired,
        "valid_repaired_deterministic": repaired_deterministically,
        "valid_repaired_with_llm": repaired_with_llm,
        "invalid_final": invalid_final,
        "pipeline_failed": failed,
        "successful_outputs": successful,

        # Over every input report, including pipeline failures.
        "overall_success_rate_percent": round(
            overall_success_rate,
            2,
        ),

        # Comparable to a validation-only success rate when pipeline failures
        # are excluded from the denominator.
        "validation_success_rate_percent": round(
            validation_success_rate,
            2,
        ),

        "results": [
            item.to_dict()
            for item in results
        ],
    }


def print_pipeline_summary(
    summary: Dict[str, Any],
) -> None:
    print_header(
        "PIPELINE SUMMARY"
    )

    print(
        f"TOTAL REPORTS                 : {summary['total_reports']}"
    )
    print(
        f"VALID DIRECT                  : {summary['valid_direct']}"
    )
    print(
        f"VALID REPAIRED                : {summary['valid_repaired']}"
    )
    print(
        "  ├─ deterministic            : "
        f"{summary['valid_repaired_deterministic']}"
    )
    print(
        "  └─ with LLM                 : "
        f"{summary['valid_repaired_with_llm']}"
    )
    print(
        f"INVALID FINAL                 : {summary['invalid_final']}"
    )
    print(
        f"PIPELINE FAILED               : {summary['pipeline_failed']}"
    )
    print(
        f"SUCCESSFUL OUTPUTS            : {summary['successful_outputs']}"
    )
    print(
        "OVERALL SUCCESS RATE          : "
        f"{summary['overall_success_rate_percent']:.2f}%"
    )
    print(
        "VALIDATION SUCCESS RATE       : "
        f"{summary['validation_success_rate_percent']:.2f}%"
    )


# ============================================================
# CLI
# ============================================================

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the complete Phase-2 CTI -> STIX normalization, validation, "
            "and controlled-repair pipeline."
        )
    )

    source = parser.add_mutually_exclusive_group()

    source.add_argument(
        "--file",
        type=Path,
        help="Process one .txt or .json CTI report.",
    )

    source.add_argument(
        "--folder",
        type=Path,
        help=(
            "Process all supported reports in a folder. "
            "Default: ./data when --file/--folder is omitted."
        ),
    )

    test_input = parser.add_mutually_exclusive_group()

    test_input.add_argument(
        "--draft-file",
        type=Path,
        help=(
            "TEST MODE ONLY: inject an existing STIX draft instead of calling "
            "analyze_report.py. UUID normalization and normalizer still run. "
            "Requires --file."
        ),
    )

    test_input.add_argument(
        "--normalized-file",
        type=Path,
        help=(
            "TEST MODE ONLY: inject a normalized STIX bundle directly into "
            "validator/repair. This bypasses analyze_report.py, UUID generation, "
            "and normalizer.py. Requires --file."
        ),
    )

    parser.add_argument(
        "--glob",
        help=(
            "Optional file glob for folder mode, e.g. '*.txt'. "
            "Default: both *.txt and *.json."
        ),
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Output directory. Default: ./output",
    )

    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="Golden STIX JSON Schema.",
    )

    parser.add_argument(
        "--attack-file",
        type=Path,
        default=DEFAULT_ATTACK_FILE,
        help="Local MITRE Enterprise ATT&CK STIX bundle.",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=3,
        help="MITRE ATT&CK RAG candidates. Default: 3.",
    )

    parser.add_argument(
        "--strict-stix",
        action="store_true",
        help=(
            "Use stix2 allow_custom=False. "
            "Default remains thesis-compatible allow_custom=True."
        ),
    )

    parser.add_argument(
        "--no-repair",
        action="store_true",
        help=(
            "Disable controlled repair after an INVALID initial validation."
        ),
    )

    parser.add_argument(
        "--repair-llm",
        action="store_true",
        help=(
            "Allow constrained Ollama repair if deterministic repair is "
            "insufficient. Disabled by default."
        ),
    )

    parser.add_argument(
        "--max-llm-attempts",
        type=int,
        default=1,
        help=(
            "Maximum constrained LLM repair attempts. Default: 1. "
            "Only used with --repair-llm."
        ),
    )

    parser.add_argument(
        "--no-intermediates",
        action="store_true",
        help=(
            "Do not save entity/RAG/draft/UUID intermediate artifacts. "
            "Normalized, validation, repair, and final artifacts are still saved."
        ),
    )

    parser.add_argument(
        "--no-version-registry",
        action="store_true",
        help=(
            f"Do not read/write <output-dir>/{REGISTRY_NAME}: created/modified stay "
            "the run time instead of following STIX versioning for repeated ids."
        ),
    )

    parser.add_argument(
        "--summary",
        type=Path,
        help=(
            "Optional batch summary JSON path. "
            "Default: <output-dir>/pipeline_summary.json"
        ),
    )

    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help=(
            "Stop folder processing after first INVALID_FINAL or FAILED report."
        ),
    )

    parser.add_argument(
        "--traceback",
        action="store_true",
        help="Print Python traceback for FAILED pipeline stages.",
    )

    parser.add_argument(
        "--analyze-mode",
        choices=("extract", "stix"),
        default=None,
        help=(
            "Override the profile's analysis mode. extract (default): Qwen fills a "
            "form and Python builds STIX. stix: Qwen writes the STIX draft itself "
            "(comparison runs only; same RAG)."
        ),
    )

    parser.add_argument(
        "--profile",
        choices=("final", "baseline"),
        default="final",
        help=(
            "Configuration (profiles.py). final: multi-granularity RAG + "
            "bge-reranker-base + score floor, prompt v2, evidence checks. "
            "baseline: original thesis system (rag.py Table 5, prompt v1). "
            "Default: final."
        ),
    )

    return parser


# ============================================================
# MAIN
# ============================================================

def main() -> None:
    args = build_arg_parser().parse_args()

    import profiles

    active_profile = profiles.apply_profile(args.profile)

    if args.analyze_mode:
        # analyze_report read ANALYZE_MODE at import time; override it explicitly.
        import analyze_report as analyze_module

        analyze_module.ANALYZE_MODE = args.analyze_mode
        os.environ["ANALYZE_MODE"] = args.analyze_mode
        active_profile["env"]["ANALYZE_MODE"] = args.analyze_mode

    if (
        args.draft_file is not None
        or args.normalized_file is not None
    ):
        if args.file is None:
            raise SystemExit(
                "--draft-file/--normalized-file are TEST MODE options "
                "and require --file."
            )

    if args.top_k < 1:
        raise SystemExit(
            "--top-k must be >= 1"
        )

    if args.max_llm_attempts < 0:
        raise SystemExit(
            "--max-llm-attempts must be >= 0"
        )

    if (
        args.repair_llm
        and args.no_repair
    ):
        raise SystemExit(
            "--repair-llm cannot be combined with --no-repair"
        )

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    schema_path = args.schema.resolve()
    attack_file = args.attack_file.resolve()

    draft_file = (
        args.draft_file.resolve()
        if args.draft_file is not None
        else None
    )

    normalized_file = (
        args.normalized_file.resolve()
        if args.normalized_file is not None
        else None
    )

    if (
        draft_file is not None
        and not draft_file.exists()
    ):
        raise SystemExit(
            f"Draft test file not found: {draft_file}"
        )

    if (
        normalized_file is not None
        and not normalized_file.exists()
    ):
        raise SystemExit(
            f"Normalized test file not found: {normalized_file}"
        )

    if not schema_path.exists():
        raise SystemExit(
            f"Golden STIX Schema not found: {schema_path}"
        )

    if not attack_file.exists():
        raise SystemExit(
            f"MITRE ATT&CK file not found: {attack_file}"
        )

    try:
        schema = load_schema(
            schema_path
        )

    except Exception as exc:
        raise SystemExit(
            "Failed to load Golden STIX Schema "
            f"{schema_path}: {type(exc).__name__}: {exc}"
        )

    if args.file:
        reports = [
            args.file.resolve()
        ]

    else:
        input_dir = (
            args.folder.resolve()
            if args.folder
            else DEFAULT_INPUT_DIR.resolve()
        )

        reports = discover_reports(
            input_dir,
            pattern=args.glob,
        )

    if not reports:
        raise SystemExit(
            "No input CTI reports found."
        )

    allow_custom = (
        not args.strict_stix
    )

    repair_enabled = (
        not args.no_repair
    )

    print_header(
        "CTI PHASE-2 NORMALIZATION / VALIDATION / REPAIR PIPELINE"
    )

    print(
        f"Reports           : {len(reports)}"
    )
    print(
        f"Output            : {output_dir}"
    )
    print(
        f"Schema            : {schema_path}"
    )
    print(
        f"ATT&CK            : {attack_file}"
    )
    print(
        f"Profile           : {active_profile['profile']} "
        f"(rag={active_profile['rag']}, reranker={active_profile['rerank_model']})"
    )
    print(
        f"RAG top_k         : {args.top_k}"
    )
    print(
        "stix2 mode        : "
        + (
            "strict allow_custom=False"
            if args.strict_stix
            else "thesis-compatible allow_custom=True"
        )
    )
    print(
        "Repair            : "
        + (
            "disabled"
            if not repair_enabled
            else (
                "deterministic + constrained LLM"
                if args.repair_llm
                else "deterministic only"
            )
        )
    )

    if draft_file is not None:
        print(
            f"TEST draft        : {draft_file}"
        )
        print(
            "[WARN] TEST MODE: analyze_report.py will be bypassed."
        )

    if normalized_file is not None:
        print(
            f"TEST normalized   : {normalized_file}"
        )
        print(
            "[WARN] TEST MODE: analyze_report.py, UUID generation, and "
            "normalizer.py will be bypassed."
        )

    if args.strict_stix:
        print(
            "[WARN] Strict mode may expose the known project Golden-Schema "
            "vs official Bundle.spec_version policy conflict."
        )

    if (
        (draft_file is not None or normalized_file is not None)
        and args.repair_llm
    ):
        print(
            "[WARN] TEST MODE is running with --repair-llm. "
            "For deterministic integration tests, omit --repair-llm."
        )

    results: List[PipelineResult] = []

    for report_path in reports:
        item = run_pipeline(
            report_path,
            schema=schema,
            output_dir=output_dir,
            attack_file=attack_file,
            top_k=args.top_k,
            draft_file=draft_file,
            normalized_file=normalized_file,
            allow_custom=allow_custom,
            repair_enabled=repair_enabled,
            repair_llm=args.repair_llm,
            max_llm_attempts=args.max_llm_attempts,
            save_intermediates=not args.no_intermediates,
            version_registry=not args.no_version_registry,
            print_traceback_on_error=args.traceback,
        )

        results.append(
            item
        )

        if (
            args.stop_on_error
            and item.status
            in {
                STATUS_INVALID_FINAL,
                STATUS_FAILED,
            }
        ):
            print(
                "[STOP] --stop-on-error requested."
            )
            break

    summary = build_pipeline_summary(
        results
    )

    print_pipeline_summary(
        summary
    )

    summary_path = (
        args.summary.resolve()
        if args.summary
        else output_dir
        / "pipeline_summary.json"
    )

    save_json(
        summary_path,
        summary,
    )

    print(
        f"[OK] Summary saved: {summary_path}"
    )

    # Exit codes:
    #   0: all inputs produced valid final STIX
    #   1: one or more reports reached INVALID_FINAL (controlled failure)
    #   2: one or more pipeline stages FAILED (unexpected execution failure)
    if summary["pipeline_failed"] > 0:
        raise SystemExit(
            2
        )

    if summary["invalid_final"] > 0:
        raise SystemExit(
            1
        )

    raise SystemExit(
        0
    )


if __name__ == "__main__":
    main()
