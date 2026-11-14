#!/usr/bin/env python3
"""
stix_validity_eval.py - evaluation group 3 (STIX 2.1 normalization) over a set of pipeline outputs.

For every report it re-validates, with the CURRENT validator, the bundle at three stages:
  draft       Python-built draft with temporary ids (before UUIDv5 and normalization)
  uuid        after UUIDv5 ids, before normalization
  final       bundle written by the pipeline (after normalization / repair)
and reads the pipeline's own status (VALID_DIRECT / VALID_REPAIRED / INVALID_FINAL / FAILED).

Metrics
  Validation Success Rate   valid final bundles / reports processed (FAILED counts in the denominator)
  Direct rate               VALID_DIRECT / reports processed
  Schema Compliance Score   objects with no Golden-Schema error / all objects, per stage (micro over objects)
  errors per layer          golden-schema, integrity, project-rules, stix2, indicator-pattern
  pattern layer             N/A when the bundle holds no indicator (not counted as PASS)
  semantic warnings         non-fatal lint on the final bundle, by code
  object / relationship counts per stage, relationships dropped between draft and final,
  normalization changes from the pipeline log, by kind

    python stix_validity_eval.py --set benchmark=debug/stix_validity/benchmark --set sample=output_sample \
        --out debug/stix_validity/summary
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

import validator

LAYERS = ["golden-schema", "integrity", "project-rules", "stix2", "indicator-pattern"]
OBJ_PATH_RE = re.compile(r"^\$\.objects\[(\d+)\]")
CHANGE_RE = re.compile(r"^\s*\[(FIX|DROP|WARN|INFO)\]\s*(.*)$")
ID_PREFIX_RE = re.compile(r"^[a-z0-9-]+--[0-9a-zA-Z-]+:\s*")


def load(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def stage_metrics(bundle: Optional[Dict[str, Any]], schema: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if bundle is None:
        return None
    rep = validator.validate_stix_detailed(bundle, schema, allow_custom=True)
    objects = bundle.get("objects") or []
    n_obj = len(objects)
    bad_objects = set()
    bundle_level_schema_errors = 0
    by_layer = Counter()
    by_code = Counter()
    for e in rep.errors:
        by_layer[e.layer] += 1
        by_code[f"{e.layer}:{e.code}"] += 1
        if e.layer == "golden-schema":
            m = OBJ_PATH_RE.match(e.path or "")
            if m:
                bad_objects.add(int(m.group(1)))
            else:
                bundle_level_schema_errors += 1
    types = Counter(o.get("type") for o in objects if isinstance(o, dict))
    return {
        "valid": rep.valid,
        "objects": n_obj,
        "relationships": types.get("relationship", 0),
        "indicators": types.get("indicator", 0),
        "types": dict(types),
        "objects_schema_ok": n_obj - len(bad_objects),
        "bundle_level_schema_errors": bundle_level_schema_errors,
        "errors_by_layer": dict(by_layer),
        "errors_by_code": dict(by_code),
        "layer_status": {
            "golden-schema": rep.schema_valid,
            "integrity": rep.integrity_valid,
            "project-rules": rep.project_rules_valid,
            "stix2": rep.stix2_valid,
            "indicator-pattern": (None if types.get("indicator", 0) == 0 else rep.patterns_valid),
        },
        "warnings_by_code": dict(Counter(f"{w.layer}:{w.code}" for w in rep.warnings)),
    }


def normalization_changes(log_text: str) -> Dict[str, int]:
    kinds = Counter()
    inside = False
    for line in log_text.splitlines():
        if line.strip().startswith("Normalization changes"):
            inside = True
            continue
        if inside:
            m = CHANGE_RE.match(line)
            if not m:
                if line.strip():
                    inside = False
                continue
            msg = ID_PREFIX_RE.sub("", m.group(2)).strip()
            msg = re.sub(r"[a-z0-9-]+--[0-9a-f-]{36}", "<id>", msg)
            msg = re.sub(r"'[^']*'", "'…'", msg)
            kinds[f"{m.group(1)} {msg[:80]}"] += 1
    return dict(kinds)


def find_runs(root: Path) -> List[Dict[str, Any]]:
    """One entry per report: every *_stix.json / *_validation_initial.json stem under root."""
    runs = []
    stems = {}
    for p in sorted(root.rglob("*_validation_initial.json")):
        stem = p.name[: -len("_validation_initial.json")]
        stems[(p.parent, stem)] = True
    for (folder, stem) in stems:
        label = folder.name if folder != root else stem[:40]
        runs.append({"label": label, "folder": folder, "stem": stem})
    return runs


def status_of(folder: Path, stem: str) -> str:
    summ = load(folder / "pipeline_summary.json")
    if summ:
        for r in summ.get("results", []):
            if r.get("stem") == stem:
                return r.get("status", "UNKNOWN")
    ini = load(folder / f"{stem}_validation_initial.json")
    fin = load(folder / f"{stem}_validation_final.json")
    if ini is None:
        return "FAILED"
    if ini.get("valid"):
        return "VALID_DIRECT"
    if fin and fin.get("valid"):
        return "VALID_REPAIRED"
    return "INVALID_FINAL"


def evaluate_run(run: Dict[str, Any], schema: Dict[str, Any]) -> Dict[str, Any]:
    folder, stem = run["folder"], run["stem"]
    draft = load(folder / f"{stem}_draft.json")
    uuid_b = load(folder / f"{stem}_uuid.json")
    final = load(folder / f"{stem}_stix.json")
    log_path = next((p for p in (folder / "pipeline.log", folder / f"{stem}_replay.log", folder / f"{stem}_run.log")
                     if p.exists()), None)
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path else ""
    res = {
        "label": run["label"],
        "stem": stem,
        "status": status_of(folder, stem),
        "stages": {
            "draft": stage_metrics(draft, schema),
            "uuid": stage_metrics(uuid_b, schema),
            "final": stage_metrics(final, schema),
        },
        "normalization_changes": normalization_changes(log_text),
        "log": str(log_path) if log_path else None,
    }
    d, f = res["stages"]["draft"], res["stages"]["final"]
    if d and f:
        res["relationships_dropped"] = d["relationships"] - f["relationships"]
        res["objects_delta"] = f["objects"] - d["objects"]
    return res


def aggregate(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    n = len(results)
    status = Counter(r["status"] for r in results)
    agg: Dict[str, Any] = {
        "reports": n,
        "status": dict(status),
        "validation_success_rate": (status["VALID_DIRECT"] + status["VALID_REPAIRED"]) / n if n else None,
        "direct_rate": status["VALID_DIRECT"] / n if n else None,
    }
    for stage in ("draft", "uuid", "final"):
        rows = [r["stages"][stage] for r in results if r["stages"][stage]]
        objs = sum(x["objects"] for x in rows)
        ok = sum(x["objects_schema_ok"] for x in rows)
        layers = Counter()
        bundles_with_layer_error = Counter()
        for x in rows:
            layers.update(x["errors_by_layer"])
            for layer, cnt in x["errors_by_layer"].items():
                if cnt:
                    bundles_with_layer_error[layer] += 1
        agg[stage] = {
            "bundles": len(rows),
            "bundles_valid": sum(1 for x in rows if x["valid"]),
            "objects": objs,
            "relationships": sum(x["relationships"] for x in rows),
            "indicators": sum(x["indicators"] for x in rows),
            "schema_compliance_score": ok / objs if objs else None,
            "bundle_level_schema_errors": sum(x["bundle_level_schema_errors"] for x in rows),
            "errors_by_layer": dict(layers),
            "bundles_with_error_by_layer": dict(bundles_with_layer_error),
            "errors_by_code": dict(sum((Counter(x["errors_by_code"]) for x in rows), Counter())),
        }
    fin = [r["stages"]["final"] for r in results if r["stages"]["final"]]
    agg["final"]["pattern_layer"] = {
        "applicable": sum(1 for x in fin if x["layer_status"]["indicator-pattern"] is not None),
        "pass": sum(1 for x in fin if x["layer_status"]["indicator-pattern"] is True),
        "not_applicable_no_indicator": sum(1 for x in fin if x["layer_status"]["indicator-pattern"] is None),
    }
    agg["final"]["warnings_by_code"] = dict(sum((Counter(x["warnings_by_code"]) for x in fin), Counter()))
    agg["final"]["bundles_with_warning"] = sum(1 for x in fin if x["warnings_by_code"])
    agg["relationships_dropped"] = sum(r.get("relationships_dropped", 0) for r in results)
    agg["normalization_changes"] = dict(sum((Counter(r["normalization_changes"]) for r in results), Counter()))
    return agg


def pct(x: Optional[float]) -> str:
    return "–" if x is None else f"{100 * x:.1f}%"


def to_markdown(sets: Dict[str, Dict[str, Any]]) -> str:
    out = ["# Nhóm 3: đánh giá chuẩn hóa STIX 2.1", ""]
    out.append("Validator hiện tại chạy lại trên ba giai đoạn: draft (định danh tạm, trước UUIDv5 và hậu xử lý), "
               "uuid (sau UUIDv5, trước hậu xử lý), final (bundle cuối). Schema Compliance Score = số object không có "
               "lỗi Golden Schema / tổng object (gộp vi mô theo object). Lớp pattern ghi N/A khi bundle không có indicator.")
    out.append("")
    for name, s in sets.items():
        a = s["aggregate"]
        out += [f"## Tập `{name}` ({a['reports']} báo cáo)", ""]
        out.append(f"- Trạng thái: {a['status']}")
        out.append(f"- Validation Success Rate: {pct(a['validation_success_rate'])}; VALID_DIRECT: {pct(a['direct_rate'])}")
        out.append("")
        out.append("| Giai đoạn | Bundle hợp lệ | Object | Relationship | Indicator | Schema Compliance | Lỗi theo lớp |")
        out.append("|---|---|---|---|---|---|---|")
        for st in ("draft", "uuid", "final"):
            x = a[st]
            layers = ", ".join(f"{k} {v}" for k, v in sorted(x["errors_by_layer"].items())) or "0"
            out.append(f"| {st} | {x['bundles_valid']}/{x['bundles']} | {x['objects']} | {x['relationships']} | "
                       f"{x['indicators']} | {pct(x['schema_compliance_score'])} | {layers} |")
        p = a["final"]["pattern_layer"]
        out.append("")
        out.append(f"- Lớp pattern (final): áp dụng {p['applicable']}, PASS {p['pass']}, N/A (không có indicator) "
                   f"{p['not_applicable_no_indicator']}")
        out.append(f"- Relationship bị loại giữa draft và final: {a['relationships_dropped']}")
        out.append(f"- Cảnh báo ngữ nghĩa (final): {a['final']['bundles_with_warning']} bundle; "
                   f"{a['final']['warnings_by_code'] or 'không có'}")
        out.append("")
        out.append("| Báo cáo | Trạng thái | Object draft→final | Rel draft→final | Indicator | Lỗi draft | Lỗi uuid | Lỗi final | Cảnh báo |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for r in s["reports"]:
            st = r["stages"]
            def errs(x):
                return "–" if not x else str(sum(x["errors_by_layer"].values()))
            dr, fi = st["draft"] or {}, st["final"] or {}
            out.append(f"| {r['label']} | {r['status']} | {dr.get('objects','–')}→{fi.get('objects','–')} | "
                       f"{dr.get('relationships','–')}→{fi.get('relationships','–')} | {fi.get('indicators','–')} | "
                       f"{errs(st['draft'])} | {errs(st['uuid'])} | {errs(st['final'])} | "
                       f"{sum(fi.get('warnings_by_code', {}).values()) if fi else '–'} |")
        out.append("")
        top = Counter(a["draft"]["errors_by_code"]).most_common(10)
        if top:
            out.append("Lỗi thường gặp ở draft: " + "; ".join(f"{k} ({v})" for k, v in top))
            out.append("")
        top = Counter(a["normalization_changes"]).most_common(10)
        if top:
            out.append("Thay đổi khi hậu xử lý (log): " + "; ".join(f"{k} ({v})" for k, v in top))
            out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", action="append", required=True, help="name=folder")
    ap.add_argument("--schema", type=Path, default=validator.DEFAULT_SCHEMA_PATH)
    ap.add_argument("--out", type=Path, required=True, help="output path without extension")
    args = ap.parse_args()
    schema = validator.load_schema(args.schema)
    sets: Dict[str, Dict[str, Any]] = {}
    everything: List[Dict[str, Any]] = []
    for spec in args.set:
        name, folder = spec.split("=", 1)
        runs = find_runs(Path(folder))
        results = [evaluate_run(r, schema) for r in runs]
        everything += results
        sets[name] = {"aggregate": aggregate(results), "reports": results}
        print(f"[{name}] {len(results)} reports")
    if len(sets) > 1:
        sets["all"] = {"aggregate": aggregate(everything), "reports": everything}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".json").write_text(json.dumps(sets, ensure_ascii=False, indent=2), encoding="utf-8")
    args.out.with_suffix(".md").write_text(to_markdown(sets), encoding="utf-8")
    print("wrote", args.out.with_suffix(".json"), "and .md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
