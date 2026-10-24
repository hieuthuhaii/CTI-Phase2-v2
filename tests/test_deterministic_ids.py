#!/usr/bin/env python3
r"""
Deterministic STIX ID tests (no pytest needed):

    python .\tests\test_deterministic_ids.py

Builds drafts exactly like the pipeline (extract_report.build_draft), then runs
uuid_generator -> normalizer -> validator, and checks:
  1. same logical input, different run time      -> identical IDs and bundle ID
  2. same entity in two different reports         -> same ID; different report IDs
  3. re-running ID normalization on its own output -> nothing changes (idempotent)
  4. duplicate entity inside one draft            -> merged, references rewritten
  5. every ID is UUIDv5 and the bundle passes the project's layered validation
"""

from __future__ import annotations

import copy
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import extract_report as er  # noqa: E402
import uuid_generator as ug  # noqa: E402
from normalizer import normalize_bundle  # noqa: E402
from stix_profile import MITRE_IDENTITY_ID, is_external_object  # noqa: E402
from validator import load_schema, validate_stix_detailed  # noqa: E402

REPORT_A = "CountLoader retrieves another malware and uses mshta.exe. It drops ACR Stealer."
REPORT_B = "A different article: CountLoader again downloads payloads with PowerShell."


def validated(report_name: str, techniques, links=()):
    return {
        "report_name": report_name,
        "malware": [{"name": "CountLoader", "is_family": False}, {"name": "ACR Stealer", "is_family": False}],
        "threat_actors": [], "campaigns": [],
        "iocs": [{"path": "file:name", "value": "mshta.exe", "belongs_to": "CountLoader"}],
        "links": [{"source": "CountLoader", "relationship": "drops", "target": "ACR Stealer"}, *links],
        "techniques": [{"technique_id": t, "name": n, "used_by": "CountLoader"} for t, n in techniques],
    }


def pipeline_ids(validated_form, report_text, now):
    draft = er.build_draft(validated_form, now=now)
    bundle, _ = ug.repair_ids_with_map(draft, report_key=ug.report_key_from_text(report_text))
    return bundle


def ids_by_key(bundle):
    out = {}
    for obj in bundle["objects"]:
        if obj["type"] == "attack-pattern":
            key = obj["external_references"][0]["external_id"]
        elif obj["type"] == "relationship":
            key = obj["relationship_type"] + ":" + obj["source_ref"] + ">" + obj["target_ref"]
        else:
            key = obj.get("name") or obj.get("pattern") or obj["type"]
        out[(obj["type"], key)] = obj["id"]
    return out


def test_same_input_same_ids():
    form = validated("CountLoader campaign", [("T1105", "Ingress Tool Transfer"), ("T1218.005", "Mshta")])
    a = pipeline_ids(form, REPORT_A, now="2026-10-01T00:00:00Z")
    b = pipeline_ids(copy.deepcopy(form), REPORT_A, now="2026-12-31T23:59:59Z")
    assert ids_by_key(a) == ids_by_key(b), "same input must give the same object IDs"
    assert a["id"] == b["id"], "same input must give the same bundle ID"


def test_same_entity_across_reports():
    a = pipeline_ids(validated("Report A", [("T1105", "Ingress Tool Transfer")]), REPORT_A, now="2026-10-01T00:00:00Z")
    b = pipeline_ids(validated("Report B", [("T1105", "Ingress Tool Transfer"), ("T1059.001", "PowerShell")]),
                     REPORT_B, now="2026-10-02T00:00:00Z")
    ka, kb = ids_by_key(a), ids_by_key(b)
    assert ka[("malware", "CountLoader")] == kb[("malware", "CountLoader")]
    assert ka[("attack-pattern", "T1105")] == kb[("attack-pattern", "T1105")]
    rep_a = next(o["id"] for o in a["objects"] if o["type"] == "report")
    rep_b = next(o["id"] for o in b["objects"] if o["type"] == "report")
    assert rep_a != rep_b, "different source reports must get different report IDs"
    assert a["id"] != b["id"], "different content must give different bundle IDs"


def test_idempotent():
    a = pipeline_ids(validated("Report A", [("T1105", "Ingress Tool Transfer")]), REPORT_A, now="2026-10-01T00:00:00Z")
    again, id_map = ug.repair_ids_with_map(copy.deepcopy(a))  # e.g. repair.py: no report_key
    assert ids_by_key(again) == ids_by_key(a) and again["id"] == a["id"]
    assert all(old == new for old, new in id_map.items())


def test_duplicate_entity_merged():
    form = validated("Report A", [("T1105", "Ingress Tool Transfer")])
    draft = er.build_draft(form, now="2026-10-01T00:00:00Z")
    dup = copy.deepcopy(next(o for o in draft["objects"] if o.get("name") == "CountLoader"))
    dup["id"] = "malware--tmp-99"
    dup["name"] = "  countloader "
    draft["objects"].append(dup)
    draft["objects"].append({"type": "relationship", "id": "relationship--tmp-99", "spec_version": "2.1",
                             "created": dup["created"], "modified": dup["modified"],
                             "relationship_type": "uses", "source_ref": "malware--tmp-99",
                             "target_ref": next(o["id"] for o in draft["objects"] if o["type"] == "attack-pattern")})
    bundle, _, info = ug.repair_ids_with_report(draft, report_key=ug.report_key_from_text(REPORT_A))
    malware = [o for o in bundle["objects"] if o["type"] == "malware" and o["name"].strip().lower() == "countloader"]
    assert len(malware) == 1, "the duplicate CountLoader must be merged"
    rel_keys = [(o["relationship_type"], o["source_ref"], o["target_ref"]) for o in bundle["objects"] if o["type"] == "relationship"]
    assert len(rel_keys) == len(set(rel_keys)), "the duplicate relationship must be merged too"
    assert len(info["merged"]) == 2
    ok, errors = ug.validate_id_integrity(bundle)
    assert ok, errors


def test_uuid_v5_and_full_validation():
    form = validated("Report A", [("T1105", "Ingress Tool Transfer"), ("T1218.005", "Mshta")])
    bundle = pipeline_ids(form, REPORT_A, now="2026-10-01T00:00:00Z")
    official = er._official_attack_objects()
    for obj in [bundle, *bundle["objects"]]:
        if is_external_object(obj) or obj["type"] == "marking-definition":
            continue   # MITRE's own objects keep MITRE's ids
        assert uuid.UUID(obj["id"].split("--", 1)[1]).version == 5, obj["id"]
    patterns = {o["external_references"][0]["external_id"]: o for o in bundle["objects"] if o["type"] == "attack-pattern"}
    assert patterns["T1105"]["id"] == official["T1105"]["id"]
    assert patterns["T1105"]["created"] == official["T1105"]["created"]
    assert any(o["id"] == MITRE_IDENTITY_ID for o in bundle["objects"])
    normalized = normalize_bundle(bundle, strict_required_fields=False).bundle
    report = validate_stix_detailed(normalized, load_schema(), allow_custom=True)
    assert report.valid, [getattr(e, "message", e) for e in getattr(report, "errors", [])][:5]


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for test in tests:
        try:
            test()
            print(f"[PASS] {test.__name__}")
        except Exception as exc:  # report every failure, then exit non-zero
            failed += 1
            print(f"[FAIL] {test.__name__}: {type(exc).__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    raise SystemExit(1 if failed else 0)
