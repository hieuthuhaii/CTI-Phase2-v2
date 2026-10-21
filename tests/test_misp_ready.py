#!/usr/bin/env python3
r"""
MISP/Wazuh-readiness tests (no pytest needed):

    python .\tests\test_misp_ready.py

  1. source link (external_references) on the report and every indicator
  2. role description on every indicator, built from its evidence
  3. identity / marking-definition objects and confidence, valid_until,
     created_by_ref, object_marking_refs pass ID assignment, normalization and the
     layered validation (golden schema, project rules, stix2 library)
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import extract_report as er  # noqa: E402
import uuid_generator as ug  # noqa: E402
from normalizer import normalize_bundle  # noqa: E402
from stix_profile import TLP_MARKING_IDS  # noqa: E402
from validator import load_schema, validate_stix_detailed  # noqa: E402

REPORT = (
    "SOURCE: Proofpoint Threat Insight\n"
    "SOURCE_URL: https://www.proofpoint.com/uk/blog/threat-insight/nimzaloader\n"
    "| gariloy\\.com | Domain | C&C |\n"
)
TLP_WHITE = {
    "type": "marking-definition", "spec_version": "2.1", "id": TLP_MARKING_IDS["white"],
    "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": "TLP:WHITE",
    "definition": {"tlp": "white"},
}


def draft():
    validated = {
        "report_name": "NimzaLoader", "malware": [{"name": "NimzaLoader", "is_family": True}],
        "threat_actors": [{"name": "TA800"}], "campaigns": [], "links": [], "techniques": [],
        "iocs": [{"path": "domain-name:value", "value": "gariloy.com", "belongs_to": "NimzaLoader",
                  "evidence": "| gariloy\\.com | Domain | C&C |"}],
        "source": er.report_source(REPORT),
    }
    return er.build_draft(validated, now="2026-10-21T00:00:00Z")


def finish(bundle):
    bundle, _ = ug.repair_ids_with_map(bundle, report_key=ug.report_key_from_text(REPORT))
    normalized = normalize_bundle(bundle, strict_required_fields=False).bundle
    report = validate_stix_detailed(normalized, load_schema(), allow_custom=True)
    return normalized, report


def test_source_link_and_description():
    d = draft()
    rep = next(o for o in d["objects"] if o["type"] == "report")
    ind = next(o for o in d["objects"] if o["type"] == "indicator")
    url = "https://www.proofpoint.com/uk/blog/threat-insight/nimzaloader"
    assert rep["external_references"] == [{"source_name": "Proofpoint Threat Insight", "url": url}]
    assert ind["external_references"] == rep["external_references"]
    assert ind["description"].startswith("C&C domain of NimzaLoader reported in the source CTI report."), ind["description"]


def test_misp_fields_and_support_objects_validate():
    d = draft()
    identity = {"type": "identity", "id": "identity--tmp-1", "spec_version": "2.1",
                "created": "2026-10-21T00:00:00Z", "modified": "2026-10-21T00:00:00Z",
                "name": "CTI Phase 2 pipeline", "identity_class": "system"}
    d["objects"].extend([identity, copy.deepcopy(TLP_WHITE)])
    for obj in d["objects"]:
        if obj["type"] not in ("marking-definition", "identity"):
            obj["created_by_ref"] = "identity--tmp-1"
            obj["object_marking_refs"] = [TLP_MARKING_IDS["white"]]
        if obj["type"] == "indicator":
            obj["confidence"] = 60
            obj["valid_until"] = "2026-12-31T00:00:00Z"
    normalized, report = finish(d)
    errors = [f"{e.code}: {e.message}" for e in report.errors] if hasattr(report, "errors") else []
    assert report.valid, errors[:6]
    marking = next(o for o in normalized["objects"] if o["type"] == "marking-definition")
    assert marking["id"] == TLP_MARKING_IDS["white"], "predefined TLP id must be preserved"
    assert "modified" not in marking
    rep = next(o for o in normalized["objects"] if o["type"] == "report")
    assert TLP_MARKING_IDS["white"] not in rep["object_refs"]
    ident = next(o for o in normalized["objects"] if o["type"] == "identity")
    assert all(o.get("created_by_ref") == ident["id"] for o in normalized["objects"] if "created_by_ref" in o)


def test_predefined_tlp_may_be_referenced_without_embedding():
    d = draft()
    for obj in d["objects"]:
        obj["object_marking_refs"] = [TLP_MARKING_IDS["white"]]
    _, report = finish(d)
    assert report.valid, [getattr(e, "message", e) for e in getattr(report, "errors", [])][:6]


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for test in tests:
        try:
            test()
            print(f"[PASS] {test.__name__}")
        except Exception as exc:
            failed += 1
            print(f"[FAIL] {test.__name__}: {type(exc).__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    raise SystemExit(1 if failed else 0)
