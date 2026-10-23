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
from entity_extractor import extract_entities  # noqa: E402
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


KB2_LIKE = "\n".join([
    "SOURCE: Proofpoint Threat Insight",
    "SOURCE_URL: https://www.proofpoint.com/uk/blog/threat-insight/nimzaloader",
    "CRAWLED_AT_UTC: 2026-10-20T17:32:58+00:00",
    "On February 3rd, 2021, Proofpoint observed a TA800 campaign distributing NimzaLoader.",
    "The expiration date was set to Wednesday, February 10, 2021 1:20:55 PM GMT.",
    "References: see hxxps://example-research\\.org/blog for background.",
    "Some unrelated text.",
    "Another unrelated sentence.",
    "The C&C URLs are stored as encrypted strings and in the analyzed sample were the following:",
    "- hxxps://gariloy\\.com",
    "- hxxps://liqui-technik\\.com",
    "| Indicator | Type | Notes |",
    "| 540c91d46a1aa2bb306f9cc15b93bdab6c4784047d64b95561cf2759368d3d1d | SHA-256 | NimzaLoader Reverse Engineered |",
    "| gariloy\\.com | Domain | C&C |",
])


def test_stated_iocs_added_and_linked_to_single_malware():
    entities = extract_entities(KB2_LIKE)
    form = {"report_name": "x", "malware": [{"name": "NimzaLoader"}], "threat_actors": [{"name": "TA800"}],
            "campaigns": [], "links": [],
            "iocs": [{"value": "gariloy.com", "evidence": "| gariloy\\.com | Domain | C&C |"}]}
    meta, rejections, _ = er.validate_metadata(form, KB2_LIKE, entities)
    values = {i["value"] for i in meta["iocs"]}
    assert {"https://gariloy.com", "https://liqui-technik.com",
            "540c91d46a1aa2bb306f9cc15b93bdab6c4784047d64b95561cf2759368d3d1d", "gariloy.com"} <= values, values
    assert "https://example-research.org/blog" not in values, "a reference link is not an IoC"
    assert not any("proofpoint" in v for v in values), "the publisher is not an IoC"
    assert all(i["belongs_to"] == "NimzaLoader" for i in meta["iocs"]), meta["iocs"]


def test_owner_from_the_ioc_line_in_multi_malware_reports():
    report = "\n".join(["Rivals: XMRig and CNRig were evicted.",
                        "| 640c817722a4cd22251fcff100fdba167b7dfff885f36b5f64f2d59c52514180 | SHA256 | XMRig miner |",
                        "| 5d900d297bd3a299b9a1f22dfeef5fedb6192dce0f03f0494aff9c27a384fa70 | SHA256 | loader |"])
    entities = extract_entities(report)
    form = {"report_name": "x", "malware": [{"name": "XMRig"}, {"name": "CNRig"}], "threat_actors": [],
            "campaigns": [], "links": [], "iocs": []}
    meta, _, _ = er.validate_metadata(form, report, entities)
    owners = {i["value"][:8]: i["belongs_to"] for i in meta["iocs"]}
    assert owners == {"640c8177": "XMRig", "5d900d29": ""}, owners


def test_is_family_follows_what_the_report_says():
    report = "\n".join([
        "NimzaLoader is not a BazaLoader variant; we are tracking this as a distinct malware family.",
        "| `/dev/shm/rete*` | Rete-class memory-resident loaders |",
        "| `/tmp/.diicot`, `Opera` (process name) | Diicot toolchain; evicts a prior install of the same family |",
        "In Diicot documentation, `Opera` is the disguised name used for its own miner binary.",
        "Shady was seen once.",
        "| CountLoader v4.1 | e2faad8111e7d47349cbc549b85e62231b8678057906bc813aad7242fa95ae63 |",
    ])
    names = ["NimzaLoader", "Rete", "Opera", "Shady", "Quiet", "CountLoader"]
    form = {"report_name": "x", "threat_actors": [], "campaigns": [], "links": [], "iocs": [],
            "malware": [{"name": n, "is_family": n in ("Opera", "Shady")} for n in names]}
    meta, _, adjustments = er.validate_metadata(form, report, extract_entities(report))
    got = {m["name"]: m["is_family"] for m in meta["malware"]}
    # family statement -> True, one named process -> False, nothing stated -> the model's answer
    assert got == {"NimzaLoader": True, "Rete": True, "Opera": False, "Shady": True, "CountLoader": True}, got
    assert sum("is_family set to" in a.get("action", "") for a in adjustments) == 4, adjustments


COUNTLOADER_LIKE = "\n".join([
    "SOURCE_URL: https://www.mcafee.com/blogs/x/",
    "Only hell1-kitty[.]cc was used by attackers, we were able to register hell10-kitty[.]cc as a C2 sinkhole.",
    "Indicators Of Compromise",
    "| IOC | | ",
    "| EXE (stage 1) | 5f9ff671955a6d551595f9838aed063c496da5039be0d222fe84f96cb3e1d32a | ",
    "| CountLoader C2 Domains | hell1-kitty[.]cc | ",
    "| | alphazero1-endscape[.]cc | ",
    "| payload C2 | https://edr-security-bucket1[.]cc/ |",
])


def test_ioc_table_rows_sinkhole_and_component_owners():
    entities = extract_entities(COUNTLOADER_LIKE)
    form = {"report_name": "x", "malware": [{"name": "CountLoader"}], "threat_actors": [], "campaigns": [],
            "links": [], "iocs": [{"value": "hell10-kitty.cc", "evidence": "we were able to register hell10-kitty[.]cc"}]}
    meta, rejections, _ = er.validate_metadata(form, COUNTLOADER_LIKE, entities)
    owners = {i["value"]: i["belongs_to"] for i in meta["iocs"]}
    # table rows are stated IoCs (a hash with no SHA/hash word included); the sinkhole is not an IoC
    assert owners == {
        "5f9ff671955a6d551595f9838aed063c496da5039be0d222fe84f96cb3e1d32a": "",   # "stage 1": another component
        "hell1-kitty.cc": "CountLoader",
        "alphazero1-endscape.cc": "CountLoader",                                    # inherits the row label
        "edr-security-bucket1.cc": "",                                              # "payload C2"
        "https://edr-security-bucket1.cc/": "",
    }, owners
    assert any("researcher-controlled" in r["reason"] for r in rejections), rejections


def test_report_dates():
    d = er.report_dates(KB2_LIKE)
    assert d["observed"] == "2021-02-03T00:00:00Z" and d["published"] == "2021-02-10T00:00:00Z", d
    assert d["published_source"] == "latest-date-in-text"
    undated = er.report_dates("CRAWLED_AT_UTC: 2026-10-23T17:17:42.776529+00:00\nNo date in this text.")
    assert undated == {"published": "2026-10-23T00:00:00Z", "published_source": "crawl-date"}, undated
    h = er.report_dates("- **Published:** 2026-05-04\nObservation window: 2026-04-30 00:36 UTC")
    assert h == {"published": "2026-05-04T00:00:00Z", "published_source": "header",
                 "observed": "2026-04-30T00:00:00Z"}, h
    validated = {"report_name": "x", "malware": [], "threat_actors": [], "campaigns": [], "links": [],
                 "techniques": [], "dates": d,
                 "iocs": [{"path": "domain-name:value", "value": "gariloy.com", "belongs_to": "", "evidence": "x"}]}
    b = er.build_draft(validated, now="2026-10-21T00:00:00Z")
    rep = next(o for o in b["objects"] if o["type"] == "report")
    ind = next(o for o in b["objects"] if o["type"] == "indicator")
    assert rep["published"] == d["published"] and rep["created"] == "2026-10-21T00:00:00Z"
    assert ind["valid_from"] == d["observed"]


def test_interop_export_parses_as_stix21_without_version_hint():
    import stix2
    from export_interop import check_interop, to_interop

    normalized, report = finish(draft())
    assert report.valid and normalized["spec_version"] == "2.1"   # project Golden Schema form
    try:
        stix2.parse(copy.deepcopy(normalized), allow_custom=True)
        raise AssertionError("auto-detect should read a bundle with spec_version as STIX 2.0")
    except stix2.exceptions.STIXError:
        pass
    exported = to_interop(normalized)
    assert set(exported) == {"type", "id", "objects"} and exported["objects"] == normalized["objects"]
    check_interop(exported)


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
