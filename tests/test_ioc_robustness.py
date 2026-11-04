#!/usr/bin/env python3
r"""
IoC robustness checks from the output_sample loader reports (no pytest needed):
truncated metadata output, "Indicators of Compromise (IOCs)" sections, antivirus detection
names, and domains listed as skipped/victim sites.

    python .\tests\test_ioc_robustness.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import extract_report as er  # noqa: E402
from analyze_report import extract_json_strict  # noqa: E402
from entity_extractor import extract_entities  # noqa: E402

# NetDooka-like: the generation stops inside an overlong evidence string.
TRUNCATED_META = """{
  "report_name": "NetDooka Framework Analysis",
  "malware": [
    {"name": "NetDooka", "is_family": false},
    {"name": "PrivateLoader", "is_family": false},
    {"name": "Trojan.Win32.STOP.EL", "is_family": false}
  ],
  "threat_actors": [],
  "iocs": [
    {"value": "93.115.21.45", "belongs_to": "", "evidence": "hxxp://93.115.21[.]45"},
    {"value": "89.38.131.151", "belongs_to": "", "evidence": "The PrivateLoader malware is a downloader responsible for"""

NETDOOKA = "\n".join([
    "NetDooka is distributed by the PrivateLoader malware. The PrivateLoader malware is a downloader.",
    "Indicators of Compromise (IOCs)",
    "SHA-256 |",
    "Detection name |",
    "4d94232ec587f991017ed134ea2635e85c883ca868b96e552f9b5ac5691cdaf5 |",
    "Trojan.Win32.STOP.EL |",
    "93[.]115[.]21[.]45 IoCs |",
    "Domains and URLs",
    "hxxp://89[.]38[.]131[.]151",
    "hxxp://data-file-data-18[.]com",
])

ROOTKIT = "\n".join([
    "If the URL is one of the domains that is being monitored, it will redirect the traffic to the following addresses:",
    "- HTTP will be redirected to “nt32vn1-redyf[.]gj2oydber4xfa6c[.]com[:]10385”",
    "Here are some of the monitored domains:",
    "- www[.]68chuanqi[.]com",
    "- www[.]ooyy[.]com",
    "It also excludes the following domains (Figure 42):",
    "- www[.]baidu[.]com",
    "- www[.]sogou[.]com",
    "The proxy servers were changed to the following:",
    "- HTTP were now redirected to: 103.45[.]162[.]204:10252;",
])


def test_truncated_metadata_keeps_complete_items():
    # the strict parser alone returns the first inner object, not the form
    assert "report_name" not in extract_json_strict(TRUNCATED_META)
    form = er.parse_meta_output(TRUNCATED_META, extract_json_strict)
    assert form.pop("_salvaged") is True
    assert form["report_name"] == "NetDooka Framework Analysis"
    assert [m["name"] for m in form["malware"]] == ["NetDooka", "PrivateLoader", "Trojan.Win32.STOP.EL"]
    assert [i["value"] for i in form["iocs"]] == ["93.115.21.45", "89.38.131.151"]
    # a complete answer is returned as is
    assert "_salvaged" not in er.parse_meta_output('{"report_name": "x", "malware": []}', extract_json_strict)


def test_ioc_heading_with_parenthetical_and_plain_sub_lists():
    rows = er.ioc_table_rows(NETDOOKA)
    lines = NETDOOKA.splitlines()
    assert lines.index("4d94232ec587f991017ed134ea2635e85c883ca868b96e552f9b5ac5691cdaf5 |") in rows
    assert rows[lines.index("hxxp://89[.]38[.]131[.]151")] == "Domains and URLs"
    assert er.stated_ioc_line(NETDOOKA, ["data-file-data-18[.]com"])


def test_detection_names_are_not_malware_and_table_iocs_are_kept():
    form = er.parse_meta_output(TRUNCATED_META, extract_json_strict)
    meta, rejections, _ = er.validate_metadata(form, NETDOOKA, extract_entities(NETDOOKA))
    assert [m["name"] for m in meta["malware"]] == ["NetDooka", "PrivateLoader"]
    assert any("detection name" in r["reason"] for r in rejections)
    values = {i["value"] for i in meta["iocs"]}
    assert {"4d94232ec587f991017ed134ea2635e85c883ca868b96e552f9b5ac5691cdaf5", "93.115.21.45",
            "data-file-data-18.com"} <= values


def test_skipped_and_victim_domains_are_not_iocs():
    assert "excludes" in er.listed_as_non_ioc(ROOTKIT, ["www.baidu.com", "www[.]baidu[.]com"])
    assert "monitored" in er.listed_as_non_ioc(ROOTKIT, ["www.ooyy.com", "www[.]ooyy[.]com"])
    # the redirect targets are attacker proxies
    assert er.listed_as_non_ioc(ROOTKIT, ["nt32vn1-redyf.gj2oydber4xfa6c.com", "nt32vn1-redyf[.]gj2oydber4xfa6c[.]com"]) == ""
    assert er.listed_as_non_ioc(ROOTKIT, ["103.45.162.204", "103.45[.]162[.]204"]) == ""
    form = {"iocs": [{"value": v, "belongs_to": "", "evidence": ""} for v in
                     ("www.baidu.com", "www.68chuanqi.com", "nt32vn1-redyf.gj2oydber4xfa6c.com", "103.45.162.204")]}
    meta, _, _ = er.validate_metadata(form, ROOTKIT, extract_entities(ROOTKIT))
    assert {i["value"] for i in meta["iocs"]} == {"nt32vn1-redyf.gj2oydber4xfa6c.com", "103.45.162.204"}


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
