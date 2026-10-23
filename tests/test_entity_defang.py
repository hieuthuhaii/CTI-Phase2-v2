#!/usr/bin/env python3
r"""
Defanged-IoC extraction tests (no pytest needed):

    python .\tests\test_entity_defang.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from entity_extractor import extract_entities, refang  # noqa: E402
import extract_report as er  # noqa: E402


def test_refang():
    assert refang("47.253.138[.]43") == "47.253.138.43"
    assert refang("1(.)2{.}3[dot]4") == "1.2.3.4"
    assert refang("hxxps://bad[.]ru/x") == "https://bad.ru/x"


def test_defanged_ips_domains_and_cidr():
    e = extract_entities("Nodes 47.253.138[.]43 and 45.156.87[.]0/24 talk to arhivehaceru[.]com.")
    assert e["ips"] == ["47.253.138.43", "45.156.87.0/24"]
    assert e["domains"] == ["arhivehaceru.com"]
    assert e["defanged_forms"]["47.253.138.43"] == ["47.253.138[.]43"]


def test_no_false_positives():
    e = extract_entities("Version 136.0.7023.12, GoogleTaskSystem136.0.7023.12, 1.2.3.4.5, 256.1.1.1, at 185.10.20.30.")
    assert e["ips"] == ["185.10.20.30"], e["ips"]


def test_metadata_accepts_defanged_ioc_grounded_on_surface_form():
    report = "An Alibaba HKG node 47.253.138[.]43 and an ISP-hosted node were observed."
    entities = extract_entities(report)
    form = {"report_name": "x", "malware": [], "threat_actors": [], "campaigns": [], "links": [],
            "iocs": [{"value": "47.253.138[.]43", "belongs_to": "",
                      "evidence": "An Alibaba HKG node 47.253.138[.]43 and an ISP-hosted node were observed."}]}
    meta, rejections, _ = er.validate_metadata(form, report, entities)
    assert [i["value"] for i in meta["iocs"]] == ["47.253.138.43"], rejections
    assert meta["iocs"][0]["path"] == "ipv4-addr:value"


def test_ioc_value_is_not_a_malware_name():
    h = "640c817722a4cd22251fcff100fdba167b7dfff885f36b5f64f2d59c52514180"
    report = f"The /tmp/cache miner ({h}) is XMRig, seen at 47.253.138[.]43."
    entities = extract_entities(report)
    form = {"report_name": "x", "threat_actors": [], "campaigns": [], "iocs": [], "links": [],
            "malware": [{"name": h}, {"name": "47.253.138.43"}, {"name": "XMRig"}]}
    meta, rejections, _ = er.validate_metadata(form, report, entities)
    assert [m["name"] for m in meta["malware"]] == ["XMRig"], rejections


def test_escaped_dot_domains_and_urls():
    e = extract_entities(r"C&C: hxxps://gariloy\.com and hxxp://liqui-technik\.com/about/x-y; IOC centralbancshares\.com")
    assert e["domains"] == ["gariloy.com", "liqui-technik.com", "centralbancshares.com"], e["domains"]
    assert e["urls"] == ["https://gariloy.com", "http://liqui-technik.com/about/x-y"], e["urls"]


def test_any_tld_when_defanged_and_urls_keep_defanged_dots():
    e = extract_entities("\n".join([
        "| CountLoader C2 Domains | hell1-kitty[.]cc |",
        "| | my-smart-house1[.]com |",
        "| PS url (stage 2) | https://memory-scanner[.]cc/Presentation[.]pdf |",
        "| | hxxps://evil[.]shop/x/y |",
        "Detected as Trojan:Shortcut/LNKDownloader.HK; ran mshta.exe and payload[.]exe; see foo.sh",
    ]))
    assert e["domains"] == ["hell1-kitty.cc", "my-smart-house1.com", "memory-scanner.cc", "evil.shop"], e["domains"]
    assert e["urls"] == ["https://memory-scanner.cc/Presentation.pdf", "https://evil.shop/x/y"], e["urls"]


def test_publisher_domain_is_not_an_ioc():
    report = ("SOURCE_URL: https://www.proofpoint.com/uk/blog/x\n"
              r"The C&C URLs were hxxps://gariloy\.com in the analyzed sample.")
    entities = extract_entities(report)
    form = {"report_name": "x", "malware": [], "threat_actors": [], "campaigns": [], "links": [],
            "iocs": [{"value": "www.proofpoint.com", "evidence": "SOURCE_URL: https://www.proofpoint.com/uk/blog/x"},
                     {"value": "https://gariloy.com", "evidence": r"The C&C URLs were hxxps://gariloy\.com in the analyzed sample."}]}
    meta, rejections, _ = er.validate_metadata(form, report, entities)
    # the URL proposed by the model, plus the domain the report states in the same C&C sentence
    assert {i["value"] for i in meta["iocs"]} == {"https://gariloy.com", "gariloy.com"}, rejections
    assert not any("proofpoint" in i["value"] for i in meta["iocs"])


def test_hex_string_without_hash_context_is_not_a_file_ioc():
    sig = "e8cbd40fda2500cd496b55df43402d8ed077b8cd965701a205c17f2b0389fce1"
    real = "540c91d46a1aa2bb306f9cc15b93bdab6c4784047d64b95561cf2759368d3d1d"
    report = "\n".join([
        f"The sample with a SHA-256 hash of {real} was reverse engineered.",
        "C&C is HTTPS based.",
        "The initial beacon is called a handshake by the malware.",
        "The handshake is used to do a key exchange with the C&C server.",
        "Commands:",
        "- heartbeat - new expiration time",
        f'- sig - used in a signature check with an encrypted string ("{sig}" in the analyzed sample)',
    ])
    entities = extract_entities(report)
    form = {"report_name": "x", "malware": [], "threat_actors": [], "campaigns": [], "links": [],
            "iocs": [{"value": real}, {"value": sig}]}
    meta, rejections, _ = er.validate_metadata(form, report, entities)
    assert [i["value"] for i in meta["iocs"]] == [real], rejections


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
