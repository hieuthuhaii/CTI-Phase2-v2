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


H1 = "00634e46b14ba42c12e35a367f1c7a616fb8e8754ebb2e24ae936377a3ee544a"
H2 = "885dde202f4e912ae4453f3bb1929f216707a217cb32fec3b9c59d7a755f4d48"
H3 = "3abed86f46c8be754239f8c878f035efaae91c33b8eb8818c5bbed98c4d9a3ac"
H4 = "b3d510ef04275ca8e698e5b3cbb0ece3949ef9252f0cdc839e9ee347409a2209"
BOT = "299bc0beffe830d0871f8f6d7cadb40117208ea59f59cadd08b220b903f4e31c"


def test_hash_context_from_qualified_heading_table_header_and_list_siblings():
    # Spyder Loader: heading with a qualifier, then bare hashes.
    spyder = f"Some prose.\nIndicators of Compromise (IOCs) – Spyder Loader\n{H1}\n{H4}\n"
    assert er.hash_has_context(spyder, H1)
    assert er._IOC_HEADING_RE.match("IOCs for RustyBuer")
    assert not er._IOC_HEADING_RE.match("Indicators of compromise were shared with partners. See below.")
    # Nozelesn: table rows far below a "SHA-256" column header.
    rows = "\n".join(f"| f{i}.exe | {'a' * 63}{i} | Trojan |" for i in range(5))
    noz = f"Indicators of Compromise\nA partial list is below:\nEmotet hashes:\n| File Name | SHA-256 | Detection |\n{rows}\n| x.exe | {H2} | Ransom |\n"
    assert er.hash_has_context(noz, H2)
    # Buer: one list item says sha256:, its siblings carry the bare hash.
    buer = (f"The malware followed this pattern including:\n- OfficeVerifySign.exe ({H3})\n"
            f"- OfficeReleaseFix.exe ({H4})\n- OfficeConsultPlugin.exe (sha256:{H4})\n"
            "Once RustyBuer runs, it beacons to its C2.\nThe request is RC4 encrypted.\n"
            f"The decrypted plaintext parameter is:\n{BOT}|Windows 7|x64|Admin|\nIt contains data:\n")
    assert er.hash_has_context(buer, H3)
    # The check-in string's bot ID is not a file hash.
    assert not er.hash_has_context(buer, BOT)


def test_url_stops_at_typographic_quote():
    text = "- C&C URLs (e.g. “hxxps://xyajbocpggsr\\.site/wp-config.php” and “hxxps://ooygvpxrb\\.pw/wp-config.php”)"
    assert set(extract_entities(text)["urls"]) == {"https://xyajbocpggsr.site/wp-config.php",
                                                   "https://ooygvpxrb.pw/wp-config.php"}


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
