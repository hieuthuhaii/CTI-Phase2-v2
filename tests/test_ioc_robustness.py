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


def test_hash_blocks_file_names_and_benign_files():
    hs = [f"{i:x}" * 64 for i in range(1, 6)]
    hs = [h[:64] for h in hs]
    # several hashes on one line, or a run of 3+ hash-only lines, list hashes
    assert er.hash_has_context(f"Some text.\n{hs[0]} {hs[1]}\nMore text.\n", hs[0])
    assert er.hash_has_context(f"Some text.\n{hs[0]}\n{hs[1]}\n{hs[2]}\nMore text.\n", hs[1])
    # a lone hex line after prose (a key) still needs a hash cue
    assert not er.hash_has_context(f"The RC4 key is:\n{hs[3]}\nIt decrypts the config.\n", hs[3])
    # a file name next to the hex string
    assert er.hash_has_context(f"The autorunnn.exe module ({hs[4]}) is a modified variant.", hs[4])
    # a file the report calls benign is not a malicious indicator
    text = f"Indicators of compromise (IOCs)\n{hs[0]} – cyglaunch.exe – Benign executable used for DLL sideloading\n"
    form = {"iocs": [{"value": hs[0], "belongs_to": "", "evidence": ""}]}
    meta, _, _ = er.validate_metadata(form, text, extract_entities(text))
    assert meta["iocs"] == []


NETDOOKA_TABLE = """The NetDooka framework is spread by PrivateLoader. The NetDooka loader then runs.
Indicators of Compromise (IOCs)
SHA-256 |
Detection name |
PrivateLoader |
|
{h1} |
Trojan.Win32.STOP.EL |
RAT |
|
{h2} |
Backdoor.MSIL.DNRAT.A |
"""


def test_flattened_table_labels_link_iocs_to_components_owner():
    h1, h2 = "1" * 64, "2" * 64
    text = NETDOOKA_TABLE.format(h1=h1, h2=h2)
    rows = er.ioc_table_rows(text)
    lines = text.splitlines()
    assert rows[lines.index(f"{h1} |")] == "PrivateLoader"
    assert rows[lines.index(f"{h2} |")] == "RAT"
    form = {"malware": [{"name": "NetDooka"}, {"name": "PrivateLoader"}],
            "iocs": [{"value": h, "belongs_to": "", "evidence": ""} for h in (h1, h2)]}
    meta, _, _ = er.validate_metadata(form, text, extract_entities(text))
    owners = {i["value"]: i["belongs_to"] for i in meta["iocs"]}
    assert owners == {h1: "PrivateLoader", h2: "NetDooka"}   # "RAT" of the NetDooka framework


def test_generic_names_is_family_and_unnamed_malware():
    text = ("A novel signed rootkit was found. It shares code with the well-known FiveSys rootkit.\n"
            "An unknown threat actor runs it. C&C server: evil-proxy.xyz\n")
    form = {"malware": [{"name": "FiveSys", "is_family": False}, {"name": "signed rootkit"}],
            "threat_actors": [{"name": "unknown threat actor"}],
            "iocs": [{"value": "evil-proxy.xyz", "belongs_to": "", "evidence": ""}]}
    meta, _, _ = er.validate_metadata(form, text, extract_entities(text))
    assert [(m["name"], m["is_family"]) for m in meta["malware"]] == [("FiveSys", True)]
    assert meta["threat_actors"] == []
    # the IoCs may be the unnamed rootkit's: not linked to the only *named* malware
    assert [i["belongs_to"] for i in meta["iocs"]] == [""]


def test_aliases_merge_from_attack_and_report_statement():
    text = ("Proofpoint observed TA416. TA416 (also referred to as Mustang Panda) sent lures. "
            "Campaigns were also attributed to RedDelta. TA416 used PlugX.\n")
    form = {"threat_actors": [{"name": "TA416"}, {"name": "Mustang Panda"}, {"name": "RedDelta"}],
            "malware": [{"name": "PlugX", "is_family": True}]}
    meta, _, _ = er.validate_metadata(form, text, extract_entities(text))
    assert meta["threat_actors"] == [{"name": "TA416", "aliases": ["Mustang Panda", "RedDelta"]}]
    assert er._stated_alias("TA416", "Mustang Panda", text)
    draft = er.build_draft({**meta, "techniques": [], "source": {}, "dates": {}})
    actor = [o for o in draft["objects"] if o["type"] == "threat-actor"]
    assert len(actor) == 1 and actor[0]["aliases"] == ["Mustang Panda", "RedDelta"]


def test_spaced_defang_urls():
    urls = extract_entities("- http://bip.podkowalesna [.] pl/xmlrpc.php\n- hxxps://www[.] fernandestechnical [.]com/a")
    assert set(urls["urls"]) == {"http://bip.podkowalesna.pl/xmlrpc.php", "https://www.fernandestechnical.com/a"}
    assert "www.fernandestechnical" not in urls["domains"]
    domains = extract_entities("covid19.gov[.]gd, x.com.au, Trojan.XML.PHISH.AE, Backdoor.Linux.MIRAI.AR")["domains"]
    assert "covid19.gov" not in domains and "x.com.au" in domains
    assert not any(d.startswith(("Trojan", "Backdoor")) for d in domains)
    # a plain list of spaced-defang URLs under an IoC sub-label stays in the IoC section
    text = ("Indicators of Compromise\nConnections\n- 193[.]106[.]191[.]187\n"
            "- http://bip.podkowalesna [.] pl/xmlrpc.php\n- http://bodilbruun [.] dk/xmlrpc.php\nConclusion text here.\n")
    rows = er.ioc_table_rows(text)
    assert [rows.get(i) for i in (2, 3, 4)] == ["Connections"] * 3 and 5 not in rows


def test_url_stops_at_typographic_quote():
    text = "- C&C URLs (e.g. “hxxps://xyajbocpggsr\\.site/wp-config.php” and “hxxps://ooygvpxrb\\.pw/wp-config.php”)"
    assert set(extract_entities(text)["urls"]) == {"https://xyajbocpggsr.site/wp-config.php",
                                                   "https://ooygvpxrb.pw/wp-config.php"}


def test_bare_ioc_lists_are_read_as_proposed_iocs():
    # ChromeLoader: the model echoed the entity lists instead of the form and was cut mid-list.
    raw = '{\n  "domains": [\n    "krestinaful.com",\n    "tobepartou.com"\n  ],\n  "ips": [],\n  "sha256": [\n    "0bc3516e327'
    form = er.parse_meta_output(raw, extract_json_strict)
    assert form["_salvaged"] and form["malware"] == []
    assert [i["value"] for i in form["iocs"]] == ["krestinaful.com", "tobepartou.com"]
    try:
        er.parse_meta_output('{"ips": []}', extract_json_strict)
        raise AssertionError("empty IoC lists must not count as a metadata form")
    except ValueError:
        pass


def test_hash_labelled_in_running_text_is_stated():
    # DTPacker-like prose: no IoC table, the hash type stands right before the hash,
    # sometimes at the end of the previous (wrapped) line.
    h1, h2, key = "a" * 63 + "1", "b" * 63 + "2", "c" * 64
    text = (f"This sample (SHA256 {h1}) is a loader.\n"
            f"In this sample (SHA256\n{h2}), the download string is obfuscated.\n"
            f"The hardcoded AES key is {key} in the binary.\n")
    assert er.labelled_hash_line(text, [h1])
    assert er.labelled_hash_line(text, [h2])
    assert not er.labelled_hash_line(text, [key])
    assert not er.stated_ioc_line(text, [h1])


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
