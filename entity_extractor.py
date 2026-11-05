import argparse
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List


# ============================================================
# REGEX PATTERNS
# ============================================================
#
# These patterns follow the entity/IoC extraction categories used
# in the thesis:
#   - domain
#   - IPv4
#   - MD5 / SHA1 / SHA256
#   - Windows Registry
#   - file name
#
# The extractor is intentionally rule-based. RAG is handled by
# rag.py and must not be mixed with observable extraction here.
# ============================================================

# Defanged separators used in CTI reports: 1.2.3[.]4, evil(.)com, x{.}y, a[dot]b.
# Domains and IPv4 match either a plain or a defanged dot; the extracted value is
# always refanged (STIX patterns need the real value), and the surface form found
# in the report is kept in "defanged_forms" so evidence can still be grounded.
DOT = r"(?:\\\.|\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))"
_DEFANGED_DOT_SPACED = r"[ \t](?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))[ \t]?"

DOMAIN_PATTERN = re.compile(
    # not a path segment ("Trojan:Shortcut/LNKDownloader.HK"); "//host" in a URL is fine
    r"(?<![^/]/)"
    rf"\b(?:[a-zA-Z0-9-]+{DOT})+"
    r"(?:com|net|org|io|co|gov|edu|ru|cn|vn|uk|biz|info|"
    # TLDs common in malicious infrastructure; none is also a script/file extension
    r"cc|xyz|top|su|pw|tk|ml|ga|cf|gq|club|online|site|shop|live|icu|store|space|"
    r"website|fun|cloud|link|vip|me|ws|in|de|fr|nl|eu|us|jp|kr|br|ir|ua|kz|tw|hk|"
    # more country codes ("x.com.au"); not pl/it/id, which clash with file suffixes and words
    r"au|ca|nz|za|sg|my|ch|se|dk|es|at|be|cz|ro|gr|tr|il|ae|sa|mx|ar|cl|tv)\b"
    # not a prefix of a longer name ("covid19.gov[.]gd" is not "covid19.gov")
    rf"(?!{DOT}[a-zA-Z0-9])(?!{_DEFANGED_DOT_SPACED}[a-zA-Z0-9])",
    re.IGNORECASE,
)

# A defanged dot (evil[.]cc, evil\.cc) shows the author marks the value as an IoC, so
# any alphabetic TLD is accepted; URL path parts (after "/") and file names are not
# domains.
# Bracketed dots may carry a space on either side ("podkowalesna [.] pl").
_DEFANGED_DOT = r"(?:\\\.|[ \t]?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))[ \t]?)"
_FILE_SUFFIXES = (
    "exe|dll|sys|bat|cmd|ps1|psm1|vbs|vbe|js|jse|hta|wsf|jar|lnk|scr|msi|py|sh|so|elf|bin|"
    "doc|docx|docm|xls|xlsx|xlsm|ppt|pptx|pdf|rtf|txt|zip|rar|7z|gz|tar|iso|img|html|htm|php"
)
DEFANGED_DOMAIN_PATTERN = re.compile(
    r"(?<![^/]/)(?<![\w.@-])"
    rf"(?:[a-zA-Z0-9-]+{DOT})*[a-zA-Z0-9-]+{_DEFANGED_DOT}"
    rf"(?!(?:{_FILE_SUFFIXES})\b)[a-zA-Z]{{2,24}}\b(?![/\w-]|{DOT}[a-zA-Z0-9]|{_DEFANGED_DOT}[a-zA-Z0-9])",
    re.IGNORECASE,
)

# Strict IPv4 (0-255 for each octet), optionally a CIDR block (/0-/32).
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
IPV4_PATTERN = re.compile(
    r"(?<![\w.])"
    rf"(?:{_OCTET}{DOT}){{3}}{_OCTET}"
    r"(?:/(?:3[0-2]|[12]?[0-9]))?"
    r"(?![\w]|\.\d)"
)

# URLs, plain or defanged (hxxp, [:], [://], escaped or bracketed dots).  Stops at
# whitespace, quotes (straight or typographic “ ” ‘ ’ « »), table pipes and brackets that
# are not part of a defanged dot.
URL_PATTERN = re.compile(
    r"\b(?:hxxps?|https?)(?:://|\[://\]|\[:\]//)"
    r"(?:[ \t]?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))[ \t]?|[^\s\"'<>|)\]\[“”‘’«»])+",
    re.IGNORECASE,
)

_REFANG_RULES = (
    (re.compile(r"[ \t]?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))[ \t]?|\\\.", re.IGNORECASE), "."),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]", re.IGNORECASE), "@"),
    (re.compile(r"\bhxxp(s?)", re.IGNORECASE), r"http\1"),
)


def refang(value: str) -> str:
    """'47.253.138[.]43' -> '47.253.138.43', 'hxxps://a[.]b' -> 'https://a.b'."""
    text = str(value or "")
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text

MD5_PATTERN = re.compile(
    r"\b[a-fA-F0-9]{32}\b"
)

SHA1_PATTERN = re.compile(
    r"\b[a-fA-F0-9]{40}\b"
)

SHA256_PATTERN = re.compile(
    r"\b[a-fA-F0-9]{64}\b"
)

# Registry roots used in the thesis.
# Keys containing spaces are preserved, but matching stops at common
# prose delimiters such as quotes, commas, semicolons, or EOL.
REGISTRY_PATTERN = re.compile(
    r"\b"
    r"(?:"
    r"HKLM|HKCU|HKCR|HKU|"
    r"HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER"
    r")"
    r"\\"
    r"[^\r\n\"';,]+",
    re.IGNORECASE,
)

# File extensions follow the thesis Table 4 list.
# Spaces are deliberately NOT allowed in the filename token, matching
# the thesis pattern and avoiding greedy captures across prose.
FILE_PATTERN = re.compile(
    r"\b"
    r"[a-zA-Z0-9_-]+\."
    r"(?:"
    r"exe|dll|sys|bat|cmd|ps1|vbs|js|jar|lnk|scr|"
    r"doc|docx|xls|xlsx|ppt|pptx|pdf|zip|rar"
    r")"
    r"\b",
    re.IGNORECASE,
)


# ============================================================
# HELPERS
# ============================================================

def unique(items: Iterable[str]) -> List[str]:
    """
    Deduplicate case-insensitively while preserving first-seen order.
    """
    seen = set()
    output: List[str] = []

    for item in items:
        if not isinstance(item, str):
            continue

        value = item.strip()
        value = value.rstrip(" .:)]}")

        if not value:
            continue

        key = value.casefold()

        if key in seen:
            continue

        seen.add(key)
        output.append(value)

    return output


def _findall(
    pattern: re.Pattern,
    text: str,
) -> List[str]:
    return unique(
        match.group(0)
        for match in pattern.finditer(text)
    )


def _findall_refanged(
    pattern: re.Pattern,
    text: str,
    defanged_forms: Dict[str, List[str]],
) -> List[str]:
    """Matches as real (refanged) values; defanged surface forms are recorded."""
    values: List[str] = []
    for match in pattern.finditer(text):
        surface = match.group(0).strip()
        value = refang(surface)
        values.append(value)
        if surface != value:
            forms = defanged_forms.setdefault(value.casefold(), [])
            if surface not in forms:
                forms.append(surface)
    return unique(values)


# ============================================================
# ENTITY EXTRACTION
# ============================================================

def extract_entities(text: str) -> Dict:
    """
    Extract observable CTI entities directly from the raw report.

    Output format is kept compatible with pipeline.py and with the
    Figure-12-style thesis output.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    if not text.strip():
        return {
            "domains": [],
            "ips": [],
            "hashes": {
                "md5": [],
                "sha1": [],
                "sha256": [],
            },
            "registry_keys": [],
            "file_names": [],
            "urls": [],
            "defanged_forms": {},
        }

    defanged_forms: Dict[str, List[str]] = {}

    domains = unique(
        _findall_refanged(DOMAIN_PATTERN, text, defanged_forms)
        + _findall_refanged(DEFANGED_DOMAIN_PATTERN, text, defanged_forms)
    )
    # A capitalised "TLD" in mixed case is a vendor detection name or .NET namespace
    # ("Trojan.XML.PHISH.AE", "Backdoor.Linux.MIRAI.AR", "Microsoft.Windows.Se"), not a domain.
    domains = [d for d in domains if d.rsplit(".", 1)[-1].islower() or d.isupper()]

    urls = [
        url.rstrip(".,;:")
        for url in _findall_refanged(URL_PATTERN, text, defanged_forms)
    ]

    ips = _findall_refanged(
        IPV4_PATTERN,
        text,
        defanged_forms,
    )

    md5 = _findall(
        MD5_PATTERN,
        text,
    )

    sha1 = _findall(
        SHA1_PATTERN,
        text,
    )

    sha256 = _findall(
        SHA256_PATTERN,
        text,
    )

    registry_keys = _findall(
        REGISTRY_PATTERN,
        text,
    )

    file_names = _findall(
        FILE_PATTERN,
        text,
    )

    return {
        "domains": domains,
        "ips": ips,
        "urls": urls,
        "hashes": {
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
        },
        "registry_keys": registry_keys,
        "file_names": file_names,
        # refanged value (lower case) -> surface form(s) as written in the report
        "defanged_forms": defanged_forms,
    }


# ============================================================
# CLI / TEST
# ============================================================

def load_text_file(path: Path) -> str:
    if not path.exists():
        raise FileNotFoundError(
            f"Input file not found: {path}"
        )

    return path.read_text(
        encoding="utf-8",
        errors="replace",
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Extract CTI entities/IoCs using the "
            "rule-based Phase 2 extractor."
        )
    )

    source = parser.add_mutually_exclusive_group()

    source.add_argument(
        "--text",
        help="Raw CTI text.",
    )

    source.add_argument(
        "--file",
        type=Path,
        help="Path to a CTI text file.",
    )

    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.text:
        text = args.text

    elif args.file:
        text = load_text_file(
            args.file.resolve()
        )

    else:
        parser.print_help()
        print()
        print("Examples:")
        print(
            '  python .\\entity_extractor.py --text '
            '"loader.exe contacted evil-example.com at 185.10.20.30"'
        )
        print(
            "  python .\\entity_extractor.py --file "
            ".\\data\\report1.txt"
        )
        return

    print("[1] Extracting entities...")

    entities = extract_entities(text)

    print(
        json.dumps(
            entities,
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
