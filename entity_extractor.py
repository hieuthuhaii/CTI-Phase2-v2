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

DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+"
    r"(?:com|net|org|io|co|gov|edu|ru|cn|vn|uk|biz|info)\b",
    re.IGNORECASE,
)

# Strict IPv4 (0-255 for each octet).
IPV4_PATTERN = re.compile(
    r"\b"
    r"(?:"
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    r"\."
    r"){3}"
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    r"\b"
)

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
        }

    domains = _findall(
        DOMAIN_PATTERN,
        text,
    )

    ips = _findall(
        IPV4_PATTERN,
        text,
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
        "hashes": {
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
        },
        "registry_keys": registry_keys,
        "file_names": file_names,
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
