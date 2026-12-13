"""
Dynamic-batch CTI extraction -> deterministic STIX draft.

Flow:
  metadata LLM call
  -> dynamic ATT&CK batches (default 5 candidates/call)
  -> strict grounding validation
  -> deterministic STIX draft

No code path hardcodes 29 candidates. Python never invents ATT&CK evidence.
If a supported technique lacks grounded evidence, it is rejected.  When the
model returns an evidence passage that is already verbatim from the report but
longer than EVIDENCE_MAX_WORDS, Python may shorten it to a contiguous verbatim
span from that SAME model evidence; it never searches the report to manufacture
missing ATT&CK evidence.

A small set of conservative negative semantic guards blocks known noun-match or
neighbor-technique confusions (for example, "download a DLL" is not
automatically T1574.001).

Each ATT&CK batch also preserves candidate-specific retrieval_evidence and
retrieval provenance from rag.py.  These fields are locator hints only: the CTI
report remains the sole source of truth and final evidence must still be a
verbatim report passage.

If Qwen marks a technique supported=true but paraphrases its evidence, Python may
fall back to that SAME candidate's retrieval_evidence only under strict
conditions: the retrieval evidence must itself be an exact report passage, must
not contain RAG truncation ellipses, must preserve any literal utility/interpreter
anchor, and must pass all technique-specific semantic guards. This fallback only
canonicalizes evidence; it never changes supported=false to true and never
searches the report for a new ATT&CK justification.
"""

import copy
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from entity_extractor import extract_entities, refang
from stix_profile import MITRE_IDENTITY_ID

BASE_DIR = Path(__file__).resolve().parent

META_PROMPT_FILE = Path(
    os.getenv("EXTRACT_META_PROMPT_FILE", str(BASE_DIR / "prompt_extract_meta.txt"))
)
ATTACK_PROMPT_FILE = Path(
    os.getenv("ATTACK_BATCH_PROMPT_FILE", str(BASE_DIR / "prompt_attack_batch.txt"))
)

ATTACK_BATCH_SIZE = int(os.getenv("ATTACK_BATCH_SIZE", "5"))
ATTACK_BATCH_RETRIES = int(os.getenv("ATTACK_BATCH_RETRIES", "1"))
MIN_EVIDENCE_CHARS = int(os.getenv("MIN_EVIDENCE_CHARS", "12"))
EVIDENCE_MAX_WORDS = int(os.getenv("EVIDENCE_MAX_WORDS", "20"))

# EXPERIMENTAL report passage hints (locator only, never proof).
# Disabled by default so baseline/RAG-reranking experiments measure retrieval
# quality without a second candidate-conditioned scan over the whole report.
# When explicitly enabled, Python lists up to PASSAGE_HINT_LIMIT verbatim report
# passages lexically/semantically related to each candidate. The model still
# decides supported=true/false and must still copy grounded evidence.
PASSAGE_HINTS = os.getenv("ATTACK_PASSAGE_HINTS", "0").lower() not in ("0", "false", "no")
PASSAGE_HINT_LIMIT = int(os.getenv("ATTACK_PASSAGE_HINT_LIMIT", "2"))
# EXPERIMENTAL evidence repair. Disabled by default for clean RAG evaluation.
# When explicitly enabled and Qwen already says supported=true, a failing
# evidence passage may be replaced only by a grounded, guard-passing passage for
# THAT candidate. It never changes supported=false to true.
HINT_EVIDENCE_REPAIR = os.getenv("ATTACK_HINT_EVIDENCE_REPAIR", "0").lower() not in ("0", "false", "no")

# Verification fixes from results/RESULTS_llm_stage_analysis.md (on by default;
# set to 0 to reproduce the e2e v1 behaviour).
#   EVIDENCE_WINDOW  model evidence that is not verbatim AS A WHOLE may still be
#                    used through its longest verbatim contiguous window of at
#                    least EVIDENCE_WINDOW_MIN_WORDS words.  The window is text the
#                    model wrote and the report contains; nothing is invented.
#   T1105_VERB_GUARD the T1105 guard requires only an inbound-transfer verb
#                    ("retrieve another malware" is ingress), not also a
#                    remote-source word.
#   RESDEV_GUARD     T1587.001 / T1588.001 / T1588.002 require evidence of
#                    developing or acquiring the capability; using malware or a
#                    tool is not evidence of Resource Development.
EVIDENCE_WINDOW = os.getenv("ATTACK_EVIDENCE_WINDOW", "1").lower() not in ("0", "false", "no")
EVIDENCE_WINDOW_MIN_WORDS = int(os.getenv("ATTACK_EVIDENCE_WINDOW_MIN_WORDS", "8"))
T1105_VERB_GUARD = os.getenv("ATTACK_T1105_VERB_GUARD", "1").lower() not in ("0", "false", "no")
RESDEV_GUARD = os.getenv("ATTACK_RESDEV_GUARD", "1").lower() not in ("0", "false", "no")
#   CLEAN_GUARDS     reject (never add) techniques whose evidence cannot show them:
#                    - an OS-specific technique for an OS the report never mentions
#                      (ATT&CK x_mitre_platforms; e.g. a macOS Launch Agent in a
#                      Windows-only report);
#                    - evidence that is only IoC-table rows (an indicator value is
#                      not a behaviour);
#                    - a sub-technique failing its parent's guard (T1584.001);
#                    - techniques defined by one mechanism whose evidence never names
#                      it (Windows Command Shell without cmd, COM without COM, ...).
CLEAN_GUARDS = os.getenv("ATTACK_CLEAN_GUARDS", "1").lower() not in ("0", "false", "no")
ATTACK_DATA_FILE = Path(os.getenv("ATTACK_DATA_FILE", str(BASE_DIR / "enterprise-attack-18.1.json")))
# Embed MITRE's own attack-pattern objects (id, created/modified, description, references)
# instead of a pipeline-made copy; 0 restores the copy (name + ATT&CK id + URL).
OFFICIAL_ATTACK = os.getenv("STIX_OFFICIAL_ATTACK", "1").lower() not in ("0", "false", "no")

DEBUG_DIR = Path(os.getenv("EXTRACT_DEBUG_DIR", str(BASE_DIR / "debug")))
EXTRACT_DUMP_FILE = os.getenv(
    "EXTRACT_DUMP_FILE", str(DEBUG_DIR / "last_extraction.json")
)

GENERIC_NAMES = {
    "payload", "malware", "loader", "dropper", "downloader", "trojan",
    "backdoor", "stealer", "ransomware", "botnet", "implant", "attacker",
    "attackers", "adversary", "threat actor", "the malware", "the payload",
    "the loader", "the attacker", "virus", "worm", "rat", "campaign",
    "malicious file", "script",
}
# A proposed name built only from descriptive words ("signed rootkit", "unknown threat actor",
# "new Chinese APT group") describes an entity the report leaves unnamed.
_GENERIC_NAME_WORDS = {
    "unknown", "unidentified", "unnamed", "unattributed", "new", "newly", "novel", "signed",
    "unsigned", "custom", "malicious", "generic", "suspicious", "legitimate", "fake", "the", "a",
    "an", "this", "that", "its", "our", "first", "second", "third", "final", "stage", "initial",
    "threat", "actor", "actors", "group", "groups", "attacker", "attackers", "adversary",
    "adversaries", "operator", "operators", "hacker", "hackers", "apt", "cluster", "activity",
    "campaign", "campaigns", "operation", "malware", "rootkit", "rootkits", "loader", "loaders",
    "dropper", "droppers", "downloader", "trojan", "trojans", "backdoor", "stealer", "infostealer",
    "ransomware", "botnet", "bot", "implant", "payload", "payloads", "rat", "worm", "virus",
    "driver", "drivers", "kernel", "module", "modules", "plugin", "script", "sample", "samples",
    "file", "binary", "executable", "tool", "tools", "framework", "variant", "version",
    "state", "sponsored", "nation", "chinese", "russian", "iranian", "korean", "north",
    "cybercriminal", "cybercriminals", "criminal", "criminals", "gang", "crew",
}


def generic_entity_name(name: str) -> bool:
    words = re.findall(r"[a-z0-9]+", (name or "").lower())
    return bool(words) and all(word in _GENERIC_NAME_WORDS for word in words)


FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "lnk", "msi", "zip", "rar", "7z", "jar", "scr", "hta", "doc", "docx",
    "xls", "xlsx", "pdf", "iso", "tmp", "dat", "bin", "node",
}
# Vendor detection names: "Trojan.Win32.STOP.EL", "Backdoor.MSIL.DNRAT.A", "Trojan:Win32/Emotet.A".
_DETECTION_NAME_RE = re.compile(
    r"^(?:Trojan|TrojanSpy|TrojanDownloader|TrojanDropper|TrojanPSW|Backdoor|Worm|Virus|Ransom"
    r"|HackTool|PUA|PUP|Adware|Exploit|Spyware|Riskware|Coinminer|Rootkit)[.:/]\w+[./][\w.!/-]+$",
    re.IGNORECASE,
)
BENIGN_DOMAINS = {
    "google.com", "youtube.com", "microsoft.com", "windows.com", "github.com",
    "mediafire.com", "dropbox.com", "drive.google.com", "onedrive.live.com",
}
ALLOWED_LINKS = {
    ("malware", "malware"): "drops",
    ("threat-actor", "malware"): "uses",
    ("campaign", "malware"): "uses",
    ("threat-actor", "campaign"): "attributed-to",
}
LAST_EXTRACTION: Dict[str, Any] = {}


# ============================================================
# BASIC HELPERS
# ============================================================

def _validate_config() -> None:
    if ATTACK_BATCH_SIZE <= 0:
        raise ValueError("ATTACK_BATCH_SIZE must be > 0")
    if ATTACK_BATCH_RETRIES < 0:
        raise ValueError("ATTACK_BATCH_RETRIES must be >= 0")


def _norm(text: Any) -> str:
    text = str(text or "")
    text = (
        text.replace("\u201c", '"').replace("\u201d", '"')
        .replace("\u2018", "'").replace("\u2019", "'")
        .replace("\u2013", "-").replace("\u2014", "-")
        .replace("\u00a0", " ")
    )
    return re.sub(r"\s+", " ", text).strip().lower()


def occurs_in(snippet: str, haystack_norm: str, *, min_chars: int = 1) -> bool:
    value = _norm(snippet).strip(" .\u2026\"'")
    value = re.sub(r"^\.{3}|\.{3}$", "", value).strip(" .\"'")
    return len(value) >= min_chars and value in haystack_norm


def evidence_word_count(text: Any) -> int:
    return len(str(text or "").strip().split())


def looks_like_file_name(value: str) -> bool:
    match = re.search(r"\.([A-Za-z0-9]{1,5})$", value.strip())
    return bool(match) and match.group(1).lower() in FILE_EXTENSIONS and "/" not in value


_SOURCE_LINE_RE = re.compile(
    r"^[\s\-*]*(?:\*\*)?(?:source[_ ]url|url|source)(?:\*\*)?\s*:\s*(?:\*\*)?\s*(https?://\S+)",
    re.IGNORECASE | re.MULTILINE,
)


def _host(value: str) -> str:
    text = refang(str(value or "")).strip().lower()
    text = re.sub(r"^[a-z]+://", "", text).split("/")[0].split(":")[0]
    return text[4:] if text.startswith("www.") else text


def publisher_hosts(report_text: str) -> set:
    """Hosts of the report's own source/URL header lines: the publisher, never an IoC."""
    return {_host(url) for url in _SOURCE_LINE_RE.findall(report_text or "")}


_SOURCE_NAME_RE = re.compile(
    r"^[\s\-*]*(?:\*\*)?source(?:\*\*)?\s*:\s*(?:\*\*)?\s*(?!https?://)([^\n*]+?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)


def report_source(report_text: str) -> Dict[str, str]:
    """Source link of the report from its header lines: {"url": ..., "name": ...} or {}."""
    urls = _SOURCE_LINE_RE.findall(report_text or "")
    if not urls:
        return {}
    url = refang(urls[0]).rstrip(".,;)")
    names = _SOURCE_NAME_RE.findall(report_text or "")
    return {"url": url, "name": names[0].strip() if names else _host(url)}


_C2_CUE_RE = re.compile(r"\b(?:C&C|C2|CnC|command[- ]and[- ]control)\b", re.IGNORECASE)
_IOC_TYPE_CELL_RE = re.compile(
    r"^\s*(?:sha-?(?:1|256|512)|md5|hash(?:es)?|domains?(?: names?)?|ips?(?:v4|v6)?(?: address(?:es)?)?"
    r"|urls?|uris?|hostnames?)\s*$",
    re.IGNORECASE,
)
IOC_CONTEXT_LINES = 3
# The heading may carry a short qualifier: "Indicators of Compromise (IOCs) – Spyder Loader",
# "IOCs for RustyBuer", "Technical Indicators", "Host and Network-based Indicators".  The qualifier holds no sentence punctuation, so prose is not a heading.
_IOC_HEADING_RE = re.compile(
    r"^[\s#*]*(?:indicators?\s+of\s+compromise|iocs?"
    r"|(?:technical|host(?:\s+and\s+network)?(?:-based)?|network(?:-based)?)\s+indicators)(?:\s*\(\s*iocs?\s*\))?"
    r"(?:\s*[-–—:]\s*[^.!?|]{1,60}?|\s+(?:for|from|related\s+to)\s+[^.!?|]{1,60}?)?\s*:?[\s*]*$",
    re.IGNORECASE,
)
# Inside an IoC section, a short sub-heading naming an observable type ("Domains and URLs",
# "SHA-256 hashes", "C&C servers") or a line holding a single observable keeps the section open.
_IOC_SUBHEADING_RE = re.compile(
    r"^[\s#*]*(?:(?:file\s+)?(?:sha-?(?:1|256|512)|md5)?\s*(?:hash(?:es)?|sha-?(?:1|256|512)|md5)"
    r"|(?:domains?|urls?|ips?(?:\s+address(?:es)?)?|hostnames?|c&c|c2)"
    r"(?:\s*(?:,|and|&|/)\s*(?:domains?|urls?|ips?(?:\s+address(?:es)?)?|hostnames?))*"
    r"(?:\s+servers?)?)\s*:?[\s*]*$",
    re.IGNORECASE,
)
_OBSERVABLE_TOKEN = r"(?:[0-9a-fA-F]{32,128}|\S*(?:\.|\[\.\]|\(\.\))\S*)"
# A line of observables only: one per line or several ("<sha256> <sha256>", "a.com, b.com").
_BARE_OBSERVABLE_RE = re.compile(
    rf"^\s*(?:[-*•]\s*)?{_OBSERVABLE_TOKEN}(?:[\s,;]+{_OBSERVABLE_TOKEN})*[\s,;]*$"
)
_SPACED_DEFANG_RE = re.compile(r"[ \t]?(\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))[ \t]?", re.IGNORECASE)


def bare_observable_line(line: str):
    """The line holds observables only; "evil [.] com" counts as one observable."""
    return _BARE_OBSERVABLE_RE.match(_SPACED_DEFANG_RE.sub(r"\1", line or ""))


# One-cell-per-line tables ("SHA-256 |", "PrivateLoader |", "<hash> |", "Trojan.Win32.X |"):
# column headers and vendor detection names are not row labels.
_IOC_HEADER_CELL_RE = re.compile(
    r"^\s*(?:detection(?:\s+names?)?|detections|file\s*names?|names?|descriptions?|types?|indicators?"
    r"|values?|comments?|notes?|context|tags?|first\s+seen|last\s+seen|sha-?(?:1|256|512)|md5"
    r"|hash(?:es)?|domains?|ips?|urls?|hostnames?|iocs?)\s*$",
    re.IGNORECASE,
)
_DETECTION_LIKE_RE = re.compile(r"^[A-Za-z][\w-]*[._:/][\w.:/!-]+$")
# A short label line inside an IoC section ("BazarCall", "Spyder Loader samples").
_SHORT_LABEL_RE = re.compile(r"^[\s#*]*[A-Za-z][\w&()'’/ -]{0,40}?[\s*:]*$")
# The researchers' own infrastructure (sinkhole, domain they registered) is not an attacker IoC.
_RESEARCHER_CONTROL_RE = re.compile(
    r"\bsinkhol\w*|\bresearcher[- ]controlled\b"
    r"|\bwe\s+(?:were\s+able\s+to\s+|have\s+|then\s+)?(?:register(?:ed)?|took\s+over|take\s+over|seized?)\b",
    re.IGNORECASE,
)
# A domain/IP the report lists as one the malware skips, watches for (victim sites whose
# traffic it hijacks) or as a legitimate service is an observable of the attack, not attacker
# infrastructure.  The cue must sit in the line itself or in the intro line of its list, next
# to a network noun, with no attacker cue (C&C, malicious, redirected to, ...) beside it.
_NON_IOC_CONTEXT_RE = re.compile(
    r"\b(?:exclud\w*|whitelist\w*|allow-?list\w*|ignor\w*|skip(?:s|ped|ping)?|monitored"
    r"|legitimate|benign|victims?'?)\b",
    re.IGNORECASE,
)
_NETWORK_NOUN_RE = re.compile(r"\b(?:domains?|(?:web)?sites?|urls?|hosts?|ips?|addresses|servers?)\b", re.IGNORECASE)
_ATTACKER_CUE_RE = re.compile(
    r"\b(?:C&C|C2|CnC|command[- ]and[- ]control|malicious|attacker\w*|phishing|payloads?"
    r"|redirect(?:ed|s)?\s+to|download(?:ed|s)?\s+from|hosted\s+on|proxy|proxies)\b",
    re.IGNORECASE,
)
# An IoC-table row label naming another component is not the report's only malware.
_OTHER_COMPONENT_RE = re.compile(
    r"\b(?:payloads?|launchers?|packers?|injectors?|shellcode|stage\s*\d*|droppers?|downloaders?"
    r"|plugins?|modules?|stealers?|clippers?|implants?)\b",
    re.IGNORECASE,
)


def _label_cell(cell: str) -> bool:
    """A one-cell table line that names a row group (not a header, observable or detection)."""
    cell = cell.strip()
    return bool(cell) and not (
        _IOC_HEADER_CELL_RE.match(cell) or bare_observable_line(cell)
        or _DETECTION_NAME_RE.match(cell) or (" " not in cell and _DETECTION_LIKE_RE.match(cell))
    )


def _next_nonempty(lines: List[str], index: int) -> str:
    for line in lines[index + 1: index + 4]:
        if line.strip():
            return line
    return ""


def ioc_table_rows(report_text: str) -> Dict[int, str]:
    """
    Table rows under an "Indicators of Compromise" / "IOCs" heading: line index -> row label.
    A row with an empty first cell continues the label of the row above it.  Observable-type
    sub-headings, observable-only lines (plain lists, several hashes per line) and short label
    lines belong to the section too; a sub-heading or label line labels the lines below it.
    Tables flattened to one cell per line ("PrivateLoader |", "|", "<hash> |",
    "Trojan.Win32.STOP.EL |") keep the last label cell as the label of the rows below it.
    """
    lines = (report_text or "").splitlines()
    rows: Dict[int, str] = {}
    index = 0
    while index < len(lines):
        if not _IOC_HEADING_RE.match(lines[index]):
            index += 1
            continue
        index += 1
        label = ""
        while index < len(lines):
            line = lines[index]
            if "|" in line:
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if len([c for c in cells if c]) <= 1:
                    # one-cell-per-line table
                    cell = next((c for c in cells if c), "")
                    if _label_cell(cell):
                        label = cell
                    rows[index] = label
                else:
                    label = cells[0] or label
                    rows[index] = label
            elif _IOC_SUBHEADING_RE.match(line):
                label = line.strip().strip("#*: ")
            elif bare_observable_line(line):
                rows[index] = label
            elif (_SHORT_LABEL_RE.match(line) and len(line.split()) <= 4
                  and ("|" in _next_nonempty(lines, index) or bare_observable_line(_next_nonempty(lines, index))
                       or _IOC_SUBHEADING_RE.match(_next_nonempty(lines, index)))):
                label = line.strip().strip("#*: ")
            elif line.strip():
                break
            index += 1
    return rows


def _lines_with(report_text: str, surfaces: List[str]) -> List[Tuple[int, str]]:
    needles = [s.lower() for s in surfaces if s]
    return [(i, line) for i, line in enumerate((report_text or "").splitlines())
            if any(n in line.lower() for n in needles)]


def researcher_controlled(report_text: str, surfaces: List[str]) -> bool:
    """Every line naming the value says the researchers sinkholed/registered/took it over."""
    hits = _lines_with(report_text, surfaces)
    table_rows = ioc_table_rows(report_text)
    return bool(hits) and all(
        index not in table_rows and _RESEARCHER_CONTROL_RE.search(line) for index, line in hits
    )


def _governing_line(lines: List[str], index: int) -> str:
    """The line itself, or for a list item the intro line above its list."""
    if not _LIST_ITEM_RE.match(lines[index]):
        return lines[index]
    for above in range(index - 1, max(index - LIST_ITEM_MAX_LINES, -1), -1):
        if lines[above].strip() and not _LIST_ITEM_RE.match(lines[above]):
            return lines[above]
    return lines[index]


def listed_as_non_ioc(report_text: str, surfaces: List[str]) -> str:
    """
    The context line when every line naming the value presents it as skipped, watched-for
    (victim) or legitimate rather than attacker infrastructure, otherwise "".
    """
    lines = (report_text or "").splitlines()
    hits = _lines_with(report_text, surfaces)
    table_rows = ioc_table_rows(report_text)
    if not hits or any(index in table_rows for index, _ in hits):
        return ""
    context = ""
    for index, line in hits:
        governing = _governing_line(lines, index)
        if _ATTACKER_CUE_RE.search(line) or _ATTACKER_CUE_RE.search(governing):
            return ""
        if not (_NON_IOC_CONTEXT_RE.search(governing) and _NETWORK_NOUN_RE.search(governing)):
            return ""
        context = context or governing.strip()
    return context


def stated_ioc_line(report_text: str, surfaces: List[str]) -> str:
    """
    The report line that explicitly presents an observable as an IoC, or "":
    an IoC-table row with a cell naming the observable type (SHA-256, Domain, IP,
    URL, ...), a row of a table under an "Indicators of Compromise" heading, or a
    line on / up to IOC_CONTEXT_LINES below a C&C/C2 statement.
    """
    lines = (report_text or "").splitlines()
    table_rows = ioc_table_rows(report_text)
    for index, line in _lines_with(report_text, surfaces):
        if index in table_rows or in_hash_block(lines, index):
            return line
        if "|" in line and any(_IOC_TYPE_CELL_RE.match(cell) for cell in line.split("|")):
            return line
        window = lines[max(index - IOC_CONTEXT_LINES, 0): index + 1]
        if any(_C2_CUE_RE.search(item) for item in window):
            return line
    return ""


_HASH_TYPE_LABEL = r"\b(?:sha-?(?:1|256|512)|md5)\b(?:\s+hash(?:es)?)?\s*(?:[:=(\[–—-]\s*)?"


def labelled_hash_line(report_text: str, surfaces: List[str]) -> str:
    """
    The report line that names a file hash in running text by putting its hash type
    directly in front of it ("This sample (SHA256 <hash>) ...", "SHA-256: <hash>"), or "".
    Such prose sample hashes are IoCs the report states even without an IoC table.
    The label may end the previous line when the text was wrapped ("(SHA256\\n<hash>").
    """
    lines = (report_text or "").splitlines()
    for index, line in _lines_with(report_text, surfaces):
        joined = (lines[index - 1] + " " + line) if index > 0 else line
        for surface in surfaces:
            if re.search(_HASH_TYPE_LABEL + re.escape(surface), joined, re.IGNORECASE):
                return line
    return ""


# ------------------------------------------------------------------ report dates
_MONTHS = {m: i for i, m in enumerate(
    ("january", "february", "march", "april", "may", "june", "july", "august",
     "september", "october", "november", "december"), start=1)}
_MONTHS.update({m[:3]: i for m, i in list(_MONTHS.items())})
_MONTH_RE = r"(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)\.?"
_DATE_PATTERNS = (
    (re.compile(r"\b((?:19|20)\d{2})-(\d{2})-(\d{2})"), ("y", "m", "d")),
    (re.compile(rf"\b{_MONTH_RE}\s+(\d{{1,2}})(?:st|nd|rd|th)?,?\s+((?:19|20)\d{{2}})\b", re.I), ("mon", "d", "y")),
    (re.compile(rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+{_MONTH_RE},?\s+((?:19|20)\d{{2}})\b", re.I), ("d", "mon", "y")),
)
_HEADER_DATE_RE = re.compile(
    r"^[\s\-*]*(?:\*\*)?(?:published|publication date|date)(?:\*\*)?\s*:\s*(?:\*\*)?\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_OBSERVED_CUE_RE = re.compile(r"\b(?:observ\w*|distribut\w*|detected|seen|spotted|first seen)\b", re.IGNORECASE)
_PIPELINE_META_LINE_RE = re.compile(r"\b(?:crawl\w*|retriev\w*|accessed|downloaded)\b", re.IGNORECASE)
_CRAWLED_AT_RE = re.compile(r"^\s*CRAWLED_AT(?:_UTC)?\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _dates_in(text: str) -> List[str]:
    found = []
    for pattern, order in _DATE_PATTERNS:
        for match in pattern.finditer(text or ""):
            parts = dict(zip(order, match.groups()))
            month = int(parts["m"]) if "m" in parts else _MONTHS.get(parts["mon"].lower().rstrip(".")[:3])
            try:
                found.append(datetime(int(parts["y"]), int(month), int(parts["d"]), tzinfo=timezone.utc))
            except (TypeError, ValueError):
                continue
    return [d.strftime("%Y-%m-%dT00:00:00Z") for d in found]


def report_dates(report_text: str) -> Dict[str, str]:
    """
    Dates stated by the report (never the pipeline run time):
      published         header "Published:/Date:" line; otherwise the latest full
                        date in the body (the report cannot predate it; marked
                        published_source="latest-date-in-text")
      observed          earliest date in a line that reports an observation
                        (observed, distributed, detected, seen, ...)
    Lines about crawling/retrieval of the text are ignored.
    """
    text = report_text or ""
    out: Dict[str, str] = {}
    for value in _HEADER_DATE_RE.findall(text):
        dates = _dates_in(value)
        if dates:
            out.update({"published": dates[0], "published_source": "header"})
            break
    body = [line for line in text.splitlines() if not _PIPELINE_META_LINE_RE.search(line)]
    if "published" not in out:
        all_dates = sorted(d for line in body for d in _dates_in(line))
        if all_dates:
            out.update({"published": all_dates[-1], "published_source": "latest-date-in-text"})
    if "published" not in out:
        # No date in the report: the crawl date is a stable upper bound (the report was
        # out by then), unlike the run time, which would make every rebuild a new version.
        crawled = [d for value in _CRAWLED_AT_RE.findall(text) for d in _dates_in(value)]
        if crawled:
            out.update({"published": crawled[0], "published_source": "crawl-date"})
    observed = sorted(d for line in body if _OBSERVED_CUE_RE.search(line) for d in _dates_in(line))
    if observed:
        first = observed[0]
        if "published" not in out or first <= out["published"]:
            out["observed"] = first
    return out


_FAMILY_CUE_RE = re.compile(r"\bfamil(?:y|ies)\b|\bvariants?\b|\bforks?\b|\bstrains?\b|-class\b", re.IGNORECASE)
# right after the name: "CountLoader v4.1", "LockBit version 3.0"
_VERSION_AFTER_NAME_RE = re.compile(r"\s+(?:v\d+(?:\.\d+)*|version\s+\d+(?:\.\d+)*)\b", re.IGNORECASE)
# right after the name: "`Opera` (process name)", "Opera is the disguised name ..."
_INSTANCE_CUE_RE = re.compile(
    r"[`'\"’”]?\s*(?:\(\s*(?:process|file|binary) name\s*\)|is\s+(?:the|a|its)\s+(?:\w+\s+){0,2}name\b)",
    re.IGNORECASE,
)


def malware_is_family(name: str, report_text: str, model_answer: bool) -> Tuple[bool, str]:
    """
    STIX is_family for a named malware object, from what the report says about the name:
      1. the report gives the name to one binary/process ("`Opera` (process name)") -> False
      2. the report calls it a family / variant / fork / strain / "-class", or names
         versions of it ("CountLoader v4.1")                                          -> True
      3. neither: True (a named malware; ``model_answer`` only decides whether it is logged)
    """
    text = report_text or ""
    occurrences = list(re.finditer(rf"(?<!\w){re.escape(name)}(?!\w)", text))
    if any(_INSTANCE_CUE_RE.match(text, m.end()) for m in occurrences):
        return False, "report names one binary/process with it"
    if any(_VERSION_AFTER_NAME_RE.match(text, m.end()) for m in occurrences):
        return True, "report names versions of it"
    for passage in re.split(r"(?<=[.!?])\s+|\n", text):
        if re.search(rf"(?<!\w){re.escape(name)}(?!\w)", passage) and _FAMILY_CUE_RE.search(passage):
            return True, "report describes it as a family/variant/fork/class"
    # A malware the report gives its own name is a family in CTI usage (a named sample is
    # the exception, caught by rule 1); the model's false was mostly a default, not a reading.
    return True, "named malware with no instance/binary statement in the report"


def describe_indicator(entry: Dict[str, Any]) -> str:
    """Role of an IoC for analysts (MISP/Wazuh), built only from its grounded evidence."""
    path, value = entry.get("path", ""), str(entry.get("value", ""))
    if path.startswith("file:hashes"):
        kind = path.split(".", 1)[1].strip("'") + " file hash"
    elif path == "ipv4-addr:value":
        kind = "IPv4 range" if "/" in value else "IPv4 address"
    elif path == "ipv6-addr:value":
        kind = "IPv6 address"
    elif path == "domain-name:value":
        kind = "domain"
    elif path == "url:value":
        kind = "URL"
    else:
        kind = "indicator"
    evidence = str(entry.get("evidence") or "").strip()
    role = "C&C " if _C2_CUE_RE.search(evidence) and not path.startswith("file:hashes") else ""
    owner = f" of {entry['belongs_to']}" if entry.get("belongs_to") else ""
    text = f"{role}{kind}{owner} reported in the source CTI report."
    if evidence:
        text += f' Evidence: "{evidence}"'
    return text[0].upper() + text[1:]


_HASH_CUE_RE = re.compile(r"\b(?:sha-?(?:1|256|512)|md5|hash(?:es)?|ssdeep|imphash)\b", re.IGNORECASE)
HASH_CONTEXT_LINES = 3


def hash_has_context(report_text: str, value: str) -> bool:
    """
    A 32/40/64-hex string is a FILE HASH only where the report says so: a hash cue
    (SHA-256, MD5, hash, ...) on the same line or within the HASH_CONTEXT_LINES
    lines above (list headings, IoC table rows).  Keys, signature-check strings and
    other hex blobs that merely look like hashes are not file IoCs.
    """
    lines = (report_text or "").splitlines()
    table_rows = ioc_table_rows(report_text)   # rows under an "Indicators of Compromise" heading
    needle = value.lower()
    for index, line in enumerate(lines):
        if needle in line.lower():
            if index in table_rows:
                return True
            window = lines[max(index - HASH_CONTEXT_LINES, 0): index + 1]
            if any(_HASH_CUE_RE.search(item) for item in window):
                return True
            header = _table_header(lines, index)
            if header and _HASH_CUE_RE.search(header):
                return True
            if any(_HASH_CUE_RE.search(item) for item in _list_block(lines, index)):
                return True
            if in_hash_block(lines, index) or _file_next_to(line, value):
                return True
            if _flat_table_hash_header(lines, index):
                return True
    return False


_HASH_HEADER_CELL_RE = re.compile(r"^\s*\|?\s*(?:sha-?(?:1|256|512)|md5|(?:file\s+)?hash(?:es)?)\s*\|\s*$", re.IGNORECASE)
FLAT_TABLE_MAX_LINES = 80


def _flat_table_hash_header(lines: List[str], index: int) -> bool:
    """
    A table flattened to one cell per line ("File Name |", "SHA-256 |", "a.iso |", "<hash> |"):
    the hash cell belongs to a table whose header cells, further up the same run of cell
    lines, include a SHA/MD5/hash column.
    """
    if not lines[index].rstrip().endswith("|"):
        return False
    for above in range(index - 1, max(index - FLAT_TABLE_MAX_LINES, -1), -1):
        line = lines[above]
        if "|" not in line:
            return False
        if _HASH_HEADER_CELL_RE.match(line):
            return True
    return False


_FILE_TOKEN = (r"[\w.-]+\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|jar|lnk|scr|hta|msi|doc|docx|docm|xls|xlsx"
               r"|xlsm|rtf|pdf|zip|rar|7z|iso|img|bin|elf|so|apk|dmg)\b")


def _file_next_to(line: str, value: str) -> bool:
    """The hex string labels a named file: "a.exe (<hash>)", "a.exe module (<hash>)", "<hash> - a.exe"."""
    v = re.escape(value)
    return bool(
        re.search(rf"{_FILE_TOKEN}(?:\s+\w+){{0,2}}\s*[(\[:\u2013\u2014-]+\s*{v}", line, re.IGNORECASE)
        or re.search(rf"{v}\s*[)\]]?\s*[:\u2013\u2014-]+\s*{_FILE_TOKEN}", line, re.IGNORECASE)
    )


_BENIGN_FILE_RE = re.compile(r"\b(?:benign|legitimate|clean|non-malicious)\b", re.IGNORECASE)


def listed_as_benign_file(report_text: str, value: str) -> str:
    """Every report line with the hash calls the file benign/legitimate (a DLL side-loading host)."""
    hits = _lines_with(report_text, [value])
    if hits and all(_BENIGN_FILE_RE.search(line) for _, line in hits):
        return hits[0][1]
    return ""


_HEX_TOKEN = r"(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})"
_HASH_ONLY_LINE_RE = re.compile(rf"^\s*(?:[-*•]\s*)?{_HEX_TOKEN}(?:[\s,;|]+{_HEX_TOKEN})*[\s,;|]*$")
HASH_BLOCK_MIN_LINES = 3


def in_hash_block(lines: List[str], index: int) -> bool:
    """
    The line lists hashes and nothing else, as IoC appendices do: several hashes on the line,
    or a run of at least HASH_BLOCK_MIN_LINES hash-only lines.  A lone hex line (a key printed
    after "The RC4 key is:") still needs a hash cue.
    """
    if not _HASH_ONLY_LINE_RE.match(lines[index]):
        return False
    if len(re.findall(_HEX_TOKEN, lines[index])) >= 2:
        return True
    top = bottom = index
    while top > 0 and _HASH_ONLY_LINE_RE.match(lines[top - 1]):
        top -= 1
    while bottom + 1 < len(lines) and _HASH_ONLY_LINE_RE.match(lines[bottom + 1]):
        bottom += 1
    return bottom - top + 1 >= HASH_BLOCK_MIN_LINES


def _table_header(lines: List[str], index: int) -> str:
    """For a markdown table row ("| a | b |"), the first row of its table (the column header)."""
    if not lines[index].lstrip().startswith("|"):
        return ""
    top = index
    while top > 0 and lines[top - 1].lstrip().startswith("|"):
        top -= 1
    return lines[top]


def _list_block(lines: List[str], index: int) -> List[str]:
    """For a list item, its sibling items and the intro line above the list ("- a.exe (sha256:...)")."""
    if not _LIST_ITEM_RE.match(lines[index]):
        return []
    top = bottom = index
    while top > 0 and index - top < LIST_ITEM_MAX_LINES and _LIST_ITEM_RE.match(lines[top - 1]):
        top -= 1
    while bottom + 1 < len(lines) and bottom - index < LIST_ITEM_MAX_LINES and _LIST_ITEM_RE.match(lines[bottom + 1]):
        bottom += 1
    intro = [lines[top - 1]] if top > 0 else []
    return intro + lines[top: bottom + 1]


_HASH_LIKE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def looks_like_ioc_value(name: str, entities: Dict[str, Any]) -> bool:
    """True when a proposed entity NAME is really an observable (hash, IP, extracted IoC)."""
    value = refang(name.strip()).lower()
    if _HASH_LIKE.match(value) or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", value):
        return True
    return value in _ioc_index(entities)


_VERSION_SUFFIX = re.compile(r"\s+v?\d+(?:\.\d+)*[a-z]?$", re.IGNORECASE)


def name_variants(name: Any) -> List[str]:
    """
    Spellings under which an entity may legitimately appear in the report.
    "CountLoader 3.2" is also written "the CountLoader" in the same report.
    """
    full = str(name or "").strip()
    out = [full] if full else []
    stripped = _VERSION_SUFFIX.sub("", full).strip()
    if stripped and stripped != full:
        out.append(stripped)
    return out


def name_in_text(name: Any, text_norm: str) -> bool:
    return any(_norm(v) in text_norm for v in name_variants(name))


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _read_prompt(path: Path, required: Iterable[str]) -> str:
    if not path.exists():
        raise FileNotFoundError(f"Prompt file not found: {path}")
    text = path.read_text(encoding="utf-8").strip()
    missing = [token for token in required if token not in text]
    if missing:
        raise ValueError(f"{path.name} missing placeholders: " + ", ".join(missing))
    return text


def _render(template: str, values: Dict[str, str]) -> str:
    return re.sub(
        r"__[A-Z_]+__",
        lambda m: values.get(m.group(0), m.group(0)),
        template,
    )


def _save_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _save_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


# ============================================================
# CANDIDATES / BATCHES
# ============================================================

def parse_candidates(context: str) -> Dict[str, Dict[str, Any]]:
    """
    Parse compact ATT&CK candidates emitted by rag.py.

    Keep the ATT&CK identity/definition AND the candidate-specific retrieval
    provenance produced by RAG.  retrieval_evidence is only a locator into the
    CTI report; it is never treated by Python as proof that the technique is
    present.  Final ATT&CK evidence must still come from the model and pass the
    normal verbatim-report validator.
    """
    candidates: Dict[str, Dict[str, Any]] = {}

    for raw in (context or "").splitlines():
        line = raw.strip()
        if not line.startswith('{"type":"attack-pattern"'):
            continue

        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        technique_id = str(item.get("technique_id") or "").strip().upper()
        if not technique_id or technique_id in candidates:
            continue

        similarity = item.get("similarity")
        try:
            similarity = float(similarity) if similarity is not None else None
        except (TypeError, ValueError):
            similarity = None

        matched_chunk = item.get("matched_chunk")
        try:
            matched_chunk = int(matched_chunk) if matched_chunk is not None else None
        except (TypeError, ValueError):
            matched_chunk = None

        candidates[technique_id] = {
            "name": str(item.get("name") or "").strip(),
            "definition": str(item.get("definition") or "").strip(),

            # Candidate-specific RAG locator/provenance.
            # Do NOT interpret these fields as proof of ATT&CK support.
            "retrieval_evidence": str(item.get("evidence") or "").strip(),
            "via": str(item.get("via") or "").strip(),
            "matched_chunk": matched_chunk,
            "matched_field": str(item.get("matched_field") or "").strip(),
            "similarity": similarity,
        }

    return candidates


def chunk_candidates(
    candidates: Dict[str, Dict[str, Any]],
    batch_size: int = ATTACK_BATCH_SIZE,
) -> List[Dict[str, Dict[str, Any]]]:
    if batch_size <= 0:
        raise ValueError("batch_size must be > 0")
    items = list(candidates.items())
    return [
        dict(items[i:i + batch_size])
        for i in range(0, len(items), batch_size)
    ]


def _batch_context(batch: Dict[str, Dict[str, Any]]) -> str:
    """
    Serialize one ATT&CK batch for Qwen.

    retrieval_evidence/matched_chunk/via come from rag.py and are supplied only
    to help the model locate the relevant report behavior.  They deliberately
    remain separate from the final `evidence` field the model must return.
    """
    rows = []

    for technique_id, item in batch.items():
        row = {
            "type": "attack-pattern",
            "technique_id": technique_id,
            "name": item.get("name", ""),
            "definition": item.get("definition", ""),

            # RAG locator/provenance -- NOT proof.
            "retrieval_evidence": item.get("retrieval_evidence", ""),
            "via": item.get("via", ""),
            "matched_chunk": item.get("matched_chunk"),
            "matched_field": item.get("matched_field", ""),
            "similarity": item.get("similarity"),
        }
        # Report passages related to this technique -- locator, NOT proof.
        if PASSAGE_HINTS and item.get("report_passages"):
            row["report_passages"] = list(item["report_passages"])
        rows.append(json.dumps(row, ensure_ascii=False, separators=(",", ":")))

    return "\n".join(rows)


# ============================================================
# PROMPTS
# ============================================================

def entities_view(entities: Dict[str, Any]) -> Dict[str, Any]:
    hashes = entities.get("hashes") or {}
    return {
        "domains": list(entities.get("domains") or []),
        "ips": list(entities.get("ips") or []),
        "urls": list(entities.get("urls") or []),
        "md5": list(hashes.get("md5") or []),
        "sha1": list(hashes.get("sha1") or []),
        "sha256": list(hashes.get("sha256") or []),
    }


def build_meta_prompt(*, report_text: str, entities: Dict[str, Any]) -> str:
    template = _read_prompt(
        META_PROMPT_FILE,
        ("__REPORT_TEXT__", "__ENTITIES_JSON__"),
    )
    return _render(template, {
        "__REPORT_TEXT__": report_text.strip(),
        "__ENTITIES_JSON__": json.dumps(
            entities_view(entities), ensure_ascii=False, indent=1
        ),
    })


def known_entities_view(validated_meta: Dict[str, Any]) -> Dict[str, List[str]]:
    return {
        "malware": [x["name"] for x in validated_meta.get("malware", [])],
        "threat_actors": [x["name"] for x in validated_meta.get("threat_actors", [])],
        "campaigns": [x["name"] for x in validated_meta.get("campaigns", [])],
    }


def build_attack_batch_prompt(
    *,
    report_text: str,
    known_entities: Dict[str, List[str]],
    batch: Dict[str, Dict[str, Any]],
) -> str:
    template = _read_prompt(
        ATTACK_PROMPT_FILE,
        (
            "__BATCH_COUNT__", "__BATCH_IDS__", "__KNOWN_ENTITIES_JSON__",
            "__BATCH_CONTEXT__", "__REPORT_TEXT__",
        ),
    )
    ids = list(batch)
    return _render(template, {
        "__BATCH_COUNT__": str(len(ids)),
        "__BATCH_IDS__": ", ".join(ids),
        "__KNOWN_ENTITIES_JSON__": json.dumps(
            known_entities, ensure_ascii=False, indent=1
        ),
        "__BATCH_CONTEXT__": _batch_context(batch),
        "__REPORT_TEXT__": report_text.strip(),
    })


def build_prompt_plan(
    *,
    report_text: str,
    entities: Dict[str, Any],
    context: str,
    batch_size: int = ATTACK_BATCH_SIZE,
) -> Dict[str, Any]:
    candidates = parse_candidates(context)
    attach_report_passages(candidates, report_text)
    batches = chunk_candidates(candidates, batch_size)
    empty_known = {"malware": [], "threat_actors": [], "campaigns": []}
    prompts = [
        build_attack_batch_prompt(
            report_text=report_text,
            known_entities=empty_known,
            batch=batch,
        )
        for batch in batches
    ]
    return {
        "candidate_count": len(candidates),
        "batch_size": batch_size,
        "batch_count": len(batches),
        "candidate_ids": list(candidates),
        "batch_ids": [list(batch) for batch in batches],
        "meta_prompt": build_meta_prompt(report_text=report_text, entities=entities),
        "attack_prompts": prompts,
    }


def render_prompt_plan(plan: Dict[str, Any]) -> str:
    parts = ["================ META PROMPT ================\n", plan["meta_prompt"]]
    for i, prompt in enumerate(plan.get("attack_prompts", []), 1):
        parts += [f"\n\n================ ATTACK BATCH {i} ================\n", prompt]
    return "".join(parts)


# ============================================================
# METADATA VALIDATION
# ============================================================

def _ioc_index(entities: Dict[str, Any]) -> Dict[str, Tuple[str, str]]:
    index: Dict[str, Tuple[str, str]] = {}
    hashes = entities.get("hashes") or {}
    for value in entities.get("domains") or []:
        index[str(value).lower()] = ("domain-name:value", str(value))
    for value in entities.get("ips") or []:
        kind = "ipv6-addr:value" if ":" in str(value) else "ipv4-addr:value"
        index[str(value).lower()] = (kind, str(value))
    for value in entities.get("urls") or []:
        index[str(value).lower()] = ("url:value", str(value))
    for key, path in (
        ("md5", "file:hashes.MD5"),
        ("sha1", "file:hashes.'SHA-1'"),
        ("sha256", "file:hashes.'SHA-256'"),
    ):
        for value in hashes.get(key) or []:
            index[str(value).lower()] = (path, str(value))
    return index


def _report_sentences(report_text: str) -> List[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+", report_text)
    return [p.strip() for p in parts if len(p.strip()) >= MIN_EVIDENCE_CHARS]


def passage_containing(report_text: str, value: str) -> str:
    """IOC-only evidence normalization; never used to decide ATT&CK techniques."""
    needle = _norm(value)
    for sentence in _report_sentences(report_text):
        if needle not in _norm(sentence):
            continue
        words = sentence.split()
        if len(words) <= EVIDENCE_MAX_WORDS:
            return sentence
        for start in range(0, len(words) - EVIDENCE_MAX_WORDS + 1):
            window = " ".join(words[start:start + EVIDENCE_MAX_WORDS])
            if needle in _norm(window):
                return window
        return " ".join(words[:EVIDENCE_MAX_WORDS])
    return ""


def _link_evidence_window(
    evidence: str, source: str, target: str, report_norm: str
) -> str:
    """Shortest-context-preserving <=20-word contiguous span naming both ends."""
    words = evidence.split()
    size = min(EVIDENCE_MAX_WORDS, len(words))
    for start in range(0, len(words) - size + 1):
        window = " ".join(words[start:start + size])
        norm_w = _norm(window)
        if (
            name_in_text(source, norm_w)
            and name_in_text(target, norm_w)
            and occurs_in(window, report_norm, min_chars=MIN_EVIDENCE_CHARS)
        ):
            return window
    return ""


_COMPONENT_WORDS = (
    "loader", "dropper", "driver", "rat", "backdoor", "module", "plugin", "installer",
    "launcher", "injector", "downloader", "rootkit", "stealer", "component",
)
_COMPONENT_LABEL_RE = re.compile(
    r"^\s*(?:\w+\s+){0,2}?(" + "|".join(_COMPONENT_WORDS) + r")s?(?:\s+\w+)?\s*$", re.IGNORECASE
)


def component_owner(labels: List[str], malware_list: List[str], report_text: str) -> str:
    """
    Owner of an IoC whose table label names a component ("Loader", "RAT", "Driver"): the one
    malware the report writes with that component ("NetDooka loader"), else the one malware
    the report calls a framework/toolkit ("NetDooka Framework") -- its parts are its own.
    """
    text = report_text or ""
    for label in labels:
        match = _COMPONENT_LABEL_RE.match(label or "")
        if not match:
            continue
        word = match.group(1)
        named = [m for m in malware_list
                 if re.search(rf"(?<!\w){re.escape(m)}(?:\s+\w+)?\s+{word}s?\b", text, re.IGNORECASE)]
        if len(named) == 1:
            return named[0]
        frameworks = [m for m in malware_list
                      if re.search(rf"(?<!\w){re.escape(m)}\s+(?:framework|toolkit|toolset|suite)\b",
                                   text, re.IGNORECASE)]
        if len(frameworks) == 1:
            return frameworks[0]
    return ""


_ALIAS_CUE_RE = re.compile(
    r"\b(?:also\s+(?:known|referred\s+to|tracked|called|named)\s+as|a\.k\.a\.?|aka)\b", re.IGNORECASE
)


@lru_cache(maxsize=1)
def _attack_alias_index() -> Dict[str, Dict[str, str]]:
    """{"threat_actors"|"malware": {lowercased name or alias: ATT&CK id}} from the local ATT&CK file."""
    index: Dict[str, Dict[str, str]] = {"threat_actors": {}, "malware": {}}
    try:
        data = json.loads(ATTACK_DATA_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return index
    for obj in data.get("objects", []):
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        key = {"intrusion-set": "threat_actors", "malware": "malware", "tool": "malware"}.get(obj.get("type"))
        if not key:
            continue
        for name in [obj.get("name", "")] + list(obj.get("aliases") or obj.get("x_mitre_aliases") or []):
            if name:
                index[key].setdefault(name.lower(), obj["id"])
    return index


def _stated_alias(a: str, b: str, report_text: str) -> bool:
    """One sentence names a, then an alias cue, then b ("TA416 (also referred to as Mustang Panda)")."""
    for sentence in _report_sentences(report_text):
        for x, y in ((a, b), (b, a)):
            ix = sentence.find(x)
            cue = _ALIAS_CUE_RE.search(sentence, ix + len(x)) if ix >= 0 else None
            if cue and sentence.find(y, cue.end()) >= 0:
                return True
    return False


def merge_aliases(out: Dict[str, Any], known: Dict[str, Tuple[str, str]], report_text: str,
                  adjust: Callable[[str, Any, str], None]) -> None:
    """
    Names of one entity become one object with ``aliases``: names ATT&CK lists as aliases of
    one group/software, or that the report itself states as aliases ("also known as", "aka").
    The name the report uses most is kept as ``name``.
    """
    index = _attack_alias_index()
    for key, typ in (("threat_actors", "threat-actor"), ("malware", "malware")):
        rows = out[key]
        if len(rows) < 2:
            continue
        parent = list(range(len(rows)))

        def find(i: int) -> int:
            while parent[i] != i:
                i = parent[i]
            return i

        reasons: List[Tuple[int, int, str]] = []
        for i in range(len(rows)):
            for j in range(i + 1, len(rows)):
                a, b = rows[i]["name"], rows[j]["name"]
                ia, ib = index[key].get(a.lower()), index[key].get(b.lower())
                if ia and ia == ib:
                    why = "ATT&CK lists both as names of one entry"
                elif _stated_alias(a, b, report_text):
                    why = "the report states one is also known as the other"
                else:
                    continue
                parent[find(j)] = find(i)
                reasons.append((i, j, why))
        groups: Dict[int, List[int]] = {}
        for i in range(len(rows)):
            groups.setdefault(find(i), []).append(i)
        if all(len(g) == 1 for g in groups.values()):
            continue

        def mentions(name: str) -> int:
            return len(re.findall(rf"(?<!\w){re.escape(name)}(?!\w)", report_text or ""))

        merged = []
        for members in groups.values():
            first = min(members)
            members.sort(key=lambda i: (-mentions(rows[i]["name"]), i))
            row = dict(rows[members[0]])
            others = [rows[i]["name"] for i in members[1:]]
            if others:
                row["aliases"] = others
                if key == "malware":
                    row["is_family"] = any(rows[i].get("is_family") for i in members)
                for name in others:
                    known[name.lower()] = (typ, row["name"])
                why = "; ".join(sorted({w for i, j, w in reasons if i in members}))
                adjust(key, {"name": row["name"], "aliases": others}, f"aliases merged: {why}")
            merged.append((first, row))
        out[key] = [row for _, row in sorted(merged, key=lambda pair: pair[0])]


def validate_metadata(
    form: Dict[str, Any],
    report_text: str,
    entities: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[Dict[str, str]], List[Dict[str, str]]]:
    report_norm = _norm(report_text)
    rejections: List[Dict[str, str]] = []
    adjustments: List[Dict[str, str]] = []

    def reject(kind: str, item: Any, reason: str) -> None:
        rejections.append({
            "kind": kind,
            "item": json.dumps(item, ensure_ascii=False)[:200],
            "reason": reason,
        })

    def adjust(kind: str, item: Any, action: str) -> None:
        adjustments.append({
            "kind": kind,
            "item": json.dumps(item, ensure_ascii=False)[:200],
            "action": action,
        })

    out: Dict[str, Any] = {
        "report_name": "", "malware": [], "threat_actors": [],
        "campaigns": [], "iocs": [], "links": [],
    }

    title = str(form.get("report_name") or "").strip()
    out["report_name"] = " ".join(title.split()[:12])[:140] if title else ""

    known: Dict[str, Tuple[str, str]] = {}
    unnamed = {"malware": False, "threat_actors": False, "campaigns": False}
    for key, stix_type in (
        ("malware", "malware"),
        ("threat_actors", "threat-actor"),
        ("campaigns", "campaign"),
    ):
        for raw in _as_list(form.get(key)):
            item = raw if isinstance(raw, dict) else {"name": raw}
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            if name.lower() in GENERIC_NAMES or looks_like_file_name(name):
                reject(key, item, "generic word or file name is not a named threat entity")
                unnamed[key] = True
                continue
            if generic_entity_name(name):
                reject(key, item, "only descriptive words: the report leaves this entity unnamed")
                unnamed[key] = True
                continue
            if looks_like_ioc_value(name, entities):
                reject(key, item, "an IoC value (hash, IP, domain) is not a malware/actor/campaign name")
                continue
            if _DETECTION_NAME_RE.match(name):
                reject(key, item, "an antivirus detection name (Trojan.Win32.X.A) is not a malware family name")
                continue
            if len(name) < 2 or name not in report_text:
                reject(key, item, "name does not occur in report with exact spelling")
                continue
            if name.lower() in known:
                continue
            known[name.lower()] = (stix_type, name)
            row: Dict[str, Any] = {"name": name}
            if stix_type == "malware":
                answer = item.get("is_family") if isinstance(item.get("is_family"), bool) else False
                row["is_family"], basis = malware_is_family(name, report_text, answer)
                if row["is_family"] != answer:
                    adjust(key, item, f"is_family set to {row['is_family']}: {basis}")
            out[key].append(row)

    merge_aliases(out, known, report_text, adjust)

    malware_names = {
        name for typ, name in known.values() if typ == "malware"
    }

    # Register version-less aliases ("CountLoader 3.2" -> "CountLoader") only
    # after every real entity is known, so an alias never shadows a real name.
    for typ, name in list(known.values()):
        for variant in name_variants(name)[1:]:
            known.setdefault(variant.lower(), (typ, name))

    def resolve(raw: Any) -> str:
        key = str(raw or "").strip().lower()
        return known[key][1] if key in known else ""

    ioc_index = _ioc_index(entities)
    defanged_forms = entities.get("defanged_forms") or {}
    seen_iocs = set()

    for raw in _as_list(form.get("iocs")):
        item = raw if isinstance(raw, dict) else {"value": raw}
        value = str(item.get("value") or "").strip()
        # "47.253.138[.]43" and "47.253.138.43" are the same IoC; the index holds
        # refanged values, which are also what the STIX pattern must contain.
        match = ioc_index.get(refang(value).lower())
        if match is None:
            reject("iocs", item, "value is not an extracted domain/IP/URL/hash")
            continue

        path, original = match
        if path == "domain-name:value" and original.lower().lstrip("www.") in BENIGN_DOMAINS:
            reject("iocs", item, "generic hosting/platform domain is not accepted as IOC")
            continue
        if path in ("domain-name:value", "url:value") and _host(original) in publisher_hosts(report_text):
            reject("iocs", item, "the report publisher's own domain/URL is not an IOC")
            continue
        if path.startswith("file:hashes") and not hash_has_context(report_text, original):
            reject("iocs", item, "hex string is not described as a file hash in the report (no SHA/MD5/hash context)")
            continue
        benign = listed_as_benign_file(report_text, original) if path.startswith("file:hashes") else ""
        if benign:
            reject("iocs", item, f"the report calls this file benign/legitimate: {benign[:100]}")
            continue

        # The report may write the IoC defanged: ground evidence on any surface form.
        surfaces = [original] + [s for s in defanged_forms.get(original.casefold(), []) if s != original]
        if researcher_controlled(report_text, surfaces):
            reject("iocs", item, "researcher-controlled infrastructure (sinkhole/registered by the researchers), not an attacker IoC")
            continue
        non_ioc = "" if path.startswith("file:hashes") else listed_as_non_ioc(report_text, surfaces)
        if non_ioc:
            reject("iocs", item, f"the report lists it as skipped/victim/legitimate, not attacker infrastructure: {non_ioc[:100]}")
            continue
        evidence = str(item.get("evidence") or "").strip()
        usable = (
            evidence
            and evidence_word_count(evidence) <= EVIDENCE_MAX_WORDS
            and occurs_in(evidence, report_norm, min_chars=MIN_EVIDENCE_CHARS)
            and any(_norm(s) in _norm(evidence) for s in surfaces)
        )
        if not usable:
            evidence = next((p for p in (passage_containing(report_text, s) for s in surfaces) if p), "")
            if not evidence:
                reject("iocs", item, "IOC has no grounded report passage")
                continue
            adjust("iocs", item, "IOC kept; evidence normalized from report")

        raw_owner = str(item.get("belongs_to") or "").strip()
        owner = resolve(raw_owner)
        if raw_owner and (not owner or owner not in malware_names):
            owner = ""
            adjust("iocs", item, "IOC kept; invalid belongs_to removed")
        elif owner and not name_in_text(owner, _norm(evidence)):
            owner = ""
            adjust("iocs", item, "IOC kept; ungrounded belongs_to removed")

        if original.lower() in seen_iocs:
            continue
        seen_iocs.add(original.lower())
        out["iocs"].append({
            "path": path, "value": original,
            "belongs_to": owner, "evidence": evidence,
        })

    # IoCs the REPORT presents as IoCs (IoC-table row naming the type, or C&C
    # context) but the model omitted.  Same exclusions as model-proposed IoCs.
    publisher = publisher_hosts(report_text)
    for path, original in list(ioc_index.values()):
        if original.lower() in seen_iocs:
            continue
        surfaces = [original] + [s for s in defanged_forms.get(original.casefold(), []) if s != original]
        stated = stated_ioc_line(report_text, surfaces) or (
            path.startswith("file:hashes") and labelled_hash_line(report_text, surfaces))
        if not stated or researcher_controlled(report_text, surfaces):
            continue
        if not path.startswith("file:hashes") and listed_as_non_ioc(report_text, surfaces):
            continue
        if path == "domain-name:value" and original.lower().lstrip("www.") in BENIGN_DOMAINS:
            continue
        if path in ("domain-name:value", "url:value") and _host(original) in publisher:
            continue
        if path.startswith("file:hashes") and (
            not hash_has_context(report_text, original) or listed_as_benign_file(report_text, original)
        ):
            continue
        evidence = next((p for p in (passage_containing(report_text, s) for s in surfaces) if p), "")
        if not evidence:
            continue
        seen_iocs.add(original.lower())
        out["iocs"].append({"path": path, "value": original, "belongs_to": "", "evidence": evidence})
        adjust("iocs", {"value": original},
               "IOC added: the report presents it as an IoC (IoC table / C&C context) but the model omitted it")

    # Owner of IoCs without one: the single malware named on the IoC's own line(s) or
    # IoC-table row label, otherwise the report's only malware -- unless the row label
    # names another component (payload, launcher, stage N, ...).  Never guessed in
    # multi-malware reports.
    malware_list = [m["name"] for m in out["malware"]]
    table_rows = ioc_table_rows(report_text)
    for ioc in out["iocs"]:
        if ioc["belongs_to"] or not malware_list:
            continue
        surfaces = [ioc["value"]] + defanged_forms.get(ioc["value"].casefold(), [])
        hits = _lines_with(report_text, surfaces)
        labels = [table_rows[i] for i, _ in hits if i in table_rows]
        lines = [_norm(line) for _, line in hits] + [_norm(label) for label in labels]
        named = [m for m in malware_list if any(name_in_text(m, line) for line in lines)]
        component = component_owner(labels, malware_list, report_text) if not named else ""
        if len(named) == 1:
            ioc["belongs_to"], why = named[0], "the IoC's own report line names it"
        elif component:
            ioc["belongs_to"], why = component, "its IoC-table label is a component the report ascribes to it"
        elif len(named) == 0 and any(_OTHER_COMPONENT_RE.search(label) for label in labels):
            continue
        elif len(malware_list) == 1 and not unnamed["malware"]:
            # Not when the model also named a malware we rejected as unnamed ("signed
            # rootkit"): the IoCs may be that one's, and the named one only a comparison.
            ioc["belongs_to"], why = malware_list[0], "the report names a single malware"
        else:
            continue
        adjust("iocs", {"value": ioc["value"]}, f"IOC linked to {ioc['belongs_to']}: {why}")

    for raw in _as_list(form.get("links")):
        if not isinstance(raw, dict):
            continue
        source, target = resolve(raw.get("source")), resolve(raw.get("target"))
        rel = str(raw.get("relationship") or "").strip().lower()
        evidence = str(raw.get("evidence") or "").strip()
        if not source or not target or source == target:
            reject("links", raw, "link endpoint missing, unknown, or identical")
            continue
        pair = (known[source.lower()][0], known[target.lower()][0])
        if ALLOWED_LINKS.get(pair) != rel:
            reject("links", raw, f"'{rel}' not allowed for {pair[0]} -> {pair[1]}")
            continue
        evidence = _strip_wrapping_quotes(evidence)
        if not occurs_in(evidence, report_norm, min_chars=MIN_EVIDENCE_CHARS):
            reject("links", raw, "evidence is not a verbatim report passage")
            continue
        if evidence_word_count(evidence) > EVIDENCE_MAX_WORDS:
            window = _link_evidence_window(evidence, source, target, report_norm)
            if not window:
                reject(
                    "links", raw,
                    "evidence exceeds 20 words and no <=20-word verbatim span "
                    "names both endpoints",
                )
                continue
            adjust("links", raw, "link kept; evidence shortened to a <=20-word verbatim span")
            evidence = window
        norm_ev = _norm(evidence)
        if not name_in_text(source, norm_ev) or not name_in_text(target, norm_ev):
            reject("links", raw, "evidence does not name both endpoints")
            continue
        if any(
            x["source"] == source and x["target"] == target and x["relationship"] == rel
            for x in out["links"]
        ):
            continue
        out["links"].append({
            "source": source, "target": target, "relationship": rel,
            "evidence": evidence, "source_type": pair[0], "target_type": pair[1],
        })

    out["_known"] = known
    return out, rejections, adjustments


# ============================================================
# ATT&CK VALIDATION
# ============================================================

_ANCHOR_STOP = {
    "the", "and", "for", "with", "that", "this", "from", "have", "has",
    "had", "are", "was", "were", "been", "can", "may", "also", "such",
    "into", "which", "their", "them", "they", "its", "use", "used",
    "uses", "using", "other", "than", "then", "when", "where", "will",
    "would", "could", "should", "not", "but", "any", "all", "one", "via",
    "per", "each", "adversary", "adversaries", "attacker", "attackers",
    "malicious", "malware", "exe", "dll", "com", "windows", "system",
    "files", "file", "execution", "execute", "code",
}


def _anchor_tokens(text: Any) -> set:
    tokens = set()
    for token in re.findall(
        r"[a-z0-9]+(?:[._-][a-z0-9]+)*", str(text or "").lower()
    ):
        for part in ({token} | set(re.split(r"[._-]", token))):
            if len(part) > 3 and part.endswith("s") and not part.endswith("ss"):
                part = part[:-1]
            if len(part) >= 3 and part not in _ANCHOR_STOP:
                tokens.add(part)
    return tokens


def technique_literal_anchors(name: str, definition: str) -> set:
    name_tokens = _anchor_tokens(name)
    anchors = set()
    for exe in re.findall(r"\b([a-z0-9_.-]+)\.exe\b", str(definition or "").lower()):
        anchors.update(_anchor_tokens(exe) & name_tokens)
    if len(name_tokens) == 1:
        token = next(iter(name_tokens))
        if token in _anchor_tokens(definition):
            anchors.add(token)
    return anchors



# Conservative negative guards for techniques whose ATT&CK names/definitions can
# be satisfied by a superficial noun match. These rules NEVER mark a technique
# supported and NEVER invent evidence; they only reject supported=true when the
# model's verbatim evidence does not show the defining behavior.
#
# Keep this list small and behavior-oriented. It exists to block known confusions
# such as "a DLL was downloaded" => T1574.001 or "a scheduled task was created"
# => T1543.003 Windows Service.
ATTACK_BEHAVIOR_GUARDS: Dict[str, Dict[str, Any]] = {
    "T1574.001": {
        "label": "DLL hijacking / DLL load-path abuse",
        "required_any": (
            r"\bhijack(?:ed|ing)?\b",
            r"\bside[- ]?load(?:ed|ing)?\b",
            r"\bsearch[- ]?order\b",
            r"\bphantom\s+dll\b",
            r"\bdll\s+(?:replacement|planting|preload(?:ing)?)\b",
            r"\b(?:replace(?:d|ment)?|plant(?:ed|ing)?|preload(?:ed|ing)?)\b.{0,60}\bdll\b",
            r"\blegitimate\b.{0,80}\b(?:load|loads|loaded|loading)\b.{0,80}\bdll\b",
            r"\bdll\b.{0,80}\b(?:load|loads|loaded|loading)\b.{0,80}\blegitimate\b",
        ),
        "reason": (
            "T1574.001 requires DLL hijacking/load-path abuse; merely downloading "
            "or executing a DLL is insufficient"
        ),
    },
    "T1543.003": {
        "label": "Windows Service",
        "required_any": (
            r"\bwindows\s+service\b",
            r"\bservice\s+(?:create|created|creation|install|installed|installation|"
            r"modify|modified|modification|start|started|starting|execute|executed)\b",
            r"\b(?:create|created|install|installed|modify|modified|start|started)\b"
            r".{0,60}\bservice\b",
            r"\bsc(?:\.exe)?\b",
            r"\bservices\.exe\b",
            r"\bservice\s+control\s+manager\b",
        ),
        "reason": (
            "T1543.003 requires Windows service behavior; scheduled-task evidence "
            "does not demonstrate a Windows service"
        ),
    },
    "T1204.002": {
        "label": "User Execution: Malicious File",
        "required_any": (
            r"\buser\b.{0,50}\b(?:open|opened|opening|run|ran|execute|executed|"
            r"launch|launched|click|clicked|double[- ]?click)\w*\b",
            r"\b(?:victim|recipient)\b.{0,50}\b(?:open|opened|run|execute|executed|"
            r"launch|launched|click|clicked|double[- ]?click)\w*\b",
            r"\bdouble[- ]?click(?:ed|ing)?\b",
            r"\bopened\s+(?:the\s+)?(?:file|attachment|document|installer)\b",
        ),
        "reason": (
            "T1204.002 requires user-driven execution of a malicious file; the "
            "mere presence or automatic execution of a file is insufficient"
        ),
    },

    # T1102 is not simply "downloaded from the web".  Require both an external
    # web-service concept and communication/C2/relay behavior in the SAME
    # evidence span.
    "T1102": {
        "label": "Web Service",
        "required_all_groups": (
            (
                r"\bweb\s+service\b",
                r"\b(?:telegram|discord|slack|twitter|x\.com|github|dropbox|"
                r"google\s+drive|onedrive|pastebin|mediafire)\b",
                r"\b(?:api|cloud|social\s+media)\s+service\b",
            ),
            (
                r"\b(?:c2|c&c|command[- ]and[- ]control|command\s+and\s+control)\b",
                r"\b(?:relay|relaying|beacon|beaconing|communicat(?:e|es|ed|ing|ion)|"
                r"receive\s+commands?|send\s+commands?|exfiltrat(?:e|es|ed|ing|ion))\b",
            ),
        ),
        "reason": (
            "T1102 requires use of an external web service for C2/relay/"
            "communications; a URL, remote server, or ordinary download alone "
            "is insufficient"
        ),
    },

    # T1055.001 specifically requires DLL injection into a process.  Loading,
    # executing, replacing, or mentioning a DLL is not enough.
    "T1055.001": {
        "label": "Dynamic-link Library Injection",
        "required_any": (
            r"\binject(?:s|ed|ing|ion)?\b.{0,80}\b(?:dll|dynamic[- ]link\s+library)\b",
            r"\b(?:dll|dynamic[- ]link\s+library)\b.{0,80}\binject(?:s|ed|ing|ion)?\b",
            r"\bload(?:s|ed|ing)?\b.{0,80}\b(?:dll|dynamic[- ]link\s+library)\b"
            r".{0,80}\binto\b.{0,40}\bprocess\b",
            r"\bprocess\b.{0,80}\bload(?:s|ed|ing)?\b.{0,80}"
            r"\b(?:dll|dynamic[- ]link\s+library)\b",
        ),
        "reason": (
            "T1055.001 requires DLL injection/loading into a process; merely "
            "loading, executing, replacing, or mentioning a DLL is insufficient"
        ),
    },

    # technique_literal_anchors() already catches msiexec in normal cases, but
    # keep an explicit guard so this neighboring-technique confusion remains
    # auditable even if candidate metadata changes.
    "T1218.007": {
        "label": "Msiexec",
        "required_any": (
            r"\bmsiexec(?:\.exe)?\b",
        ),
        "reason": (
            "T1218.007 requires explicit msiexec/msiexec.exe behavior; LNK, "
            "removable-media, mshta, or generic installer evidence is insufficient"
        ),
    },

    # T1105 requires an actual inbound transfer from an external/remote source.
    # A distribution site, URL mention, or generic deployment statement alone
    # does not demonstrate Ingress Tool Transfer.
    "T1105": {
        "label": "Ingress Tool Transfer",
        "required_all_groups": (
            (
                r"\bdownload(?:s|ed|ing)?\b",
                r"\bfetch(?:es|ed|ing)?\b",
                r"\bretriev(?:e|es|ed|ing)\b",
                r"\btransfer(?:s|red|ring)?\b",
                r"\bpull(?:s|ed|ing)?\b",
            ),
            (
                r"\bremote\b",
                r"\bexternal\b",
                r"\burl\b",
                r"https?://",
                r"\bserver\b",
                r"\bcdn\b",
                r"\bdomain\b",
                r"\binternet\b",
                r"\bnetwork\b",
            ),
        ),
        "reason": (
            "T1105 requires an inbound file/tool transfer from an external or "
            "remote source; a distribution site, URL mention, or generic "
            "deployment statement alone is insufficient"
        ),
    },

    # T1584 means compromise/control of third-party infrastructure, not merely
    # compromised accounts or content posted by those accounts.
    "T1584": {
        "label": "Compromise Infrastructure",
        "required_all_groups": (
            (
                r"\bcompromis(?:e|es|ed|ing)\b",
                r"\bhijack(?:s|ed|ing)?\b",
                r"\btake(?:s|n)?\s+over\b",
                r"\bcommandeer(?:s|ed|ing)?\b",
                r"\bunauthori[sz]ed\s+(?:control|access)\b",
            ),
            (
                r"\binfrastructure\b",
                r"\bserver(?:s)?\b",
                r"\bvps\b",
                r"\bvirtual\s+private\s+server(?:s)?\b",
                r"\bdomain(?:s)?\b",
                r"\bdns\b",
                r"\bcloud\s+(?:host|server|infrastructure|resource|instance)s?\b",
                r"\bnetwork\s+(?:device|infrastructure|resource)s?\b",
                r"\brouter(?:s)?\b",
                r"\b(?:proxy|proxies)\b",
                r"\bwebsite(?:s)?\b",
                r"\bweb\s+server(?:s)?\b",
            ),
        ),
        "reason": (
            "T1584 requires compromise/control of third-party infrastructure; "
            "compromised accounts or uploaded videos alone are insufficient"
        ),
    },
}

if T1105_VERB_GUARD:
    # "proceeds to retrieve another malware" is an inbound transfer even when the
    # sentence does not name the remote source (e2e v1 lost T1105 in 6/9 reports).
    ATTACK_BEHAVIOR_GUARDS["T1105"]["required_all_groups"] = (
        ATTACK_BEHAVIOR_GUARDS["T1105"]["required_all_groups"][0],
    )
    ATTACK_BEHAVIOR_GUARDS["T1105"]["reason"] = (
        "T1105 requires an inbound file/tool transfer (download/fetch/retrieve/"
        "transfer/pull); a distribution site, URL mention, or generic deployment "
        "statement alone is insufficient"
    )

if RESDEV_GUARD:
    # Resource Development is about building or acquiring a capability.  A report
    # that merely names or uses malware/tools does not show it (e2e v1: these
    # three were the most frequent wrongly accepted techniques).
    _RESDEV_CUES = (
        r"\b(?:develop\w*|built|build\w*|author\w*|creat\w*|cod(?:e|ed|ing))\b",
        r"\b(?:buy\w*|bought|purchas\w*|acquir\w*|obtain\w*|rent\w*|leas\w*|sold|sell\w*)\b",
        r"\b(?:maas|as-a-service|underground|forum|marketplace)\b",
    )
    for _tid, _label in (
        ("T1587.001", "Develop Capabilities: Malware"),
        ("T1588.001", "Obtain Capabilities: Malware"),
        ("T1588.002", "Obtain Capabilities: Tool"),
    ):
        ATTACK_BEHAVIOR_GUARDS[_tid] = {
            "label": _label,
            "required_any": _RESDEV_CUES,
            "reason": (
                f"{_tid} requires evidence of developing or acquiring the "
                "capability; naming or using malware/tools is insufficient"
            ),
        }


if CLEAN_GUARDS:
    # Infrastructure acquisition (T1583.*) needs the adversary acquiring it.
    ATTACK_BEHAVIOR_GUARDS["T1583"] = {
        "label": "Acquire Infrastructure",
        "required_all_groups": (
            (
                r"\b(?:buy\w*|bought|purchas\w*|rent\w*|leas\w*|register\w*|acquir\w*|"
                r"set(?:s|ting)?\s+up|stand(?:s|ing)?\s+up|spun\s+up|provision\w*)\b",
            ),
            (
                r"\b(?:server|vps|domain|infrastructure|hosting|cloud|dns|botnet|ip\s+address)\w*\b",
            ),
        ),
        "reason": (
            "T1583 requires the adversary buying/renting/registering/setting up "
            "infrastructure; contacting or using a server is insufficient"
        ),
    }
    # Techniques defined by one mechanism: the evidence must name that mechanism.
    for _tid, _label, _cues in (
        ("T1059.003", "Windows Command Shell",
         (r"\bcmd(?:\.exe)?\b", r"\bcommand\s+(?:prompt|shell|line\s+interpreter)\b",
          r"\bbatch\b", r"\.bat\b", r"\bcmd\s*/c\b")),
        ("T1559.001", "Component Object Model",
         (r"\bcomponent\s+object\s+model\b", r"\bd?com\s+(?:object|interface|server|class)\w*\b",
          r"\bclsid\b", r"\bcocreateinstance\b", r"\bactivexobject\b", r"\bdcom\b",
          r"\bwscript\.shell\b", r"\bshell\.application\b")),
        ("T1560.001", "Archive via Utility",
         (r"\b(?:zip|rar|7z|7-zip|winrar|tar|gzip|archiv\w*|compress\w*)\b",)),
        ("T1046", "Network Service Discovery",
         (r"\bscan\w*\b", r"\bports?\b", r"\bnmap\b", r"\bmasscan\b",
          r"\b(?:enumerat|discover|list)\w*\b.{0,40}\b(?:services?|hosts?)\b")),
        ("T1496", "Resource Hijacking",
         (r"\bmin(?:e|er|ers|ing)\b", r"\bxmrig\b", r"\bmonero\b", r"\bcryptojack\w*\b",
          r"\bcoin\s*miner\w*\b", r"\b(?:cpu|gpu|compute|computing)\s+(?:resources?|power|cycles)\b",
          r"\bhash\s*rate\b", r"\bbandwidth\b", r"\bproxyjack\w*\b")),
        ("T1083", "File and Directory Discovery",
         (r"\b(?:enumerat|search|list|discover|scan|look|find|iterat|travers|walk|recurs)\w*\b"
          r".{0,60}\b(?:files?|director\w*|folders?|drives?|paths?)\b",
          r"\b(?:files?|director\w*|folders?|drives?)\b.{0,40}\b(?:enumerat|search|list|discover)\w*\b")),
        ("T1095", "Non-Application Layer Protocol",
         (r"\bicmp\b", r"\budp\b", r"\btcp\b", r"\braw\s+sockets?\b", r"\bsockets?\b",
          r"\bnon[- ]application\b")),
    ):
        ATTACK_BEHAVIOR_GUARDS[_tid] = {
            "label": _label,
            "required_any": _cues,
            "reason": f"{_tid} ({_label}) requires evidence naming its defining mechanism",
        }


def _guard_for(technique_id: str) -> Dict[str, Any]:
    """The technique's guard; with CLEAN_GUARDS a sub-technique inherits its parent's."""
    tid = str(technique_id or "").upper()
    guard = ATTACK_BEHAVIOR_GUARDS.get(tid)
    if guard is None and CLEAN_GUARDS and "." in tid:
        guard = ATTACK_BEHAVIOR_GUARDS.get(tid.split(".", 1)[0])
    return guard or {}


_OS_CUES = {
    "Windows": re.compile(
        r"\bwindows\b|\bpowershell\b|\.exe\b|\.dll\b|\.lnk\b|\.hta\b|\bmshta\b|\brundll32\b|"
        r"\bregsvr32\b|\bcmd(?:\.exe)?\b|\bhk(?:lm|cu|ey_)\w*|\bregistry\b|\bwscript\b|\bcscript\b|\bamsi\b",
        re.IGNORECASE),
    "Linux": re.compile(
        r"\blinux\b|\bbash\b|/tmp/|/etc/|/var/|/dev/|\bssh\b|\bcron(?:tab)?\b|\bsystemd\b|\belf\b|"
        r"\bubuntu\b|\bdebian\b|\bcentos\b|\bchmod\b|\bunix\b",
        re.IGNORECASE),
    "macOS": re.compile(
        r"\bmac\s?os\b|\bos\s?x\b|\blaunch(?:agent|daemon)s?\b|\.plist\b|\bmach-o\b|\.dylib\b|"
        r"\bosascript\b|\bapple\b|\bxcode\b",
        re.IGNORECASE),
}


@lru_cache(maxsize=1)
def _official_attack_objects() -> Dict[str, Any]:
    """
    ATT&CK external_id -> MITRE's attack-pattern object (current, not revoked/deprecated),
    plus "_support": MITRE's identity and marking-definition objects.  {} without the file.
    """
    try:
        data = json.loads(ATTACK_DATA_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: Dict[str, Any] = {"_support": []}
    for obj in data.get("objects", []):
        if obj.get("type") in ("identity", "marking-definition") and (
            obj.get("id") == MITRE_IDENTITY_ID or obj.get("created_by_ref") == MITRE_IDENTITY_ID
        ):
            out["_support"].append(obj)
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                out[ref["external_id"].upper()] = obj
    return out


def _technique_platforms() -> Dict[str, frozenset]:
    """ATT&CK external_id -> x_mitre_platforms (empty when the data file is missing)."""
    return {
        tid: frozenset(obj.get("x_mitre_platforms", []))
        for tid, obj in _official_attack_objects().items() if tid != "_support"
    }


def report_platforms(report_text: str) -> set:
    return {os_name for os_name, cue in _OS_CUES.items() if cue.search(report_text or "")}


LIST_ITEM_MAX_LINES = 25
_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+(.*\S)\s*$")


def _list_item_evidence(
    technique_id: str, candidate: Dict[str, Any], model_evidence: str, report_text: str
) -> str:
    """
    When the model's evidence is (or contains) the sentence introducing a list ("The
    following commands have been identified in NimzaLoader:"), the list items under it are
    what it points at: return the item (<= EVIDENCE_MAX_WORDS words, verbatim) that passes
    the technique's anchor and behaviour guards -- preferring an item the model copied --
    else "".
    """
    model_norm = _norm(_strip_wrapping_quotes(model_evidence))
    if not model_norm:
        return ""
    lines = (report_text or "").splitlines()
    for index, line in enumerate(lines):
        intro = _norm(line).rstrip(" :")
        if not line.rstrip().endswith(":") or len(intro.split()) < 3 or intro not in model_norm:
            continue
        passing: List[str] = []
        started = False
        for item_line in lines[index + 1: index + 1 + LIST_ITEM_MAX_LINES]:
            match = _LIST_ITEM_RE.match(item_line)
            if not match:
                if started and item_line.strip():
                    break
                continue
            started = True
            passage = " ".join(match.group(1).split()[:EVIDENCE_MAX_WORDS])
            if not _evidence_failure(technique_id, candidate, passage):
                passing.append(passage)
        copied = [p for p in passing if _norm(p).rstrip(" .") in model_norm]
        if copied or passing:
            return (copied or passing)[0]
    return ""


def _context_guard_failure(technique_id: str, evidence: str, report_text: str) -> str:
    """CLEAN_GUARDS checks that need the whole report (see the switch comment)."""
    if not CLEAN_GUARDS:
        return ""
    platforms = _technique_platforms().get(str(technique_id).upper(), frozenset())
    seen = report_platforms(report_text)
    if platforms and seen and platforms <= set(_OS_CUES) and not (platforms & seen):
        return (
            f"{technique_id} applies only to {', '.join(sorted(platforms))}; "
            f"the report only describes {', '.join(sorted(seen))}"
        )
    table_rows = ioc_table_rows(report_text)
    if table_rows:
        # IoC tables may also list command lines ("history -c; rm -rf ..."), which are
        # behaviour; only rows made of indicator values plus a short label are not.
        lines = (report_text or "").splitlines()
        cells = [c for c in re.split(r"\s*\|\s*", evidence) if c.strip()]
        in_table = cells and all(
            any(_norm(cell) in _norm(lines[i]) for i in table_rows) for cell in cells
        )
        if in_table:
            found = extract_entities(evidence)
            values = found["domains"] + found["ips"] + found["urls"] + [
                h for hashes in found["hashes"].values() for h in hashes]
            surfaces = values + [s for forms in found["defanged_forms"].values() for s in forms]
            rest = evidence
            for surface in sorted(surfaces, key=len, reverse=True):
                rest = re.sub(re.escape(surface), " ", rest, flags=re.IGNORECASE)
            if values and len(re.findall(r"[A-Za-z]{2,}", rest)) <= 4:
                return "evidence is only IoC-table rows of indicator values; an indicator value does not show a behaviour"
    return ""


def _behavior_guard_failure(technique_id: str, evidence: str) -> str:
    """
    Return a rejection reason when evidence fails a conservative technique guard.

    Supported guard forms:
      required_any:
        at least one regex must match.
      required_all_groups:
        every group must have at least one matching regex.

    Empty string means the guard either does not apply or is satisfied.
    This function is intentionally one-way: it can reject but can never prove a
    technique true.
    """
    guard = _guard_for(technique_id)
    if not guard:
        return ""

    text = _norm(evidence)

    required_any = guard.get("required_any", ())
    if required_any and not any(
        re.search(pattern, text, flags=re.IGNORECASE)
        for pattern in required_any
    ):
        return str(
            guard.get("reason")
            or "evidence does not show the defining behavior"
        )

    for group in guard.get("required_all_groups", ()):
        if not any(
            re.search(pattern, text, flags=re.IGNORECASE)
            for pattern in group
        ):
            return str(
                guard.get("reason")
                or "evidence does not show the defining behavior"
            )

    return ""


def validate_batch_response(
    form: Dict[str, Any],
    expected: Dict[str, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    expected_ids = list(expected)
    expected_set = set(expected_ids)
    valid: Dict[str, Dict[str, Any]] = {}
    issues: List[str] = []

    for index, item in enumerate(_as_list(form.get("technique_decisions"))):
        if not isinstance(item, dict):
            issues.append(f"index {index}: not an object")
            continue
        tid = str(item.get("technique_id") or "").strip().upper()
        if tid not in expected_set:
            issues.append(f"index {index}: unexpected id={tid!r}")
            continue
        if tid in valid:
            issues.append(f"duplicate id={tid}")
            continue
        supported = item.get("supported")
        if not isinstance(supported, bool):
            issues.append(f"{tid}: supported must be boolean")
            continue
        valid[tid] = {
            "technique_id": tid,
            "supported": supported,
            "used_by": str(item.get("used_by") or "").strip(),
            "evidence": str(item.get("evidence") or "").strip(),
        }

    missing = [tid for tid in expected_ids if tid not in valid]
    ordered = [valid[tid] for tid in expected_ids if tid in valid]
    return ordered, missing, issues



def _strip_wrapping_quotes(text: str) -> str:
    """
    Remove only one pair of model-added wrapping quotes.

    Internal quotation marks are untouched.  This is normalization, not evidence
    generation.
    """
    value = str(text or "").strip()
    pairs = (('"', '"'), ("'", "'"), ("\u201c", "\u201d"), ("\u2018", "\u2019"))
    for left, right in pairs:
        if len(value) >= 2 and value.startswith(left) and value.endswith(right):
            return value[len(left):len(value) - len(right)].strip()
    return value


def _candidate_window_tokens(candidate: Dict[str, Any]) -> set:
    """
    Tokens used only to choose the best <=20-word subspan from evidence that the
    model already copied verbatim.  These tokens never establish ATT&CK support.
    """
    tokens = set()
    tokens.update(_anchor_tokens(candidate.get("name", "")))
    tokens.update(_anchor_tokens(candidate.get("definition", "")))
    tokens.update(_anchor_tokens(candidate.get("retrieval_evidence", "")))
    return tokens


def _trim_verbatim_attack_evidence(
    evidence: str,
    report_text: str,
    report_norm: str,
    candidate: Dict[str, Any],
    technique_id: str,
) -> Tuple[str, str]:
    """
    Normalize model ATT&CK evidence without inventing evidence.

    Returns:
      (normalized_evidence, status)

    status:
      "model"          -> original evidence already valid and <= max words
      "model_trimmed"  -> original evidence was verbatim but > max words, and
                          was shortened to a contiguous <= max-word span from
                          that SAME model evidence
      "model_window"   -> (EVIDENCE_WINDOW) original evidence was NOT verbatim
                          as a whole; a contiguous span of at least
                          EVIDENCE_WINDOW_MIN_WORDS of its words is verbatim
                          and is used instead
      ""               -> evidence is not safely usable

    Important:
      - This function does NOT search other report passages for replacement
        evidence.
      - Every returned span consists of the model's own words.
      - Every returned span is checked against the original report again.
    """
    raw = _strip_wrapping_quotes(evidence)
    if not raw:
        return "", ""

    # The model evidence itself must already be grounded in the report, unless
    # EVIDENCE_WINDOW allows a long verbatim part of it.
    whole_verbatim = occurs_in(raw, report_norm, min_chars=MIN_EVIDENCE_CHARS)
    if not whole_verbatim and not EVIDENCE_WINDOW:
        return "", ""

    if whole_verbatim and evidence_word_count(raw) <= EVIDENCE_MAX_WORDS:
        return raw, "model"

    words = raw.split()
    if not words:
        return "", ""

    # Only contiguous windows from the model-provided verbatim evidence.
    max_words = min(EVIDENCE_MAX_WORDS, len(words))
    candidate_tokens = _candidate_window_tokens(candidate)
    literal_anchors = technique_literal_anchors(
        candidate.get("name", ""), candidate.get("definition", "")
    )

    best = None
    best_key = None

    # Prefer a full-size context window; for the last short tail also permit
    # smaller windows down to 6 words so a defining behavior near an edge is not
    # lost.  All spans remain contiguous.
    min_words = min(6, max_words) if whole_verbatim else EVIDENCE_WINDOW_MIN_WORDS
    for size in range(max_words, min_words - 1, -1):
        for start in range(0, len(words) - size + 1):
            window = " ".join(words[start:start + size]).strip()
            if len(_norm(window)) < MIN_EVIDENCE_CHARS:
                continue
            if not occurs_in(window, report_norm, min_chars=MIN_EVIDENCE_CHARS):
                continue

            window_tokens = _anchor_tokens(window)

            # If the technique has a literal utility/interpreter anchor, the
            # normalized window must preserve it.
            if literal_anchors and not (window_tokens & literal_anchors):
                continue

            # If a semantic negative guard applies, prefer/require a window that
            # itself contains the defining behavior.
            if _behavior_guard_failure(technique_id, window):
                continue

            overlap = len(window_tokens & candidate_tokens)
            anchor_overlap = len(window_tokens & literal_anchors)

            # Ranking:
            #   1) preserve literal anchors
            #   2) maximize candidate/retrieval token overlap
            #   3) prefer more context, then earlier span for determinism
            key = (anchor_overlap, overlap, size, -start)
            if best_key is None or key > best_key:
                best_key = key
                best = window

    if not best:
        return "", ""

    return best, ("model_trimmed" if whole_verbatim else "model_window")



def _retrieval_evidence_fallback(
    technique_id: str,
    candidate: Dict[str, Any],
    report_norm: str,
) -> Tuple[str, str]:
    """
    Canonicalize evidence from this candidate's own RAG locator only after Qwen
    has already returned supported=true.

    The fallback is allowed only when retrieval_evidence:
      - exists and has no RAG truncation ellipsis;
      - occurs verbatim in the report;
      - preserves any literal utility/interpreter anchor;
      - passes all technique-specific semantic guards;
      - is <= EVIDENCE_MAX_WORDS or can be shortened to a contiguous verbatim
        span by the existing deterministic trimmer.

    This function never changes supported=false to true and never searches the
    report for a different ATT&CK justification.
    """
    raw = _strip_wrapping_quotes(candidate.get("retrieval_evidence", ""))
    if not raw:
        return "", ""

    if "..." in raw or "\u2026" in raw:
        return "", ""

    if not occurs_in(raw, report_norm, min_chars=MIN_EVIDENCE_CHARS):
        return "", ""

    anchors = technique_literal_anchors(
        candidate.get("name", ""), candidate.get("definition", "")
    )
    if anchors and not (_anchor_tokens(raw) & anchors):
        return "", ""

    if _behavior_guard_failure(technique_id, raw):
        return "", ""

    if evidence_word_count(raw) <= EVIDENCE_MAX_WORDS:
        return raw, "rag_fallback"

    trimmed, _status = _trim_verbatim_attack_evidence(
        evidence=raw,
        report_text="",
        report_norm=report_norm,
        candidate=candidate,
        technique_id=technique_id,
    )
    if not trimmed:
        return "", ""

    return trimmed, "rag_fallback_trimmed"


def _definition_aliases(definition: str) -> set:
    """Short names the ATT&CK definition gives itself: "(cmd)", "msiexec.exe"."""
    aliases = set()
    for inner in re.findall(r"\(([A-Za-z0-9 ._-]{3,24})\)", str(definition or "")):
        aliases.update(t for t in re.findall(r"[a-z0-9]+", inner.lower()) if len(t) >= 3)
    for exe in re.findall(r"\b([a-z0-9_.-]+)\.exe\b", str(definition or "").lower()):
        aliases.add(exe)
    return aliases - _ANCHOR_STOP


def locate_report_passages(
    technique_id: str,
    candidate: Dict[str, Any],
    report_text: str,
    limit: int = PASSAGE_HINT_LIMIT,
) -> List[str]:
    """
    Deterministically list report passages related to ONE candidate.

    Signals: coverage of the technique-name tokens, an alias from the ATT&CK
    definition (e.g. "cmd"), or satisfying the technique's own behaviour guard.
    Every returned passage is a contiguous <=20-word verbatim report span.  This
    is a locator: it never decides support and never replaces a model decision
    of supported=false.
    """
    if limit <= 0:
        return []
    report_norm = _norm(report_text)
    name_tokens = _anchor_tokens(candidate.get("name", ""))
    aliases = _definition_aliases(candidate.get("definition", ""))
    guard = _guard_for(technique_id) or None
    bare = {
        "name": candidate.get("name", ""),
        "definition": candidate.get("definition", ""),
        "retrieval_evidence": "",
    }

    scored = []
    for index, sentence in enumerate(_report_sentences(report_text)):
        tokens = _anchor_tokens(sentence)
        coverage = len(name_tokens & tokens) / len(name_tokens) if name_tokens else 0.0
        alias_hit = bool(aliases & tokens)
        guard_ok = guard is not None and not _behavior_guard_failure(technique_id, sentence)
        if not (coverage >= 0.67 or alias_hit or guard_ok):
            continue
        score = (coverage if coverage >= 0.67 else 0.0) + (1.0 if alias_hit else 0.0) + (1.0 if guard_ok else 0.0)
        scored.append((-score, index, sentence))

    scored.sort()
    out: List[str] = []
    for _score, _index, sentence in scored:
        passage, status = _trim_verbatim_attack_evidence(
            evidence=sentence,
            report_text=report_text,
            report_norm=report_norm,
            candidate=bare,
            technique_id=technique_id,
        )
        if not passage or passage in out:
            continue
        out.append(passage)
        if len(out) >= limit:
            break
    return out


def attach_report_passages(
    candidates: Dict[str, Dict[str, Any]], report_text: str
) -> None:
    for tid, candidate in candidates.items():
        candidate["report_passages"] = (
            locate_report_passages(tid, candidate, report_text) if PASSAGE_HINTS else []
        )


def _evidence_failure(tid: str, candidate: Dict[str, Any], evidence: str) -> str:
    anchors = technique_literal_anchors(
        candidate.get("name", ""), candidate.get("definition", "")
    )
    if anchors and not (_anchor_tokens(evidence) & anchors):
        return (
            "evidence does not contain the literal utility/interpreter "
            f"required by {tid} ({candidate.get('name', '')})"
        )
    return _behavior_guard_failure(tid, evidence)


def _repair_evidence(
    tid: str, candidate: Dict[str, Any], report_norm: str
) -> Tuple[str, str]:
    """
    Candidate-specific replacement evidence for a technique Qwen already marked
    supported=true.  Order: this candidate's retrieval_evidence, then its
    located report passages.  Every replacement is verbatim, <=20 words and
    passes the anchor and behaviour guards.
    """
    evidence, status = _retrieval_evidence_fallback(tid, candidate, report_norm)
    if evidence:
        return evidence, status
    if not HINT_EVIDENCE_REPAIR:
        return "", ""
    for passage in candidate.get("report_passages") or []:
        if (
            occurs_in(passage, report_norm, min_chars=MIN_EVIDENCE_CHARS)
            and evidence_word_count(passage) <= EVIDENCE_MAX_WORDS
            and not _evidence_failure(tid, candidate, passage)
        ):
            return passage, "report_hint_fallback"
    return "", ""


def validate_attack_decisions(
    decisions: List[Dict[str, Any]],
    report_text: str,
    candidates: Dict[str, Dict[str, Any]],
    validated_meta: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]], List[Dict[str, str]]]:
    report_norm = _norm(report_text)
    rejections: List[Dict[str, str]] = []
    adjustments: List[Dict[str, str]] = []
    known = validated_meta.get("_known", {})

    def resolve(raw: Any) -> str:
        key = str(raw or "").strip().lower()
        return known[key][1] if key in known else ""

    def reject(item: Any, reason: str) -> None:
        rejections.append({
            "kind": "technique_decisions",
            "item": json.dumps(item, ensure_ascii=False)[:220],
            "reason": reason,
        })

    accepted: List[Dict[str, Any]] = []

    for item in decisions:
        tid = item["technique_id"]
        if not item["supported"]:
            continue

        evidence = str(item.get("evidence") or "").strip()
        if not evidence:
            reject(item, "supported=true requires evidence")
            continue

        candidate = candidates[tid]
        original_model_evidence = evidence
        original_word_count = evidence_word_count(
            _strip_wrapping_quotes(original_model_evidence)
        )

        evidence, evidence_status = _trim_verbatim_attack_evidence(
            evidence=original_model_evidence,
            report_text=report_text,
            report_norm=report_norm,
            candidate=candidate,
            technique_id=tid,
        )

        # Strict canonicalization fallback: Qwen already decided supported=true,
        # but its evidence may be a paraphrase. Use only THIS candidate's exact,
        # untruncated, guard-passing retrieval_evidence.
        if not evidence:
            fallback_evidence, fallback_status = _repair_evidence(
                tid, candidate, report_norm
            )
            if fallback_evidence:
                evidence = fallback_evidence
                evidence_status = fallback_status
                adjustments.append({
                    "kind": "technique_decisions",
                    "item": json.dumps(
                        {
                            "technique_id": tid,
                            "model_evidence": original_model_evidence,
                        },
                        ensure_ascii=False,
                    ),
                    "action": (
                        "technique kept; non-verbatim model evidence replaced "
                        "with this candidate's exact grounded retrieval_evidence"
                    ),
                })

        if not evidence and CLEAN_GUARDS:
            listed = _list_item_evidence(tid, candidate, original_model_evidence, report_text)
            if listed:
                evidence, evidence_status = listed, "list_item"
                adjustments.append({
                    "kind": "technique_decisions",
                    "item": json.dumps(
                        {"technique_id": tid, "model_evidence": original_model_evidence},
                        ensure_ascii=False,
                    ),
                    "action": (
                        "technique kept; model evidence introduces a list -> the list "
                        "item showing the technique is used as evidence"
                    ),
                })

        if not evidence:
            if original_word_count > EVIDENCE_MAX_WORDS:
                reject(
                    item,
                    "long/non-verbatim model evidence could not be canonicalized "
                    "to a grounded <=20-word passage; candidate retrieval_evidence "
                    "was absent, truncated, non-verbatim, or failed technique guards",
                )
            else:
                reject(
                    item,
                    "evidence is not a verbatim report passage and candidate "
                    "retrieval_evidence was absent, truncated, non-verbatim, or "
                    "failed technique guards",
                )
            continue

        if evidence_status == "model_trimmed":
            adjustments.append({
                "kind": "technique_decisions",
                "item": json.dumps(
                    {
                        "technique_id": tid,
                        "original_evidence_words": original_word_count,
                    },
                    ensure_ascii=False,
                ),
                "action": (
                    "technique kept; evidence shortened to a <=20-word contiguous "
                    "verbatim span from the model-provided report evidence"
                ),
            })
        elif evidence_status == "model_window":
            adjustments.append({
                "kind": "technique_decisions",
                "item": json.dumps(
                    {"technique_id": tid, "model_evidence": original_model_evidence},
                    ensure_ascii=False,
                ),
                "action": (
                    "technique kept; model evidence was not verbatim as a whole -> "
                    "its longest verbatim contiguous window is used"
                ),
            })
        elif evidence_status == "rag_fallback_trimmed":
            adjustments.append({
                "kind": "technique_decisions",
                "item": json.dumps({"technique_id": tid}, ensure_ascii=False),
                "action": (
                    "retrieval_evidence fallback shortened to a <=20-word "
                    "contiguous verbatim span"
                ),
            })

        failure = _evidence_failure(tid, candidate, evidence)
        if failure and HINT_EVIDENCE_REPAIR:
            repaired, repaired_status = _repair_evidence(tid, candidate, report_norm)
            if repaired and repaired != evidence:
                adjustments.append({
                    "kind": "technique_decisions",
                    "item": json.dumps(
                        {"technique_id": tid, "model_evidence": evidence},
                        ensure_ascii=False,
                    ),
                    "action": (
                        "technique kept; model evidence failed '" + failure[:80]
                        + "' -> replaced by this candidate's guard-passing "
                        + repaired_status + " passage"
                    ),
                })
                evidence, evidence_status = repaired, repaired_status
                failure = _evidence_failure(tid, candidate, evidence)
        if failure:
            reject(item, failure)
            continue
        failure = _context_guard_failure(tid, evidence, report_text)
        if failure:
            reject(item, failure)
            continue

        raw_owner = str(item.get("used_by") or "").strip()
        owner = resolve(raw_owner)
        attribution = "none"

        if raw_owner and not owner:
            owner = ""
            attribution = "dropped: used_by is not a validated named entity"
        elif owner and not name_in_text(owner, _norm(evidence)):
            attribution = "dropped: evidence does not name " + owner
            owner = ""
        elif owner:
            attribution = "stated"

        if attribution.startswith("dropped"):
            adjustments.append({
                "kind": "technique_decisions",
                "item": json.dumps(
                    {"technique_id": tid, "used_by": raw_owner},
                    ensure_ascii=False,
                ),
                "action": "technique kept; " + attribution,
            })

        accepted.append({
            "technique_id": tid,
            "name": candidate.get("name", ""),
            "used_by": owner,
            "evidence": evidence,
            "evidence_status": evidence_status,
            "attribution": attribution,
        })

    return accepted, rejections, adjustments


# ============================================================
# LLM ORCHESTRATION
# ============================================================

def _call_json(
    *,
    label: str,
    prompt: str,
    call_llm: Callable[[str], str],
    parse_json: Callable[[str], Dict[str, Any]],
    raw_path: Path,
) -> Dict[str, Any]:
    print(f"[LLM] {label} | prompt_chars={len(prompt)}")
    raw = call_llm(prompt)
    _save_text(raw_path, raw)
    parsed = parse_json(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} output must be a JSON object")
    return parsed


META_KEYS = ("report_name", "malware", "threat_actors", "campaigns", "iocs", "links")


def salvage_json_prefix(raw: str) -> Optional[Dict[str, Any]]:
    """
    The longest prefix of a truncated JSON object that parses once its open brackets are
    closed, cut only after a complete value (before a comma or after a closing bracket),
    so a half-written item is dropped rather than guessed.
    """
    start = (raw or "").find("{")
    if start < 0:
        return None
    stack: List[str] = []
    cuts: List[Tuple[int, str]] = []
    in_string = escaped = False
    for pos in range(start, len(raw)):
        char = raw[pos]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "{[":
            stack.append("}" if char == "{" else "]")
        elif char in "}]":
            if not stack:
                break
            stack.pop()
            if not stack:
                break
            cuts.append((pos + 1, "".join(reversed(stack))))
        elif char == "," and stack:
            cuts.append((pos, "".join(reversed(stack))))
    for pos, closers in reversed(cuts):
        try:
            obj = json.loads(raw[start:pos] + closers)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def parse_meta_output(raw: str, parse_json: Callable[[str], Dict[str, Any]]) -> Dict[str, Any]:
    """
    The metadata form from the model output.  A generation cut at the token limit leaves no
    complete top-level object, and the parser then returns the first complete inner object
    (one malware item): the form is instead rebuilt from the complete items written before
    the cut, marked "_salvaged".
    """
    try:
        parsed = parse_json(raw)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and any(key in parsed for key in META_KEYS):
        return parsed
    salvaged = salvage_json_prefix(raw)
    if isinstance(salvaged, dict) and any(key in salvaged for key in META_KEYS):
        salvaged["_salvaged"] = True
        return salvaged
    # The model sometimes answers with bare IoC lists in the shape of the extracted-entities
    # view ({"domains": [...], "sha256": [...]}) instead of the form.  Read those values as its
    # proposed IoCs; validate_metadata still checks every one like any model-proposed IoC.
    for candidate in (parsed, salvaged):
        lists = ioc_lists_as_form(candidate)
        if lists:
            lists["_salvaged"] = True
            return lists
    raise ValueError("metadata output holds no metadata form (truncated or malformed JSON)")


IOC_LIST_KEYS = ("domains", "ips", "urls", "md5", "sha1", "sha256")


def ioc_lists_as_form(obj: Any) -> Optional[Dict[str, Any]]:
    """{"domains": [...], "ips": [...], ...} -> a metadata form holding only those IoCs."""
    if not isinstance(obj, dict) or not any(isinstance(obj.get(key), list) for key in IOC_LIST_KEYS):
        return None
    values = [str(v).strip() for key in IOC_LIST_KEYS for v in (obj.get(key) or []) if isinstance(v, (str, int))]
    values = [v for v in values if v]
    if not values:
        return None
    return {"report_name": "", "malware": [], "threat_actors": [], "campaigns": [],
            "iocs": [{"value": v} for v in values], "links": []}


def _is_repeat_abort(exc: BaseException) -> bool:
    """Ollama aborted the generation because it fell into a repetition loop."""
    return "repeat" in str(exc).lower()


def _decide_one_by_one(
    *,
    batch_no: int,
    batch: Dict[str, Dict[str, Any]],
    report_text: str,
    known_entities: Dict[str, List[str]],
    call_llm: Callable[[str], str],
    parse_json: Callable[[str], Dict[str, Any]],
    issues: List[str],
) -> Dict[str, Any]:
    """
    A batch whose generation loops (temperature 0 loops identically on every rerun) is
    asked again one candidate per call, which changes the prompt.  A single candidate that
    still loops gets no model answer and is recorded as not supported.  A single answer
    that does not parse is left out, so the caller's retry asks for it again.
    """
    print(
        f"[ATT&CK] batch {batch_no}: generation looped; "
        f"asking the {len(batch)} candidate(s) one by one"
    )
    decisions: List[Any] = []
    for tid, candidate in batch.items():
        single = {tid: candidate}
        try:
            if len(batch) == 1:
                raise RuntimeError("repeat: the looping prompt already held only this candidate")
            form = _call_json(
                label=f"ATT&CK batch {batch_no} single {tid}",
                prompt=build_attack_batch_prompt(
                    report_text=report_text,
                    known_entities=known_entities,
                    batch=single,
                ),
                call_llm=call_llm,
                parse_json=parse_json,
                raw_path=DEBUG_DIR / f"attack_batch_{batch_no:02d}_single_{tid}.txt",
            )
        except RuntimeError as exc:
            if not _is_repeat_abort(exc):
                raise
            issues.append(f"{tid}: generation looped, recorded as not supported")
            decisions.append({"technique_id": tid, "supported": False, "used_by": "", "evidence": ""})
            continue
        except ValueError as exc:
            issues.append(f"{tid}: {exc}")
            continue
        decisions.extend(_as_list(form.get("technique_decisions")))
    return {"technique_decisions": decisions}


def evaluate_attack_batches(
    *,
    report_text: str,
    validated_meta: Dict[str, Any],
    candidates: Dict[str, Dict[str, Any]],
    call_llm: Callable[[str], str],
    parse_json: Callable[[str], Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    batches = chunk_candidates(candidates, ATTACK_BATCH_SIZE)
    known_entities = known_entities_view(validated_meta)
    all_decisions: Dict[str, Dict[str, Any]] = {}
    batch_stats: List[Dict[str, Any]] = []

    for batch_no, original_batch in enumerate(batches, 1):
        pending = dict(original_batch)
        attempts = 0
        issues_seen: List[str] = []

        while pending and attempts <= ATTACK_BATCH_RETRIES:
            attempts += 1
            attempt_batch = dict(pending)
            prompt = build_attack_batch_prompt(
                report_text=report_text,
                known_entities=known_entities,
                batch=attempt_batch,
            )
            try:
                form = _call_json(
                    label=(
                        f"ATT&CK batch {batch_no}/{len(batches)} "
                        f"attempt {attempts}/{ATTACK_BATCH_RETRIES + 1} "
                        f"candidates={len(attempt_batch)}"
                    ),
                    prompt=prompt,
                    call_llm=call_llm,
                    parse_json=parse_json,
                    raw_path=DEBUG_DIR / f"attack_batch_{batch_no:02d}_attempt_{attempts}.txt",
                )
            except RuntimeError as exc:
                if not _is_repeat_abort(exc):
                    raise
                issues_seen.append(f"attempt {attempts}: generation looped")
                form = _decide_one_by_one(
                    batch_no=batch_no,
                    batch=attempt_batch,
                    report_text=report_text,
                    known_entities=known_entities,
                    call_llm=call_llm,
                    parse_json=parse_json,
                    issues=issues_seen,
                )

            valid, missing, issues = validate_batch_response(form, attempt_batch)
            issues_seen.extend(issues)

            for decision in valid:
                all_decisions[decision["technique_id"]] = decision

            pending = {
                tid: original_batch[tid]
                for tid in missing
            }

            print(
                f"[ATT&CK] batch {batch_no}/{len(batches)} attempt {attempts}: "
                f"accepted={len(valid)}/{len(attempt_batch)} | remaining={len(pending)}"
            )

        if pending:
            raise ValueError(
                f"ATT&CK batch {batch_no}/{len(batches)} incomplete after "
                f"{attempts} attempt(s). Missing: {', '.join(pending)}"
            )

        batch_stats.append({
            "batch": batch_no,
            "candidate_ids": list(original_batch),
            "attempts": attempts,
            "issues": issues_seen,
        })

    missing_global = [tid for tid in candidates if tid not in all_decisions]
    if missing_global:
        raise ValueError(
            "Global ATT&CK coverage incomplete. Missing: " + ", ".join(missing_global)
        )

    return [all_decisions[tid] for tid in candidates], {
        "batch_size": ATTACK_BATCH_SIZE,
        "batch_count": len(batches),
        "batches": batch_stats,
    }


# ============================================================
# STIX BUILDER
# ============================================================

def _utc_now() -> str:
    return (
        datetime.now(timezone.utc).replace(microsecond=0)
        .isoformat().replace("+00:00", "Z")
    )


def _technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def _stix_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def build_draft(validated: Dict[str, Any], *, now: Optional[str] = None) -> Dict[str, Any]:
    now = now or _utc_now()
    counters: Counter = Counter()
    objects: List[Dict[str, Any]] = []
    by_name: Dict[str, str] = {}

    def new_id(stix_type: str) -> str:
        counters[stix_type] += 1
        return f"{stix_type}--tmp-{counters[stix_type]}"

    def base(stix_type: str) -> Dict[str, Any]:
        return {
            "type": stix_type, "id": new_id(stix_type),
            "spec_version": "2.1", "created": now, "modified": now,
        }

    source = validated.get("source") or {}
    source_refs = (
        [{"source_name": source.get("name") or "source report", "url": source["url"]}]
        if source.get("url") else []
    )

    # created/modified stay the bundle creation time; published / valid_from are
    # the dates the SOURCE report states (report_dates), never the run time when known.
    dates = validated.get("dates") or {}
    published = dates.get("published") or now
    observed = dates.get("observed") or dates.get("published") or now

    report = base("report")
    report.update({
        "name": validated.get("report_name") or "CTI report",
        "published": published, "report_types": ["threat-report"], "object_refs": [],
    })
    if source_refs:
        report["external_references"] = [dict(r) for r in source_refs]
    objects.append(report)

    for entry in validated.get("malware", []):
        obj = base("malware")
        obj.update({"name": entry["name"], "is_family": bool(entry.get("is_family"))})
        if entry.get("aliases"):
            obj["aliases"] = list(entry["aliases"])
        objects.append(obj)
        for name in [entry["name"]] + list(entry.get("aliases") or []):
            by_name[name.lower()] = obj["id"]

    for entry in validated.get("threat_actors", []):
        obj = base("threat-actor")
        obj.update({"name": entry["name"]})
        if entry.get("aliases"):
            obj["aliases"] = list(entry["aliases"])
        objects.append(obj)
        for name in [entry["name"]] + list(entry.get("aliases") or []):
            by_name[name.lower()] = obj["id"]

    for entry in validated.get("campaigns", []):
        obj = base("campaign")
        obj.update({"name": entry["name"]})
        objects.append(obj)
        by_name[entry["name"].lower()] = obj["id"]

    attack_ids: Dict[str, str] = {}
    official = _official_attack_objects() if OFFICIAL_ATTACK else {}
    for entry in validated.get("techniques", []):
        if entry["technique_id"].upper() in official:
            # MITRE's own object, unchanged: same id and versions as in MISP/OpenCTI ATT&CK data.
            obj = copy.deepcopy(official[entry["technique_id"].upper()])
        else:
            obj = base("attack-pattern")
            obj.update({
                "name": entry["name"],
                "external_references": [{
                    "source_name": "mitre-attack",
                    "external_id": entry["technique_id"],
                    "url": _technique_url(entry["technique_id"]),
                }],
            })
        objects.append(obj)
        attack_ids[entry["technique_id"]] = obj["id"]
    embedded = [o for o in objects if o.get("created_by_ref") == MITRE_IDENTITY_ID]
    if embedded:
        # the producer and marking those objects reference
        referenced = {MITRE_IDENTITY_ID} | {m for o in embedded for m in o.get("object_marking_refs", [])}
        objects.extend(copy.deepcopy(o) for o in official.get("_support", []) if o["id"] in referenced)

    indicator_rows = []
    for entry in validated.get("iocs", []):
        obj = base("indicator")
        obj.update({
            "name": f"{entry['path'].split(':')[0]}: {entry['value']}",
            "pattern": f"[{entry['path']} = '{_stix_string(entry['value'])}']",
            "pattern_type": "stix", "valid_from": observed,
            "indicator_types": ["malicious-activity"],
            "description": describe_indicator(entry),
        })
        if source_refs:
            obj["external_references"] = [dict(r) for r in source_refs]
        objects.append(obj)
        indicator_rows.append((obj["id"], entry))

    relationships: List[Tuple[str, str, str]] = []

    def owner_id(name: str) -> Optional[str]:
        return by_name.get(name.lower()) if name else None

    for entry in validated.get("techniques", []):
        source = owner_id(entry.get("used_by", ""))
        if source:
            relationships.append((source, "uses", attack_ids[entry["technique_id"]]))

    malware_ids = {
        obj["id"] for obj in objects if obj.get("type") == "malware"
    }
    for indicator_id, entry in indicator_rows:
        target = owner_id(entry.get("belongs_to", ""))
        if target and target in malware_ids:
            relationships.append((indicator_id, "indicates", target))

    for link in validated.get("links", []):
        source = by_name.get(link["source"].lower())
        target = by_name.get(link["target"].lower())
        if source and target:
            relationships.append((source, link["relationship"], target))

    seen = set()
    for source, rel, target in relationships:
        if (source, rel, target) in seen:
            continue
        seen.add((source, rel, target))
        obj = base("relationship")
        obj.update({
            "relationship_type": rel, "source_ref": source, "target_ref": target,
        })
        objects.append(obj)

    return {
        "type": "bundle", "id": "bundle--tmp-0",
        "spec_version": "2.1", "objects": objects,
    }


# ============================================================
# PUBLIC API
# ============================================================

def get_last_extraction() -> Dict[str, Any]:
    return dict(LAST_EXTRACTION)


def run_extraction(
    *,
    report_text: str,
    entities: Dict[str, Any],
    context: str,
    call_llm: Callable[[str], str],
    parse_json: Callable[[str], Dict[str, Any]],
) -> str:
    _validate_config()

    candidates = parse_candidates(context)
    attach_report_passages(candidates, report_text)
    batches = chunk_candidates(candidates, ATTACK_BATCH_SIZE)

    print(
        f"[EXTRACT] ATT&CK candidates={len(candidates)} | "
        f"batch_size={ATTACK_BATCH_SIZE} | batches={len(batches)}"
    )

    # A failed metadata call must not discard the ATT&CK stage: techniques do not
    # depend on it (used_by attribution simply stays empty).
    meta_error = ""
    try:
        meta_form = _call_json(
            label="metadata extraction",
            prompt=build_meta_prompt(report_text=report_text, entities=entities),
            call_llm=call_llm,
            parse_json=lambda raw: parse_meta_output(raw, parse_json),
            raw_path=DEBUG_DIR / "meta_output.txt",
        )
    except Exception as exc:
        meta_error = f"{type(exc).__name__}: {exc}"
        print(f"[WARN] metadata extraction failed ({meta_error}); continuing with ATT&CK only")
        meta_form = {}
    salvaged = bool(meta_form.pop("_salvaged", False))
    if salvaged:
        print("[WARN] metadata output was truncated; kept the complete items written before the cut")

    meta, meta_rejections, meta_adjustments = validate_metadata(
        meta_form, report_text, entities
    )
    if salvaged:
        meta_adjustments.append({
            "kind": "metadata",
            "item": "metadata extraction call",
            "action": "output truncated (token limit); complete items before the cut kept",
        })
    if meta_error:
        meta_rejections.append({
            "kind": "metadata",
            "item": "metadata extraction call",
            "reason": f"LLM call failed, metadata left empty: {meta_error[:180]}",
        })

    print(
        "[META] accepted: "
        f"malware={len(meta['malware'])} "
        f"actors={len(meta['threat_actors'])} "
        f"campaigns={len(meta['campaigns'])} "
        f"iocs={len(meta['iocs'])} links={len(meta['links'])}"
    )

    decisions, batch_stats = evaluate_attack_batches(
        report_text=report_text,
        validated_meta=meta,
        candidates=candidates,
        call_llm=call_llm,
        parse_json=parse_json,
    )

    techniques, attack_rejections, attack_adjustments = validate_attack_decisions(
        decisions, report_text, candidates, meta
    )

    validated = {
        "report_name": meta["report_name"],
        "malware": meta["malware"],
        "threat_actors": meta["threat_actors"],
        "campaigns": meta["campaigns"],
        "iocs": meta["iocs"],
        "links": meta["links"],
        "techniques": techniques,
        "source": report_source(report_text),
        "dates": report_dates(report_text),
    }

    draft = build_draft(validated)
    rejections = meta_rejections + attack_rejections
    adjustments = meta_adjustments + attack_adjustments
    raw_supported = sum(1 for d in decisions if d.get("supported") is True)

    LAST_EXTRACTION.clear()
    LAST_EXTRACTION.update({
        "meta_form": meta_form,
        "meta_error": meta_error,
        "decisions": decisions,
        "validated": validated,
        "rejections": rejections,
        "adjustments": adjustments,
        "candidates": len(candidates),
        "candidate_details": candidates,
        "raw_supported": raw_supported,
        "accepted_supported": len(techniques),
        "batch_stats": batch_stats,
    })

    if EXTRACT_DUMP_FILE:
        _save_json(Path(EXTRACT_DUMP_FILE), LAST_EXTRACTION)
        print(f"[OK] extraction details saved: {EXTRACT_DUMP_FILE}")

    print(
        f"[EXTRACT] ATT&CK evaluated={len(decisions)}/{len(candidates)} | "
        f"model_supported={raw_supported} | accepted_supported={len(techniques)}"
    )

    counts = Counter(
        obj.get("type") for obj in draft["objects"] if isinstance(obj, dict)
    )
    print(
        "[DRAFT] objects by type: "
        + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    )

    for item in adjustments:
        print(f"[ADJUST] {item['kind']}: {item['action']} | {item['item']}")
    for item in rejections:
        print(f"[REJECT] {item['kind']}: {item['reason']} | {item['item']}")

    return json.dumps(draft, ensure_ascii=False, indent=2)
