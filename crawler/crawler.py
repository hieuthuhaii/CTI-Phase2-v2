# ================================================================
# crawler.py
#
# Phase 1 - CTI Collection + Keyword Filtering
#
# TEST MODE:
#   MAX_URLS = 20
#   ENABLE_RSS = False
#
# Flow:
#
#   sources.json
#       ↓
#   Sitemap
#       ↓
#   Scrapy
#       ↓
#   Trafilatura
#       ↓
#   Keyword Filter
#       ↓
#   articles_txt/full/
#
# Sau khi test ổn:
#
#   MAX_URLS = 0
#   ENABLE_RSS = True
#
# ================================================================

import calendar
import gzip
import hashlib
import json
import logging
import os
import re
import time
import xml.etree.ElementTree as ET

from datetime import datetime, timezone
from email.utils import formatdate
from typing import Dict, List, Optional, Tuple

import feedparser
import scrapy
import trafilatura

from parsel import Selector
from scrapy.exceptions import DontCloseSpider
from twisted.internet import task


# ================================================================
# 1. GLOBAL CONFIG
# ================================================================

SOURCE_FILE = "sources.json"

ARTICLE_OUTPUT_DIR = "articles_txt"

CURSOR_STATE_FILE = "state/latest_published.json"


# ================================================================
# TEST MODE
# ================================================================

# 20 = test tối đa 20 article URLs
# 0  = không giới hạn
MAX_URLS = 0

# Test lần đầu chỉ chạy sitemap.
ENABLE_RSS = False

# Khi bật RSS:
# 300 giây = 5 phút
RSS_POLL_INTERVAL = 300


# ================================================================
# KEYWORD FILTER CONFIG
# ================================================================

# 0 = không giới hạn minimum word count
MIN_WORDS = 0

# Kiểm tra tối đa 2 câu liên tiếp
WINDOW_SIZE = 2

# Fallback token window
TOKEN_WINDOW = 80

# ROLE và ACTION cách nhau tối đa 15 token
STRICT_PROX_TOKENS = 15


# ================================================================
# LOGGER
# ================================================================

logger = logging.getLogger(__name__)


# ================================================================
# 2. LOAD SOURCES.JSON
# ================================================================

def load_links(path: str = SOURCE_FILE) -> dict:

    if not os.path.exists(path):

        return {
            "rss": [],
            "sitemap": [],
            "allowed_domains": [],
        }

    with open(
        path,
        "r",
        encoding="utf-8",
    ) as f:

        return json.load(f)


# ================================================================
# 3. BASIC REGEX
# ================================================================

ARTICLE_URL_RE = re.compile(
    r"^https?://.+",
    re.I,
)

RE_HTML_TAG = re.compile(
    r"<[^>]+>"
)

SENTENCE_SPLIT_RE = re.compile(
    r"(?<=[.!?])\s+|\n+"
)

TOKEN_RE = re.compile(
    r"\b\w+\b",
    re.I,
)


# ================================================================
# 4. ROLE KEYWORDS
# ================================================================

ROLE_KEYWORDS = [

    "loader",
    "dropper",
    "stager",
    "beacon",
    "implant",
    "downloader",
    "installer",

    "initial payload",
    "second stage",
    "first stage",
    "payload delivery",
    "initial stager",

    "loader component",
    "infection vector",
    "delivery mechanism",
    "malware downloader",

    "backdoor loader",
    "reflective loader",
    "shellcode loader",
    "macro loader",
    "script-based loader",

    "pe loader",
    "dll loader",

    "payload injector",

    "bootstrap loader",
    "stage loader",
    "infection loader",
    "remote loader",

    "powershell loader",

    "malware-as-a-service",
    "loader-as-a-service",
    "ransomware-as-a-service",

    "malware",
]


ROLE_PATTERNS_EXTRA = [

    r"first[-\s]?stage",

    r"second[-\s]?stage",

    r"payload[-\s]?delivery",

    r"shellcode[-\s]?loader",

    r"macro[-\s]?loader",

    r"pe[-\s]?loader",

    r"dll[-\s]?loader",

    r"malware[-\s]?as[-\s]?a[-\s]?service",

    r"loader[-\s]?as[-\s]?a[-\s]?service",

    r"ransomware[-\s]?as[-\s]?a[-\s]?service",
]


# ================================================================
# 5. ACTION KEYWORDS
# ================================================================

ACTION_KEYWORDS = [

    "download",
    "downloads",

    "fetch",
    "fetches",

    "retrieve",
    "retrieves",

    "deliver",
    "delivers",

    "install",
    "installs",

    "execute",
    "executes",

    "inject",
    "injects",

    "load",
    "loads",

    "spawn",
    "spawns",

    "drop",
    "drops",
    "dropped",

    "unpack",
    "unpacks",

    "decode",
    "decodes",

    "embed",
    "embeds",

    "launch",
    "launches",

    "initiate",
    "initiates",

    "trigger",
    "triggers",

    "distribute",
    "distributes",

    "deploy",
    "deploys",

    "facilitates",

    "responsible for",

    "acts as",

    "used to deploy",

    "used to deliver",

    "serves as",

    "communicates with c2",

    "command and control",

    "contacts c2",

    "beacons to c2",

    "fetches next stage",

    "executes second stage",

    "reflectively loads",

    "installs backdoor",

    "loads encrypted payload",

    "loads shellcode",

    "transfers payload",

    "stage delivery",
]


# ================================================================
# 6. TEXT HELPERS
# ================================================================

def _strip_html(text: str) -> str:

    if not text:
        return ""

    return RE_HTML_TAG.sub(
        " ",
        text,
    )


def _normalize_text(text: str) -> str:

    return " ".join(
        (text or "")
        .lower()
        .split()
    )


def _dedup_keep_order(
    values: List[str],
) -> List[str]:

    seen = set()

    output = []

    for value in values:

        value = (
            value
            or ""
        ).strip()

        if not value:
            continue

        if value in seen:
            continue

        seen.add(value)

        output.append(value)

    return output


def _split_sentences(
    text: str,
) -> List[str]:

    raw = _strip_html(
        text or ""
    )

    parts = SENTENCE_SPLIT_RE.split(
        raw
    )

    output = []

    for part in parts:

        part = _normalize_text(
            part
        )

        if part:
            output.append(
                part
            )

    return output


def _word_count(
    text: str,
) -> int:

    return len(
        TOKEN_RE.findall(
            text or ""
        )
    )


# ================================================================
# 7. KEYWORD → REGEX
# ================================================================

def _kw_to_pattern(
    keyword: str,
) -> str:

    keyword = _normalize_text(
        keyword
    )

    if not keyword:
        return ""

    parts = [

        part

        for part

        in re.split(
            r"[\s\-]+",
            keyword,
        )

        if part
    ]

    if not parts:
        return ""

    escaped = [

        re.escape(
            part
        )

        for part in parts
    ]

    if len(
        escaped
    ) == 1:

        return (
            rf"\b"
            rf"{escaped[0]}"
            rf"\b"
        )

    joined = (
        r"[-\s]+"
        .join(
            escaped
        )
    )

    return (
        rf"(?<!\w)"
        rf"{joined}"
        rf"(?!\w)"
    )


def _compile_keyword_regex(
    keywords: List[str],
    extra_patterns: Optional[
        List[str]
    ] = None,
) -> re.Pattern:

    patterns = []

    for keyword in (
        keywords
        or []
    ):

        pattern = _kw_to_pattern(
            keyword
        )

        if pattern:

            patterns.append(
                pattern
            )

    for pattern in (
        extra_patterns
        or []
    ):

        pattern = (
            pattern
            or ""
        ).strip()

        if pattern:

            patterns.append(
                pattern
            )

    patterns = _dedup_keep_order(
        patterns
    )

    if not patterns:

        return re.compile(
            r"(?!x)x",
            re.I,
        )

    regex = "|".join(

        f"(?:{pattern})"

        for pattern in patterns
    )

    return re.compile(
        regex,
        re.I,
    )


ROLE_RE = _compile_keyword_regex(
    ROLE_KEYWORDS,
    ROLE_PATTERNS_EXTRA,
)


ACTION_RE = _compile_keyword_regex(
    ACTION_KEYWORDS,
)


# ================================================================
# 8. TOKEN SPAN
# ================================================================

def _token_spans(
    text: str,
    pattern: re.Pattern,
) -> List[
    Tuple[
        int,
        int,
        str,
    ]
]:

    tokens = list(
        TOKEN_RE.finditer(
            text
        )
    )

    if not tokens:
        return []

    spans = []

    for match in pattern.finditer(
        text
    ):

        match_start, match_end = (
            match.span()
        )

        start_token = None

        end_token = None

        for index, token in enumerate(
            tokens
        ):

            token_start, token_end = (
                token.span()
            )

            if (
                token_end
                <= match_start
            ):
                continue

            if (
                token_start
                >= match_end
            ):
                break

            if start_token is None:

                start_token = index

            end_token = index

        if (
            start_token
            is not None
            and
            end_token
            is not None
        ):

            spans.append(
                (
                    start_token,
                    end_token,
                    match.group(0),
                )
            )

    return spans


def _span_gap(
    a,
    b,
) -> int:

    if a[1] < b[0]:

        return (
            b[0]
            - a[1]
            - 1
        )

    if b[1] < a[0]:

        return (
            a[0]
            - b[1]
            - 1
        )

    return 0


def _prox_ok(
    text: str,
    max_tokens: int,
) -> bool:

    role_spans = _token_spans(
        text,
        ROLE_RE,
    )

    action_spans = _token_spans(
        text,
        ACTION_RE,
    )

    if (
        not role_spans
        or
        not action_spans
    ):

        return False

    best_distance = (
        10 ** 9
    )

    for role_span in (
        role_spans
    ):

        for action_span in (
            action_spans
        ):

            distance = _span_gap(
                role_span,
                action_span,
            )

            if (
                distance
                < best_distance
            ):

                best_distance = (
                    distance
                )

            if (
                best_distance
                == 0
            ):

                return True

    return (
        best_distance
        <= max_tokens
    )


# ================================================================
# 9. STRICT WINDOW
# ================================================================

def _strict_window_ok(
    window: str,
) -> Tuple[
    bool,
    str,
]:

    if not window:

        return (
            False,
            "empty",
        )

    if not ROLE_RE.search(
        window
    ):

        return (
            False,
            "missing_role",
        )

    if not ACTION_RE.search(
        window
    ):

        return (
            False,
            "missing_action",
        )

    if not _prox_ok(
        window,
        STRICT_PROX_TOKENS,
    ):

        return (
            False,
            "far_role_action",
        )

    return (
        True,
        "ok",
    )


# ================================================================
# 10. TOKEN WINDOW FALLBACK
# ================================================================

def _iter_token_windows(
    text: str,
    window_size: int,
):

    tokens = TOKEN_RE.findall(
        text or ""
    )

    if not tokens:
        return

    size = max(
        1,
        int(
            window_size
        ),
    )

    step = max(
        1,
        size // 2,
    )

    for start in range(
        0,
        len(tokens),
        step,
    ):

        chunk = tokens[
            start:
            start + size
        ]

        if not chunk:
            break

        yield " ".join(
            chunk
        )

        if (
            start + size
            >= len(tokens)
        ):

            break


# ================================================================
# 11. KEYWORD FILTER
# ================================================================

def compute_loader_score(
    title: Optional[str],
    text: Optional[str],
    url: Optional[str] = None,
    extra: Optional[str] = None,
    enforce_min_words: bool = True,
) -> Tuple[
    int,
    List[str],
]:

    body_text = _normalize_text(
        _strip_html(
            text or ""
        )
    )

    if (
        enforce_min_words
        and
        MIN_WORDS > 0
        and
        _word_count(
            body_text
        )
        < MIN_WORDS
    ):

        return (
            0,
            [
                (
                    f"skip:"
                    f"min_words"
                    f"<{MIN_WORDS}"
                )
            ],
        )

    sentences = _split_sentences(
        body_text
    )

    score = 0

    matches = []

    window_size = max(
        1,
        WINDOW_SIZE,
    )

    # ------------------------------------------------------------
    # Sentence windows
    # ------------------------------------------------------------

    for index in range(
        len(sentences)
    ):

        sentence_window = (
            sentences[
                index:
                index
                + window_size
            ]
        )

        window = " ".join(
            sentence_window
        ).strip()

        if not window:
            continue

        ok, reason = (
            _strict_window_ok(
                window
            )
        )

        if not ok:
            continue

        score += 1

        matches.append(
            (
                f"strict_window_match"
                f"[{score}] "
                f"sent_idx=("
                f"{index},"
                f"{min(index + window_size - 1, len(sentences) - 1)}"
                f") "
                f"| window="
                f"{window[:500]}"
            )
        )

    # ------------------------------------------------------------
    # Token fallback
    # ------------------------------------------------------------

    if (
        score == 0
        and
        TOKEN_WINDOW > 0
        and
        _word_count(
            body_text
        )
        >= TOKEN_WINDOW
    ):

        for (
            index,
            window,
        ) in enumerate(

            _iter_token_windows(
                body_text,
                TOKEN_WINDOW,
            ),

            start=1,
        ):

            ok, reason = (
                _strict_window_ok(
                    window
                )
            )

            if not ok:
                continue

            score += 1

            matches.append(
                (
                    f"token_window_match"
                    f"[{score}] "
                    f"token_window_idx="
                    f"{index} "
                    f"| window="
                    f"{window[:500]}"
                )
            )

    if len(
        matches
    ) > 50:

        matches = (
            matches[:50]
            + ["..."]
        )

    return (
        score,
        matches,
    )


# ================================================================
# 12. CURSOR STORE
# ================================================================

class PublishedCursorStore:

    def __init__(
        self,
        state_path: str,
    ):

        self.state_path = (
            state_path
        )

        directory = os.path.dirname(
            state_path
        )

        if directory:

            os.makedirs(
                directory,
                exist_ok=True,
            )

        self.state = (
            self._load()
        )

    def _load(
        self,
    ) -> dict:

        if not os.path.exists(
            self.state_path
        ):

            return {
                "latest_published_ts":
                    None,

                "latest_published_iso":
                    None,

                "updated_at":
                    None,
            }

        try:

            with open(
                self.state_path,
                "r",
                encoding="utf-8",
            ) as f:

                data = json.load(
                    f
                )

            timestamp = data.get(
                "latest_published_ts"
            )

            if (
                timestamp
                is not None
            ):

                timestamp = int(
                    timestamp
                )

            return {

                "latest_published_ts":
                    timestamp,

                "latest_published_iso":
                    data.get(
                        "latest_published_iso"
                    ),

                "updated_at":
                    data.get(
                        "updated_at"
                    ),
            }

        except Exception:

            return {
                "latest_published_ts":
                    None,

                "latest_published_iso":
                    None,

                "updated_at":
                    None,
            }

    def get_ts(
        self,
    ) -> Optional[int]:

        timestamp = (
            self.state.get(
                "latest_published_ts"
            )
        )

        if timestamp is None:
            return None

        return int(
            timestamp
        )

    def update_if_newer(
        self,
        timestamp: Optional[int],
    ) -> bool:

        if timestamp is None:

            return False

        current = (
            self.get_ts()
        )

        if (
            current is not None
            and
            timestamp <= current
        ):

            return False

        self.state[
            "latest_published_ts"
        ] = int(
            timestamp
        )

        self.state[
            "latest_published_iso"
        ] = datetime.fromtimestamp(

            int(
                timestamp
            ),

            tz=timezone.utc,

        ).isoformat()

        self.state[
            "updated_at"
        ] = datetime.now(
            timezone.utc
        ).isoformat()

        self.save()

        return True

    def save(
        self,
    ):

        with open(
            self.state_path,
            "w",
            encoding="utf-8",
        ) as f:

            json.dump(
                self.state,
                f,
                ensure_ascii=False,
                indent=2,
            )


# ================================================================
# 13. TIME HELPERS
# ================================================================

def _struct_time_to_ts(
    struct_time_obj,
) -> Optional[int]:

    if not struct_time_obj:

        return None

    try:

        return int(
            calendar.timegm(
                struct_time_obj
            )
        )

    except Exception:

        return None


def _parse_isoish_datetime_to_ts(
    value: Optional[str],
) -> Optional[int]:

    if not value:
        return None

    value = (
        value.strip()
    )

    if not value:
        return None

    if value.endswith(
        "Z"
    ):

        value = (
            value[:-1]
            + "+00:00"
        )

    try:

        dt = datetime.fromisoformat(
            value
        )

        if dt.tzinfo is None:

            dt = dt.replace(
                tzinfo=timezone.utc
            )

        else:

            dt = dt.astimezone(
                timezone.utc
            )

        return int(
            dt.timestamp()
        )

    except Exception:
        pass

    for fmt in (

        "%Y-%m-%d",

        "%Y-%m-%d %H:%M:%S",

    ):

        try:

            dt = datetime.strptime(
                value,
                fmt,
            )

            dt = dt.replace(
                tzinfo=timezone.utc
            )

            return int(
                dt.timestamp()
            )

        except Exception:

            continue

    return None


# ================================================================
# 14. XML HELPERS
# ================================================================

def _local(
    tag: str,
) -> str:

    if "}" in tag:

        return tag.split(
            "}",
            1,
        )[-1]

    return tag


def _maybe_gunzip(
    data: bytes,
) -> bytes:

    if (
        len(data) >= 2
        and
        data[0] == 0x1F
        and
        data[1] == 0x8B
    ):

        try:

            return gzip.decompress(
                data
            )

        except Exception:

            return data

    return data


def _extract_urlnode_lastmod_ts(
    urlnode,
) -> Optional[int]:

    for child in urlnode:

        if (
            _local(
                child.tag
            )
            == "lastmod"
            and
            child.text
        ):

            return (
                _parse_isoish_datetime_to_ts(
                    child.text
                )
            )

    return None


# ================================================================
# 15. TRAFILATURA EXTRACTION
# ================================================================

def extract_with_trafilatura(
    html: str,
    url: str,
) -> Dict:

    extracted_text = (
        trafilatura.extract(
            html,
            url=url,
            include_links=False,
            include_images=False,
            include_tables=True,
            favor_precision=True,
        )
        or ""
    )

    selector = Selector(
        text=html
    )

    body = None

    for css in [

        "div.articlebody",

        "div.post-body",

        "div.post-body.entry-content",

        "article",

        "div[itemprop='articleBody']",

        "div#articlebody",

    ]:

        candidate = selector.css(
            css
        )

        if candidate:

            body = (
                candidate
            )

            break

    if body is None:

        body = selector

    embedded_links = []

    for anchor in (
        body.css(
            "a"
        )
    ):

        href = (
            anchor.attrib.get(
                "href"
            )
        )

        if not href:
            continue

        anchor_text = " ".join(

            value.strip()

            for value in anchor.css(
                "::text"
            ).getall()

            if value.strip()
        )

        embedded_links.append(
            {
                "href":
                    href,

                "text":
                    anchor_text[:300],
            }
        )

    normalized = " ".join(
        extracted_text.split()
    ).encode(
        "utf-8",
        errors="ignore",
    )

    content_sha256 = (
        hashlib.sha256(
            normalized
        ).hexdigest()
    )

    return {

        "extracted_text":
            extracted_text.strip(),

        "embedded_links":
            embedded_links,

        "content_sha256":
            content_sha256,
    }


# ================================================================
# 16. OUTPUT PIPELINE
#
# Scrapy 2.19 compatible:
# không yêu cầu spider argument.
# ================================================================

class ArticleToTxtPipeline:

    def __init__(
        self,
        output_dir: str,
        crawler,
    ):

        self.output_dir = (
            output_dir
        )

        self.crawler = (
            crawler
        )

    @classmethod
    def from_crawler(
        cls,
        crawler,
    ):

        output_dir = (
            crawler.settings.get(

                "ARTICLE_TXT_DIR",

                ARTICLE_OUTPUT_DIR,
            )
        )

        return cls(
            output_dir,
            crawler,
        )

    def open_spider(
        self,
    ):

        os.makedirs(
            self.output_dir,
            exist_ok=True,
        )

        logger.info(
            "[PIPELINE] Writing TXT to: %s",
            os.path.abspath(
                self.output_dir
            ),
        )

    @staticmethod
    def _safe_filename_from_url(
        url: str,
        title: Optional[str] = None,
    ) -> str:

        slug = (
            url
            .rstrip("/")
            .split("/")[-1]
        )

        slug = (
            slug.replace(
                ".html",
                "",
            )
        )

        if title:

            clean_title = re.sub(
                r"\s+",
                " ",
                title,
            ).strip().lower()

            clean_title = re.sub(
                r"[^a-z0-9\-_ ]+",
                "",
                clean_title,
            )

            clean_title = (
                clean_title.replace(
                    " ",
                    "-",
                )
            )

            if clean_title:

                slug = (
                    clean_title[:80]
                )

        url_hash = (

            hashlib.sha1(
                url.encode(
                    "utf-8"
                )
            )

            .hexdigest()[:10]
        )

        slug = re.sub(
            r"[^a-zA-Z0-9\-_]+",
            "-",
            slug,
        ).strip("-")

        if not slug:

            slug = "article"

        return (
            f"{slug}"
            f"__"
            f"{url_hash}"
            f".txt"
        )

    def process_item(
        self,
        item,
    ):

        source = (
            item.get(
                "source"
            )
            or
            "unknown"
        ).lower()

        if "rss" in source:

            group = "rss"

        else:

            group = "full"

        output_dir = (
            os.path.join(
                self.output_dir,
                group,
            )
        )

        os.makedirs(
            output_dir,
            exist_ok=True,
        )

        url = item.get(
            "url",
            "",
        )

        title = item.get(
            "title"
        )

        filename = (
            self._safe_filename_from_url(
                url,
                title,
            )
        )

        path = (
            os.path.join(
                output_dir,
                filename,
            )
        )

        lines = [

            "===== EXTRACTED_TEXT =====",

            "",

            (
                item.get(
                    "extracted_text",
                    "",
                )
                or
                ""
            ),

            "",
        ]

        with open(
            path,
            "w",
            encoding="utf-8",
        ) as f:

            f.write(
                "\n".join(
                    lines
                ).strip()
                + "\n"
            )

        logger.info(
            "[PIPELINE] Wrote: %s",
            path,
        )

        return item


# ================================================================
# 17. SITEMAP SPIDER
# ================================================================

class CTIFullSitemapSpider(
    scrapy.Spider
):

    name = "cti_full"

    allowed_domains = []

    custom_settings = {
        "DOWNLOAD_TIMEOUT":
            30,
    }

    def __init__(
        self,
        sitemap_url: str = "",
        max_urls: int = 0,
        focus_threshold: int = 1,
        cursor_state: str = CURSOR_STATE_FILE,
        *args,
        **kwargs,
    ):

        super().__init__(
            *args,
            **kwargs,
        )

        self.max_urls = int(
            max_urls
        )

        self.urls_scheduled = 0

        self.items_scraped = 0

        self.focus_threshold = int(
            focus_threshold
        )

        self.cursor = (
            PublishedCursorStore(
                cursor_state
            )
        )

        self.max_published_ts_seen = (
            self.cursor.get_ts()
        )

        config = (
            load_links()
        )

        self.allowed_domains = (
            config.get(
                "allowed_domains",
                [],
            )
        )

        candidates = []

        if sitemap_url:

            candidates.append(
                sitemap_url.strip()
            )

        candidates.extend(

            config.get(
                "sitemap",
                [],
            )
        )

        self.sitemap_candidates = [

            url

            for url in candidates

            if url
        ]

        self._seen_sitemaps = (
            set()
        )

        self._seen_article_urls = (
            set()
        )


    # ============================================================
    # IMPORTANT:
    #
    # Scrapy 2.19:
    # async def start()
    #
    # Không dùng start_requests()
    # ============================================================

    async def start(
        self,
    ):

        self.logger.info(
            (
                "[cti_full] "
                "Sitemap candidates=%s"
            ),
            self.sitemap_candidates,
        )

        self.logger.info(
            (
                "[cti_full] "
                "MAX_URLS=%d "
                "| focus_threshold=%d"
            ),
            self.max_urls,
            self.focus_threshold,
        )

        for (
            index,
            url,
        ) in enumerate(
            self.sitemap_candidates
        ):

            yield scrapy.Request(

                url,

                callback=
                    self.parse_sitemap,

                errback=
                    self.err_sitemap,

                dont_filter=True,

                meta={
                    "candidate_idx":
                        index,

                    "is_candidate":
                        True,
                },

                priority=1000,
            )


    # ============================================================
    # CLOSED
    # ============================================================

    def closed(
        self,
        reason,
    ):

        updated = (
            self.cursor
            .update_if_newer(
                self.max_published_ts_seen
            )
        )

        self.logger.info(
            (
                "[cti_full] Closed "
                "| reason=%s "
                "| scheduled=%d "
                "| kept=%d "
                "| cursor_updated=%s"
            ),
            reason,
            self.urls_scheduled,
            self.items_scraped,
            updated,
        )


    # ============================================================
    # SITEMAP ERROR
    # ============================================================

    def err_sitemap(
        self,
        failure,
    ):

        self.logger.warning(
            (
                "[cti_full] "
                "Sitemap request error: %s"
            ),
            failure,
        )


    # ============================================================
    # PARSE SITEMAP
    # ============================================================

    def parse_sitemap(
        self,
        response,
    ):

        self.logger.info(
            (
                "[cti_full] "
                "status=%s "
                "| url=%s"
            ),
            response.status,
            response.url,
        )

        body = _maybe_gunzip(
            response.body
        )

        try:

            root = ET.fromstring(
                body
            )

        except Exception:

            preview = (
                body[:200]
                .decode(
                    "utf-8",
                    errors="ignore",
                )
                .replace(
                    "\n",
                    " ",
                )
            )

            self.logger.warning(
                (
                    "[cti_full] "
                    "Invalid XML "
                    "| url=%s "
                    "| preview=%r"
                ),
                response.url,
                preview,
            )

            return

        root_name = (
            _local(
                root.tag
            )
        )

        self.logger.info(
            (
                "[cti_full] "
                "root tag=%s"
            ),
            root_name,
        )


        # ========================================================
        # ATOM FEED
        # ========================================================

        if root_name == "feed":

            parsed_feed = (
                feedparser.parse(
                    body
                )
            )

            entries = (
                parsed_feed.entries
                or
                []
            )

            self.logger.info(
                (
                    "[cti_full] "
                    "Atom entries=%d"
                ),
                len(
                    entries
                ),
            )

            for entry in entries:

                link = getattr(
                    entry,
                    "link",
                    None,
                )

                if not link:
                    continue

                link = (
                    link.strip()
                )

                yield from (
                    self._schedule_article(
                        link,
                        None,
                    )
                )

            return


        # ========================================================
        # SITEMAP INDEX
        # ========================================================

        if root_name == (
            "sitemapindex"
        ):

            child_count = 0

            for sitemap in root:

                if (
                    _local(
                        sitemap.tag
                    )
                    !=
                    "sitemap"
                ):

                    continue

                for child in sitemap:

                    if (
                        _local(
                            child.tag
                        )
                        !=
                        "loc"
                    ):

                        continue

                    if not child.text:

                        continue

                    child_url = (
                        child.text.strip()
                    )

                    if (
                        child_url
                        in
                        self._seen_sitemaps
                    ):

                        continue

                    self._seen_sitemaps.add(
                        child_url
                    )

                    child_count += 1

                    yield scrapy.Request(

                        child_url,

                        callback=
                            self.parse_sitemap,

                        errback=
                            self.err_sitemap,

                        dont_filter=True,

                        meta={
                            "is_candidate":
                                False,
                        },

                        priority=900,
                    )

            self.logger.info(
                (
                    "[cti_full] "
                    "child_sitemaps=%d"
                ),
                child_count,
            )

            return


        # ========================================================
        # URL SET
        # ========================================================

        if root_name == (
            "urlset"
        ):

            total_urls = 0

            scheduled_now = 0

            for url_node in root:

                if (
                    _local(
                        url_node.tag
                    )
                    !=
                    "url"
                ):

                    continue

                loc = None

                for child in url_node:

                    if (
                        _local(
                            child.tag
                        )
                        ==
                        "loc"
                        and
                        child.text
                    ):

                        loc = (
                            child.text.strip()
                        )

                        break

                if not loc:
                    continue

                total_urls += 1

                lastmod_ts = (
                    _extract_urlnode_lastmod_ts(
                        url_node
                    )
                )

                before = (
                    self.urls_scheduled
                )

                yield from (
                    self._schedule_article(
                        loc,
                        lastmod_ts,
                    )
                )

                if (
                    self.urls_scheduled
                    >
                    before
                ):

                    scheduled_now += 1

            self.logger.info(
                (
                    "[cti_full] "
                    "urlset URLs=%d "
                    "| scheduled_now=%d "
                    "| scheduled_total=%d"
                ),
                total_urls,
                scheduled_now,
                self.urls_scheduled,
            )

            return


        self.logger.warning(
            (
                "[cti_full] "
                "Unknown sitemap root=%s"
            ),
            root_name,
        )


    # ============================================================
    # SCHEDULE ARTICLE
    # ============================================================

    def _schedule_article(
        self,
        url: str,
        lastmod_ts: Optional[int],
    ):

        if not ARTICLE_URL_RE.match(
            url
        ):

            return

        if (
            url
            in
            self._seen_article_urls
        ):

            return

        if (
            self.max_urls
            and
            self.urls_scheduled
            >=
            self.max_urls
        ):

            return

        self._seen_article_urls.add(
            url
        )

        self.urls_scheduled += 1

        if (
            lastmod_ts
            is not None
            and
            (
                self.max_published_ts_seen
                is None
                or
                lastmod_ts
                >
                self.max_published_ts_seen
            )
        ):

            self.max_published_ts_seen = (
                lastmod_ts
            )

        yield scrapy.Request(

            url,

            callback=
                self.parse_article,

            meta={
                "source":
                    "full",

                "sitemap_lastmod_ts":
                    lastmod_ts,
            },

            priority=100,
        )


    # ============================================================
    # PARSE ARTICLE
    # ============================================================

    def parse_article(
        self,
        response,
    ):

        title = response.css(
            (
                "h1::text, "
                "h2::text, "
                "title::text, "
                ".entry-title::text"
            )
        ).get()

        if title:

            title = (
                title.strip()
            )

        extracted = (
            extract_with_trafilatura(
                response.text,
                response.url,
            )
        )

        extracted_text = (
            extracted.get(
                "extracted_text"
            )
            or
            ""
        )

        if not extracted_text:

            self.logger.info(
                (
                    "[cti_full] "
                    "EMPTY TEXT "
                    "| url=%s"
                ),
                response.url,
            )

            return

        score, matches = (
            compute_loader_score(

                title=title,

                text=
                    extracted_text,

                url=
                    response.url,
            )
        )

        keep = (
            score
            >=
            self.focus_threshold
        )

        self.logger.info(
            (
                "[cti_full][FOCUS] "
                "window_matches=%d "
                "| keep=%s "
                "| url=%s "
                "| title=%r"
            ),
            score,
            keep,
            response.url,
            (
                title
                or ""
            )[:120],
        )

        if (
            keep
            and
            matches
        ):

            for match in (
                matches[:5]
            ):

                self.logger.info(
                    (
                        "[FOCUS][MATCH] "
                        "%s"
                    ),
                    match,
                )

        if not keep:

            return

        self.items_scraped += 1

        yield {

            "source":
                "full",

            "url":
                response.url,

            "title":
                title,

            "fetched_at":
                int(
                    time.time()
                ),

            "published_ts":
                response.meta.get(
                    "sitemap_lastmod_ts"
                ),

            "loader_score":
                score,

            "loader_matches":
                matches,

            **extracted,
        }


# ================================================================
# 18. RSS SPIDER
#
# Hiện tại ENABLE_RSS=False nên chưa chạy.
# Để sẵn code cho giai đoạn sau.
# ================================================================

class CTIRssSpider(
    scrapy.Spider
):

    name = "cti_rss"

    allowed_domains = []

    handle_httpstatus_list = [
        304
    ]

    custom_settings = {
        "DOWNLOAD_TIMEOUT":
            30,
    }

    def __init__(
        self,
        poll_interval: int = RSS_POLL_INTERVAL,
        cursor_state: str = CURSOR_STATE_FILE,
        focus_threshold: int = 1,
        *args,
        **kwargs,
    ):

        super().__init__(
            *args,
            **kwargs,
        )

        self.poll_interval = int(
            poll_interval
        )

        self.focus_threshold = int(
            focus_threshold
        )

        self.cursor = (
            PublishedCursorStore(
                cursor_state
            )
        )

        self.latest_published_ts = (
            self.cursor.get_ts()
        )

        config = (
            load_links()
        )

        self.allowed_domains = (
            config.get(
                "allowed_domains",
                [],
            )
        )

        self.rss_candidates = [

            url

            for url

            in config.get(
                "rss",
                [],
            )

            if url
        ]

        self._etag = None

        self._modified_struct = None

        self._loop = None

        self._fetching = False

        self.poll_count = 0

        self.items_scraped = 0


    # Scrapy 2.19:
    # tạo async generator rỗng vì RSS requests
    # được schedule bằng LoopingCall.
    async def start(
        self,
    ):

        if False:
            yield None


    @classmethod
    def from_crawler(
        cls,
        crawler,
        *args,
        **kwargs,
    ):

        spider = (
            super()
            .from_crawler(
                crawler,
                *args,
                **kwargs,
            )
        )

        spider.crawler = (
            crawler
        )

        crawler.signals.connect(

            spider.spider_opened,

            signal=
                scrapy.signals
                .spider_opened,
        )

        crawler.signals.connect(

            spider.spider_closed,

            signal=
                scrapy.signals
                .spider_closed,
        )

        crawler.signals.connect(

            spider.spider_idle,

            signal=
                scrapy.signals
                .spider_idle,
        )

        return spider


    def spider_idle(
        self,
        spider=None,
    ):

        raise DontCloseSpider


    def spider_opened(
        self,
        spider=None,
    ):

        self.logger.info(
            (
                "[cti_rss] "
                "poll_interval=%ss "
                "| latest_published_ts=%s "
                "| feeds=%s"
            ),
            self.poll_interval,
            self.latest_published_ts,
            self.rss_candidates,
        )

        self._loop = task.LoopingCall(
            self._schedule_rss_fetch
        )

        self._loop.start(
            self.poll_interval,
            now=True,
        )


    def spider_closed(
        self,
        spider,
        reason,
    ):

        if (
            self._loop
            and
            self._loop.running
        ):

            self._loop.stop()


    def _conditional_headers(
        self,
    ) -> Dict[
        str,
        str,
    ]:

        headers = {}

        if self._etag:

            headers[
                "If-None-Match"
            ] = self._etag

        if self._modified_struct:

            headers[
                "If-Modified-Since"
            ] = formatdate(

                calendar.timegm(
                    self._modified_struct
                ),

                usegmt=True,
            )

        return headers


    def _schedule_rss_fetch(
        self,
    ):

        if self._fetching:

            return

        self._fetching = (
            True
        )

        self.poll_count += 1

        if not self.rss_candidates:

            self.logger.warning(
                (
                    "[cti_rss] "
                    "No RSS feeds configured."
                )
            )

            self._fetching = (
                False
            )

            return

        for (
            index,
            rss_url,
        ) in enumerate(
            self.rss_candidates
        ):

            request = scrapy.Request(

                rss_url,

                callback=
                    self.parse_rss,

                errback=
                    self._rss_errback,

                dont_filter=True,

                headers=
                    self._conditional_headers(),

                meta={
                    "rss_try_index":
                        index,

                    "poll_count":
                        self.poll_count,
                },

                priority=1000,
            )

            try:

                self.crawler.engine.crawl(
                    request
                )

            except TypeError:

                self.crawler.engine.crawl(
                    request,
                    self,
                )


    def _rss_errback(
        self,
        failure,
    ):

        self.logger.warning(
            (
                "[cti_rss] "
                "RSS fetch error: %r"
            ),
            failure.value,
        )

        self._fetching = (
            False
        )


    def parse_rss(
        self,
        response,
    ):

        self._fetching = (
            False
        )

        if response.status == 304:

            return

        parsed_feed = (
            feedparser.parse(
                response.body
            )
        )

        entries = getattr(
            parsed_feed,
            "entries",
            None,
        ) or []

        max_timestamp = (
            self.latest_published_ts
        )

        for entry in entries:

            link = getattr(
                entry,
                "link",
                None,
            )

            if not link:
                continue

            link = (
                link.strip()
            )

            entry_timestamp = (
                _struct_time_to_ts(

                    getattr(
                        entry,
                        "published_parsed",
                        None,
                    )

                    or

                    getattr(
                        entry,
                        "updated_parsed",
                        None,
                    )
                )
            )

            if (
                self.latest_published_ts
                is not None
                and
                entry_timestamp
                is not None
                and
                entry_timestamp
                <=
                self.latest_published_ts
            ):

                continue

            if (
                entry_timestamp
                is not None
                and
                (
                    max_timestamp
                    is None
                    or
                    entry_timestamp
                    >
                    max_timestamp
                )
            ):

                max_timestamp = (
                    entry_timestamp
                )

            yield scrapy.Request(

                link,

                callback=
                    self.parse_article,

                meta={
                    "source":
                        "rss",

                    "rss_published_ts":
                        entry_timestamp,
                },

                priority=900,
            )

        if (
            self.cursor
            .update_if_newer(
                max_timestamp
            )
        ):

            self.latest_published_ts = (
                self.cursor.get_ts()
            )


    def parse_article(
        self,
        response,
    ):

        title = response.css(
            (
                "h1::text, "
                "h2::text, "
                "title::text, "
                ".entry-title::text"
            )
        ).get()

        if title:

            title = (
                title.strip()
            )

        extracted = (
            extract_with_trafilatura(
                response.text,
                response.url,
            )
        )

        extracted_text = (
            extracted.get(
                "extracted_text"
            )
            or
            ""
        )

        if not extracted_text:

            return

        score, matches = (
            compute_loader_score(

                title=title,

                text=
                    extracted_text,

                url=
                    response.url,
            )
        )

        keep = (
            score
            >=
            self.focus_threshold
        )

        self.logger.info(
            (
                "[cti_rss][FOCUS] "
                "window_matches=%d "
                "| keep=%s "
                "| url=%s"
            ),
            score,
            keep,
            response.url,
        )

        if not keep:

            return

        self.items_scraped += 1

        yield {

            "source":
                "rss",

            "url":
                response.url,

            "title":
                title,

            "fetched_at":
                int(
                    time.time()
                ),

            "published_ts":
                response.meta.get(
                    "rss_published_ts"
                ),

            "loader_score":
                score,

            "loader_matches":
                matches,

            **extracted,
        }


# ================================================================
# 19. MAIN
# ================================================================

if __name__ == "__main__":

    from scrapy.crawler import (
        CrawlerProcess
    )

    process = CrawlerProcess(
        {
            # ====================================================
            # Logging
            # ====================================================

            "LOG_LEVEL":
                "INFO",

            # ====================================================
            # TXT Pipeline
            # ====================================================

            "ITEM_PIPELINES": {

                "__main__.ArticleToTxtPipeline":
                    300,
            },

            "ARTICLE_TXT_DIR":
                ARTICLE_OUTPUT_DIR,

            # ====================================================
            # Crawl settings
            # ====================================================

            "DOWNLOAD_DELAY":
                0.5,

            "CONCURRENT_REQUESTS_PER_DOMAIN":
                4,

            "ROBOTSTXT_OBEY":
                True,

            "USER_AGENT":
                (
                    "CTI-Research-Crawler/1.0 "
                    "(academic research)"
                ),
        }
    )


    # ============================================================
    # SITEMAP
    #
    # TEST:
    # MAX_URLS = 20
    # ============================================================

    process.crawl(

        CTIFullSitemapSpider,

        max_urls=
            MAX_URLS,

        focus_threshold=
            1,

        cursor_state=
            CURSOR_STATE_FILE,
    )


    # ============================================================
    # RSS
    #
    # TEST:
    # ENABLE_RSS = False
    #
    # nên block này chưa chạy.
    # ============================================================

    if ENABLE_RSS:

        process.crawl(

            CTIRssSpider,

            poll_interval=
                RSS_POLL_INTERVAL,

            focus_threshold=
                1,

            cursor_state=
                CURSOR_STATE_FILE,
        )


    # ============================================================
    # START
    # ============================================================

    process.start()


