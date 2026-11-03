import argparse
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import requests


# ============================================================
# PATH CONFIG
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

PROMPT_FILE = Path(
    os.getenv(
        "PROMPT_FILE",
        str(BASE_DIR / "prompt.txt"),
    )
)

# Golden (final) schema: UUID identifiers. Used by the validation stage.
SCHEMA_FILE = Path(
    os.getenv(
        "STIX_SCHEMA_FILE",
        str(BASE_DIR / "schemas" / "stix_lite_schema.json"),
    )
)

# Draft schema shown to the LLM: temporary identifiers (type--tmp-N) and an
# empty report.object_refs, exactly what prompt.txt asks for. Showing the golden
# schema here would contradict the prompt rules (it requires UUID patterns).
DRAFT_SCHEMA_FILE = Path(
    os.getenv(
        "STIX_DRAFT_SCHEMA_FILE",
        str(BASE_DIR / "schemas" / "stix_lite_draft_schema.json"),
    )
)


DEBUG_DIR = Path(
    os.getenv(
        "DEBUG_DIR",
        str(BASE_DIR / "debug"),
    )
)

FINAL_PROMPT_FILE = Path(
    os.getenv(
        "FINAL_PROMPT_FILE",
        str(DEBUG_DIR / "final_prompt.txt"),
    )
)


# ============================================================
# OLLAMA CONFIG
# ============================================================

OLLAMA_URL = os.getenv(
    "OLLAMA_URL",
    "http://localhost:11434/api/generate",
)

OLLAMA_MODEL = os.getenv(
    "OLLAMA_MODEL",
    "qwen2.5:7b",
)

# Read timeout for one generation request.
# 900 s is intentionally generous for CPU/low-VRAM local inference.
OLLAMA_TIMEOUT = int(
    os.getenv("OLLAMA_TIMEOUT", "900")
)

# Keep connection timeout separate from model generation timeout.
OLLAMA_CONNECT_TIMEOUT = int(
    os.getenv("OLLAMA_CONNECT_TIMEOUT", "10")
)

# Smaller defaults substantially reduce local generation cost while
# remaining configurable through environment variables.
OLLAMA_NUM_CTX = int(
    os.getenv("OLLAMA_NUM_CTX", "24576")
)

OLLAMA_NUM_PREDICT = int(
    os.getenv("OLLAMA_NUM_PREDICT", "5000")
)

OLLAMA_KEEP_ALIVE = os.getenv(
    "OLLAMA_KEEP_ALIVE",
    "10m",
)

# Enable Ollama JSON mode by default.
# If an older Ollama server rejects it, call_ollama() retries once
# without format="json".
OLLAMA_JSON_MODE = (
    os.getenv("OLLAMA_JSON_MODE", "1").strip().lower()
    not in {"0", "false", "no", "off"}
)


# Streaming keeps the HTTP connection active while a long local generation runs.
# The read timeout is therefore an inactivity timeout rather than a total
# generation-duration limit.
OLLAMA_STREAM = (
    os.getenv("OLLAMA_STREAM", "1").strip().lower()
    not in {"0", "false", "no", "off"}
)

# With temperature 0 a generation that falls into a repetition loop is aborted
# by Ollama ("token repeat limit reached") and fails identically on every rerun
# (e2e v1: P10 metadata call).  Retry such a call once with a repetition penalty.
OLLAMA_REPEAT_RETRY = (
    os.getenv("OLLAMA_REPEAT_RETRY", "1").strip().lower()
    not in {"0", "false", "no", "off"}
)
OLLAMA_REPEAT_RETRY_OPTIONS = {
    "repeat_penalty": float(os.getenv("OLLAMA_REPEAT_RETRY_PENALTY", "1.15")),
    "repeat_last_n": int(os.getenv("OLLAMA_REPEAT_RETRY_LAST_N", "256")),
}

# "stix"    the model WRITES the STIX draft (baseline / thesis-style single generation).
# "extract" the model fills a small form (techniques, malware, IOCs, links); code
#           validates it and builds the draft (see extract_report.py). Measured on
#           a real run, "stix" spent 88% of its 3,387 generated tokens on
#           unsupported objects, at 2.2 tokens/s.
ANALYZE_MODE = os.getenv("ANALYZE_MODE", "extract").strip().lower()

# In "stix" mode, drop what is provably wrong (see sanitize_initial_draft).
SANITIZE_STIX_DRAFT = (
    os.getenv("SANITIZE_STIX_DRAFT", "1").strip().lower()
    not in {"0", "false", "no", "off"}
)

# 0 = do not truncate.
MAX_REPORT_CHARS = int(
    os.getenv("MAX_REPORT_CHARS", "0")
)

MAX_RAG_CHARS = int(
    os.getenv("MAX_RAG_CHARS", "0")
)

# Only used for a cheap pre-flight warning (the exact count comes back from
# Ollama as prompt_eval_count). Measured on the compact RAG context:
# 21,441 chars = 5,148 tokens = 4.16 chars/token.
CHARS_PER_TOKEN = float(
    os.getenv("CHARS_PER_TOKEN", "4.0")
)


def validate_ollama_config() -> None:
    """
    Fail early on invalid local Ollama configuration values.
    """
    if OLLAMA_TIMEOUT <= 0:
        raise ValueError(
            "OLLAMA_TIMEOUT must be > 0."
        )

    if OLLAMA_CONNECT_TIMEOUT <= 0:
        raise ValueError(
            "OLLAMA_CONNECT_TIMEOUT must be > 0."
        )

    if OLLAMA_NUM_CTX <= 0:
        raise ValueError(
            "OLLAMA_NUM_CTX must be > 0."
        )

    if OLLAMA_NUM_PREDICT <= 0:
        raise ValueError(
            "OLLAMA_NUM_PREDICT must be > 0."
        )

    if OLLAMA_NUM_PREDICT >= OLLAMA_NUM_CTX:
        raise ValueError(
            "OLLAMA_NUM_PREDICT must be smaller than OLLAMA_NUM_CTX "
            f"({OLLAMA_NUM_PREDICT} >= {OLLAMA_NUM_CTX})."
        )


    if ANALYZE_MODE not in {"stix", "extract"}:
        raise ValueError(
            "ANALYZE_MODE must be either 'stix' or 'extract'. "
            f"Got: {ANALYZE_MODE!r}"
        )


# ============================================================
# PROMPT PLACEHOLDERS
# ============================================================

PLACEHOLDER_RAG = "__RAG_CONTEXT__"
PLACEHOLDER_REPORT = "__REPORT_TEXT__"
PLACEHOLDER_ENTITIES = "__ENTITIES_JSON__"
PLACEHOLDER_SCHEMA = "__GOLDEN_STIX_SCHEMA__"
PLACEHOLDER_TIME = "__GENERATION_TIME__"


# ============================================================
# LOAD PROMPT / SCHEMA
# ============================================================

def load_prompt_template() -> str:
    """
    Load prompt.txt and ensure all required placeholders exist.
    """
    if not PROMPT_FILE.exists():
        raise FileNotFoundError(
            f"Prompt file not found: {PROMPT_FILE}"
        )

    text = PROMPT_FILE.read_text(
        encoding="utf-8"
    ).strip()

    if not text:
        raise ValueError(
            f"Prompt file is empty: {PROMPT_FILE}"
        )

    required_tokens = (
        PLACEHOLDER_RAG,
        PLACEHOLDER_REPORT,
        PLACEHOLDER_ENTITIES,
        PLACEHOLDER_SCHEMA,
        PLACEHOLDER_TIME,
    )

    missing = [
        token
        for token in required_tokens
        if token not in text
    ]

    if missing:
        raise ValueError(
            "prompt.txt is missing placeholders: "
            + ", ".join(missing)
        )

    return text


def load_prompt_schema() -> Dict[str, Any]:
    """
    Load the DRAFT schema that is injected into the prompt.

    Looks in schemas/ and then next to this file, so the file works wherever it
    was copied. Failing loudly is deliberate: silently falling back to the golden
    schema would show the LLM UUID patterns that contradict prompt.txt.
    """
    candidates = [
        DRAFT_SCHEMA_FILE,
        BASE_DIR / DRAFT_SCHEMA_FILE.name,
    ]

    for path in candidates:
        if path.exists():
            with path.open("r", encoding="utf-8") as f:
                schema = json.load(f)

            if not isinstance(schema, dict):
                raise ValueError(
                    "Draft STIX schema must be a JSON object."
                )

            return schema

    raise FileNotFoundError(
        "Draft STIX schema not found. Looked for: "
        + ", ".join(str(p) for p in candidates)
        + ". Copy stix_lite_draft_schema.json into schemas/ or set "
        "STIX_DRAFT_SCHEMA_FILE."
    )


def load_golden_schema() -> Dict[str, Any]:
    """
    Load project Golden STIX schema.
    """
    if not SCHEMA_FILE.exists():
        raise FileNotFoundError(
            f"Golden STIX schema not found: {SCHEMA_FILE}"
        )

    with SCHEMA_FILE.open(
        "r",
        encoding="utf-8",
    ) as f:
        schema = json.load(f)

    if not isinstance(schema, dict):
        raise ValueError(
            "Golden STIX schema must be a JSON object."
        )

    return schema


# ============================================================
# TIME / INPUT HELPERS
# ============================================================

def utc_now() -> str:
    """
    Return current UTC time in STIX-friendly ISO-8601 form.
    """
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def clip_text(
    text: str,
    limit: int,
    label: str,
) -> str:
    """
    Optional clipping.

    limit <= 0 means no clipping.

    If clipping is enabled, keep both the beginning and the end
    so useful IoCs at the end of a report are not silently lost.
    """
    if not isinstance(text, str):
        text = str(text)

    if limit <= 0 or len(text) <= limit:
        return text

    print(
        f"[WARN] {label} truncated: "
        f"{len(text)} -> {limit} characters"
    )

    marker = (
        "\n\n"
        "[... CONTENT TRUNCATED BY LOCAL PIPELINE ...]"
        "\n\n"
    )

    usable = max(
        limit - len(marker),
        0,
    )

    head_len = usable * 2 // 3
    tail_len = usable - head_len

    if tail_len <= 0:
        return text[:head_len] + marker

    return (
        text[:head_len]
        + marker
        + text[-tail_len:]
    )


def normalize_entities(
    entities: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Ensure entities are supplied as a dictionary.
    """
    if entities is None:
        return {}

    if not isinstance(entities, dict):
        raise TypeError(
            "entities must be a dictionary"
        )

    return entities


# ============================================================
# PROMPT RENDERING
# ============================================================

def render_prompt(
    *,
    report_text: str,
    entities: Dict[str, Any],
    context: str,
    schema: Dict[str, Any],
) -> str:
    """
    Inject CTI report, extracted entities, RAG context,
    Golden STIX schema, and generation time into prompt.txt.

    Direct string replacement is used instead of str.format()
    because JSON examples contain many literal braces.
    """
    template = load_prompt_template()

    report_text = clip_text(
        report_text,
        MAX_REPORT_CHARS,
        "CTI report",
    )

    context = clip_text(
        context or "",
        MAX_RAG_CHARS,
        "RAG context",
    )

    values = {
        PLACEHOLDER_RAG: context or "[]",
        PLACEHOLDER_REPORT: report_text.strip(),
        PLACEHOLDER_ENTITIES: json.dumps(
            entities,
            ensure_ascii=False,
            indent=2,
        ),
        PLACEHOLDER_SCHEMA: json.dumps(
            schema,
            ensure_ascii=False,
            indent=2,
        ),
        PLACEHOLDER_TIME: utc_now(),
    }

    # ONE regex pass: sequential str.replace() would also rewrite
    # placeholder-looking text that was just inserted (e.g. inside the report).
    return re.sub(
        r"__[A-Z_]+__",
        lambda match: values.get(
            match.group(0),
            match.group(0),
        ),
        template,
    )


def build_analysis_prompt(
    *,
    report_text: str,
    entities: Dict[str, Any],
    context: str,
) -> str:
    """
    Build the exact final prompt that will be sent to Ollama.

    Keeping this as a public helper makes prompt-size/token-budget testing
    reproducible without triggering a full generation.
    """
    if not isinstance(report_text, str):
        raise TypeError("report_text must be a string")

    if not report_text.strip():
        raise ValueError("report_text is empty")

    entities = normalize_entities(entities)
    schema = load_prompt_schema()

    return render_prompt(
        report_text=report_text,
        entities=entities,
        context=context,
        schema=schema,
    )


def save_debug_prompt(
    prompt: str,
    path: Path = FINAL_PROMPT_FILE,
) -> Path:
    """Write the exact Ollama prompt to disk for token-budget inspection."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(prompt, encoding="utf-8")
    return path


# ============================================================
# OLLAMA REQUEST
# ============================================================

def build_ollama_payload(
    prompt: str,
    *,
    json_mode: bool,
    stream: bool = OLLAMA_STREAM,
    extra_options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Build Ollama /api/generate request.

    Streaming is enabled by default so long local generations do not have to
    finish before Python receives any response bytes.
    """
    payload: Dict[str, Any] = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": stream,
        "keep_alive": OLLAMA_KEEP_ALIVE,
        "options": {
            "temperature": 0,
            "num_ctx": OLLAMA_NUM_CTX,
            "num_predict": OLLAMA_NUM_PREDICT,
            **(extra_options or {}),
        },
    }

    if json_mode:
        payload["format"] = "json"

    return payload

def _post_ollama(
    payload: Dict[str, Any],
    *,
    stream: bool = False,
) -> requests.Response:
    """
    Send one Ollama request.

    With stream=True, OLLAMA_TIMEOUT acts as a read-inactivity timeout: every
    received chunk resets the wait. This avoids losing a 15-30 minute generation
    merely because the whole response was not completed within one fixed window.
    """
    try:
        return requests.post(
            OLLAMA_URL,
            json=payload,
            stream=stream,
            timeout=(
                OLLAMA_CONNECT_TIMEOUT,
                OLLAMA_TIMEOUT,
            ),
        )

    except requests.ConnectTimeout as exc:
        raise RuntimeError(
            "Timed out while connecting to Ollama at "
            f"{OLLAMA_URL} after {OLLAMA_CONNECT_TIMEOUT}s. "
            "Ensure the Ollama service is running."
        ) from exc

    except requests.ReadTimeout as exc:
        raise RuntimeError(
            "Ollama produced no response data within the configured read "
            f"timeout ({OLLAMA_TIMEOUT}s). "
            f"Current model='{OLLAMA_MODEL}', "
            f"num_ctx={OLLAMA_NUM_CTX}, "
            f"num_predict={OLLAMA_NUM_PREDICT}, "
            f"stream={stream}."
        ) from exc

    except requests.ConnectionError as exc:
        raise RuntimeError(
            "Cannot connect to Ollama at "
            f"{OLLAMA_URL}. Ensure Ollama is running and "
            f"model '{OLLAMA_MODEL}' is installed."
        ) from exc

    except requests.RequestException as exc:
        raise RuntimeError(
            "Ollama HTTP request failed: "
            f"{type(exc).__name__}: {exc}"
        ) from exc

def _decode_ollama_body(
    response: requests.Response,
) -> Dict[str, Any]:
    """
    Decode the Ollama HTTP wrapper as JSON.
    """
    try:
        body = response.json()

    except ValueError as exc:
        preview = response.text[:1000]

        raise RuntimeError(
            "Ollama returned a non-JSON HTTP response. "
            f"HTTP {response.status_code}. "
            f"Body preview: {preview!r}"
        ) from exc

    if not isinstance(body, dict):
        raise RuntimeError(
            "Ollama HTTP response must be a JSON object."
        )

    return body


def _collect_ollama_stream(
    response: requests.Response,
) -> Dict[str, Any]:
    """
    Consume Ollama's NDJSON stream and reconstruct the same logical response
    shape used by non-streaming /api/generate.

    The final returned dict contains:
      - response: concatenated generated text
      - prompt_eval_count / eval_count / done_reason from the final chunk
    """
    parts = []
    final_meta: Dict[str, Any] = {}
    started = time.monotonic()
    last_progress = started
    chunks_seen = 0

    try:
        for raw_line in response.iter_lines(decode_unicode=True):
            if not raw_line:
                continue

            chunks_seen += 1

            try:
                item = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    "Ollama streaming response contained invalid NDJSON. "
                    f"Line preview: {raw_line[:500]!r}"
                ) from exc

            if not isinstance(item, dict):
                continue

            if item.get("error"):
                raise RuntimeError(
                    "Ollama returned an API error: "
                    f"{item.get('error')}"
                )

            piece = item.get("response", "")
            if isinstance(piece, str) and piece:
                parts.append(piece)

            if item.get("done") is True:
                final_meta = item

            now = time.monotonic()
            if now - last_progress >= 30:
                elapsed = int(now - started)
                print(
                    "[OLLAMA] streaming... "
                    f"elapsed={elapsed}s | "
                    f"received_chars={sum(len(p) for p in parts)}"
                )
                last_progress = now

    except requests.ReadTimeout as exc:
        raise RuntimeError(
            "Ollama streaming stalled: no new data arrived within "
            f"{OLLAMA_TIMEOUT}s."
        ) from exc

    text = "".join(parts)

    if not text.strip():
        raise ValueError(
            "Ollama returned an empty streaming response."
        )

    if not final_meta:
        print(
            "[WARN] The Ollama stream ended without a final done=true "
            "chunk (connection dropped or server stopped). The output is "
            "probably incomplete and no token counts are available."
        )

    body = dict(final_meta)
    body["_stream_incomplete"] = not bool(final_meta)
    body["response"] = text
    body["_stream_chunks"] = chunks_seen
    body["_stream_elapsed_s"] = round(time.monotonic() - started, 2)
    return body



# Stats of the most recent Ollama call (tokens, seconds, tokens/s). pipeline.py
# can log them to measure how many reports per hour the hardware processes.
LAST_CALL_STATS: Dict[str, Any] = {}


def get_last_call_stats() -> Dict[str, Any]:
    return dict(LAST_CALL_STATS)


def estimate_tokens(
    text: str,
) -> int:
    return int(len(text) / CHARS_PER_TOKEN) + 1


def _seconds(
    nanoseconds: Any,
) -> Optional[float]:
    if isinstance(nanoseconds, (int, float)) and nanoseconds > 0:
        return nanoseconds / 1e9

    return None


def _per_second(
    count: Any,
    seconds: Optional[float],
) -> Optional[float]:
    if isinstance(count, (int, float)) and seconds:
        return count / seconds

    return None


def call_ollama(
    prompt: str,
) -> str:
    """
    Call Ollama and return generated text.

    JSON mode remains enabled when supported. Streaming is preferred for long
    local inference so response chunks keep the HTTP connection active.
    """
    print(
        "[OLLAMA] "
        f"model={OLLAMA_MODEL} | "
        f"timeout={OLLAMA_TIMEOUT}s | "
        f"num_ctx={OLLAMA_NUM_CTX} | "
        f"num_predict={OLLAMA_NUM_PREDICT} | "
        f"json_mode={OLLAMA_JSON_MODE} | "
        f"stream={OLLAMA_STREAM}"
    )

    estimated_prompt_tokens = estimate_tokens(prompt)

    print(
        f"[OLLAMA] Prompt size: {len(prompt)} characters "
        f"(~{estimated_prompt_tokens} tokens estimated)"
    )

    if estimated_prompt_tokens + OLLAMA_NUM_PREDICT > OLLAMA_NUM_CTX:
        print(
            "[WARN] Estimated prompt + num_predict exceeds num_ctx "
            f"({estimated_prompt_tokens} + {OLLAMA_NUM_PREDICT} > "
            f"{OLLAMA_NUM_CTX}). Ollama may silently drop part of the "
            "prompt. Lower --rag-max-chars / MAX_REPORT_CHARS, or raise "
            "OLLAMA_NUM_CTX."
        )

    def do_request(json_mode: bool, extra_options: Optional[Dict[str, Any]]) -> requests.Response:
        payload = build_ollama_payload(
            prompt,
            json_mode=json_mode,
            stream=OLLAMA_STREAM,
            extra_options=extra_options,
        )
        return _post_ollama(
            payload,
            stream=OLLAMA_STREAM,
        )

    def generate(extra_options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        response = do_request(OLLAMA_JSON_MODE, extra_options)

        if response.status_code >= 400 and OLLAMA_JSON_MODE:
            preview = response.text[:1000]
            print(
                "[WARN] Ollama JSON-mode request failed "
                f"(HTTP {response.status_code}). "
                f"Preview: {preview!r}. "
                "Retrying once without format='json'..."
            )
            response.close()
            response = do_request(False, extra_options)

        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            preview = response.text[:1500]
            raise RuntimeError(
                "Ollama returned an HTTP error: "
                f"{response.status_code}. "
                f"Body preview: {preview!r}"
            ) from exc

        if OLLAMA_STREAM:
            body = _collect_ollama_stream(response)
        else:
            body = _decode_ollama_body(response)

        if body.get("error"):
            raise RuntimeError(
                "Ollama returned an API error: "
                f"{body.get('error')}"
            )
        return body

    try:
        body = generate()
    except RuntimeError as exc:
        if not (OLLAMA_REPEAT_RETRY and "repeat" in str(exc).lower()):
            raise
        print(
            f"[WARN] {exc}. Retrying once with {OLLAMA_REPEAT_RETRY_OPTIONS}..."
        )
        body = generate(OLLAMA_REPEAT_RETRY_OPTIONS)

    raw_text = body.get("response", "")

    if not isinstance(raw_text, str):
        raise ValueError(
            "Ollama response field is not a string."
        )

    if not raw_text.strip():
        raise ValueError(
            "Ollama returned an empty response."
        )

    done_reason = body.get("done_reason")

    if done_reason == "length":
        print(
            "[WARN] Ollama stopped because the generation token "
            "limit was reached. Consider increasing "
            "OLLAMA_NUM_PREDICT if the JSON draft is incomplete."
        )

    prompt_eval_count = body.get("prompt_eval_count")
    eval_count = body.get("eval_count")

    print(
        "[OLLAMA] "
        f"prompt_tokens={prompt_eval_count} | "
        f"generated_tokens={eval_count} | "
        f"done_reason={done_reason}"
    )

    prompt_seconds = _seconds(body.get("prompt_eval_duration"))
    generation_seconds = _seconds(body.get("eval_duration"))
    total_seconds = _seconds(body.get("total_duration"))
    load_seconds = _seconds(body.get("load_duration"))

    LAST_CALL_STATS.clear()
    LAST_CALL_STATS.update({
        "done_reason": done_reason,
        "prompt_tokens": prompt_eval_count,
        "generated_tokens": eval_count,
        "prompt_seconds": prompt_seconds,
        "generation_seconds": generation_seconds,
        "load_seconds": load_seconds,
        "total_seconds": total_seconds,
        "prompt_tokens_per_second": _per_second(prompt_eval_count, prompt_seconds),
        "generation_tokens_per_second": _per_second(eval_count, generation_seconds),
        "prompt_chars_per_token": (
            len(prompt) / prompt_eval_count
            if isinstance(prompt_eval_count, int) and prompt_eval_count > 0
            else None
        ),
        "stream_incomplete": bool(body.get("_stream_incomplete")),
    })

    if total_seconds is not None:
        def fmt(value: Optional[float], digits: int = 1) -> str:
            return "n/a" if value is None else f"{value:.{digits}f}"

        print(
            "[OLLAMA] "
            f"total={fmt(total_seconds)}s (model load {fmt(load_seconds)}s) | "
            f"prompt {fmt(prompt_seconds)}s "
            f"@ {fmt(LAST_CALL_STATS['prompt_tokens_per_second'], 0)} tok/s | "
            f"generation {fmt(generation_seconds)}s "
            f"@ {fmt(LAST_CALL_STATS['generation_tokens_per_second'])} tok/s"
        )

    if (
        isinstance(prompt_eval_count, int)
        and isinstance(eval_count, int)
        and prompt_eval_count + eval_count >= OLLAMA_NUM_CTX - 8
    ):
        print(
            "[WARN] Prompt + output filled the context window "
            f"({prompt_eval_count} + {eval_count} >= num_ctx={OLLAMA_NUM_CTX}); "
            "Ollama may have dropped part of the prompt."
        )

    if OLLAMA_STREAM:
        print(
            "[OLLAMA] "
            f"stream_chunks={body.get('_stream_chunks')} | "
            f"stream_elapsed={body.get('_stream_elapsed_s')}s"
        )

    return raw_text


# ============================================================
# JSON EXTRACTION
# ============================================================

def strip_markdown_fence(
    text: str,
) -> str:
    """
    Remove accidental ```json fences.
    """
    text = text.strip()

    if not text.startswith("```"):
        return text

    lines = text.splitlines()

    if lines and lines[0].strip().startswith("```"):
        lines = lines[1:]

    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]

    return "\n".join(lines).strip()


def extract_json_strict(
    text: str,
) -> Dict[str, Any]:
    """
    Extract the first complete valid JSON object.

    JSONDecoder is used instead of manual brace counting so braces
    inside JSON string values do not break parsing.
    """
    text = strip_markdown_fence(
        text
    )

    # Fast path: whole response is already JSON.
    try:
        obj = json.loads(text)

        if isinstance(obj, dict):
            return obj

    except json.JSONDecodeError:
        pass

    # Fallback: find the first valid JSON object in mixed output.
    decoder = json.JSONDecoder()

    for match in re.finditer(
        r"\{",
        text,
    ):
        start = match.start()

        try:
            obj, _ = decoder.raw_decode(
                text[start:]
            )

        except json.JSONDecodeError:
            continue

        if isinstance(obj, dict):
            return obj

    raise ValueError(
        "No complete valid JSON object found "
        "in the Ollama response."
    )


# ============================================================
# INITIAL DRAFT CHECK
# ============================================================

def validate_initial_draft_shape(
    draft: Dict[str, Any],
) -> None:
    """
    Validate only the minimum shape expected at Figure 13.

    Do NOT require final UUIDv4 identifiers here because UUID repair,
    normalization, and full validation happen in later stages.
    """
    if not isinstance(draft, dict):
        raise ValueError(
            "Initial draft must be a JSON object."
        )

    if draft.get("type") != "bundle":
        raise ValueError(
            "Initial draft top-level type must be 'bundle'."
        )

    objects = draft.get(
        "objects"
    )

    if not isinstance(objects, list):
        raise ValueError(
            "Initial draft must contain an 'objects' array."
        )

    report_count = sum(
        1
        for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") == "report"
    )

    if report_count != 1:
        raise ValueError(
            "Initial draft must contain exactly one report object. "
            f"Found: {report_count}"
        )


# System utilities and runtimes: seeing their name in a report is a behaviour
# (an ATT&CK technique), not an indicator of compromise.
BENIGN_FILE_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "mshta.exe", "msiexec.exe",
    "regsvr32.exe", "wscript.exe", "cscript.exe", "schtasks.exe", "wmic.exe", "net.exe",
    "net1.exe", "certutil.exe", "bitsadmin.exe", "svchost.exe", "explorer.exe",
    "taskkill.exe", "reg.exe", "sc.exe", "conhost.exe", "sechealthui.exe", "msmpeng.exe",
    "node.js", "node.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe",
}

# Names too generic to identify anything on their own.
GENERIC_FILE_NAMES = {"setup.exe", "install.exe", "installer.exe", "update.exe", "setup.msi"}

# (source type, target type) -> the relationship type prompt.txt allows.
ALLOWED_RELATIONSHIPS = {
    ("threat-actor", "malware"): "uses",
    ("malware", "infrastructure"): "communicates-with",
    ("indicator", "malware"): "indicates",
    ("malware", "malware"): "drops",
    ("malware", "attack-pattern"): "uses",
    ("campaign", "malware"): "uses",
    ("threat-actor", "campaign"): "attributed-to",
}


def sanitize_initial_draft(
    draft: Dict[str, Any],
) -> list:
    """
    Remove, in place, what is provably wrong in a model-written draft and return
    a list of notes. Nothing is added or rewritten:

      - file-name indicators for system utilities, runtimes or generic installer
        names (they describe behaviour, not compromise);
      - relationships whose type is not the one allowed for that pair of object
        types (for example 'malware uses indicator', 'malware uses malware');
      - relationships with a missing endpoint;
      - indicator -> malware links when one indicator is tied to several malware
        (a Cartesian product, not evidence).
    """
    notes: list = []
    objects = [o for o in draft.get("objects", []) if isinstance(o, dict)]
    removed_ids = set()

    for obj in objects:
        if obj.get("type") != "indicator":
            continue

        match = re.fullmatch(r"\[\s*file:name\s*=\s*'([^']+)'\s*\]", str(obj.get("pattern", "")).strip())

        if match and match.group(1).strip().lower() in (BENIGN_FILE_NAMES | GENERIC_FILE_NAMES):
            removed_ids.add(obj.get("id"))
            notes.append(f"dropped indicator {obj.get('id')} ({match.group(1)}): utility/runtime or generic file name")

    kept = [o for o in objects if o.get("id") not in removed_ids]
    types = {o.get("id"): o.get("type") for o in kept}

    fanout: Dict[str, set] = {}
    for obj in kept:
        if obj.get("type") == "relationship" and types.get(obj.get("source_ref")) == "indicator" and types.get(obj.get("target_ref")) == "malware":
            fanout.setdefault(obj["source_ref"], set()).add(obj["target_ref"])

    final = []
    for obj in kept:
        if obj.get("type") != "relationship":
            final.append(obj)
            continue

        source_type, target_type = types.get(obj.get("source_ref")), types.get(obj.get("target_ref"))
        relationship_type = obj.get("relationship_type")

        if source_type is None or target_type is None:
            notes.append(f"dropped {obj.get('id')}: endpoint missing")
        elif relationship_type != "related-to" and ALLOWED_RELATIONSHIPS.get((source_type, target_type)) != relationship_type:
            notes.append(f"dropped {obj.get('id')}: '{relationship_type}' is not allowed for {source_type} -> {target_type}")
        elif len(fanout.get(obj.get("source_ref"), ())) > 1 and source_type == "indicator":
            notes.append(f"dropped {obj.get('id')}: {obj.get('source_ref')} is tied to several malware without evidence")
        else:
            final.append(obj)

    draft["objects"] = final
    return notes


def check_draft_conventions(
    draft: Dict[str, Any],
) -> list:
    """
    Soft checks of the conventions prompt.txt asks for. Warnings only: the
    UUID/normalisation stage can still repair most of these, so a draft is never
    rejected here, but the failure modes seen with a 7B model (zero-filled
    UUID-looking ids, duplicated ids, pre-filled object_refs, dangling
    relationship references, runaway repetition) are reported early.
    """
    warnings = []
    objects = draft.get("objects", [])

    if draft.get("id") != "bundle--tmp-0":
        warnings.append(
            f"bundle id is {draft.get('id')!r}, expected 'bundle--tmp-0'"
        )

    seen = {}
    for obj in objects:
        if not isinstance(obj, dict):
            warnings.append("an entry of objects[] is not an object")
            continue

        object_id = obj.get("id")

        if not isinstance(object_id, str) or not re.fullmatch(r"[a-z-]+--tmp-[0-9]+", object_id):
            warnings.append(
                f"{obj.get('type')} has id {object_id!r}, expected '<type>--tmp-<n>'"
            )

        if isinstance(object_id, str):
            if object_id in seen:
                warnings.append(f"duplicate id {object_id!r}")
            seen[object_id] = obj.get("type")

    ids = set(seen)

    for obj in objects:
        if not isinstance(obj, dict):
            continue

        if obj.get("type") == "report" and obj.get("object_refs") not in ([], None):
            warnings.append(
                "report.object_refs is not empty "
                f"({len(obj.get('object_refs') or [])} entries); it must be [] "
                "in the initial draft"
            )

        if obj.get("type") == "relationship":
            for field in ("source_ref", "target_ref"):
                if obj.get(field) not in ids:
                    warnings.append(
                        f"relationship {obj.get('id')} {field}={obj.get(field)!r} "
                        "does not match any object id"
                    )

    # Runaway repetition: the same indicator pattern emitted several times.
    patterns = [
        obj.get("pattern")
        for obj in objects
        if isinstance(obj, dict) and obj.get("type") == "indicator"
    ]
    repeated = len(patterns) - len(set(patterns))

    if repeated:
        warnings.append(
            f"{repeated} indicator(s) repeat an earlier pattern (possible repetition loop)"
        )

    return warnings


def _report_draft_conventions(
    draft: Dict[str, Any],
) -> None:
    from collections import Counter

    counts = Counter(
        obj.get("type")
        for obj in draft.get("objects", [])
        if isinstance(obj, dict)
    )

    print(
        "[DRAFT] objects by type: "
        + ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: str(kv[0])))
    )

    for warning in check_draft_conventions(draft):
        print(f"[WARN] draft: {warning}")


# ============================================================
# MAIN API USED BY pipeline.py
# ============================================================

def analyze_rendered_prompt(
    prompt: str,
) -> str:
    """
    Send an already-rendered prompt to Ollama and return the validated
    Figure-13-style initial STIX draft as a JSON string.

    This is also used by the standalone CLI so a dumped final_prompt.txt is
    byte-for-byte the same prompt that is sent to Ollama.
    """
    if not isinstance(prompt, str):
        raise TypeError("prompt must be a string")

    if not prompt.strip():
        raise ValueError("prompt is empty")

    validate_ollama_config()

    raw_text = call_ollama(
        prompt
    )

    raw_file = os.getenv("STIX_RAW_OUTPUT_FILE", "").strip()
    if raw_file:
        # the model's own output, before parsing/sanitizing (comparison runs)
        Path(raw_file).parent.mkdir(parents=True, exist_ok=True)
        Path(raw_file).write_text(raw_text, encoding="utf-8")

    try:
        draft = extract_json_strict(
            raw_text
        )

        validate_initial_draft_shape(
            draft
        )

    except Exception:
        print()
        print(
            "[ERROR] Cannot parse a valid "
            "initial STIX draft from Ollama."
        )

        if LAST_CALL_STATS.get("done_reason") == "length":
            print(
                "[HINT] The generation hit num_predict="
                f"{OLLAMA_NUM_PREDICT}, so the JSON was cut off. Raise "
                "OLLAMA_NUM_PREDICT (keeping prompt + output inside num_ctx), "
                "or check the raw output below for a repetition loop."
            )

        print(
            "========== RAW OLLAMA OUTPUT =========="
        )
        print(raw_text)
        print(
            "========================================"
        )
        raise

    if SANITIZE_STIX_DRAFT:
        for note in sanitize_initial_draft(draft):
            print(f"[SANITIZE] {note}")

    _report_draft_conventions(
        draft
    )

    return json.dumps(
        draft,
        ensure_ascii=False,
        indent=2,
    )


def analyze_report_extract(
    report_text: str,
    entities: Dict[str, Any],
    context: str = "",
) -> str:
    """
    Extract mode: one metadata call + dynamic ATT&CK batches + deterministic STIX.
    """
    import extract_report

    return extract_report.run_extraction(
        report_text=report_text,
        entities=normalize_entities(entities),
        context=context,
        call_llm=call_ollama,
        parse_json=extract_json_strict,
    )


def analyze_report(
    report_text: str,
    entities: Dict[str, Any],
    context: str = "",
) -> str:
    """
    Generate the Figure-13-style INITIAL STIX draft.

    Inputs:
      - original CTI report
      - verified rule-based extracted entities
      - MITRE ATT&CK RAG context

    Golden STIX schema is loaded internally.

    Returns:
      - valid JSON string

    UUIDv4 assignment, normalization, schema validation,
    and repair remain later pipeline stages.
    """
    if not isinstance(report_text, str):
        raise TypeError(
            "report_text must be a string"
        )

    if not report_text.strip():
        raise ValueError(
            "report_text is empty"
        )

    entities = normalize_entities(
        entities
    )

    validate_ollama_config()

    if ANALYZE_MODE == "extract":
        return analyze_report_extract(
            report_text,
            entities,
            context,
        )

    prompt = build_analysis_prompt(
        report_text=report_text,
        entities=entities,
        context=context,
    )

    return analyze_rendered_prompt(
        prompt
    )


# ============================================================
# STANDALONE CLI TEST
# ============================================================

def load_report_file(
    path: Path,
) -> str:
    if not path.exists():
        raise FileNotFoundError(
            f"Input report not found: {path}"
        )

    return path.read_text(
        encoding="utf-8",
        errors="replace",
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate an initial STIX draft from a CTI report "
            "using entity extraction, MITRE ATT&CK RAG, "
            "Golden STIX schema, and Ollama."
        )
    )

    parser.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Path to the CTI .txt report.",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=3,
        help=(
            "RAG Top-K FIELD hits per CTI chunk "
            "(default: 3)."
        ),
    )

    parser.add_argument(
        "--rag-max-chars",
        type=int,
        default=None,
        help=(
            "Optional compact RAG context character budget. "
            "Default: rag.py CONTEXT_MAX_CHARS."
        ),
    )

    parser.add_argument(
        "--mode",
        choices=("stix", "extract"),
        default=None,
        help=(
            "stix: the model writes the STIX draft. extract: the model fills a "
            "small form and code builds the draft. Default: ANALYZE_MODE "
            "(extract)."
        ),
    )

    parser.add_argument(
        "--dump-prompt",
        type=Path,
        nargs="?",
        const=FINAL_PROMPT_FILE,
        default=None,
        help=(
            "Save the exact final Ollama prompt. If no path is supplied, "
            "uses debug/final_prompt.txt."
        ),
    )

    parser.add_argument(
        "--prompt-only",
        action="store_true",
        help=(
            "Build RAG/entities/final prompt and exit without calling Ollama. "
            "Useful for exact prompt-token measurement."
        ),
    )

    parser.add_argument(
        "--output",
        type=Path,
        help=(
            "Optional output path for the initial draft JSON. "
            "No UUID/post-processing is performed here."
        ),
    )

    return parser


def main() -> None:
    """
    Standalone Figure-13 test.

    This does:
      report
        -> entity extraction
        -> RAG retrieval
        -> analyze_report
        -> initial STIX draft

    It deliberately does NOT run UUID/post-processing/validation.

    Use --dump-prompt --prompt-only to build the exact final prompt without
    generating, then measure prompt_eval_count with Ollama before the real run.
    """
    args = build_arg_parser().parse_args()

    report_path = args.file.resolve()

    report_text = load_report_file(
        report_path
    )

    # Local imports avoid creating unnecessary circular dependencies
    # when pipeline.py imports analyze_report().
    import rag as rag_module
    from entity_extractor import extract_entities
    from rag import retrieve_context_with_info

    print("[1] Extracting entities...")

    entities = extract_entities(
        report_text
    )

    print(
        json.dumps(
            entities,
            ensure_ascii=False,
            indent=2,
        )
    )

    print()
    print(
        "[2] Retrieving MITRE ATT&CK context..."
    )

    if (
        (args.mode or ANALYZE_MODE) == "extract"
        and os.getenv("EXTRACT_KEEP_PROCEDURES", "0") != "1"
        and hasattr(rag_module, "CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE")
    ):
        # Form filling only needs "does the report show this behaviour?", which
        # the definition answers. The procedure examples add ~1.8k prompt tokens
        # (about 2 minutes at the measured 17 tokens/s) without helping that
        # decision. Set EXTRACT_KEEP_PROCEDURES=1 to keep them. For the pipeline
        # path set CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0 in rag.py.
        rag_module.CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0
        print("[RAG] extract mode: procedure examples omitted from the context")

    context, rag_info = retrieve_context_with_info(
        report_text,
        top_k=args.top_k,
        max_chars=args.rag_max_chars,
    )

    print()
    print("========== RAG CONTEXT INFO ==========")
    print(
        json.dumps(
            rag_info,
            ensure_ascii=False,
            indent=2,
        )
    )

    mode = (args.mode or ANALYZE_MODE)

    print()
    print(f"[MODE] {mode}")

    final_prompt = None
    prompt_preview = None

    if mode == "extract":
        import extract_report

        plan = extract_report.build_prompt_plan(
            report_text=report_text,
            entities=entities,
            context=context,
        )

        print(
            f"[ATT&CK] candidates={plan['candidate_count']} | "
            f"batch_size={plan['batch_size']} | batches={plan['batch_count']}"
        )
        print(
            f"[PROMPT] meta_chars={len(plan['meta_prompt'])} "
            f"(~{estimate_tokens(plan['meta_prompt'])} tokens estimated)"
        )

        for index, batch_prompt in enumerate(plan["attack_prompts"], 1):
            print(
                f"[PROMPT] attack_batch={index}/{plan['batch_count']} | "
                f"ids={len(plan['batch_ids'][index - 1])} | "
                f"chars={len(batch_prompt)} "
                f"(~{estimate_tokens(batch_prompt)} tokens estimated)"
            )

        prompt_preview = extract_report.render_prompt_plan(plan)

    else:
        final_prompt = build_analysis_prompt(
            report_text=report_text,
            entities=entities,
            context=context,
        )
        print(
            f"[PROMPT] chars={len(final_prompt)} "
            f"(~{estimate_tokens(final_prompt)} tokens) | "
            f"num_ctx={OLLAMA_NUM_CTX} | num_predict={OLLAMA_NUM_PREDICT}"
        )
        prompt_preview = final_prompt

    if args.dump_prompt is not None:
        prompt_path = args.dump_prompt.resolve()
        saved = save_debug_prompt(prompt_preview or "", prompt_path)
        print(f"[OK] Prompt preview saved: {saved}")

    if args.prompt_only:
        print("[OK] --prompt-only requested; Ollama generation skipped.")
        return

    print()
    print(
        f"[3] Generating initial STIX draft "
        f"with {OLLAMA_MODEL}..."
    )

    if mode == "extract":
        validate_ollama_config()

        draft_text = analyze_report_extract(
            report_text,
            entities,
            context,
        )
    else:
        draft_text = analyze_rendered_prompt(
            final_prompt
        )

    print()
    print(
        "========== INITIAL STIX DRAFT =========="
    )
    print(draft_text)

    if args.output:
        output_path = args.output.resolve()

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path.write_text(
            draft_text + "\n",
            encoding="utf-8",
        )

        print()
        print(
            f"[OK] Initial draft saved: "
            f"{output_path}"
        )


if __name__ == "__main__":
    main()
