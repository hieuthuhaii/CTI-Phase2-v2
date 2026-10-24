#!/usr/bin/env python3
"""
profiles.py - one place that turns a named configuration into module settings.

  final     the selected system (results/TONG_HOP_baseline_vs_ban_cuoi.md):
            rag_multigran (chunk + sentence + clause queries, technique-level Top-3)
            + BAAI/bge-reranker-base + CrossEncoder logit floor 0;
            prompt_extract_meta_v3.txt + prompt_attack_batch_v2.txt; evidence-window, T1105 and Resource
            Development checks on.
  baseline  the original thesis system: rag.py (Table 5) + prompt_attack_batch.txt,
            the v1 evidence checks.

Both run the LLM in extract mode with procedure examples omitted from the RAG
context, and both keep the robustness fixes (Ollama repeat-loop retry,
metadata failure does not abort the ATT&CK stage) and deterministic UUIDv5 IDs.

    import profiles
    profiles.apply_profile("final")      # before the first retrieval / LLM call
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from typing import Any, Dict

BASE_DIR = Path(__file__).resolve().parent

PROFILES: Dict[str, Dict[str, Any]] = {
    "final": {
        "rag": "multigran",
        "rerank_model": "BAAI/bge-reranker-base",
        "multigran": {
            "MG_UNITS": ("chunk", "sentence", "clause"),
            "MG_FETCH_K": 15,
            "MG_TOP_TECHNIQUES": 3,
            "MG_MIN_LOGIT": None,
            "MG_MAX_TECHNIQUES": 6,
            "MG_FLOOR_LOGIT": 0.0,
            "MG_BM25": False,
            "MG_TECH_SCORE": "field",
        },
        "env": {
            "EXTRACT_META_PROMPT_FILE": str(BASE_DIR / "prompt_extract_meta_v3.txt"),
            "ATTACK_BATCH_PROMPT_FILE": str(BASE_DIR / "prompt_attack_batch_v2.txt"),
            "ATTACK_EVIDENCE_WINDOW": "1",
            "ATTACK_T1105_VERB_GUARD": "1",
            "ATTACK_RESDEV_GUARD": "1",
            "ATTACK_CLEAN_GUARDS": "1",
        },
    },
    "baseline": {
        "rag": "rag",
        "env": {
            "EXTRACT_META_PROMPT_FILE": str(BASE_DIR / "prompt_extract_meta.txt"),
            "ATTACK_BATCH_PROMPT_FILE": str(BASE_DIR / "prompt_attack_batch.txt"),
            "ATTACK_EVIDENCE_WINDOW": "0",
            "ATTACK_T1105_VERB_GUARD": "0",
            "ATTACK_RESDEV_GUARD": "0",
            "ATTACK_CLEAN_GUARDS": "0",
        },
    },
}
COMMON_ENV = {"ANALYZE_MODE": "extract", "OLLAMA_REPEAT_RETRY": "1"}

ACTIVE: Dict[str, Any] = {}


def apply_profile(name: str) -> Dict[str, Any]:
    """Configure rag / rag_multigran / extract_report for profile `name`; returns a description."""
    if name not in PROFILES:
        raise ValueError(f"unknown profile {name!r}; known: {sorted(PROFILES)}")
    spec = PROFILES[name]

    # extract_report reads its switches at import time: set them first, reload if needed.
    os.environ.update(COMMON_ENV)
    os.environ.update(spec["env"])
    if "extract_report" in sys.modules:
        importlib.reload(sys.modules["extract_report"])

    import rag

    rag.CONTEXT_MAX_PROCEDURES_PER_TECHNIQUE = 0  # extract mode: definitions only

    if spec["rag"] == "multigran":
        import rag_multigran as mg

        for key, value in spec["multigran"].items():
            setattr(mg, key, value)
        if mg.rag_rerank.RERANK_MODEL != spec["rerank_model"]:
            mg.reset_cross_encoder(spec["rerank_model"])
        mg.install()
    else:
        if "rag_multigran" in sys.modules:
            sys.modules["rag_multigran"].uninstall()
        elif "rag_rerank" in sys.modules:
            sys.modules["rag_rerank"].uninstall()

    ACTIVE.clear()
    ACTIVE.update({
        "profile": name,
        "rag": spec["rag"],
        "rerank_model": spec.get("rerank_model"),
        "multigran": {k: (list(v) if isinstance(v, tuple) else v) for k, v in spec.get("multigran", {}).items()},
        "env": {**COMMON_ENV, **spec["env"]},
    })
    return dict(ACTIVE)
