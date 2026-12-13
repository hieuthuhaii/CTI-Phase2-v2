#!/usr/bin/env python3
r"""
ATT&CK batch evaluation when Ollama aborts a looping generation ("token repeat limit
reached", DarkGate run): the batch is asked again one candidate per call instead of
failing the whole report (no pytest needed).

    python .\tests\test_attack_batches.py
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import extract_report as er  # noqa: E402

REPEAT = RuntimeError("Ollama returned an API error: prediction aborted, token repeat limit reached")
CANDIDATES = {
    tid: {"technique_id": tid, "name": name, "definition": "", "retrieval_evidence": ""}
    for tid, name in (("T1059", "Command and Scripting Interpreter"), ("T1105", "Ingress Tool Transfer"),
                      ("T1566", "Phishing"))
}


def ids_in(prompt: str):
    return [tid for tid in CANDIDATES if re.search(rf'"{tid}"', prompt) or tid in prompt]


def answer(ids):
    return json.dumps({"technique_decisions": [
        {"technique_id": tid, "supported": True, "used_by": "", "evidence": ""} for tid in ids]})


def run(call_llm):
    er.DEBUG_DIR = Path(tempfile.mkdtemp())
    old = er.ATTACK_BATCH_SIZE
    er.ATTACK_BATCH_SIZE = 5
    try:
        return er.evaluate_attack_batches(
            report_text="The loader downloads a script.", validated_meta={}, candidates=dict(CANDIDATES),
            call_llm=call_llm, parse_json=json.loads)
    finally:
        er.ATTACK_BATCH_SIZE = old


def test_looping_batch_is_split_into_single_candidates():
    calls = []

    def llm(prompt):
        ids = ids_in(prompt)
        calls.append(ids)
        if len(ids) > 1:
            raise REPEAT
        return answer(ids)

    decisions, stats = run(llm)
    assert [d["technique_id"] for d in decisions] == list(CANDIDATES)
    assert all(d["supported"] for d in decisions)
    assert calls[0] == list(CANDIDATES) and all(len(c) == 1 for c in calls[1:])
    assert any("looped" in i for i in stats["batches"][0]["issues"])


def test_single_candidate_that_still_loops_is_not_supported():
    def llm(prompt):
        ids = ids_in(prompt)
        if len(ids) > 1 or ids == ["T1105"]:
            raise REPEAT
        return answer(ids)

    decisions, _ = run(llm)
    by_id = {d["technique_id"]: d["supported"] for d in decisions}
    assert by_id == {"T1059": True, "T1105": False, "T1566": True}


def test_other_runtime_errors_still_fail():
    def llm(prompt):
        raise RuntimeError("Ollama connection refused")

    try:
        run(llm)
    except RuntimeError as exc:
        assert "connection" in str(exc)
    else:
        raise AssertionError("a non-repeat error must not be swallowed")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"[PASS] {t.__name__}")
    print(f"{len(tests)}/{len(tests)} passed")
