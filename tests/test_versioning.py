#!/usr/bin/env python3
r"""
STIX versioning of deterministic ids (no pytest needed):

    python .\tests\test_versioning.py
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from stix_profile import TLP_MARKING_IDS  # noqa: E402
from stix_versioning import apply_versions  # noqa: E402

RUN1, RUN2, RUN3 = "2026-10-21T06:00:00Z", "2026-10-22T06:00:00Z", "2026-10-23T06:00:00Z"
MAL = "malware--0f5ad3d8-4c0e-5b55-9a3c-7d1b1e8f4a11"


def bundle(run: str, is_family: bool = True) -> dict:
    return {"type": "bundle", "id": "bundle--x", "objects": [
        {"type": "malware", "spec_version": "2.1", "id": MAL, "created": run, "modified": run,
         "name": "NimzaLoader", "is_family": is_family},
        {"type": "marking-definition", "spec_version": "2.1", "id": TLP_MARKING_IDS["white"],
         "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "definition": {"tlp": "white"}},
    ]}


def mal(b: dict) -> dict:
    return next(o for o in b["objects"] if o["type"] == "malware")


def test_new_id_keeps_the_run_timestamps():
    out, reg, notes = apply_versions(bundle(RUN1), {"objects": {}}, now=RUN1)
    assert out == bundle(RUN1) and not notes
    assert reg["objects"][MAL]["created"] == RUN1


def test_rerun_with_same_content_is_identical():
    _, reg, _ = apply_versions(bundle(RUN1), {"objects": {}}, now=RUN1)
    out, _, notes = apply_versions(bundle(RUN2), reg, now=RUN2)
    assert out == bundle(RUN1) and not notes


def test_changed_content_is_a_new_version():
    _, reg, _ = apply_versions(bundle(RUN1, is_family=False), {"objects": {}}, now=RUN1)
    out, reg, notes = apply_versions(bundle(RUN2, is_family=True), reg, now=RUN2)
    assert mal(out)["created"] == RUN1 and mal(out)["modified"] == RUN2 and len(notes) == 1
    # going back to the first content reuses that version; nothing new is recorded
    back, reg2, notes = apply_versions(bundle(RUN3, is_family=False), reg, now=RUN3)
    assert mal(back) == mal(bundle(RUN1, is_family=False)) and not notes and reg2 == reg


def test_modified_always_moves_forward():
    _, reg, _ = apply_versions(bundle(RUN2, is_family=False), {"objects": {}}, now=RUN2)
    out, _, _ = apply_versions(bundle(RUN1, is_family=True), reg, now=RUN1)   # clock behind the registry
    assert mal(out)["created"] == RUN2 and mal(out)["modified"] == "2026-10-22T06:00:00.001Z"


def test_marking_definition_and_inputs_untouched():
    original, reg = bundle(RUN1), {"objects": {}}
    snapshot = (copy.deepcopy(original), copy.deepcopy(reg))
    out, new_reg, _ = apply_versions(original, reg, now=RUN1)
    assert (original, reg) == snapshot
    assert TLP_MARKING_IDS["white"] not in new_reg["objects"]
    assert out["objects"][1] == original["objects"][1]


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
