#!/usr/bin/env python3
r"""
Export a pipeline STIX bundle in the form external STIX 2.1 tools expect (MISP, OpenCTI, ...).

The project Golden Schema requires bundle.spec_version='2.1' (see repair.detect_policy_conflict),
but a STIX 2.1 Bundle has no spec_version: that property belongs to STIX 2.0 bundles. A tool that
auto-detects the version (stix2.parse without version=...) therefore reads the pipeline bundle as
STIX 2.0 and rejects its UUIDv5 ids. The export drops that one property and nothing else, then
checks the result the way an external tool reads it.

    python export_interop.py output\kb2_nimzaloader_stix.json output_cho_cac_kich_ban\KB2_nimzaloader_stix.json
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
from typing import Any, Dict

BUNDLE_KEYS = ("type", "id", "objects")


def to_interop(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of the bundle with only the STIX 2.1 Bundle properties."""
    if bundle.get("type") != "bundle":
        raise ValueError("not a STIX bundle")
    return {key: copy.deepcopy(bundle[key]) for key in BUNDLE_KEYS if key in bundle}


def check_interop(bundle: Dict[str, Any]) -> None:
    """Raise if stix2 cannot parse the bundle with version auto-detection, as external tools do."""
    import stix2

    parsed = stix2.parse(copy.deepcopy(bundle), allow_custom=True)
    if getattr(parsed, "objects", None) is None or len(parsed.objects) != len(bundle["objects"]):
        raise ValueError("stix2 did not read every object")
    for obj in parsed.objects:
        if getattr(obj, "spec_version", "2.1") != "2.1":
            raise ValueError(f"{obj.id} parsed as spec_version {obj.spec_version}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("source", type=Path, help="pipeline *_stix.json")
    parser.add_argument("target", type=Path, help="file to write")
    args = parser.parse_args()

    bundle = to_interop(json.loads(args.source.read_text(encoding="utf-8")))
    check_interop(bundle)
    args.target.parent.mkdir(parents=True, exist_ok=True)
    args.target.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[OK] {args.target} ({len(bundle['objects'])} objects, STIX 2.1 auto-detect parse OK)")


if __name__ == "__main__":
    main()
