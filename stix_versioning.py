#!/usr/bin/env python3
r"""
STIX 2.1 object versioning for deterministic (UUIDv5) IDs.

In STIX, objects that share an id are versions of ONE object: "created" never changes and
"modified" only moves forward when the content changes. With UUIDv5 the same report, the same
IoC or the same malware name always gets the same id, so stamping created/modified with the run
time would publish conflicting versions. A registry next to the outputs remembers, per id, the
first "created" and the "modified" of every content version seen:

  new id                    created = modified = the timestamps the run produced
  known id, known content   the recorded created / modified (a rerun is byte-identical)
  known id, new content     the recorded created, modified = now (later than any earlier version)

The registry is only written once the bundle has passed validation.

    python stix_versioning.py seed output\a_stix.json output\b_stix.json   # register existing outputs
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from stix_profile import NO_MODIFIED_TYPES, is_external_object

REGISTRY_NAME = "stix_object_registry.json"
VERSION_FIELDS = ("created", "modified")


def content_hash(obj: Dict[str, Any]) -> str:
    body = {k: v for k, v in obj.items() if k not in VERSION_FIELDS}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _fmt(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_registry(path: Path) -> Dict[str, Any]:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"objects": {}}


def save_registry(path: Path, registry: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(registry, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def apply_versions(
    bundle: Dict[str, Any],
    registry: Dict[str, Any],
    now: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], List[str]]:
    """
    Return (bundle with registry timestamps, updated registry, notes). Inputs are not mutated.
    """
    bundle = copy.deepcopy(bundle)
    registry = copy.deepcopy(registry)
    entries = registry.setdefault("objects", {})
    now_dt = _parse(now) if now else datetime.now(timezone.utc).replace(microsecond=0)
    notes: List[str] = []

    for obj in bundle.get("objects", []):
        if obj.get("type") in NO_MODIFIED_TYPES or "created" not in obj or is_external_object(obj):
            continue   # markings have no modified; MITRE's objects carry MITRE's own versions
        oid, digest = obj["id"], content_hash(obj)
        entry = entries.get(oid)
        if entry is None:
            entries[oid] = {"created": obj["created"], "versions": {digest: obj.get("modified", obj["created"])}}
            continue
        obj["created"] = entry["created"]
        if digest in entry["versions"]:
            obj["modified"] = entry["versions"][digest]
            continue
        latest = max(_parse(m) for m in entry["versions"].values())
        modified = now_dt if now_dt > latest else latest + timedelta(milliseconds=1)
        obj["modified"] = _fmt(modified)
        entry["versions"][digest] = obj["modified"]
        notes.append(f"{oid}: new version (content changed), modified={obj['modified']}")
    return bundle, registry, notes


def seed(paths: List[Path], registry_path: Path) -> None:
    registry = load_registry(registry_path)
    for path in paths:
        bundle = json.loads(path.read_text(encoding="utf-8"))
        restamped, registry, notes = apply_versions(bundle, registry)
        if restamped != bundle:
            raise SystemExit(f"{path}: conflicts with the registry ({len(notes)} new versions); rerun it instead")
        print(f"[OK] registered {path}")
    save_registry(registry_path, registry)


def main() -> None:
    parser = argparse.ArgumentParser(description="STIX object version registry")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("seed", help="register existing final bundles")
    p.add_argument("bundles", nargs="+", type=Path)
    p.add_argument("--registry", type=Path, default=Path("output") / REGISTRY_NAME)
    args = parser.parse_args()
    seed(args.bundles, args.registry)


if __name__ == "__main__":
    main()
