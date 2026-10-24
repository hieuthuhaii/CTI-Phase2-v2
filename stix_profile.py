"""
stix_profile.py - STIX 2.1 object types and rules shared by uuid_generator,
normalizer and validator (one definition instead of three copies).

The core project types are produced from the CTI report.  The support types are
added deterministically for downstream platforms (MISP, Wazuh):
  identity            producer of the bundle (created_by_ref)
  marking-definition  data markings such as TLP (object_marking_refs)
"""

from __future__ import annotations

CORE_OBJECT_TYPES = {
    "report",
    "malware",
    "threat-actor",
    "indicator",
    "attack-pattern",
    "relationship",
    "infrastructure",
    "campaign",
    "tool",
}
SUPPORT_OBJECT_TYPES = {"identity", "marking-definition"}
PROJECT_OBJECT_TYPES = CORE_OBJECT_TYPES | SUPPORT_OBJECT_TYPES

# STIX 2.1 marking-definition objects have no "modified" property.
NO_MODIFIED_TYPES = {"marking-definition"}

# Types that report.object_refs does not list (markings are applied, not reported).
NOT_IN_REPORT_REFS = {"report", "marking-definition"}

# Predefined STIX 2.1 TLP 1.0 marking definitions (fixed IDs from the STIX 2.1
# specification; verified against stix2 3.0.2 stix2.TLP_*).  They may be
# referenced without being embedded and their IDs must never be regenerated.
TLP_MARKING_IDS = {
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
PREDEFINED_MARKING_IDS = set(TLP_MARKING_IDS.values())

# Official MITRE ATT&CK objects are embedded verbatim: their producer is MITRE, so their
# ids and created/modified are MITRE's and must never be regenerated or re-versioned.
MITRE_IDENTITY_ID = "identity--c78cb6e5-0c4b-4611-8297-d1b8b55e40b5"


def is_external_object(obj: dict) -> bool:
    """An object produced by someone else (embedded unchanged), not by this pipeline."""
    return obj.get("id") == MITRE_IDENTITY_ID or obj.get("created_by_ref") == MITRE_IDENTITY_ID


def required_common_fields(object_type: str) -> set:
    fields = {"type", "id", "spec_version", "created", "modified"}
    if object_type in NO_MODIFIED_TYPES:
        fields.discard("modified")
    return fields
