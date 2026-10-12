import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
ATTACK_FILE = BASE / "enterprise-attack-18.1.json"

GT = [
    "T1204.002",
    "T1027.013",
    "T1036.003",
    "T1218.005",
    "T1053.005",
    "T1518.001",
    "T1059.003",
    "T1091",
    "T1027.012",
    "T1059.001",
    "T1218.011",
    "T1218.007",
    "T1105",
    "T1082",
    "T1005",
    "T1041",
    "T1027",
    "T1059.007",
    "T1055.002",
    "T1548.002",
    "T1562.001",
]

data = json.loads(ATTACK_FILE.read_text(encoding="utf-8"))

techniques = {}

for obj in data.get("objects", []):
    if obj.get("type") != "attack-pattern":
        continue

    external_id = None

    for ref in obj.get("external_references", []) or []:
        if ref.get("source_name") == "mitre-attack":
            external_id = ref.get("external_id")
            break

    if external_id in GT:
        techniques[external_id] = obj

for tid in GT:
    obj = techniques.get(tid)

    print("\n" + "=" * 100)
    print(tid)

    if not obj:
        print("NOT FOUND")
        continue

    print("NAME:")
    print(obj.get("name", ""))

    print("\nDESCRIPTION:")
    print(obj.get("description", ""))

    print("\nPLATFORMS:")
    print(", ".join(obj.get("x_mitre_platforms", []) or []))

    print("\nTACTICS:")
    for phase in obj.get("kill_chain_phases", []) or []:
        print(" -", phase.get("phase_name"))

    print("\nREVOKED:", obj.get("revoked", False))
    print("DEPRECATED:", obj.get("x_mitre_deprecated", False))
