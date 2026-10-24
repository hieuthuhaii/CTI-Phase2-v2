#!/usr/bin/env python3
r"""
ATTACK_CLEAN_GUARDS checks (no pytest needed):

    python .\tests\test_attack_clean.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["ATTACK_CLEAN_GUARDS"] = "1"

import extract_report as er  # noqa: E402

WINDOWS = "The loader is executed using mshta.exe and PowerShell on Windows hosts."
IOC_TABLE = "\n".join([
    WINDOWS,
    "Indicators Of Compromise",
    "| IOC | | ",
    "| CountLoader C2 Domains | hell1-kitty[.]cc | ",
    "| | fileless-storage-s3[.]cc | ",
    "| Shell history | `history -c; rm -rf .bash_history ~/.bash_history` |",
])


def test_os_specific_technique_needs_its_os_in_the_report():
    assert "macOS" in er._context_guard_failure("T1543.001", "creates a scheduled task", WINDOWS)
    assert er._context_guard_failure("T1053.005", "creates a scheduled task", WINDOWS) == ""
    # platform-neutral or multi-platform techniques are never blocked
    assert er._context_guard_failure("T1071.001", "uses HTTPS for C2", WINDOWS) == ""


def test_ioc_value_rows_are_not_behaviour_but_command_lines_are():
    rows = "| | fileless-storage-s3[.]cc |"
    assert "IoC-table" in er._context_guard_failure("T1027.011", rows, IOC_TABLE)
    assert "IoC-table" in er._context_guard_failure("T1584.001", "CountLoader C2 Domains | hell1-kitty[.]cc", IOC_TABLE)
    assert er._context_guard_failure("T1070.003", "history -c; rm -rf .bash_history ~/.bash_history", IOC_TABLE) == ""


def test_sub_technique_inherits_parent_guard_and_mechanism_anchors():
    assert er._behavior_guard_failure("T1584.001", "CountLoader C2 Domains hell1-kitty.cc")
    assert er._behavior_guard_failure("T1584.001", "the actor compromised third-party web servers") == ""
    assert er._behavior_guard_failure("T1583.004", "A handshake is performed with the server.")
    assert er._behavior_guard_failure("T1583.004", "The operators rented VPS servers to host the panel.") == ""
    assert er._behavior_guard_failure("T1059.003", "the malware gets commands from the C2 server")
    assert er._behavior_guard_failure("T1059.003", "cmd - execute cmd.exe command") == ""


def test_list_intro_points_at_the_item_showing_the_technique():
    report = "\n".join([
        "The following commands have been identified in NimzaLoader:",
        "- powershell - execute powershell.exe command",
        "- cmd - execute cmd.exe command",
        "- heartbeat - new expiration time",
        "Conclusion",
    ])
    candidate = {"name": "Windows Command Shell", "definition": "Adversaries may abuse the Windows command shell (cmd)."}
    model = "Commands: The following commands have been identified in NimzaLoader: cmd - execute cmd.exe command."
    assert er._list_item_evidence("T1059.003", candidate, model, report) == "cmd - execute cmd.exe command"
    assert er._list_item_evidence("T1059.003", candidate, "Conclusion", report) == ""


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
