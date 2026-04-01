#!/usr/bin/env python3
"""ARES - Automated Test Suite
Run with: python3 tests/test_all.py
"""

import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PASSED = 0
FAILED = 0

def test(name, condition, detail=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print(f"  \033[92m[PASS]\033[0m {name}")
    else:
        FAILED += 1
        print(f"  \033[91m[FAIL]\033[0m {name} {detail}")


def run_tests():
    global PASSED, FAILED

    print(f"\n{'='*60}")
    print(f"  ARES AUTOMATED TEST SUITE")
    print(f"{'='*60}\n")

    # === Module Imports ===
    print("[IMPORTS]")
    try:
        from network.topology import NetworkTopology
        test("Network topology", True)
    except Exception as e:
        test("Network topology", False, str(e))

    try:
        from agents.base import AgentBase, AgentAction, ActionType
        test("Agent framework", True)
    except Exception as e:
        test("Agent framework", False, str(e))

    try:
        from agents.red_team.coordinator import RedTeamCoordinator
        test("Red team agent", True)
    except Exception as e:
        test("Red team agent", False, str(e))

    try:
        from agents.blue_team.coordinator import BlueTeamCoordinator
        test("Blue team agent", True)
    except Exception as e:
        test("Blue team agent", False, str(e))

    try:
        from engine.simulation import SimulationEngine
        test("Simulation engine", True)
    except Exception as e:
        test("Simulation engine", False, str(e))

    try:
        from engine.continuous_learning import ContinuousLearner
        test("Continuous learning", True)
    except Exception as e:
        test("Continuous learning", False, str(e))

    try:
        from tools.resolver import resolve_target
        test("Target resolver", True)
    except Exception as e:
        test("Target resolver", False, str(e))

    try:
        from tools.red.port_scanner import scan_host
        test("Port scanner", True)
    except Exception as e:
        test("Port scanner", False, str(e))

    try:
        from tools.red.vuln_scanner import vuln_scan
        test("Vuln scanner", True)
    except Exception as e:
        test("Vuln scanner", False, str(e))

    try:
        from tools.red.web_exploit import full_web_attack, exploit_and_capture
        test("Web exploit", True)
    except Exception as e:
        test("Web exploit", False, str(e))

    try:
        from tools.red.fingerprint import fingerprint_target
        test("Fingerprinting", True)
    except Exception as e:
        test("Fingerprinting", False, str(e))

    try:
        from tools.red.backup_scanner import scan_sensitive_files
        test("Backup scanner", True)
    except Exception as e:
        test("Backup scanner", False, str(e))

    try:
        from tools.red.exploit_db import list_exploits, match_exploits
        test("Exploit database", True)
    except Exception as e:
        test("Exploit database", False, str(e))

    try:
        from tools.red.advanced_exploits import ALL_ADVANCED_EXPLOITS
        test("Advanced exploits", True)
    except Exception as e:
        test("Advanced exploits", False, str(e))

    try:
        from tools.red.credential_tester import test_credentials
        test("Credential tester", True)
    except Exception as e:
        test("Credential tester", False, str(e))

    try:
        from tools.blue.network_monitor import NetworkMonitor
        test("Network monitor", True)
    except Exception as e:
        test("Network monitor", False, str(e))

    try:
        from tools.blue.forensics import full_forensic_capture
        test("Forensics", True)
    except Exception as e:
        test("Forensics", False, str(e))

    try:
        from tools.blue.hardening import audit_system
        test("Hardening audit", True)
    except Exception as e:
        test("Hardening audit", False, str(e))

    try:
        from tools.proxy_chain import ProxyChain
        test("Proxy chain", True)
    except Exception as e:
        test("Proxy chain", False, str(e))

    try:
        from tools.reporting import build_mission_report
        test("Mission reporting", True)
    except Exception as e:
        test("Mission reporting", False, str(e))

    try:
        from c2.handler import C2Handler
        from c2.beacon import generate_beacon, BeaconConfig
        from c2.post_exploit import PostExploitAgent
        from c2.capture_flag import FlagTracker, generate_flag_id
        test("C2 framework", True)
    except Exception as e:
        test("C2 framework", False, str(e))

    # === Functional Tests ===
    print("\n[FUNCTIONAL]")

    # Exploit DB
    from tools.red.exploit_db import list_exploits
    exploits = list_exploits()
    test(f"Exploit DB has {len(exploits)} exploits", len(exploits) >= 50)

    # Simulation
    from engine.simulation import SimulationEngine
    engine = SimulationEngine("small")
    result = engine.run_generation(30)
    test("Simulation runs", result["red"]["score"] != 0 or result["blue"]["score"] != 0)

    # Q-learning
    test("Red team Q-table grows", result["red"]["q_table_size"] > 0)

    # State serialization
    state = engine.get_state()
    serialized = json.dumps(state)
    test("State serializable", len(serialized) > 100)

    # Beacon generation
    from c2.beacon import generate_beacon, BeaconConfig, list_beacon_types
    for bt in list_beacon_types():
        cfg = BeaconConfig(callback_host="10.0.0.1", callback_port=4443, beacon_type=bt["type"])
        payload = generate_beacon(cfg)
        test(f"Beacon: {bt['type']}", len(payload) > 20)

    # CTF flags
    from c2.capture_flag import generate_flag_id, generate_flag_hash, build_flag_content
    flag_id = generate_flag_id()
    test("Flag generation", flag_id.startswith("ARES-CTF-"))
    content = build_flag_content(flag_id, "test-host")
    test("Flag content has CURRAHEE", "CURRAHEE" in content)

    # Fingerprint rules
    from tools.red.fingerprint import HEADER_FINGERPRINTS, PATH_FINGERPRINTS, HTML_FINGERPRINTS
    test(f"Fingerprint rules ({len(HEADER_FINGERPRINTS)}+{len(PATH_FINGERPRINTS)}+{len(HTML_FINGERPRINTS)})",
         len(HEADER_FINGERPRINTS) > 5 and len(PATH_FINGERPRINTS) > 20)

    # Backup scanner patterns
    from tools.red.backup_scanner import SENSITIVE_FILES, SENSITIVE_PATTERNS
    test(f"Backup patterns ({len(SENSITIVE_FILES)} files, {len(SENSITIVE_PATTERNS)} regex)",
         len(SENSITIVE_FILES) > 100)

    # Advanced exploits
    from tools.red.advanced_exploits import ALL_ADVANCED_EXPLOITS, SSTI_PAYLOADS
    test(f"Advanced exploits ({len(ALL_ADVANCED_EXPLOITS)} fns, {len(SSTI_PAYLOADS)} SSTI)",
         len(ALL_ADVANCED_EXPLOITS) >= 8)

    # Go tools
    test("Go port scanner", os.path.exists("tools/go/portscan_bin"))
    test("Go web fuzzer", os.path.exists("tools/go/webfuzz_bin"))
    test("Go proxy", os.path.exists("tools/go/proxy_bin"))
    test("Go SSH brute", os.path.exists("tools/go/sshbrute_bin"))

    # Proxy chain
    from tools.proxy_chain import ProxyChain
    chain = ProxyChain()
    test("Proxy chain loads", True)

    # Report
    print(f"\n{'='*60}")
    total = PASSED + FAILED
    print(f"  Results: {PASSED}/{total} passed, {FAILED} failed")
    print(f"{'='*60}\n")

    return FAILED == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
