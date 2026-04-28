#!/usr/bin/env python3
"""ARES - Automated Test Suite
Run with: python3 tests/test_all.py
"""

import asyncio
import json
import os
import subprocess
import sys
import time
import tempfile
from pathlib import Path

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

    # Header handling regressions
    from engine.specialists import BlueTeam
    saved_expected_hosts = os.environ.pop("NEMESIS_EXPECTED_HOSTS", None)
    blue = BlueTeam()
    host_blocked, _, _, _ = blue.evaluate("/api/status", {"Host": "example.com"})
    test("Normal Host header allowed", not host_blocked)

    os.environ["NEMESIS_EXPECTED_HOSTS"] = "localhost,127.0.0.1,localhost:9100,nemesis"
    blue_ctx = BlueTeam()
    host_poison_blocked, _, _, _ = blue_ctx.evaluate("/api/status", {"Host": "evil.com"})
    test("Host poisoning blocked with expected-host context", host_poison_blocked)
    if saved_expected_hosts is None:
        os.environ.pop("NEMESIS_EXPECTED_HOSTS", None)
    else:
        os.environ["NEMESIS_EXPECTED_HOSTS"] = saved_expected_hosts

    before_xss_fp = blue.specialists["xss"].false_pos
    before_xss_tn = blue.specialists["xss"].true_neg
    blue.learn("/api/render?q=' UNION SELECT 1,2,3--", {}, True, "sqli")
    test("Non-target specialists not trained as false positives",
         blue.specialists["xss"].false_pos == before_xss_fp and
         blue.specialists["xss"].true_neg == before_xss_tn + 1)

    jwt_hs256 = "/admin?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig"
    jwt_none = "/admin?token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."
    hs256_blocked, _, _, _ = blue.evaluate(jwt_hs256)
    none_blocked, _, _, _ = blue.evaluate(jwt_none)
    test("Signed JWT not treated as alg=none", not hs256_blocked)
    test("alg=none JWT still blocked", none_blocked)

    from engine.nemesis_detection import NemesisDetector
    detector = NemesisDetector()
    uppercase = detector.score("/api/status", headers={"X-Forwarded-For": "127.0.0.1"})
    lowercase = detector.score("/api/status", headers={"x-forwarded-for": "127.0.0.1"})
    test("Header scoring handles lowercase headers",
         uppercase["blocked"] == lowercase["blocked"] and uppercase["score"] == lowercase["score"])

    from engine.countermeasures import CountermeasureEngine
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        config_path = tmp / "countermeasure_targets.json"
        config_path.write_text(json.dumps({
            "enabled": True,
            "dry_run": True,
            "evidence_dir": str(tmp / "evidence"),
            "targets": {
                "ALPHA": {
                    "docker": {
                        "container": "ares-red",
                        "disconnect_network": "project_default",
                        "pause": True
                    },
                    "aws": {
                        "instance_id": "i-0123456789abcdef0",
                        "region": "us-east-1",
                        "quarantine_security_group": "sg-0123456789abcdef0"
                    }
                }
            }
        }))
        cm = CountermeasureEngine(config_path=config_path)
        report = cm.apply("ALPHA", reason="unit-test", confidence=0.99)
        backends = {action["backend"] for action in report["actions"]}
        test("Countermeasure engine dry-run plans Docker+AWS actions",
             report["authorized"] and report["ok"] and backends == {"docker", "aws"})

        autotune_out = tmp / "autotune"
        proc = subprocess.run(
            [
                sys.executable,
                "scripts/autotune_nemesis.py",
                "--cycles", "1",
                "--epochs", "1",
                "--skip-battle",
                "--output-dir", str(autotune_out),
                "--target-train-det-rate", "0",
                "--target-fp-rate", "100",
            ],
            cwd=os.getcwd(),
            capture_output=True,
            text=True,
        )
        test("Autotune smoke run exits cleanly",
             proc.returncode == 0 and (autotune_out / "autotune_latest.json").exists())

    from engine.traffic_profiles import NORMAL_TRAFFIC_REQUESTS, profile_names
    test("Realistic traffic corpus expanded",
         len(NORMAL_TRAFFIC_REQUESTS) >= 180 and len(profile_names()) >= 8)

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
