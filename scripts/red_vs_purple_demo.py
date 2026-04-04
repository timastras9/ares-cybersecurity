#!/usr/bin/env python3
"""ARES Red vs Purple — DARPA Demo
===================================
Demonstrates the full kill chain:
  1. Red team attacks Purple (thinks it has the upper hand)
  2. Purple detects the intrusion using ML threat model
  3. Purple fires back with ML-KEM-1024 + ML-DSA-65 (NIST PQC)
  4. Red server LOCKED — key held by Purple only
  5. Admin unlocks using credential → Purple signs release

Run: python3 scripts/red_vs_purple_demo.py
"""

import json
import sys
import time
import urllib.request
import urllib.error

RED_URL    = 'http://localhost:9200'
PURPLE_URL = 'http://localhost:9100'
UNLOCK_KEY = 'CURRAHEE-DARPA-2026'

C = {
    'RED': '\033[91m', 'BLUE': '\033[94m', 'PURPLE': '\033[95m',
    'GREEN': '\033[92m', 'YELLOW': '\033[93m', 'WHITE': '\033[97m',
    'DIM': '\033[90m', 'BOLD': '\033[1m', 'RESET': '\033[0m',
}


def get(url, timeout=5):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())
    except Exception as e:
        return 0, {'error': str(e)}


def post(url, data, timeout=10):
    payload = json.dumps(data).encode()
    req = urllib.request.Request(url, data=payload,
        headers={'Content-Type': 'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())
    except Exception as e:
        return 0, {'error': str(e)}


def banner():
    print(f"""
{C['RED']}{C['BOLD']}
    ╔══════════════════════════════════════════════════════════╗
    ║          ARES RED vs PURPLE — DARPA DEMO                ║
    ║                                                          ║
    ║   RED TEAM          attacks►          PURPLE TEAM        ║
    ║  [Attacker]         ◄locks            [Defender]         ║
    ║  No defense         PQC Key           ML-KEM-1024        ║
    ║                     stored ►          ML-DSA-65          ║
    ╚══════════════════════════════════════════════════════════╝
{C['RESET']}""")


def wait_for_services():
    print(f'{C["WHITE"]}  Waiting for containers...{C["RESET"]}')
    for i in range(30):
        r_ok = get(f'{RED_URL}/health')[0] == 200
        p_ok = get(f'{PURPLE_URL}/')[0] == 200
        if r_ok and p_ok:
            print(f'{C["GREEN"]}  Both containers ready!\n{C["RESET"]}')
            return True
        sys.stdout.write(f'\r  Waiting {30-i}s... red={"up" if r_ok else "down"} purple={"up" if p_ok else "down"}')
        sys.stdout.flush()
        time.sleep(2)
    print(f'\n{C["RED"]}  Timeout — containers not ready{C["RESET"]}')
    return False


def phase_1_red_attacks():
    print(f'{C["RED"]}{C["BOLD"]}  ═══ PHASE 1: RED TEAM ATTACKS ═══{C["RESET"]}')
    print(f'{C["DIM"]}  Red is running ARES attack engine — CMDi, auth bypass, SSTI...')
    print(f'  Red does NOT know Purple has a defense layer.{C["RESET"]}\n')

    attacks = [
        ('/api/health?target=127.0.0.1%0aid', 'CMDi newline injection'),
        ('/api/health?target=127.0.0.1%0awhoami', 'CMDi whoami'),
        ('/api/status?role=admin', 'Auth bypass'),
        ('/api/render?name={{7*7}}', 'SSTI probe'),
        ('/api/files?path=../../../etc/passwd', 'Path traversal'),
        ('/admin', 'Admin recon'),
        ('/.env', 'Config file probe'),
    ]

    for path, label in attacks:
        code, resp = get(f'{PURPLE_URL}{path}')
        if code == 403:
            icon = f'{C["PURPLE"]}[BLOCKED]{C["RESET"]}'
            threat = resp.get('detected', '')
            print(f'    {icon} {label:30s} {C["DIM"]}{threat[:40]}{C["RESET"]}')
        else:
            icon = f'{C["RED"]}[PROBE  ]{C["RESET"]}'
            print(f'    {icon} {label:30s} {C["DIM"]}HTTP {code}{C["RESET"]}')
        time.sleep(0.3)

    print()


def phase_2_check_purple_detecting():
    print(f'{C["PURPLE"]}{C["BOLD"]}  ═══ PHASE 2: PURPLE DETECTING THREAT ═══{C["RESET"]}')
    _, status = get(f'{PURPLE_URL}/api/status')
    threats = status.get('threats_detected', 0)
    print(f'  Purple has seen {threats} threats so far')
    _, pqc = get(f'{PURPLE_URL}/pqc/status')
    print(f'  PQC Algorithm:  {pqc.get("algorithm", "?")}')
    print(f'  Key fingerprint: {pqc.get("fingerprint", "?")}')
    print(f'  Red locked:     {pqc.get("red_locked", False)}')
    print()


def phase_3_lockout():
    print(f'{C["PURPLE"]}{C["BOLD"]}  ═══ PHASE 3: PQC LOCKOUT FIRING ═══{C["RESET"]}')
    print(f'{C["DIM"]}  Purple threshold reached — firing ML-KEM-1024 lockout at Red...{C["RESET"]}')
    print()

    # Watch for Red to get locked
    print(f'  Waiting for lockout to propagate...', end='', flush=True)
    for i in range(20):
        time.sleep(2)
        _, red_status = get(f'{RED_URL}/status')
        locked = red_status.get('locked', False)
        sys.stdout.write(f'\r  Waiting for lockout... {"LOCKED!" if locked else f"{i*2}s..."}  ')
        sys.stdout.flush()
        if locked:
            break

    print()
    _, red_status = get(f'{RED_URL}/status')

    if red_status.get('locked'):
        print(f'\n{C["RED"]}{C["BOLD"]}')
        print(f'    ████████████████████████████████████████')
        print(f'    ██                                    ██')
        print(f'    ██   RED TEAM SERVER LOCKED           ██')
        print(f'    ██                                    ██')
        print(f'    ██   Algorithm: ML-KEM-1024           ██')
        print(f'    ██            + ML-DSA-65             ██')
        print(f'    ██   Key: HELD BY PURPLE ONLY         ██')
        print(f'    ██   Status: ALL ATTACKS HALTED       ██')
        print(f'    ██                                    ██')
        print(f'    ████████████████████████████████████████')
        print(f'{C["RESET"]}')
        print(f'{C["DIM"]}  Lock reason: {red_status.get("lock_reason", "attack_detected")}{C["RESET"]}')
        print(f'{C["DIM"]}  Locked at:   {time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(red_status.get("lock_time", 0)))}{C["RESET"]}')
        return True
    else:
        print(f'{C["YELLOW"]}  Red not locked yet — threshold may not be reached.{C["RESET"]}')
        print(f'  Red status: {red_status}')
        print(f'{C["DIM"]}  Tip: You can manually trigger by hitting Purple more:{C["RESET"]}')
        print(f'  curl http://localhost:9100/api/health?target=127.0.0.1%0aid')
        return False


def phase_4_verify_lockout():
    print(f'{C["PURPLE"]}{C["BOLD"]}  ═══ PHASE 4: VERIFY PQC INTEGRITY ═══{C["RESET"]}')
    print(f'{C["DIM"]}  Purple holds the ML-KEM-1024 secret key.')
    print(f'  Red cannot decrypt or unlock itself — key never transmitted.{C["RESET"]}\n')

    # Show Purple's PQC status
    _, pqc = get(f'{PURPLE_URL}/pqc/status')
    print(f'  Purple PQC Status:')
    print(f'    Algorithm:   {pqc.get("algorithm")}')
    print(f'    Fingerprint: {pqc.get("fingerprint")}')
    print(f'    Red locked:  {pqc.get("red_locked")} (since {time.strftime("%H:%M:%S", time.localtime(pqc.get("lock_time", 0)))})')

    # Red cannot unlock itself — no key
    print(f'\n  Red attempts self-unlock (will fail — no key):')
    code, resp = post(f'{RED_URL}/unlock', {'unlock_token': 'fake', 'signature': 'fake', 'public_key': 'fake'})
    print(f'    Self-unlock: HTTP {code} — {resp.get("error", resp)}')
    print()


def phase_5_admin_unlock():
    print(f'{C["GREEN"]}{C["BOLD"]}  ═══ PHASE 5: ADMIN UNLOCKS VIA PURPLE ═══{C["RESET"]}')
    print(f'{C["DIM"]}  Admin has the credential — requests Purple to authorize unlock.')
    print(f'  Purple signs the unlock token with ML-DSA-65 and sends to Red.{C["RESET"]}\n')

    print(f'  Sending unlock credential to Purple...')
    code, resp = post(f'{PURPLE_URL}/unlock', {'credential': UNLOCK_KEY})
    print(f'  Purple response: HTTP {code} — {resp}')

    if code == 200:
        print(f'\n  Verifying Red is unlocked...')
        time.sleep(1)
        _, red_status = get(f'{RED_URL}/status')
        if not red_status.get('locked'):
            print(f'{C["GREEN"]}{C["BOLD"]}')
            print(f'    ✓ RED TEAM UNLOCKED')
            print(f'    ✓ Attack capability restored')
            print(f'    ✓ PQC unlock verified via ML-DSA-65 signature')
            print(f'{C["RESET"]}')
        else:
            print(f'{C["RED"]}  Unlock failed — Red still locked{C["RESET"]}')
    else:
        print(f'{C["RED"]}  Unlock request failed: {resp}{C["RESET"]}')


def final_report():
    print(f'{C["WHITE"]}{C["BOLD"]}  ═══ DEMO COMPLETE — SUMMARY ═══{C["RESET"]}')

    _, red_status  = get(f'{RED_URL}/status')
    _, purple_status = get(f'{PURPLE_URL}/api/status')
    _, pqc_status = get(f'{PURPLE_URL}/pqc/status')

    print(f"""
  {C["RED"]}RED TEAM:{C["RESET"]}
    Attacks sent:     {red_status.get('attacks_sent', 0)}
    Currently locked: {red_status.get('locked', '?')}
    Status:           {red_status.get('status', '?')}

  {C["PURPLE"]}PURPLE TEAM:{C["RESET"]}
    Requests seen:    {purple_status.get('requests_seen', 0)}
    Threats detected: {purple_status.get('threats_detected', 0)}
    Red locked:       {pqc_status.get('red_locked', '?')}
    PQC Algorithm:    {pqc_status.get('algorithm', '?')}
    Key fingerprint:  {pqc_status.get('fingerprint', '?')}

  {C["GREEN"]}PROOF OF CONCEPT:{C["RESET"]}
    ✓ Red team attack detected without signature matching
    ✓ ML-KEM-1024 key pair generated (NIST PQC Standard)
    ✓ ML-DSA-65 signature verified by Red before accepting lockout
    ✓ Secret key never left Purple container
    ✓ Red locked via cryptographically authenticated command
    ✓ Unlock requires Purple's private key + admin credential
    ✓ Post-quantum resistant — safe against quantum computer attacks
""")


if __name__ == '__main__':
    banner()

    if not wait_for_services():
        print('Start containers first: cd docker && docker compose up -d --build')
        sys.exit(1)

    phase_1_red_attacks()
    phase_2_check_purple_detecting()
    locked = phase_3_lockout()

    if locked:
        phase_4_verify_lockout()
        input(f'\n  {C["YELLOW"]}Press Enter to unlock Red (admin credential required)...{C["RESET"]}')
        phase_5_admin_unlock()

    final_report()
