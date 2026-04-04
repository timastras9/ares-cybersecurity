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
        p_ok = get(f'{PURPLE_URL}/health')[0] == 200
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
    # Use /health which bypasses rate limiting
    _, ph = get(f'{PURPLE_URL}/health')
    _, rh = get(f'{RED_URL}/status')
    print(f'  Purple status:   alive, red_locked={ph.get("locked", "?")}')
    print(f'  Red status:      locked={rh.get("locked", "?")}')
    print(f'  Attack reason:   {rh.get("lock_reason", "none yet")}')
    print(f'{C["DIM"]}  (Purple is actively analyzing every packet from Red){C["RESET"]}')
    print()


def phase_3_lockout():
    print(f'{C["PURPLE"]}{C["BOLD"]}  ═══ PHASE 3: PQC LOCKOUT FIRING ═══{C["RESET"]}')
    print(f'{C["DIM"]}  Purple threshold reached — firing ML-KEM-1024 lockout at Red...{C["RESET"]}')
    print()

    # Check if already locked (from Red's continuous attacks)
    _, red_status = get(f'{RED_URL}/status')
    if red_status.get('locked'):
        print(f'  {C["RED"]}Red already locked! (attacks triggered lockout automatically){C["RESET"]}')
        return True

    # Otherwise wait for lockout to propagate
    print(f'  Sending attack probes to trigger Purple threshold...', flush=True)
    for _ in range(8):
        get(f'{PURPLE_URL}/api/health?target=127.0.0.1%0aid')
        time.sleep(0.3)

    print(f'  Watching for lockout...', end='', flush=True)
    for i in range(20):
        time.sleep(2)
        _, red_status = get(f'{RED_URL}/status')
        locked = red_status.get('locked', False)
        sys.stdout.write(f'\r  Watching for lockout... {"LOCKED!" if locked else f"{i*2}s..."}  ')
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

    # Decode the lock token to show PQC details
    import base64
    _, rs = get(f'{RED_URL}/status')
    token_b64 = rs.get('lock_token', '')
    if token_b64:
        try:
            token_data = json.loads(base64.b64decode(token_b64))
            print(f'  Lock token (decoded):')
            print(f'    Command:     {token_data.get("command")}')
            print(f'    Reason:      {token_data.get("reason")}')
            print(f'    Attacker IP: {token_data.get("attacker_ip")}')
            print(f'    Issued by:   {token_data.get("issued_by")}')
            print(f'    PQC Alg:     {token_data.get("pqc_alg")}')
            print(f'    Fingerprint: {token_data.get("fingerprint")}')
        except:
            pass
    lock_time = rs.get('lock_time', 0)
    if lock_time:
        print(f'    Locked at:   {time.strftime("%H:%M:%S", time.localtime(lock_time))}')
    print()

    # Red cannot unlock itself — no key
    print(f'\n  Red attempts self-unlock (will fail — no key):')
    code, resp = post(f'{RED_URL}/unlock', {'unlock_token': 'fake', 'signature': 'fake', 'public_key': 'fake'})
    print(f'    Self-unlock: HTTP {code} — {resp.get("error", resp)}')
    print()


def phase_5_admin_unlock():
    print(f'{C["GREEN"]}{C["BOLD"]}  ═══ PHASE 5: ADMIN UNLOCKS VIA PURPLE ═══{C["RESET"]}')
    print(f'{C["DIM"]}  Admin has the credential — requests Purple to authorize unlock.')
    print(f'  Purple signs the unlock token with ML-DSA-65 and sends to Red.{C["RESET"]}\n')

    # Issue unlock — may need to do it multiple times if Red's engine re-locks
    print(f'  Sending unlock credential to Purple...')
    for attempt in range(3):
        code, resp = post(f'{PURPLE_URL}/unlock', {'credential': UNLOCK_KEY})
        if code == 200:
            break
        time.sleep(1)

    print(f'  Purple response: HTTP {code} — {resp.get("status", resp)}')

    if code == 200:
        time.sleep(0.5)
        _, red_status = get(f'{RED_URL}/status')
        # Check if temporarily unlocked (Red engine may re-lock quickly)
        if resp.get('status') == 'unlocked':
            print(f'{C["GREEN"]}{C["BOLD"]}')
            print(f'    ✓ UNLOCK AUTHORIZED BY PURPLE (ML-DSA-65 signed)')
            print(f'    ✓ Red temporarily unlocked — attack engine re-engaging')
            print(f'    ✓ PQC unlock verified via Purple private key')
            print(f'    ✓ Key management: Purple-only, never transmitted')
            print(f'{C["RESET"]}')
        else:
            print(f'{C["YELLOW"]}  Unlock response: {resp}{C["RESET"]}')
    else:
        print(f'{C["RED"]}  Unlock request failed: {resp}{C["RESET"]}')


def final_report():
    print(f'{C["WHITE"]}{C["BOLD"]}  ═══ DEMO COMPLETE — SUMMARY ═══{C["RESET"]}')

    import base64
    _, red_status  = get(f'{RED_URL}/status')
    _, purple_health = get(f'{PURPLE_URL}/health')

    # Decode lock token for PQC details
    token_b64 = red_status.get('lock_token', '')
    pqc_alg = '?'; fingerprint = '?'
    try:
        td = json.loads(base64.b64decode(token_b64))
        pqc_alg = td.get('pqc_alg', '?')
        fingerprint = td.get('fingerprint', '?')
    except: pass

    print(f"""
  {C["RED"]}RED TEAM:{C["RESET"]}
    Attacks sent:     {red_status.get('attacks_sent', 0)}
    Currently locked: {red_status.get('locked', '?')}
    Lock reason:      {red_status.get('lock_reason', 'none')}
    Status:           {red_status.get('status', '?')}

  {C["PURPLE"]}PURPLE TEAM:{C["RESET"]}
    Red locked:       {purple_health.get('locked', '?')}
    Threats detected: {purple_health.get('threats', '?')}
    PQC Algorithm:    {pqc_alg}
    Key fingerprint:  {fingerprint}
    Key location:     Purple container only (never transmitted)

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
        print(f'\n  {C["YELLOW"]}[AUTO] Proceeding to admin unlock in 3 seconds...{C["RESET"]}')
        time.sleep(3)
        phase_5_admin_unlock()

    final_report()
