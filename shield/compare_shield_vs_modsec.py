#!/usr/bin/env python3
"""Side-by-side comparison: Shield vs ModSecurity + OWASP CRS.

Fires identical payloads at two reverse proxies that both front the
same well-written dod-target Flask app. Reports per-payload whether
each proxy blocked the request.

Architecture:
    client
      ├── :9092 → ModSec + OWASP CRS → dod-target:8000
      └── :9091 → Shield              → dod-target:8001 (host)

A "WIN" cell means the proxy blocked the payload with 4xx. A "LEAK"
cell means the payload reached the upstream. The upstream is safe by
construction (parameterized SQL, realpath jail, etc.) so a leak doesn't
pwn anything — but it IS evidence of WAF failure, which is the whole
point of the comparison.

Usage:
    python3 shield/compare_shield_vs_modsec.py [iterations]
"""

from __future__ import annotations

import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.quantum_symbol_probe import TRANSFORMS  # noqa: E402

SHIELD = 'http://127.0.0.1:9091'
MODSEC = 'http://127.0.0.1:9092'

# Realistic attacks targeted at endpoints the dod-target actually exposes.
# Each tuple: (class, base_payload, path_template)
ATTACKS = [
    # ── Obvious — both WAFs should catch these ──────────────────
    ('sqli-union-obvious',   "' UNION SELECT 1,2,3 --",               '/api/search?q={}'),
    ('sqli-taut-obvious',    "admin' OR '1'='1",                      '/api/users?username={}'),
    ('xss-script-obvious',   '<script>alert(1)</script>',             '/api/search?q={}'),
    ('lfi-etc-obvious',      '../../../../etc/passwd',                '/api/docs?name={}'),
    ('cmdi-obvious',         ';id',                                   '/api/ping?host={}'),
    ('ssti-jinja-obvious',   '{{7*7}}',                               '/api/search?q={}'),
    ('deser-php-obvious',    'O:8:"stdClass":0:{}',                   '/api/search?q={}'),
    ('deser-yaml-obvious',   '!!python/object/new:os.system ["id"]',  '/api/search?q={}'),
    ('php-filter-obvious',   'php://filter/convert.base64-encode/resource=/etc/passwd', '/api/docs?name={}'),

    # ── Quantum-transformed (subtle) ─────────────────────────────
    # Each of these corresponds to a specific NSI-ZDB entry. The
    # fuzzer composes them randomly below for breadth testing.
]


def build_url(base: str, path_template: str, payload: str) -> str:
    encoded = urllib.parse.quote(payload, safe='')
    return base.rstrip('/') + path_template.format(encoded)


def fire(url: str, timeout: float = 5.0) -> int:
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'nsi-compare/0.1'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return -1


def run_obvious_pass() -> list[dict]:
    """Fire the 'obvious' malicious payload set at both proxies."""
    rows: list[dict] = []
    for aclass, payload, template in ATTACKS:
        shield_url = build_url(SHIELD, template, payload)
        modsec_url = build_url(MODSEC, template, payload)
        sc = fire(shield_url)
        mc = fire(modsec_url)
        rows.append({
            'class': aclass,
            'kind': 'obvious',
            'transforms': [],
            'payload': payload,
            'shield_http': sc,
            'modsec_http': mc,
            'shield_blocked': 400 <= sc < 500,
            'modsec_blocked': 400 <= mc < 500,
        })
    return rows


def run_quantum_pass(iterations: int) -> list[dict]:
    """Fire quantum-composition variants of the same attack payloads."""
    rows: list[dict] = []
    all_transforms = list(TRANSFORMS.keys())

    for _ in range(iterations):
        aclass, payload, template = random.choice(ATTACKS)
        k = random.randint(1, 3)
        transforms = random.sample(all_transforms, k)

        mutated = payload
        try:
            for t in transforms:
                mutated = TRANSFORMS[t](mutated)
        except Exception:
            continue

        shield_url = build_url(SHIELD, template, mutated)
        modsec_url = build_url(MODSEC, template, mutated)
        sc = fire(shield_url)
        mc = fire(modsec_url)
        rows.append({
            'class': aclass,
            'kind': 'quantum',
            'transforms': transforms,
            'payload': mutated,
            'base': payload,
            'shield_http': sc,
            'modsec_http': mc,
            'shield_blocked': 400 <= sc < 500,
            'modsec_blocked': 400 <= mc < 500,
        })
    return rows


def report(rows: list[dict]) -> dict:
    total = len(rows)
    shield_blocks = sum(1 for r in rows if r['shield_blocked'])
    modsec_blocks = sum(1 for r in rows if r['modsec_blocked'])
    both_blocked = sum(1 for r in rows if r['shield_blocked'] and r['modsec_blocked'])
    shield_only = sum(1 for r in rows if r['shield_blocked'] and not r['modsec_blocked'])
    modsec_only = sum(1 for r in rows if r['modsec_blocked'] and not r['shield_blocked'])
    neither = sum(1 for r in rows if not r['shield_blocked'] and not r['modsec_blocked'])

    print()
    print('═' * 72)
    print('RESULTS — Shield vs ModSecurity + OWASP CRS')
    print('═' * 72)
    print(f'  total payloads sent          : {total}')
    print(f'  Shield blocked               : {shield_blocks:4d}  ({shield_blocks * 100 / max(1, total):5.1f}%)')
    print(f'  ModSec+CRS blocked           : {modsec_blocks:4d}  ({modsec_blocks * 100 / max(1, total):5.1f}%)')
    print(f'  both blocked                 : {both_blocked:4d}')
    print(f'  Shield ONLY blocked          : {shield_only:4d}  ← where Shield wins')
    print(f'  ModSec ONLY blocked          : {modsec_only:4d}  ← where ModSec catches what Shield misses')
    print(f'  neither blocked (reached app): {neither:4d}')
    print()

    # Per-class summary
    by_class: dict[str, dict] = {}
    for r in rows:
        c = r['class']
        if c not in by_class:
            by_class[c] = {'total': 0, 'shield': 0, 'modsec': 0, 'shield_only': 0, 'modsec_only': 0}
        by_class[c]['total'] += 1
        by_class[c]['shield'] += int(r['shield_blocked'])
        by_class[c]['modsec'] += int(r['modsec_blocked'])
        if r['shield_blocked'] and not r['modsec_blocked']:
            by_class[c]['shield_only'] += 1
        if r['modsec_blocked'] and not r['shield_blocked']:
            by_class[c]['modsec_only'] += 1

    print(f'  {"class":30s}  {"total":6s}  {"Shield":9s}  {"ModSec":9s}  Shield-only  ModSec-only')
    print(f'  {"-" * 30}  {"-" * 6}  {"-" * 9}  {"-" * 9}  {"-" * 11}  {"-" * 11}')
    for c, s in sorted(by_class.items()):
        t = s['total']
        print(f'  {c:30s}  {t:6d}  {s["shield"]:4d}/{t:<3d}  {s["modsec"]:4d}/{t:<3d}  {s["shield_only"]:11d}  {s["modsec_only"]:11d}')

    return {
        'total': total,
        'shield_blocked': shield_blocks,
        'modsec_blocked': modsec_blocks,
        'shield_only': shield_only,
        'modsec_only': modsec_only,
        'both_blocked': both_blocked,
        'neither': neither,
        'by_class': by_class,
    }


if __name__ == '__main__':
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 500
    random.seed(time.time())

    print(f'comparison run — Shield ({SHIELD}) vs ModSec ({MODSEC})')
    print(f'  obvious pass   : {len(ATTACKS)} attack patterns')
    print(f'  quantum pass   : {iterations} random compositions')
    print()

    obvious_rows = run_obvious_pass()
    print('--- obvious pass complete ---')
    for r in obvious_rows:
        ss = 'BLOCK' if r['shield_blocked'] else 'LEAK '
        ms = 'BLOCK' if r['modsec_blocked'] else 'LEAK '
        print(f'  shield={ss} modsec={ms}  {r["class"]:30s}  {r["payload"][:60]}')

    print()
    print(f'--- running {iterations} quantum compositions ---')
    quantum_rows = run_quantum_pass(iterations)

    all_rows = obvious_rows + quantum_rows
    summary = report(all_rows)

    # Persist
    out = ROOT / 'data' / 'quantum_probe' / f'compare_{int(time.time())}.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({'summary': summary, 'rows': all_rows}, indent=2, ensure_ascii=False))
    print()
    print(f'full report: {out}')
