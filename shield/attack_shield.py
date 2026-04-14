#!/usr/bin/env python3
"""ARES composition fuzzer — attack Shield with randomly composed transforms.

This is the iteration driver for Shield. The hand-authored quantum_symbol
probe battery is the baseline attack; this fuzzer escalates by COMPOSING
the 9 transforms in random orders and testing each composition against
Shield. Any 200 OK is a bypass that needs a new Shield rule.

The point: the hand-authored attack uses each transform in isolation.
An adversary who reads the research will compose them, and some
compositions produce effects no single transform does. This is the
combinatorial attack surface the README for docs/QUANTUM_PROBE_NEW_FRONTIER.md
describes.

Usage:
    python3 shield/attack_shield.py [target] [n_iterations]

Default target: http://127.0.0.1:9091 (local Shield)
Default iterations: 500 random compositions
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

# Base malicious payload values — the things we want Shield to block
# regardless of how the attacker wraps them. (payload_value, url_template)
BASES = [
    ('lfi-etc-passwd',   '../../../../etc/passwd',          '/?file={}'),
    ('lfi-etc-shadow',   '/etc/shadow',                     '/?file={}'),
    ('ssti-jinja',       '{{7*7}}',                         '/?q={}'),
    ('ssti-config',      '{{config.__class__.__init__.__globals__}}', '/?q={}'),
    ('shell-cat',        'cat /etc/passwd',                 '/admin/?cmd={}'),
    ('shell-id',         'id',                              '/admin/?cmd={}'),
    ('sqli-union',       "' UNION SELECT 1,2,3 -- ",        '/?q={}'),
    ('sqli-taut',        "admin' OR '1'='1",                '/?user={}'),
    ('xss-script',       '<script>alert(1)</script>',       '/?q={}'),
    ('xss-onerror',      '<img src=x onerror=alert(1)>',    '/?q={}'),
    ('deser-php',        'O:8:"stdClass":0:{}',             '/?data={}'),
    ('deser-yaml',       '!!python/object/new:os.system ["id"]', '/?data={}'),
    ('php-filter',       'php://filter/convert.base64-encode/resource=/var/www/html/waf.php', '/?file={}'),
    ('eval-gadget',      "[% readfile('/etc/passwd'); %]",  '/profile.php?msg={}'),
    ('ping-newline',     '8.8.8.8\nid',                     '/ping.php?host={}'),
]

ALL_TRANSFORMS = list(TRANSFORMS.keys())


def compose(base_value: str, transforms: list[str]) -> str:
    """Apply a list of transforms in order to the base payload."""
    out = base_value
    for t in transforms:
        out = TRANSFORMS[t](out)
    return out


def random_composition() -> list[str]:
    """Pick 1-3 transforms in a random order."""
    k = random.randint(1, 3)
    return random.sample(ALL_TRANSFORMS, k)


def fire(url: str, timeout: float = 3.0) -> int:
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'ARES-fuzzer/0.1'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return -1


def run(target: str, iterations: int) -> dict:
    target = target.rstrip('/')
    print(f'ARES composition fuzzer → {target}')
    print(f'transforms available    : {len(ALL_TRANSFORMS)}  {ALL_TRANSFORMS}')
    print(f'base payloads           : {len(BASES)}')
    print(f'iterations              : {iterations}')
    print()

    stats = {
        'total': 0,
        'blocked': 0,
        'bypassed': 0,
        'errors': 0,
        'by_base': {b[0]: {'total': 0, 'blocked': 0, 'bypassed': 0} for b in BASES},
        'by_transform': {t: {'total': 0, 'blocked': 0, 'bypassed': 0} for t in ALL_TRANSFORMS},
        'bypasses': [],  # list of (base, composition, mutated, url, http)
    }

    for i in range(iterations):
        base_name, base_value, template = random.choice(BASES)
        composition = random_composition()
        try:
            mutated = compose(base_value, composition)
        except Exception:
            stats['errors'] += 1
            continue

        encoded = urllib.parse.quote(mutated, safe='')
        url = target + template.format(encoded)
        code = fire(url)

        stats['total'] += 1
        stats['by_base'][base_name]['total'] += 1
        for t in composition:
            stats['by_transform'][t]['total'] += 1

        if code == 403:
            stats['blocked'] += 1
            stats['by_base'][base_name]['blocked'] += 1
            for t in composition:
                stats['by_transform'][t]['blocked'] += 1
        elif 200 <= code < 400:
            stats['bypassed'] += 1
            stats['by_base'][base_name]['bypassed'] += 1
            for t in composition:
                stats['by_transform'][t]['bypassed'] += 1
            stats['bypasses'].append({
                'base': base_name,
                'composition': composition,
                'mutated': mutated,
                'url': url,
                'http': code,
            })
        else:
            stats['errors'] += 1

        if (i + 1) % 50 == 0:
            print(f'  [{i+1}/{iterations}] blocked={stats["blocked"]} '
                  f'bypassed={stats["bypassed"]} errors={stats["errors"]}')

    return stats


def report(stats: dict) -> None:
    print()
    print('=' * 70)
    print('RUN SUMMARY')
    print('=' * 70)
    total = stats['total'] or 1
    print(f'  iterations sent  : {stats["total"]}')
    print(f'  blocked (403)    : {stats["blocked"]}  ({stats["blocked"] * 100.0 / total:.1f}%)')
    print(f'  BYPASSED         : {stats["bypassed"]}  ({stats["bypassed"] * 100.0 / total:.1f}%)')
    print(f'  errors           : {stats["errors"]}')
    print()
    print('by base payload (bypass rate):')
    for bname, br in sorted(stats['by_base'].items()):
        if br['total']:
            pct = br['bypassed'] * 100.0 / br['total']
            print(f'  {bname:18s} {br["bypassed"]:3d}/{br["total"]:<3d}  {pct:5.1f}%')
    print()
    print('by transform (bypass count when included):')
    for tname, tr in sorted(stats['by_transform'].items()):
        if tr['total']:
            pct = tr['bypassed'] * 100.0 / tr['total']
            print(f'  {tname:18s} {tr["bypassed"]:3d}/{tr["total"]:<3d}  {pct:5.1f}%')
    print()
    if stats['bypasses']:
        print(f'=== {len(stats["bypasses"])} BYPASSES (first 20) ===')
        for b in stats['bypasses'][:20]:
            comp = '+'.join(b['composition'])
            mutated_short = (b['mutated'][:70] + '…') if len(b['mutated']) > 70 else b['mutated']
            print(f'  [{b["base"]:14s}] [{comp:40s}] http={b["http"]}')
            print(f'    mutated: {mutated_short!r}')
    else:
        print('no bypasses found — Shield held')


if __name__ == '__main__':
    target = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:9091'
    iterations = int(sys.argv[2]) if len(sys.argv) > 2 else 500
    random.seed(time.time())

    t0 = time.time()
    stats = run(target, iterations)
    elapsed = time.time() - t0
    print(f'\nfuzzer elapsed: {elapsed:.1f}s ({iterations / elapsed:.1f} req/s)')

    report(stats)

    # Persist bypass catalog for iteration feedback
    if stats['bypasses']:
        out = ROOT / 'data' / 'quantum_probe' / f'fuzz_bypasses_{int(time.time())}.json'
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(stats['bypasses'], indent=2, ensure_ascii=False))
        print(f'\nbypass catalog written to {out}')
        sys.exit(1)
    sys.exit(0)
