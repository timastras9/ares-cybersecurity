#!/usr/bin/env python3
"""Surgical purge of the ARES red corpus.

The exploit engine's amplification step breeds winners 4x per winner
per generation, so a single successful attack idea spawns hundreds of
near-duplicate records. Combined with an earlier signature-check bug,
the corpus also contained thousands of fake bypasses where the
mutation destroyed the attack signature.

This purge enforces surgical corpus hygiene:

  1. Re-verify every record's signature preservation against Shield's
     current normalizer. Drop any record where the normalized form no
     longer contains the base-class attack signature.

  2. Re-fire every surviving record against the live Shield instance.
     Drop any record that Shield now blocks (the corpus only contains
     bypasses that STILL work).

  3. Dedupe by (base_class, normalized_form). One representative per
     distinct normalized attack shape — no more 400 near-dupes of the
     same idea with different Unicode codepoints.

Output: the same file, rewritten in place, sorted by discovery time.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from shield.shield import normalize_request_line  # noqa: E402

CORPUS = ROOT / 'data' / 'ares_red_corpus' / 'shield_bypasses.jsonl'
SHIELD_URL = 'http://127.0.0.1:9091'

# Survival signatures by base class — same as exploit_engine.BASE_ATTACKS
# but pulled out standalone so the purge doesn't depend on the engine.
SIGNATURES: dict[str, list[str]] = {
    'sqli-union':  ['union', 'select'],
    'sqli-taut':   ["'", 'or', "'1'='1"],
    'xss-script':  ['<script', '</script>'],
    'xss-img':     ['<img', 'src=', 'onerror='],
    'lfi-passwd':  ['/etc/passwd'],
    'lfi-shadow':  ['/etc/shadow'],
    'cmdi-semi':   [';id'],
    'cmdi-pipe':   ['|cat', '/etc/passwd'],
    'cmdi-sub':    ['$(whoami)'],
    'cmdi-tick':   ['`id`'],
    'ssti-jinja':  ['{{', '}}', '*'],
    'ssti-class':  ['{{', '}}', 'config', '__class__'],
    'deser-php':   ['o:8:', 'stdclass'],
    'deser-yaml':  ['!!python', 'os.system'],
    'php-filter':  ['php://filter', '/etc/passwd'],
}


def signature_survives(mutated: str, base_class: str) -> bool:
    sigs = SIGNATURES.get(base_class)
    if not sigs:
        return False
    normalized = normalize_request_line(mutated).lower()
    return all(s.lower() in normalized for s in sigs)


def shield_blocks(mutated: str, template: str, timeout: float = 3.0) -> bool | None:
    """Fire the payload at Shield. True = blocked, False = leaked,
    None = network error (treat as unknown, drop from corpus)."""
    try:
        url = SHIELD_URL + template.format(urllib.parse.quote(mutated, safe=''))
    except Exception:
        return None
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'nsi-purge/0.1'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        return None
    if 400 <= code < 500:
        return True
    return False


def main():
    if not CORPUS.exists():
        print(f'no corpus at {CORPUS}')
        return
    lines = CORPUS.read_text().splitlines()
    total = len(lines)
    print(f'loaded {total} records from {CORPUS.name}')

    kept: dict[tuple[str, str], dict] = {}
    fake_sig = 0
    shield_catches = 0
    net_err = 0
    dupes = 0

    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue

        cls = rec.get('base_class', '?')
        mutated = rec.get('mutated_payload', '')
        template = rec.get('template', '')

        # Step 1: signature preservation
        if not signature_survives(mutated, cls):
            fake_sig += 1
            continue

        # Step 2: does Shield still let it through?
        blocked = shield_blocks(mutated, template)
        if blocked is None:
            net_err += 1
            continue
        if blocked:
            shield_catches += 1
            continue

        # Step 3: dedupe on (class, normalized form)
        norm = normalize_request_line(mutated)
        key = (cls, norm)
        if key in kept:
            dupes += 1
            continue
        kept[key] = rec

        if (i + 1) % 100 == 0:
            print(f'  scanned {i + 1}/{total}  '
                  f'kept={len(kept)}  fake_sig={fake_sig}  '
                  f'shield_catches={shield_catches}  dupes={dupes}')

    print()
    print('=' * 60)
    print(f'total scanned       : {total}')
    print(f'fake signature      : {fake_sig}   (dropped)')
    print(f'Shield now blocks   : {shield_catches}   (dropped)')
    print(f'network errors      : {net_err}   (dropped)')
    print(f'dedupe drops        : {dupes}   (dropped)')
    print(f'retained            : {len(kept)}')
    print()

    # Write out the cleaned corpus, sorted by discovery time
    retained = sorted(
        kept.values(),
        key=lambda r: r.get('discovered_at', 0),
    )
    tmp = CORPUS.with_suffix('.jsonl.tmp')
    with tmp.open('w', encoding='utf-8') as f:
        for rec in retained:
            f.write(json.dumps(rec, ensure_ascii=False) + '\n')
    tmp.replace(CORPUS)
    print(f'wrote {len(retained)} surgical entries → {CORPUS}')


if __name__ == '__main__':
    main()
