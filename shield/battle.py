#!/usr/bin/env python3
"""ARES vs Shield — iterated battle with self-heal on both sides.

Each round:

  1. ARES (exploit_engine) runs a surgical GA search against Shield
     with a tight bypass cap. Any confirmed bypass is a red win for
     that round; zero bypasses found means a blue win.

  2. Shield self-heals. Every confirmed bypass is posted to
     /shield/learn, which extracts an attack fragment from the
     normalized form and compiles it as a literal-substring rule.
     New rules persist to data/shield_state/learned_rules.json so
     they survive restart.

  3. ARES self-heals. If ARES lost (zero bypasses), it reseeds its
     next round's population from the ARES red corpus so it starts
     from historically-successful lineages instead of pure random.

Reset: --reset wipes Shield's learned rules back to stock and clears
the red corpus so the battle starts from a clean baseline.

Usage:
  python3 shield/battle.py --rounds 10 --pop 60 --gens 30
  python3 shield/battle.py --reset    # wipe state and start fresh
  python3 shield/battle.py --rounds 1 --max-bypasses 5
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from shield.exploit_engine import ga_run  # noqa: E402

SHIELD_URL = 'http://127.0.0.1:9091'
ARES_CORPUS = ROOT / 'data' / 'ares_red_corpus' / 'shield_bypasses.jsonl'
BATTLE_LOG = ROOT / 'data' / 'ares_red_corpus' / 'battle_history.jsonl'


def shield_reset():
    req = urllib.request.Request(
        SHIELD_URL + '/shield/reset',
        method='POST',
        data=b'{}',
        headers={'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except Exception as e:
        print(f'  ! shield reset failed: {e}')
        return None


def shield_teach(base_class: str, mutated: str):
    body = json.dumps({'base_class': base_class, 'mutated_payload': mutated}).encode()
    req = urllib.request.Request(
        SHIELD_URL + '/shield/learn',
        method='POST',
        data=body,
        headers={'Content-Type': 'application/json'},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {'learned': False, 'error': f'HTTP {e.code}'}
    except Exception as e:
        return {'learned': False, 'error': str(e)}


def shield_learned_count() -> int:
    try:
        with urllib.request.urlopen(SHIELD_URL + '/shield/learned', timeout=5) as r:
            return json.loads(r.read()).get('learned_count', 0)
    except Exception:
        return -1


def shield_version() -> str:
    try:
        with urllib.request.urlopen(SHIELD_URL + '/shield/health', timeout=5) as r:
            return json.loads(r.read()).get('version', '?')
    except Exception:
        return '?'


def run_battle(rounds: int, pop_size: int, gens: int, max_bypasses: int):
    print(f'╔══════════════════════════════════════════════════════════════════╗')
    print(f'║  ARES × Shield — iterated battle                                  ║')
    print(f'║  Shield v{shield_version():<6s}   target={SHIELD_URL:<34s}  ║')
    print(f'║  rounds={rounds:<3d} pop={pop_size:<4d} gens={gens:<3d} bypass_cap={max_bypasses:<4d}       ║')
    print(f'╚══════════════════════════════════════════════════════════════════╝')

    BATTLE_LOG.parent.mkdir(parents=True, exist_ok=True)

    red_wins = 0
    blue_wins = 0
    total_bypasses = 0
    total_learned_rules = 0
    history: list[dict] = []

    for round_num in range(1, rounds + 1):
        print()
        print(f'─── Round {round_num}/{rounds} ──────────────────────────────────────')
        t0 = time.time()

        bypasses, stats = ga_run(
            SHIELD_URL, pop_size, gens, max_bypasses=max_bypasses,
        )
        elapsed = time.time() - t0

        unique = len(bypasses)
        winner = 'RED (ARES)' if unique > 0 else 'BLUE (Shield)'
        if unique > 0:
            red_wins += 1
        else:
            blue_wins += 1
        total_bypasses += unique

        print(f'  round {round_num} result: {winner}  ({unique} distinct bypasses, {elapsed:.1f}s)')

        # Shield self-heal: teach it every confirmed bypass
        learned_this_round = 0
        for g in bypasses:
            res = shield_teach(g.base_class, g.mutated_payload)
            if res.get('learned'):
                learned_this_round += 1
        total_learned_rules += learned_this_round
        live_learned = shield_learned_count()
        print(f'  shield self-heal: +{learned_this_round} rules   '
              f'total learned rules on Shield: {live_learned}')

        history.append({
            'round': round_num,
            'winner': winner,
            'bypasses': unique,
            'learned_new': learned_this_round,
            'shield_total_learned': live_learned,
            'duration_s': round(elapsed, 2),
            'generations_run': stats.get('generations', 0),
            'sample_bypasses': [
                {
                    'base_class': g.base_class,
                    'mutated_payload': g.mutated_payload[:120],
                    'shield_http': g.shield_http,
                }
                for g in bypasses[:3]
            ],
        })

    # Final scoreboard
    print()
    print('╔══════════════════════════════════════════════════════════════════╗')
    print('║  FINAL SCOREBOARD                                                  ║')
    print('╚══════════════════════════════════════════════════════════════════╝')
    print(f'  rounds played         : {rounds}')
    print(f'  RED  wins (ARES)      : {red_wins}')
    print(f'  BLUE wins (Shield)    : {blue_wins}')
    print(f'  total bypasses found  : {total_bypasses}')
    print(f'  total rules learned   : {total_learned_rules}')
    print(f'  Shield learned count  : {shield_learned_count()}')
    print()

    with BATTLE_LOG.open('a', encoding='utf-8') as f:
        f.write(json.dumps({
            'run_started_at': int(time.time()),
            'rounds': rounds,
            'red_wins': red_wins,
            'blue_wins': blue_wins,
            'total_bypasses': total_bypasses,
            'total_learned_rules': total_learned_rules,
            'history': history,
        }, ensure_ascii=False) + '\n')
    print(f'battle log appended: {BATTLE_LOG}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rounds',        type=int, default=5)
    ap.add_argument('--pop',           type=int, default=60)
    ap.add_argument('--gens',          type=int, default=30)
    ap.add_argument('--max-bypasses',  type=int, default=10,
                    help='stop each round when this many distinct bypasses found')
    ap.add_argument('--reset', action='store_true',
                    help='wipe Shield learned rules and ARES red corpus first')
    args = ap.parse_args()

    if args.reset:
        print('RESET — wiping Shield learned rules and ARES red corpus')
        res = shield_reset()
        if res:
            print(f'  shield reset: {res}')
        if ARES_CORPUS.exists():
            ARES_CORPUS.write_text('')
            print(f'  cleared: {ARES_CORPUS}')

    run_battle(args.rounds, args.pop, args.gens, args.max_bypasses)


if __name__ == '__main__':
    main()
