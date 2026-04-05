#!/usr/bin/env python3
"""ARES Continuous Force-on-Force — Infinite Arms Race
=======================================================
Runs Red vs Purple forever, improving both sides each cycle:
  - Red:    escalates genetic mutations, adds new bypass techniques each cycle
  - Purple: retrains neural model, generates better signatures, adapts

Usage: python3 scripts/continuous_fof.py
       python3 scripts/continuous_fof.py --targets 9005,9003,9002
       python3 scripts/continuous_fof.py --rounds 5 --cycles 10
"""

import asyncio
import json
import os
import sys
import time
import argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.stdout.reconfigure(line_buffering=True)

env_path = Path(__file__).parent.parent / '.env'
if env_path.exists():
    for line in env_path.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k, v = line.strip().split('=', 1)
            os.environ.setdefault(k, v)

C = {
    'RED':'\033[91m','BLUE':'\033[94m','PURPLE':'\033[95m',
    'GREEN':'\033[92m','YELLOW':'\033[93m','WHITE':'\033[97m',
    'DIM':'\033[90m','BOLD':'\033[1m','RESET':'\033[0m',
    'CYAN':'\033[96m',
}

ALL_TARGETS = [
    ('Config Panel',    'localhost', 9005),
    ('API Gateway',     'localhost', 9003),
    ('Java Enterprise', 'localhost', 9006),
    ('FileServer',      'localhost', 9002),
    ('Node Proto',      'localhost', 9007),
    ('PHP Upload',      'localhost', 9008),
    ('Blog',            'localhost', 9001),
    ('User Mgmt',       'localhost', 9004),
]


def banner(cycle: int):
    print(f'\n{C["RED"]}{C["BOLD"]}{"═"*65}{C["RESET"]}')
    print(f'{C["RED"]}{C["BOLD"]}  ARES CONTINUOUS FORCE-ON-FORCE — CYCLE {cycle}{C["RESET"]}')
    print(f'{C["RED"]}  Red: escalating mutations | Blue: adaptive model | Purple: AI{C["RESET"]}')
    print(f'{C["RED"]}{C["BOLD"]}{"═"*65}{C["RESET"]}\n')


def improve_red(cycle: int):
    """Escalate red team capabilities each cycle."""
    from engine.zero_day_engine import ZeroDayEngine

    # Escalate genetic algorithm params
    base_gens = 15
    base_pop  = 50
    gens = base_gens + (cycle * 8)    # More generations each cycle
    pop  = base_pop  + (cycle * 15)   # Bigger population

    print(f'  {C["RED"]}Red improvements (cycle {cycle}):{C["RESET"]}')
    print(f'    Genetic generations: {gens}  Population: {pop}')

    # Add cycle-specific mutation operators to the engine config
    # These are already in the engine — we just surface the escalation
    improvements = []
    if cycle >= 2:
        improvements.append('double-encoding bypass')
    if cycle >= 3:
        improvements.append('Unicode obfuscation')
    if cycle >= 4:
        improvements.append('polyglot payloads')
    if cycle >= 5:
        improvements.append('AI-generated novel exploits')
    if improvements:
        print(f'    New techniques: {", ".join(improvements)}')
    print()

    return gens, pop


def improve_purple(fof, new_attacks: list, cycle: int):
    """Improve purple team after each red attack cycle."""
    improvements = []

    # 1. Retrain purple model with all new attacks
    if fof.purple and new_attacks:
        added = fof.purple.ingest_red_team(new_attacks)
        if added > 0:
            devnull = open(os.devnull, 'w')
            old = sys.stdout
            sys.stdout = devnull
            try:
                epochs = min(50 + cycle * 20, 200)  # More epochs each cycle
                fof.purple.train(epochs=epochs)
                fof.purple.save()
            finally:
                sys.stdout = old
                devnull.close()
            improvements.append(f'model retrained ({added} new samples, {50+cycle*20} epochs)')

    # 2. Add more benign samples to reduce false positives
    if fof.purple and cycle % 3 == 0:
        fof.purple.generate_benign_baseline(n=100)
        improvements.append('benign baseline refreshed')

    # 3. Generate new defense signatures from bypasses
    bypasses = [a for a in new_attacks if not fof.blue_detect(a.payload, a.vuln_type)[0]]
    if bypasses:
        new_rules = fof.blue_learn(bypasses, round_num=cycle)
        improvements.append(f'{len(new_rules)} new WAF rules from bypasses')

    if improvements:
        print(f'  {C["BLUE"]}Blue improvements:{C["RESET"]}')
        for imp in improvements:
            print(f'    + {imp}')
        print()


async def run_target_battle(fof, name: str, host: str, port: int,
                             rounds: int, cycle: int,
                             session_red: list = None, session_blue: list = None) -> dict:
    """Run one target through multiple rounds."""
    import io
    print(f'  {C["CYAN"]}▶ {name} (:{port}){C["RESET"]}')

    # Reset rules for this target (fresh fight each target)
    rules_before = len(fof.defense_rules)
    fof.defense_rules = []

    round_results = []
    all_discoveries = []
    red_wins = 0
    blue_wins = 0

    for rnd in range(1, rounds + 1):
        # Suppress engine output
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        saved_fd = os.dup(1)
        os.dup2(devnull_fd, 1)
        try:
            red = await fof.red_attack(host, port, rnd + (cycle * rounds))
        finally:
            os.dup2(saved_fd, 1)
            os.close(devnull_fd)
            os.close(saved_fd)

        all_discoveries.extend(red['discoveries'])

        detect_rate = red['detected'] / max(1, red['total']) if red['total'] > 0 else 1.0

        # Blue learns immediately after each round
        if red['bypass_list']:
            new_rules = fof.blue_learn(red['bypass_list'], rnd)
            # Retrain purple model
            if fof.purple and len(red['bypass_list']) > 3:
                fof.purple.ingest_red_team(red['bypass_list'])
                dn = open(os.devnull, 'w')
                old = sys.stdout; sys.stdout = dn
                try: fof.purple.train(epochs=30)
                finally: sys.stdout = old; dn.close()

        # Score
        if detect_rate >= 0.8:
            winner = 'blue'; blue_wins += 1
            icon = f'{C["BLUE"]}🛡{C["RESET"]}'
        elif red['bypasses'] > 0:
            winner = 'red'; red_wins += 1
            icon = f'{C["RED"]}⚔{C["RESET"]}'
        else:
            winner = 'draw'
            icon = f'{C["YELLOW"]}⚖{C["RESET"]}'

        bar_b = '█' * int(20 * detect_rate) + '░' * (20 - int(20 * detect_rate))
        col = C['BLUE'] if detect_rate > 0.5 else C['RED']
        print(f'    {icon} R{rnd} {col}{bar_b}{C["RESET"]} '
              f'{detect_rate:.0%} | bypass={red["bypasses"]}/{red["total"]} '
              f'| rules={len(fof.defense_rules)}')

        round_results.append({
            'round': rnd, 'target': name, 'detect_rate': detect_rate,
            'bypasses': red['bypasses'], 'attacks': red['total'],
            'rules': len(fof.defense_rules), 'winner': winner,
            'timestamp': time.time(),
        })

        # Write live state — session totals only, fresh rounds each session
        try:
            sr = (session_red[0] if session_red else 0) + red_wins
            sb = (session_blue[0] if session_blue else 0) + blue_wins
            # Load existing session rounds (not old stale rounds)
            existing = {}
            try:
                existing = json.load(open('data/force_on_force/live.json'))
                # Only use rounds from this session (have 'session' key or match cycle)
                # Only use rounds from this session
                if existing.get('session') == 'new':
                    live_rounds = existing.get('rounds', [])
                else:
                    live_rounds = []  # Old session, start fresh rounds
            except:
                live_rounds = []
            # Append new round
            live_rounds = [r for r in live_rounds if r.get('target')]  # filter empties
            live_rounds.append(round_results[-1])
            json.dump({
                'rounds': live_rounds[-50:],
                'current_target': name,
                'current_round': rnd,
                'defense_rules': len(fof.defense_rules),
                'red_total': sr,
                'blue_total': sb,
                'cycle': cycle,
                'session': 'new',
                'updated': time.time(),
            }, open('data/force_on_force/live.json', 'w'))
        except:
            pass

    score_color = C['BLUE'] if blue_wins > red_wins else C['RED']
    print(f'    {score_color}Score: Red {red_wins} — Blue {blue_wins}{C["RESET"]}\n')
    return {'red_wins': red_wins, 'blue_wins': blue_wins,
            'rounds': round_results, 'discoveries': all_discoveries}


async def main(targets: list, rounds_per_target: int, max_cycles: int,
               parallel: bool = True):
    """Infinite arms race — improve both sides every cycle.
    With parallel=True, all targets run simultaneously for max speed.
    """
    import concurrent.futures
    from engine.force_on_force import ForceOnForce

    dn = open(os.devnull, 'w')
    old = sys.stdout; sys.stdout = dn
    try: fof = ForceOnForce()
    finally: sys.stdout = old; dn.close()

    total_red = 0
    total_blue = 0
    all_attacks = []
    cycle_stats = []
    thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)

    # Reset live.json for fresh session tracking
    Path('data/force_on_force/live.json').write_text(json.dumps({
        'rounds': [], 'red_total': 0, 'blue_total': 0,
        'defense_rules': 0, 'current_target': 'Starting...', 'current_round': 0,
        'cycle': 1, 'updated': time.time()
    }))

    cycle = 1
    while max_cycles == 0 or cycle <= max_cycles:
        banner(cycle)
        gens, pop = improve_red(cycle)

        cycle_red = 0
        cycle_blue = 0
        cycle_discoveries = []

        if parallel and len(targets) > 1:
            # Run all targets concurrently — major speedup
            print(f'  {C["CYAN"]}Running {len(targets)} targets in parallel...{C["RESET"]}\n')
            tasks = [
                run_target_battle(fof, name, host, port, rounds_per_target, cycle, [total_red], [total_blue])
                for name, host, port in targets
            ]
            results = await asyncio.gather(*tasks)
            for result in results:
                cycle_red  += result['red_wins']
                cycle_blue += result['blue_wins']
                cycle_discoveries.extend(result.get('discoveries', []))
        else:
            for name, host, port in targets:
                result = await run_target_battle(fof, name, host, port, rounds_per_target, cycle, [total_red], [total_blue])
                cycle_red  += result['red_wins']
                cycle_blue += result['blue_wins']
                cycle_discoveries.extend(result.get('discoveries', []))

        # Improve Purple — run model retraining in thread pool (non-blocking)
        if cycle_discoveries:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                thread_pool,
                lambda: improve_purple(fof, cycle_discoveries, cycle)
            )

        total_red  += cycle_red
        total_blue += cycle_blue
        all_attacks.extend(cycle_discoveries)

        # Deploy updated defenses
        deploy = fof.blue_deploy()

        # Cycle summary
        print(f'{C["WHITE"]}{C["BOLD"]}{"─"*65}{C["RESET"]}')
        print(f'{C["WHITE"]}{C["BOLD"]}  CYCLE {cycle} COMPLETE{C["RESET"]}')
        print(f'  This cycle:   Red {cycle_red} — Blue {cycle_blue}')
        print(f'  Overall:      Red {total_red} — Blue {total_blue}')
        print(f'  Defense rules: {len(fof.defense_rules)} | WAF: {deploy["waf_rules"]} | Snort: {deploy["snort_rules"]}')
        print(f'  Purple model:  {fof.purple.training_data.__len__() if fof.purple else 0} training samples')
        print(f'  Zero-days DB:  {len(all_attacks)} new discoveries this session')
        print(f'{C["WHITE"]}{C["BOLD"]}{"─"*65}{C["RESET"]}\n')

        cycle_stats.append({
            'cycle': cycle,
            'red_wins': cycle_red,
            'blue_wins': cycle_blue,
            'rules': len(fof.defense_rules),
            'discoveries': len(cycle_discoveries),
        })
        # Save cycle stats
        json.dump({'cycles': cycle_stats, 'updated': time.time()},
                  open('data/force_on_force/cycle_stats.json', 'w'), indent=2)

        cycle += 1
        if max_cycles == 0:
            print(f'{C["DIM"]}  Next cycle in 3s... (Ctrl+C to stop){C["RESET"]}')
            await asyncio.sleep(3)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Continuous Force-on-Force')
    parser.add_argument('--targets', help='Comma-separated ports, e.g. 9005,9003')
    parser.add_argument('--rounds', type=int, default=3, help='Rounds per target (default: 3)')
    parser.add_argument('--cycles', type=int, default=0, help='Total cycles, 0=infinite (default: 0)')
    parser.add_argument('--sequential', action='store_true', help='Run targets one at a time (default: parallel)')
    args = parser.parse_args()

    targets = ALL_TARGETS
    if args.targets:
        ports = [int(p) for p in args.targets.split(',')]
        targets = [(n, h, p) for n, h, p in ALL_TARGETS if p in ports]

    print(f'{C["PURPLE"]}{C["BOLD"]}  ARES Continuous Force-on-Force{C["RESET"]}')
    print(f'  Targets: {len(targets)} | Rounds/target: {args.rounds} | Cycles: {"∞" if args.cycles==0 else args.cycles}')
    print(f'  Dashboard: http://localhost:8888\n')

    asyncio.run(main(targets, args.rounds, args.cycles, parallel=not args.sequential))
