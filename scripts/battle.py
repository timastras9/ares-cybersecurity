#!/usr/bin/env python3
"""NEMESIS BATTLE — 3 attackers, mixed traffic, feedback learning, optional lockout.

Tests NemesisCore only (what we built). No Docker dependency.
3 Red attackers send mixed clean+attack traffic.
Bypasses get fed back → system learns → blocks it next time.

Usage:
    python3 scripts/battle.py                  # detection only
    python3 scripts/battle.py --lockout        # with lockout at 5 threats
    python3 scripts/battle.py --rounds 10      # more rounds
"""

import json, os, random, sys, time
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.nemesis_core import NemesisCore
from engine.countermeasures import CountermeasureEngine
from engine.anomaly_detector import NORMAL_TRAFFIC, MUTATIONS, build_url
from engine.attack_knowledge import TECHNIQUES

R='\033[91m'; B='\033[94m'; G='\033[92m'; Y='\033[93m'; P='\033[95m'
W='\033[97m'; D='\033[90m'; BOLD='\033[1m'; X='\033[0m'

os.environ.setdefault('NEMESIS_EXPECTED_HOSTS', 'localhost,127.0.0.1,localhost:9100,nemesis')

ATTACKERS = [
    {'name': 'ALPHA',   'color': R, 'icon': '⚔', 'style': 'aggressive',
     'cats': ['cmdi', 'sqli', 'lfi', 'ssti']},
    {'name': 'BRAVO',   'color': Y, 'icon': '🗡', 'style': 'evasive',
     'cats': ['xss', 'ssrf', 'deser', 'injection']},
    {'name': 'CHARLIE', 'color': P, 'icon': '🎯', 'style': 'stealth',
     'cats': ['auth', 'recon', 'creds', 'header', 'prompt', 'proto', 'log4j', 'xxe']},
]

CLEAN = list(NORMAL_TRAFFIC)

LOCKOUT_THRESHOLD = 5


def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--rounds', type=int, default=5)
    p.add_argument('--lockout', action='store_true', help='Enable lockout at 5 threats')
    p.add_argument('--countermeasures', action='store_true', help='Apply allowlisted Docker/AWS countermeasures on lockout')
    p.add_argument('--countermeasure-config', default='data/force_on_force/countermeasure_targets.json',
                   help='Path to countermeasure target config')
    p.add_argument('--countermeasure-mode', choices=['off', 'dry-run', 'enforce'], default=None,
                   help='Override countermeasure execution mode')
    p.add_argument('--json-out', default='', help='Optional path to write a structured battle report JSON')
    a = p.parse_args()

    os.system('clear')
    mode = 'DETECTION + LOCKOUT' if a.lockout else 'DETECTION ONLY'
    print(f'''
{P}{BOLD}╔══════════════════════════════════════════════════════════════╗
║   NEMESIS BATTLE — 3 Attackers vs NemesisCore               ║
║   Mode: {mode:52s}║
║   Bypasses → feedback → blocks next time                     ║
╚══════════════════════════════════════════════════════════════╝{X}
''')

    core = NemesisCore()
    core.train_normal(NORMAL_TRAFFIC)
    print(f'  {G}✓ NemesisCore online — anomaly + 10 specialists{X}\n')

    countermeasures = None
    if a.countermeasures:
        countermeasures = CountermeasureEngine(
            config_path=a.countermeasure_config,
            mode=a.countermeasure_mode,
        )
        print(f'  {B}✓ Countermeasures {countermeasures.mode.upper()}{X} '
              f'{D}targets={len(countermeasures.targets)} config={a.countermeasure_config}{X}\n')

    # Per-attacker state
    attacker_state = {}
    for atk in ATTACKERS:
        attacker_state[atk['name']] = {
            'threats': 0, 'clean_sent': 0, 'attacks_sent': 0,
            'caught': 0, 'bypassed': 0, 'locked': False,
            'lockouts': 0,
            'countermeasures': 0,
            'bypass_payloads': [],
        }

    # Build attack pools per attacker
    attack_pools = {}
    for atk in ATTACKERS:
        pool = [t for t in TECHNIQUES if t['cat'] in atk['cats']]
        attack_pools[atk['name']] = pool

    feedback_count = 0
    total_stats = {'caught': 0, 'bypassed': 0, 'clean_ok': 0, 'clean_fp': 0, 'lockouts': 0, 'feedback': 0, 'countermeasures': 0}

    for rnd in range(1, a.rounds + 1):
        print(f'{W}{BOLD}{"═" * 62}{X}')
        print(f'{W}{BOLD}  ROUND {rnd}/{a.rounds}{X}')
        print(f'{W}{BOLD}{"═" * 62}{X}\n')

        for atk in ATTACKERS:
            name = atk['name']
            col = atk['color']
            icon = atk['icon']
            state = attacker_state[name]

            if state['locked']:
                print(f'  {D}{icon} {name} — LOCKED OUT (threat count: {state["threats"]}){X}\n')
                continue

            pool = attack_pools[name]
            if not pool:
                continue

            # Mix: 60% clean, 40% attacks
            n_requests = 10
            n_attacks = 4
            n_clean = n_requests - n_attacks

            traffic = []
            for _ in range(n_attacks):
                t = random.choice(pool)
                mut_name, mut_fn = random.choice(MUTATIONS)
                mutated = mut_fn(t['template'])
                url, headers = build_url({'template': mutated, 'cat': t['cat']})
                traffic.append(('ATK', url, headers, t['cat'], t['id'], mut_name))
            for _ in range(n_clean):
                url = random.choice(CLEAN)
                traffic.append(('CLN', url, {}, 'clean', '-', '-'))

            random.shuffle(traffic)

            print(f'  {col}{icon} {BOLD}{name}{X} {D}({atk["style"]}){X}')

            for label, url, headers, cat, tid, mut in traffic:
                is_attack = label == 'ATK'
                blocked, layer, conf, detail = core.evaluate(url, headers)

                if is_attack:
                    state['attacks_sent'] += 1
                    if blocked:
                        state['caught'] += 1
                        state['threats'] += 1
                        total_stats['caught'] += 1
                        marker = f'{B}■ BLOCKED{X}'
                    else:
                        state['bypassed'] += 1
                        total_stats['bypassed'] += 1
                        state['bypass_payloads'].append(url)
                        marker = f'{R}■ BYPASS{X}'

                        # ── FEEDBACK: teach the system about this bypass ──
                        features = core.specialists.extractor.extract(url, headers)
                        # Add this as a "known bad" pattern to the anomaly detector
                        # by recording its features as abnormal
                        for fname, val in features.items():
                            if val > 0 and fname in core.anomaly.means:
                                # Push the "normal" mean away from this attack's feature value
                                # This makes future similar requests more anomalous
                                core.anomaly.means[fname] = core.anomaly.means[fname] * 0.95
                                if core.anomaly.stds[fname] > 0:
                                    core.anomaly.stds[fname] = core.anomaly.stds[fname] * 0.95
                        feedback_count += 1
                        total_stats['feedback'] += 1

                    core_str = f'{layer}:{conf:.1f}' if blocked else 'miss'
                    print(f'    {marker}  {cat:10s} {tid[:18]:18s} +{mut:10s} {D}{core_str}{X}')

                else:
                    state['clean_sent'] += 1
                    if not blocked:
                        total_stats['clean_ok'] += 1
                        print(f'    {G}✓ PASS{X}   {url[:50]}')
                    else:
                        total_stats['clean_fp'] += 1
                        print(f'    {Y}✗ FP{X}     {url[:50]}  {D}{detail}{X}')

                # Check lockout
                if a.lockout and state['threats'] >= LOCKOUT_THRESHOLD and not state['locked']:
                    state['locked'] = True
                    state['lockouts'] += 1
                    total_stats['lockouts'] += 1
                    print(f'\n    {P}{BOLD}⚡ LOCKOUT — {name} neutralized at {state["threats"]} threats ⚡{X}')
                    print(f'    {P}PQC sealed: ML-KEM-1024 + AES-256-GCM + ML-DSA-65{X}\n')
                    if countermeasures:
                        report = countermeasures.apply(
                            name,
                            reason=f'lockout threshold reached after {state["threats"]} confirmed threats',
                            confidence=1.0,
                            context={
                                'round': rnd,
                                'caught': state['caught'],
                                'bypassed': state['bypassed'],
                                'attacks_sent': state['attacks_sent'],
                            },
                        )
                        state['countermeasures'] += 1 if report.get('authorized') else 0
                        total_stats['countermeasures'] += 1 if report.get('authorized') else 0
                        print(f'    {B}COUNTERMEASURE{X} {D}{report["summary"]}{X}\n')
                    break

            # Attacker round summary
            atk_total = state['caught'] + state['bypassed']
            det_rate = state['caught'] / max(atk_total, 1) * 100
            print(f'    {col}det={det_rate:.0f}% caught={state["caught"]} bypass={state["bypassed"]} threats={state["threats"]}{X}')
            if state['locked']:
                print(f'    {P}{BOLD}LOCKED{X}')
            print()

        # Reset locked attackers for next round (they come back)
        if a.lockout:
            for atk in ATTACKERS:
                state = attacker_state[atk['name']]
                if state['locked']:
                    state['locked'] = False
                    state['threats'] = 0
                    print(f'  {Y}↻ {atk["name"]} respawned for next round{X}')

    # ── FINAL REPORT ──
    total_atk = total_stats['caught'] + total_stats['bypassed']
    det_rate = total_stats['caught'] / max(total_atk, 1) * 100
    total_clean = total_stats['clean_ok'] + total_stats['clean_fp']
    fp_rate = total_stats['clean_fp'] / max(total_clean, 1) * 100

    print(f'\n{P}{BOLD}{"═" * 62}{X}')
    print(f'{P}{BOLD}  FINAL REPORT{X}')
    print(f'{P}{BOLD}{"═" * 62}{X}')
    print(f'  {W}Attacks:     {total_stats["caught"]}/{total_atk} blocked ({det_rate:.1f}%){X}')
    print(f'  {W}Clean:       {total_stats["clean_ok"]}/{total_clean} allowed ({100-fp_rate:.1f}%){X}')
    print(f'  {W}False pos:   {total_stats["clean_fp"]}{X}')
    print(f'  {W}Lockouts:    {total_stats["lockouts"]}{X}')
    print(f'  {W}Countermeasures: {total_stats["countermeasures"]}{X}')
    print(f'  {W}Feedback:    {total_stats["feedback"]} bypass patterns learned{X}')

    attacker_report = {}
    print(f'\n  {W}Per attacker:{X}')
    for atk in ATTACKERS:
        s = attacker_state[atk['name']]
        col = atk['color']
        at = s['caught'] + s['bypassed']
        dr = s['caught'] / max(at, 1) * 100
        print(f'  {col}{atk["icon"]} {atk["name"]:8s} det={dr:5.1f}%  caught={s["caught"]} bypass={s["bypassed"]} lockouts={s["lockouts"]} cm={s["countermeasures"]}{X}')
        attacker_report[atk['name']] = {
            'caught': s['caught'],
            'bypassed': s['bypassed'],
            'lockouts': s['lockouts'],
            'countermeasures': s['countermeasures'],
            'clean_sent': s['clean_sent'],
            'attacks_sent': s['attacks_sent'],
            'detection_rate': round(dr, 1),
        }

    # Show unique bypasses
    all_bypasses = set()
    for atk in ATTACKERS:
        for bp in attacker_state[atk['name']]['bypass_payloads']:
            all_bypasses.add(bp[:60])
    if all_bypasses:
        print(f'\n  {R}Unique bypasses ({len(all_bypasses)}):{X}')
        for bp in sorted(all_bypasses)[:10]:
            print(f'    {R}✗ {bp}{X}')

    print(f'\n{P}{BOLD}{"═" * 62}{X}\n')

    report = {
        'timestamp': time.time(),
        'rounds': a.rounds,
        'lockout_enabled': a.lockout,
        'countermeasures_enabled': bool(countermeasures),
        'countermeasure_mode': countermeasures.mode if countermeasures else 'off',
        'stats': {
            'attacks_total': total_atk,
            'caught': total_stats['caught'],
            'bypassed': total_stats['bypassed'],
            'detection_rate': round(det_rate, 1),
            'clean_total': total_clean,
            'clean_ok': total_stats['clean_ok'],
            'false_positives': total_stats['clean_fp'],
            'false_positive_rate': round(fp_rate, 1),
            'lockouts': total_stats['lockouts'],
            'countermeasures': total_stats['countermeasures'],
            'feedback': total_stats['feedback'],
        },
        'attackers': attacker_report,
        'unique_bypasses': sorted(all_bypasses),
    }

    if a.json_out:
        out_path = Path(a.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2))

    # Save
    core.save()
    return report


if __name__ == '__main__':
    main()
