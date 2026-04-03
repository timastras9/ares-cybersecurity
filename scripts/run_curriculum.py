#!/usr/bin/env python3
"""ARES - Overnight Curriculum Training Runner
Systematically trains each specialist through every technique in the curriculum.
Tracks progress, records results, and can resume from checkpoint.

Usage:
  python3 scripts/run_curriculum.py --all                    # Run everything
  python3 scripts/run_curriculum.py --specialist cmdi        # One specialist
  python3 scripts/run_curriculum.py --resume                 # Resume from last checkpoint
  python3 scripts/run_curriculum.py --status                 # Show progress
"""

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(line_buffering=True)

from engine.exploit_taxonomy import ALL_TECHNIQUES, SPECIALIST_TECHNIQUES, stats as taxonomy_stats
from engine.metrics_db import MetricsDB

PROGRESS_FILE = Path('data/curriculum_progress.json')
RESULTS_FILE = Path('data/curriculum_results.json')


def load_progress() -> dict:
    if PROGRESS_FILE.exists():
        try:
            return json.load(open(PROGRESS_FILE))
        except:
            pass
    return {'techniques': {}, 'last_updated': 0, 'total_passed': 0, 'total_mastered': 0}


def save_progress(progress: dict):
    PROGRESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    progress['last_updated'] = time.time()
    with open(PROGRESS_FILE, 'w') as f:
        json.dump(progress, f, indent=2)


def load_results() -> list:
    if RESULTS_FILE.exists():
        try:
            return json.load(open(RESULTS_FILE))
        except:
            pass
    return []


def save_results(results: list):
    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(RESULTS_FILE, 'w') as f:
        json.dump(results[-1000:], f, indent=2)


def show_status():
    progress = load_progress()
    tax = taxonomy_stats()

    print(f'\n\033[91m{"="*65}\033[0m')
    print(f'\033[97m  ARES CURRICULUM STATUS\033[0m')
    print(f'\033[91m{"="*65}\033[0m')
    print(f'  Total techniques: {tax["total_techniques"]}')
    print(f'  Total payloads:   {tax["total_payloads"]}')
    print(f'  Total CVEs:       {tax["total_cves"]}')

    total_passed = 0
    total_mastered = 0
    total_techniques = 0

    print(f'\n  Per specialist:')
    for sid, data in sorted(tax['per_specialist'].items()):
        n_tech = data['techniques']
        total_techniques += n_tech
        passed = sum(1 for tid, info in progress.get('techniques', {}).items()
                     if tid.startswith(sid + '.') and info.get('status') in ('PASSED', 'MASTERED'))
        mastered = sum(1 for tid, info in progress.get('techniques', {}).items()
                       if tid.startswith(sid + '.') and info.get('status') == 'MASTERED')
        total_passed += passed
        total_mastered += mastered

        bar_len = 30
        pct = passed / max(1, n_tech)
        filled = int(bar_len * pct)
        bar = '\033[92m' + '█' * filled + '\033[90m' + '░' * (bar_len - filled) + '\033[0m'
        print(f'    {sid:6s}: {bar} {passed:3d}/{n_tech:3d} ({pct*100:5.1f}%) [{mastered} mastered]')

    print(f'\n  Overall: {total_passed}/{total_techniques} passed, {total_mastered} mastered')

    if progress.get('last_updated'):
        import datetime
        dt = datetime.datetime.fromtimestamp(progress['last_updated'])
        print(f'  Last updated: {dt.strftime("%Y-%m-%d %H:%M:%S")}')

    print(f'\033[91m{"="*65}\033[0m\n')


async def train_technique(technique, target, port, meta, distiller, progress):
    """Train one technique. Returns True if passed."""
    from agents.red_team.specialist_base import AttackContext
    from tools.red.web_exploit import _http_request
    from engine.exploit_evolution import score_response
    import urllib.parse

    tid = technique.id
    spec = meta.specialists.get(technique.specialist)
    if not spec:
        return False

    print(f'    Training {tid}: {technique.name}...', flush=True)

    # Test each payload for this technique
    successes = 0
    attempts = 0

    for payload in technique.payloads[:10]:  # Max 10 payloads per technique
        if not payload:
            continue
        attempts += 1

        # Try the payload on common endpoints and params
        endpoints = ['/', '/index.php', '/api.php', '/page.php', '/cgi-bin/test']
        params = ['cmd', 'c', 'exec', 'action', 'input', 'q', 'host', 'target', 'file', 'p']

        for ep in endpoints:
            for param in params[:5]:
                try:
                    enc = urllib.parse.quote(payload)
                    st, body, _ = await _http_request(target, port, f'{ep}?{param}={enc}', timeout=5)
                    rce = 'uid=' in body and 'gid=' in body
                    fitness = score_response(st, body)

                    # Update specialist Q-table
                    ctx = AttackContext(target=target, port=port)
                    state = spec.get_specialist_state_key(ctx)
                    action = technique.category
                    reward = 10.0 if rce else fitness * 5 - 1
                    spec.update_q_value(state, action, reward, state)

                    if rce:
                        successes += 1
                        print(f'      ✓ RCE with payload on {ep}?{param}=', flush=True)
                        break
                except:
                    pass
            if successes > 0:
                break

    # Also test bypass variants
    for defense, bypasses in technique.bypasses.items():
        for bypass_payload in bypasses[:3]:
            attempts += 1
            for ep in ['/index.php', '/cgi-bin/test']:
                for param in ['cmd', 'c', 'exec']:
                    try:
                        enc = urllib.parse.quote(bypass_payload)
                        st, body, _ = await _http_request(target, port, f'{ep}?{param}={enc}', timeout=5)
                        fitness = score_response(st, body)
                        ctx = AttackContext(target=target, port=port)
                        state = spec.get_specialist_state_key(ctx)
                        reward = fitness * 5 - 1
                        spec.update_q_value(state, technique.category, reward, state)
                    except:
                        pass

    # Record result
    status = 'PASSED' if successes >= 1 else 'TRAINING'
    progress['techniques'][tid] = {
        'status': status,
        'attempts': attempts,
        'successes': successes,
        'last_tested': time.time(),
        'specialist': technique.specialist,
        'difficulty': technique.difficulty,
    }

    icon = '✓' if status == 'PASSED' else '✗'
    color = '92' if status == 'PASSED' else '91'
    print(f'    \033[{color}m  {icon} {tid}: {status} ({successes}/{attempts})\033[0m', flush=True)

    return status == 'PASSED'


async def run_curriculum(specialist_filter=None, resume=False, target='44.222.186.39', port=80):
    """Run the full curriculum training pipeline."""
    from agents.red_team.meta_coordinator import MetaCoordinator
    from engine.distillation import Distiller
    from pathlib import Path

    meta = MetaCoordinator()
    distiller = Distiller()
    progress = load_progress()
    results = load_results()

    # Filter techniques
    techniques = ALL_TECHNIQUES
    if specialist_filter:
        techniques = [t for t in techniques if t.specialist == specialist_filter]

    # Sort by difficulty
    techniques.sort(key=lambda t: (t.difficulty, t.id))

    # Skip already passed if resuming
    if resume:
        techniques = [t for t in techniques
                      if progress.get('techniques', {}).get(t.id, {}).get('status') not in ('PASSED', 'MASTERED')]

    total = len(techniques)
    passed = sum(1 for t in ALL_TECHNIQUES
                 if progress.get('techniques', {}).get(t.id, {}).get('status') in ('PASSED', 'MASTERED'))

    print(f'\n\033[91m{"="*65}\033[0m', flush=True)
    print(f'\033[97m  ARES CURRICULUM TRAINING\033[0m', flush=True)
    print(f'\033[91m{"="*65}\033[0m', flush=True)
    print(f'  Target: {target}:{port}', flush=True)
    print(f'  Techniques to train: {total}', flush=True)
    print(f'  Already passed: {passed}/{len(ALL_TECHNIQUES)}', flush=True)
    if specialist_filter:
        print(f'  Specialist: {specialist_filter}', flush=True)
    print(f'\033[91m{"="*65}\033[0m\n', flush=True)

    session_passed = 0
    session_failed = 0
    start_time = time.time()

    # Group by specialist
    by_specialist = {}
    for t in techniques:
        by_specialist.setdefault(t.specialist, []).append(t)

    for sid, techs in sorted(by_specialist.items()):
        print(f'\n  \033[96m▶ {sid.upper()} SPECIALIST ({len(techs)} techniques)\033[0m', flush=True)
        print(f'  {"─"*55}', flush=True)

        for i, technique in enumerate(techs):
            result = await train_technique(technique, target, port, meta, distiller, progress)
            if result:
                session_passed += 1
            else:
                session_failed += 1

            # Save progress every 5 techniques
            if (i + 1) % 5 == 0:
                save_progress(progress)
                # Save specialist models
                model_data = {'meta_q_table': meta.q_table, 'specialists': {}}
                for s_id, spec in meta.specialists.items():
                    model_data['specialists'][s_id] = {
                        'q_table': spec.q_table, 'epsilon': spec.epsilon,
                    }
                Path('data/models').mkdir(parents=True, exist_ok=True)
                with open('data/models/specialist_qtables.json', 'w') as f:
                    json.dump(model_data, f, indent=2)

    # Final save
    save_progress(progress)
    elapsed = time.time() - start_time

    # Record session result
    results.append({
        'timestamp': time.time(),
        'elapsed': elapsed,
        'passed': session_passed,
        'failed': session_failed,
        'total_passed': sum(1 for t in progress.get('techniques', {}).values()
                            if t.get('status') in ('PASSED', 'MASTERED')),
        'total_techniques': len(ALL_TECHNIQUES),
    })
    save_results(results)

    # Summary
    total_passed = sum(1 for t in progress.get('techniques', {}).values()
                       if t.get('status') in ('PASSED', 'MASTERED'))

    print(f'\n\033[91m{"="*65}\033[0m', flush=True)
    print(f'\033[97m  SESSION COMPLETE\033[0m', flush=True)
    print(f'\033[91m{"="*65}\033[0m', flush=True)
    print(f'  Duration: {elapsed/60:.1f} minutes', flush=True)
    print(f'  This session: {session_passed} passed, {session_failed} failed', flush=True)
    print(f'  Overall: {total_passed}/{len(ALL_TECHNIQUES)} techniques passed', flush=True)
    print(f'\033[91m{"="*65}\033[0m\n', flush=True)


def main():
    parser = argparse.ArgumentParser(description='ARES Curriculum Training')
    parser.add_argument('--all', action='store_true', help='Train all techniques')
    parser.add_argument('--specialist', type=str, help='Train specific specialist (cmdi/sqli/path/ssti/deser/auth/brute)')
    parser.add_argument('--resume', action='store_true', help='Resume from last checkpoint')
    parser.add_argument('--status', action='store_true', help='Show curriculum progress')
    parser.add_argument('--target', type=str, default='44.222.186.39', help='Target IP')
    parser.add_argument('--port', type=int, default=80, help='Target port')
    args = parser.parse_args()

    if args.status:
        show_status()
        return

    if not args.all and not args.specialist:
        parser.print_help()
        print('\nExamples:')
        print('  python3 scripts/run_curriculum.py --status')
        print('  python3 scripts/run_curriculum.py --all --resume')
        print('  python3 scripts/run_curriculum.py --specialist cmdi')
        return

    asyncio.run(run_curriculum(
        specialist_filter=args.specialist,
        resume=args.resume,
        target=args.target,
        port=args.port,
    ))


if __name__ == '__main__':
    main()
