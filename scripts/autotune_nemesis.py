#!/usr/bin/env python3
"""NEMESIS autotune loop.

Retrains, tests, and optionally runs live battle exercises until the
configured defensive thresholds are met.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from engine import adversarial_trainer


R = '\033[91m'
G = '\033[92m'
Y = '\033[93m'
B = '\033[94m'
W = '\033[97m'
D = '\033[90m'
BOLD = '\033[1m'
X = '\033[0m'


def summarize_training(history: list[dict]) -> dict:
    if not history:
        return {'best_det_rate': 0.0, 'last_det_rate': 0.0, 'last_fp_rate': 0.0}
    best_det = max(h['det_rate'] for h in history)
    last = history[-1]
    return {
        'best_det_rate': round(best_det, 1),
        'last_det_rate': round(last['det_rate'], 1),
        'last_fp_rate': round(last['fp_rate'], 1),
        'epochs': len(history),
    }


def evaluate_blue() -> dict:
    caught, missed, allowed, fp = adversarial_trainer.test(verbose=False)
    total_attacks = len(adversarial_trainer.TECHNIQUES)
    total_clean = len(adversarial_trainer.CLEAN)
    det_rate = caught / max(total_attacks, 1) * 100
    fp_rate = len(fp) / max(total_clean, 1) * 100
    return {
        'caught': caught,
        'missed': len(missed),
        'allowed_clean': allowed,
        'false_positives': len(fp),
        'detection_rate': round(det_rate, 1),
        'false_positive_rate': round(fp_rate, 1),
    }


def run_battle(args: argparse.Namespace, cycle: int, output_dir: Path) -> dict:
    report_path = output_dir / f'autotune_battle_cycle_{cycle}.json'
    cmd = [
        sys.executable,
        str(REPO_ROOT / 'scripts' / 'battle.py'),
        '--rounds', str(args.battle_rounds),
        '--json-out', str(report_path),
    ]
    if args.lockout:
        cmd.append('--lockout')
    if args.countermeasures:
        cmd.extend([
            '--countermeasures',
            '--countermeasure-config', args.countermeasure_config,
        ])
        if args.countermeasure_mode:
            cmd.extend(['--countermeasure-mode', args.countermeasure_mode])

    result = subprocess.run(cmd, cwd=REPO_ROOT, check=False)
    if result.returncode != 0:
        raise RuntimeError(f'battle.py exited with {result.returncode}')
    return json.loads(report_path.read_text())


def criteria_met(cycle_entry: dict, args: argparse.Namespace) -> tuple[bool, list[str]]:
    checks = []
    trainer_eval = cycle_entry['trainer_eval']
    checks.append(trainer_eval['detection_rate'] >= args.target_train_det_rate)
    checks.append(trainer_eval['false_positive_rate'] <= args.target_fp_rate)

    battle = cycle_entry.get('battle')
    if battle:
        stats = battle['stats']
        checks.append(stats['detection_rate'] >= args.target_battle_det_rate)
        checks.append(stats['false_positive_rate'] <= args.target_battle_fp_rate)
        if args.require_lockouts > 0:
            checks.append(stats['lockouts'] >= args.require_lockouts)
        if args.require_countermeasures > 0:
            checks.append(stats['countermeasures'] >= args.require_countermeasures)
        if args.require_zero_bypass:
            checks.append(stats['bypassed'] == 0)

    reasons = []
    if trainer_eval['detection_rate'] < args.target_train_det_rate:
        reasons.append(f"trainer det {trainer_eval['detection_rate']:.1f} < {args.target_train_det_rate:.1f}")
    if trainer_eval['false_positive_rate'] > args.target_fp_rate:
        reasons.append(f"trainer fp {trainer_eval['false_positive_rate']:.1f} > {args.target_fp_rate:.1f}")
    if battle:
        stats = battle['stats']
        if stats['detection_rate'] < args.target_battle_det_rate:
            reasons.append(f"battle det {stats['detection_rate']:.1f} < {args.target_battle_det_rate:.1f}")
        if stats['false_positive_rate'] > args.target_battle_fp_rate:
            reasons.append(f"battle fp {stats['false_positive_rate']:.1f} > {args.target_battle_fp_rate:.1f}")
        if args.require_lockouts > 0 and stats['lockouts'] < args.require_lockouts:
            reasons.append(f"lockouts {stats['lockouts']} < {args.require_lockouts}")
        if args.require_countermeasures > 0 and stats['countermeasures'] < args.require_countermeasures:
            reasons.append(f"countermeasures {stats['countermeasures']} < {args.require_countermeasures}")
        if args.require_zero_bypass and stats['bypassed'] != 0:
            reasons.append(f"bypasses {stats['bypassed']} != 0")

    return all(checks), reasons


def print_cycle_summary(cycle: int, training: dict, trainer_eval: dict, battle: dict | None) -> None:
    print(f'{W}{BOLD}Cycle {cycle}{X}')
    print(f'  {B}Training:{X} best={training["best_det_rate"]:.1f}% last={training["last_det_rate"]:.1f}% fp={training["last_fp_rate"]:.1f}%')
    print(f'  {G}Eval:{X} det={trainer_eval["detection_rate"]:.1f}% fp={trainer_eval["false_positive_rate"]:.1f}% '
          f'caught={trainer_eval["caught"]}/{len(adversarial_trainer.TECHNIQUES)}')
    if battle:
        stats = battle['stats']
        print(f'  {Y}Battle:{X} det={stats["detection_rate"]:.1f}% fp={stats["false_positive_rate"]:.1f}% '
              f'lockouts={stats["lockouts"]} cm={stats["countermeasures"]} bypass={stats["bypassed"]}')


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument('--cycles', type=int, default=10, help='Max tuning cycles (0 = infinite)')
    p.add_argument('--epochs', type=int, default=200, help='Training epochs per cycle')
    p.add_argument('--battle-rounds', type=int, default=2, help='Rounds for live battle exercise')
    p.add_argument('--skip-battle', action='store_true', help='Only retrain + evaluate, skip live battle')
    p.add_argument('--lockout', action='store_true', help='Enable lockout during battle exercises')
    p.add_argument('--countermeasures', action='store_true', help='Enable allowlisted countermeasures during battle exercises')
    p.add_argument('--countermeasure-config', default='data/force_on_force/countermeasure_targets.json')
    p.add_argument('--countermeasure-mode', choices=['off', 'dry-run', 'enforce'], default='dry-run')
    p.add_argument('--output-dir', default='data/force_on_force', help='Directory for autotune reports')
    p.add_argument('--target-train-det-rate', type=float, default=99.0)
    p.add_argument('--target-fp-rate', type=float, default=1.0)
    p.add_argument('--target-battle-det-rate', type=float, default=95.0)
    p.add_argument('--target-battle-fp-rate', type=float, default=1.0)
    p.add_argument('--require-lockouts', type=int, default=0, help='Minimum battle lockouts required to stop')
    p.add_argument('--require-countermeasures', type=int, default=0, help='Minimum countermeasures required to stop')
    p.add_argument('--require-zero-bypass', action='store_true', help='Require zero bypasses in battle to stop')
    a = p.parse_args()

    output_dir = (REPO_ROOT / a.output_dir).resolve() if not Path(a.output_dir).is_absolute() else Path(a.output_dir)
    history_path = output_dir / 'autotune_history.json'
    latest_path = output_dir / 'autotune_latest.json'
    output_dir.mkdir(parents=True, exist_ok=True)

    cycle_history = []
    cycle = 1
    while a.cycles == 0 or cycle <= a.cycles:
        print(f'\n{BOLD}{R}{"═" * 66}{X}')
        print(f'{BOLD}{R}NEMESIS AUTOTUNE CYCLE {cycle}{X}')
        print(f'{R}{"═" * 66}{X}')

        _, _, training_history = adversarial_trainer.train(epochs=a.epochs, verbose=False)
        training_summary = summarize_training(training_history)
        trainer_eval = evaluate_blue()
        battle_report = None
        if not a.skip_battle:
            battle_report = run_battle(a, cycle, output_dir)

        cycle_entry = {
            'cycle': cycle,
            'timestamp': time.time(),
            'epochs': a.epochs,
            'training': training_summary,
            'trainer_eval': trainer_eval,
            'battle': battle_report,
        }
        met, reasons = criteria_met(cycle_entry, a)
        cycle_entry['criteria_met'] = met
        cycle_entry['criteria_reasons'] = reasons
        cycle_history.append(cycle_entry)

        print_cycle_summary(cycle, training_summary, trainer_eval, battle_report)
        if met:
            print(f'  {G}{BOLD}Thresholds met. Stopping autotune loop.{X}')
        else:
            reason_str = ', '.join(reasons) if reasons else 'thresholds not met'
            print(f'  {D}Continuing: {reason_str}{X}')

        history_path.write_text(json.dumps(cycle_history, indent=2))
        latest_path.write_text(json.dumps(cycle_entry, indent=2))

        if met:
            return 0
        cycle += 1

    print(f'\n{Y}Reached max cycles without meeting thresholds.{X}')
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
