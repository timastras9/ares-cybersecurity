#!/usr/bin/env python3
"""Run a richer realism benchmark for NEMESIS."""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from engine.nemesis_core import NemesisCore, full_test
from engine.traffic_profiles import NORMAL_TRAFFIC_REQUESTS, profile_names


R = '\033[91m'
G = '\033[92m'
Y = '\033[93m'
W = '\033[97m'
BOLD = '\033[1m'
X = '\033[0m'


def main() -> int:
    core = NemesisCore()
    core.train_normal(NORMAL_TRAFFIC_REQUESTS)

    attack_results = full_test(core, verbose=False)

    per_profile = defaultdict(lambda: {'total': 0, 'allowed': 0, 'blocked': 0, 'examples': []})
    for request in NORMAL_TRAFFIC_REQUESTS:
        url = request['url']
        headers = request.get('headers', {})
        profile = request['profile']
        blocked, layer, conf, detail = core.evaluate(url, headers)
        stats = per_profile[profile]
        stats['total'] += 1
        if blocked:
            stats['blocked'] += 1
            if len(stats['examples']) < 5:
                stats['examples'].append({'url': url, 'detail': detail})
        else:
            stats['allowed'] += 1

    report = {
        'timestamp': time.time(),
        'clean_requests': len(NORMAL_TRAFFIC_REQUESTS),
        'attack_eval': {
            'base_caught': attack_results['base'][0],
            'base_total': attack_results['base'][1],
            'mutated_caught': attack_results['mutated'][0],
            'mutated_total': attack_results['mutated'][1],
            'corpus_caught': attack_results['corpus'][0],
            'corpus_total': attack_results['corpus'][1],
            'detection_rate': round(attack_results['detection_rate'] * 100, 1),
            'false_positive_rate': round(attack_results['fp_rate'] * 100, 1),
        },
        'profiles': {},
    }

    print(f'{W}{BOLD}NEMESIS Realism Benchmark{X}')
    print(f'  Clean traffic corpus: {len(NORMAL_TRAFFIC_REQUESTS)} requests across {len(profile_names())} profiles')
    print(f'  Attack detection: {report["attack_eval"]["detection_rate"]:.1f}%')
    print(f'  Attack FP rate:  {report["attack_eval"]["false_positive_rate"]:.1f}%')
    print()

    for profile in sorted(per_profile):
        stats = per_profile[profile]
        allow_rate = stats['allowed'] / max(stats['total'], 1) * 100
        block_rate = stats['blocked'] / max(stats['total'], 1) * 100
        color = G if stats['blocked'] == 0 else Y if block_rate < 5 else R
        print(f'  {color}{profile:20s}{X} allow={allow_rate:5.1f}% blocked={stats["blocked"]:3d}/{stats["total"]:3d}')
        report['profiles'][profile] = {
            'total': stats['total'],
            'allowed': stats['allowed'],
            'blocked': stats['blocked'],
            'allow_rate': round(allow_rate, 1),
            'blocked_examples': stats['examples'],
        }

    out_path = Path('data/force_on_force/realism_benchmark.json')
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2))
    print(f'\n  Report saved to {out_path}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
