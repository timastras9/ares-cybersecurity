#!/usr/bin/env python3
"""NEMESIS CORE — Defense in depth. Two independent detection layers.

Layer 1: ANOMALY — trained on normal traffic, flags ANY deviation
Layer 2: SPECIALIST — 10 feature-based experts, catches known patterns

Block if EITHER layer flags it. Attack must evade BOTH to get through.
Train on normal. Test with every exploit. Feedback tightens gaps.

Usage:
    python3 engine/nemesis_core.py               # train + test
    python3 engine/nemesis_core.py --continuous   # self-improving loop
"""

import json, math, random, re, sys, time, urllib.parse
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.anomaly_detector import AnomalyDetector, NORMAL_TRAFFIC, NORMAL_TRAFFIC_REQUESTS, MUTATIONS, build_url
from engine.specialists import BlueTeam
from engine.attack_knowledge import TECHNIQUES, EVASION_METHODS

R='\033[91m'; B='\033[94m'; G='\033[92m'; Y='\033[93m'; P='\033[95m'
W='\033[97m'; D='\033[90m'; BOLD='\033[1m'; X='\033[0m'


class NemesisCore:
    """Two-layer detection: anomaly + specialist. Block if either flags."""

    def __init__(self):
        self.anomaly = AnomalyDetector()
        self.specialists = BlueTeam()
        self.stats = {'tp': 0, 'fp': 0, 'tn': 0, 'fn': 0}

    def train_normal(self, urls):
        self.anomaly.train_on_normal(urls)

    def evaluate(self, url, headers=None):
        """Returns (blocked, layer, confidence, details)."""
        # Layer 1: Anomaly
        is_anomaly, anomaly_score, anomaly_top = self.anomaly.score(url, headers)

        # Layer 2: Specialist
        spec_blocked, spec_conf, spec_triggered, spec_features = self.specialists.evaluate(url, headers)

        # Block if EITHER layer flags it
        if spec_blocked:
            return True, 'specialist', spec_conf, f'specialist:{spec_triggered}'
        if is_anomaly:
            return True, 'anomaly', anomaly_score, f'anomaly:{anomaly_top[0][0] if anomaly_top else "?"}'

        return False, 'clean', 0.0, ''

    def record(self, is_attack, was_blocked):
        if is_attack and was_blocked: self.stats['tp'] += 1
        elif is_attack and not was_blocked: self.stats['fn'] += 1
        elif not is_attack and was_blocked: self.stats['fp'] += 1
        else: self.stats['tn'] += 1

    def detection_rate(self):
        seen = self.stats['tp'] + self.stats['fn']
        return self.stats['tp'] / seen if seen > 0 else 0

    def false_positive_rate(self):
        seen = self.stats['tn'] + self.stats['fp']
        return self.stats['fp'] / seen if seen > 0 else 0

    def save(self):
        self.anomaly.save()

    def load(self):
        self.anomaly.load()


def full_test(core, verbose=True):
    """Test against everything: base techniques, mutations, corpus, clean."""
    # Reset stats
    core.stats = {'tp': 0, 'fp': 0, 'tn': 0, 'fn': 0}

    # Base techniques
    base_caught = 0
    base_missed = []
    for t in TECHNIQUES:
        url, headers = build_url(t)
        blocked, layer, conf, detail = core.evaluate(url, headers)
        core.record(True, blocked)
        if blocked: base_caught += 1
        else: base_missed.append(t)

    # Mutated techniques
    mut_caught = 0
    mut_total = 0
    mut_missed_cats = defaultdict(int)
    for t in TECHNIQUES:
        for mname, mfn in MUTATIONS:
            mutated = mfn(t['template'])
            url, headers = build_url({'template': mutated, 'cat': t['cat']})
            blocked, layer, conf, detail = core.evaluate(url, headers)
            core.record(True, blocked)
            mut_total += 1
            if blocked: mut_caught += 1
            else: mut_missed_cats[t['cat']] += 1

    # Corpus
    corpus_caught = 0
    corpus_total = 0
    corpus_path = Path('data/ares_red_corpus/shield_bypasses.jsonl')
    if corpus_path.exists():
        lines = corpus_path.read_text().splitlines()
        for line in lines[:100]:
            try:
                d = json.loads(line.strip())
                if not d.get('base_payload'): continue
                url = f'/api/render?x={d["base_payload"][:200]}'
                blocked, _, _, _ = core.evaluate(url)
                core.record(True, blocked)
                corpus_total += 1
                if blocked: corpus_caught += 1
            except: pass

    # Clean traffic
    clean_ok = 0
    clean_fp = []
    for request in NORMAL_TRAFFIC_REQUESTS:
        url = request['url']
        headers = request.get('headers', {})
        blocked, layer, conf, detail = core.evaluate(url, headers)
        core.record(False, blocked)
        if not blocked: clean_ok += 1
        else: clean_fp.append((url, layer, detail))

    results = {
        'base': (base_caught, len(TECHNIQUES)),
        'mutated': (mut_caught, mut_total),
        'corpus': (corpus_caught, corpus_total),
        'clean': (clean_ok, len(NORMAL_TRAFFIC)),
        'base_missed': base_missed,
        'mut_missed_cats': dict(mut_missed_cats),
        'clean_fp': clean_fp,
        'detection_rate': core.detection_rate(),
        'fp_rate': core.false_positive_rate(),
    }

    if verbose:
        br = base_caught / len(TECHNIQUES) * 100
        mr = mut_caught / mut_total * 100 if mut_total > 0 else 0
        cr = corpus_caught / corpus_total * 100 if corpus_total > 0 else 0
        fp = len(clean_fp) / len(NORMAL_TRAFFIC) * 100

        total_attacks = len(TECHNIQUES) + mut_total + corpus_total
        total_caught = base_caught + mut_caught + corpus_caught
        overall = total_caught / total_attacks * 100

        bw = int(25 * overall / 100)
        bar = f'{G}{"█" * bw}{R}{"█" * (25-bw)}{X}'

        print(f'  {W}Base:    {base_caught}/{len(TECHNIQUES)} ({br:.1f}%)   '
              f'Mutated: {mut_caught}/{mut_total} ({mr:.1f}%)   '
              f'Corpus: {corpus_caught}/{corpus_total} ({cr:.1f}%){X}')
        print(f'  {W}Clean:   {clean_ok}/{len(NORMAL_TRAFFIC)} allowed ({100-fp:.1f}% accurate)   '
              f'FP: {len(clean_fp)}{X}')
        print(f'  {W}Overall: {bar} {overall:.1f}% detection, {fp:.1f}% FP{X}')

        if base_missed:
            print(f'  {R}Base misses: {[t["id"] for t in base_missed[:8]]}{X}')
        if mut_missed_cats:
            print(f'  {R}Mutation misses by cat: {dict(sorted(mut_missed_cats.items(), key=lambda x:-x[1])[:5])}{X}')
        if clean_fp:
            print(f'  {Y}False positives: {[f[0][:40] for f in clean_fp[:3]]}{X}')

    return results


def run(continuous=False):
    core = NemesisCore()

    print(f'''
{P}{BOLD}╔══════════════════════════════════════════════════════════════╗
║   NEMESIS CORE — DEFENSE IN DEPTH                            ║
║                                                              ║
║   Layer 1: Anomaly detector (trained on {len(NORMAL_TRAFFIC)} normal requests)   ║
║   Layer 2: 10 specialist agents (feature-based detection)    ║
║   Block if EITHER layer flags it                             ║
║   Test: {len(TECHNIQUES)} techniques × {len(MUTATIONS)} mutations + corpus            ║
╚══════════════════════════════════════════════════════════════╝{X}
''')

    cycle = 0
    best_overall = 0

    while True:
        cycle += 1
        print(f'{W}{BOLD}{"═" * 62}{X}')
        print(f'{W}{BOLD}  CYCLE {cycle}{X}')
        print(f'{W}{"═" * 62}{X}')

        # Train anomaly layer on normal
        core.train_normal(NORMAL_TRAFFIC_REQUESTS)

        # Full test
        results = full_test(core, verbose=True)

        total_attacks = results['base'][1] + results['mutated'][1] + results['corpus'][1]
        total_caught = results['base'][0] + results['mutated'][0] + results['corpus'][0]
        overall = total_caught / total_attacks * 100
        best_overall = max(best_overall, overall)
        fp_count = len(results['clean_fp'])

        # Feedback: adjust anomaly threshold
        if fp_count > len(NORMAL_TRAFFIC) * 0.03:
            core.anomaly.loosen(0.1)
            print(f'  {Y}Loosened anomaly threshold → {core.anomaly.threshold:.2f}{X}')
        elif fp_count == 0 and total_caught < total_attacks:
            core.anomaly.tighten(0.05)
            print(f'  {G}Tightened anomaly threshold → {core.anomaly.threshold:.2f}{X}')

        print(f'  {W}Best overall: {best_overall:.1f}%{X}')

        core.save()

        if not continuous:
            break
        print()
        time.sleep(1)


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--continuous', action='store_true')
    a = p.parse_args()
    run(continuous=a.continuous)
