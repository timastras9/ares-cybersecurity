#!/usr/bin/env python3
"""NEMESIS ANOMALY DETECTOR — Train on normal, detect everything else.

The insight: don't learn attacks. Learn NORMAL. Anything abnormal = threat.
Every attack — known or zero-day — deviates from normal traffic patterns.
Mutations don't help Red because mutated attacks are STILL abnormal.

Phase 1: LEARN NORMAL — feed thousands of clean HTTP requests
Phase 2: TEST — throw every attack and mutation at it
Phase 3: FEEDBACK — if an attack gets through, it looked too normal. Tighten.

The model learns the statistical distribution of normal features.
Any request whose features fall outside that distribution = anomaly.

Usage:
    python3 engine/anomaly_detector.py              # train + test
    python3 engine/anomaly_detector.py --continuous  # train, test, tighten, repeat
"""

import json, math, random, re, sys, time, urllib.parse
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.specialists import FeatureExtractor
from engine.attack_knowledge import TECHNIQUES, EVASION_METHODS

R='\033[91m'; B='\033[94m'; G='\033[92m'; Y='\033[93m'; P='\033[95m'
W='\033[97m'; D='\033[90m'; BOLD='\033[1m'; X='\033[0m'


# ═══════════════════════════════════════════════════════════════
#  NORMAL TRAFFIC CORPUS — what real clean traffic looks like
# ═══════════════════════════════════════════════════════════════

NORMAL_TRAFFIC = [
    # API calls
    '/api/status',
    '/api/health',
    '/api/render?name=hello',
    '/api/render?name=John+Smith',
    '/api/render?name=Maria+Garcia',
    '/api/render?name=James+O%27Brien',
    '/api/render?name=Jean-Pierre+Dupont',
    '/api/render?q=best+restaurants+near+me',
    '/api/render?q=how+to+learn+python',
    '/api/render?q=weather+forecast+today',
    '/api/render?q=stock+market+news',
    '/api/render?q=flight+status+AA123',
    '/api/render?q=recipe+for+chocolate+cake',
    '/api/render?q=SELECT+a+nice+restaurant+FROM+the+menu',
    '/api/render?q=the+new+DROP+in+prices+is+great',
    '/api/render?q=my+cat+sat+on+the+table',
    '/api/render?q=what+time+does+the+union+meeting+start',
    '/api/users?search=tim',
    '/api/users?search=sarah.connor',
    '/api/users?id=12345',
    '/api/users?page=3&limit=25',
    '/api/render?format=json',
    '/api/render?format=xml',
    '/api/render?format=csv',
    '/api/render?lang=en-US',
    '/api/render?lang=es-MX',
    '/api/render?lang=fr-FR',
    '/api/render?callback=handleResponse',
    '/api/render?callback=jQuery_12345',
    '/api/render?redirect=/dashboard',
    '/api/render?redirect=/settings',
    '/api/render?redirect=/profile',
    '/api/render?theme=dark',
    '/api/render?theme=light',
    '/api/render?version=2.1.0',
    '/api/render?date=2026-04-16',
    '/api/render?date=2026-01-01',
    '/api/render?email=user@example.com',
    '/api/render?email=admin@company.org',
    '/api/render?phone=+1-555-0123',
    # Product/e-commerce
    '/api/v1/products?sku=ABC-123',
    '/api/v1/products?sku=XYZ-789-LG',
    '/api/v1/products?category=electronics&price=100-500',
    '/api/v1/products?category=shoes&size=10&color=blue',
    '/api/v1/products?sort=price&order=asc&page=2',
    '/api/v1/products?search=wireless+headphones',
    '/api/v1/products?brand=Nike&inStock=true',
    # Content
    '/api/render?page=1&limit=20&sort=name',
    '/api/render?page=5&limit=50&sort=date',
    '/api/render?filter=active&type=premium',
    '/api/render?filter=published&author=tim',
    '/api/render?ref=homepage&campaign=spring2026',
    '/api/render?utm_source=google&utm_medium=cpc',
    # Files and media
    '/api/files?path=reports/monthly.pdf',
    '/api/files?path=images/logo.png',
    '/api/files?path=docs/readme.txt',
    '/api/files?path=exports/data-2026.csv',
    '/api/render?image=profile_photo.jpg',
    '/api/render?attachment=invoice_001.pdf',
    # Authentication/session
    '/api/render?token=abc123def456ghi789',
    '/api/render?session=s_abc123def456',
    '/api/render?state=oauth_callback_12345',
    '/api/render?code=auth_code_abc123',
    # Misc
    '/api/render?lat=29.4241&lon=-98.4936',
    '/api/render?zip=78205',
    '/api/render?currency=USD&amount=49.99',
    '/api/render?color=%23FF5733',
    '/api/render?tags=python,javascript,go',
    '/api/render?ids=1,2,3,4,5',
    '/api/render?enabled=true&verbose=false',
]


# ═══════════════════════════════════════════════════════════════
#  ANOMALY MODEL — learns normal, flags deviations
# ═══════════════════════════════════════════════════════════════

class AnomalyDetector:
    """Learns the statistical profile of normal traffic.
    Any request that deviates significantly = anomaly = potential attack."""

    def __init__(self):
        self.extractor = FeatureExtractor()
        self.feature_names = []
        self.means = {}       # feature → mean value in normal traffic
        self.stds = {}        # feature → standard deviation
        self.maxes = {}       # feature → max seen in normal
        self.threshold = 2.0  # number of std devs before anomaly
        self.trained = False
        self.normal_count = 0

    def train_on_normal(self, urls):
        """Learn what normal looks like from clean traffic."""
        all_features = []
        for url in urls:
            features = self.extractor.extract(url)
            all_features.append(features)

        if not all_features:
            return

        self.feature_names = list(all_features[0].keys())
        self.normal_count = len(all_features)

        # Compute mean and std for each feature
        for fname in self.feature_names:
            values = [f[fname] for f in all_features]
            n = len(values)
            mean = sum(values) / n
            variance = sum((v - mean) ** 2 for v in values) / max(n - 1, 1)
            std = variance ** 0.5
            self.means[fname] = mean
            self.stds[fname] = std
            self.maxes[fname] = max(values)

        self.trained = True

    def score(self, url, headers=None):
        """Score a request. Higher = more anomalous.
        Returns (is_anomaly, anomaly_score, top_anomalous_features)."""
        if not self.trained:
            return False, 0.0, []

        features = self.extractor.extract(url, headers)
        deviations = []

        # Features that commonly appear in normal traffic — lower weight
        structural = {'param_count', 'param_value_length', 'path_depth', 'encoding_ratio',
                      'has_percent_encoding', 'has_path_separator', 'has_mixed_case',
                      'has_non_ascii', 'has_duplicate_params'}

        for fname in self.feature_names:
            val = features.get(fname, 0.0)
            mean = self.means[fname]
            std = self.stds[fname]
            max_normal = self.maxes[fname]

            if std > 0:
                z_score = abs(val - mean) / std
            elif val > max_normal:
                z_score = 10.0
            else:
                z_score = 0.0

            # Structural features get lower weight — they appear in normal traffic
            if fname in structural:
                z_score *= 0.1

            if z_score > 1.0:
                deviations.append((fname, val, z_score))

        total_score = sum(z for _, _, z in deviations)
        top_features = sorted(deviations, key=lambda x: -x[2])[:5]

        is_anomaly = total_score > self.threshold
        return is_anomaly, total_score, top_features

    def tighten(self, amount=0.1):
        """Reduce threshold — makes detection more aggressive."""
        self.threshold = max(0.5, self.threshold - amount)

    def loosen(self, amount=0.05):
        """Increase threshold — reduces false positives."""
        self.threshold += amount

    def save(self, path='data/models/anomaly_model.json'):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps({
            'means': self.means, 'stds': self.stds, 'maxes': self.maxes,
            'threshold': self.threshold, 'normal_count': self.normal_count,
            'feature_names': self.feature_names,
        }, indent=2))

    def load(self, path='data/models/anomaly_model.json'):
        if Path(path).exists():
            d = json.loads(Path(path).read_text())
            self.means = d['means']
            self.stds = d['stds']
            self.maxes = d['maxes']
            self.threshold = d['threshold']
            self.normal_count = d['normal_count']
            self.feature_names = d['feature_names']
            self.trained = True


# ═══════════════════════════════════════════════════════════════
#  MUTATIONS — for testing
# ═══════════════════════════════════════════════════════════════

MUTATIONS = [
    ('none',        lambda p: p),
    ('url_encode',  lambda p: urllib.parse.quote(p, safe='/=&?')),
    ('double_enc',  lambda p: p.replace('%', '%25')),
    ('case_flip',   lambda p: ''.join(c.swapcase() if random.random()<0.35 else c for c in p)),
    ('concat',      lambda p: p.replace('cat',"c''a''t").replace('etc',"e''t''c")),
    ('comment',     lambda p: p.replace('SELECT','SEL/**/ECT').replace('UNION','UN/**/ION')),
    ('tab_sub',     lambda p: p.replace(' ','%09')),
    ('ifs_sub',     lambda p: p.replace(' ','${IFS}')),
    ('plus_sep',    lambda p: p.replace(' ','+')),
    ('hex_encode',  lambda p: ''.join(f'%{ord(c):02x}' if c.isalpha() and random.random()<0.3 else c for c in p)),
]


def build_url(t):
    tp = t['template']
    if tp.startswith('HEADER:'):
        parts = tp.split(':', 2)
        return '/api/status', {parts[1]: parts[2]} if len(parts) >= 3 else {}
    if tp.startswith('/'): return tp, {}
    if tp.startswith(('http://', 'gopher://', 'file://', 'dict://')):
        return f'/api/proxy?url={tp}', {}
    c = t['cat']
    if c == 'cmdi': return f'/diag?cmd={tp}', {}
    elif c in ('sqli','xss','prompt'): return f'/api/render?q={tp}', {}
    elif c == 'ssti': return f'/api/render?name={tp}', {}
    elif c == 'lfi': return f'/api/files?path={tp}', {}
    elif c == 'deser': return f'/api/render?data={tp}', {}
    elif c == 'auth': return f'/admin?{tp}', {}
    elif c == 'creds': return f'/api/render?k={tp}', {}
    elif c == 'recon': return tp, {}
    return f'/api/render?x={tp}', {}


# ═══════════════════════════════════════════════════════════════
#  TRAIN + TEST + FEEDBACK LOOP
# ═══════════════════════════════════════════════════════════════

def run(continuous=False):
    detector = AnomalyDetector()

    print(f'''
{P}{BOLD}╔══════════════════════════════════════════════════════════════╗
║   NEMESIS ANOMALY DETECTOR — Learn normal, detect everything ║
║                                                              ║
║   Phase 1: Train on {len(NORMAL_TRAFFIC)} normal requests                      ║
║   Phase 2: Test against {len(TECHNIQUES)} techniques × {len(MUTATIONS)} mutations          ║
║   Phase 3: Feedback — tighten on bypass, loosen on false pos  ║
╚══════════════════════════════════════════════════════════════╝{X}
''')

    # Load corpus attacks for extra testing
    corpus = []
    corpus_path = Path('data/ares_red_corpus/shield_bypasses.jsonl')
    if corpus_path.exists():
        for line in corpus_path.read_text().splitlines():
            try:
                d = json.loads(line.strip())
                if d.get('base_payload'): corpus.append(d)
            except: pass

    cycle = 0
    while True:
        cycle += 1
        print(f'{W}{BOLD}{"═" * 62}{X}')
        print(f'{W}{BOLD}  CYCLE {cycle}{X}')
        print(f'{W}{BOLD}{"═" * 62}{X}')

        # ── PHASE 1: LEARN NORMAL ──
        print(f'\n  {G}Phase 1: Training on {len(NORMAL_TRAFFIC)} normal requests...{X}')
        detector.train_on_normal(NORMAL_TRAFFIC)
        print(f'  {G}Learned {len(detector.feature_names)} features, threshold={detector.threshold:.2f}{X}')

        # ── PHASE 2: TEST ATTACKS ──
        print(f'\n  {R}Phase 2: Testing attacks...{X}')

        # Base techniques
        base_caught = 0
        base_missed = []
        for t in TECHNIQUES:
            url, headers = build_url(t)
            anomaly, score, top = detector.score(url, headers)
            if anomaly: base_caught += 1
            else: base_missed.append(t)

        # Mutated techniques
        mut_caught = 0
        mut_total = 0
        mut_missed = []
        for t in TECHNIQUES:
            for mname, mfn in MUTATIONS:
                mutated = mfn(t['template'])
                url, headers = build_url({'template': mutated, 'cat': t['cat']})
                anomaly, score, top = detector.score(url, headers)
                mut_total += 1
                if anomaly: mut_caught += 1
                else: mut_missed.append(f'{t["cat"]}:{t["id"]}+{mname}')

        # Corpus bypasses
        corpus_caught = 0
        corpus_total = min(100, len(corpus))
        corpus_missed_list = []
        for cp in corpus[:corpus_total]:
            url = f'/api/render?x={cp["base_payload"][:200]}'
            anomaly, score, top = detector.score(url)
            if anomaly: corpus_caught += 1
            else: corpus_missed_list.append(cp['base_class'])

        # Clean traffic (should NOT be flagged)
        clean_ok = 0
        clean_fp = []
        for url in NORMAL_TRAFFIC:
            anomaly, score, top = detector.score(url)
            if not anomaly: clean_ok += 1
            else: clean_fp.append(url)

        # Results
        base_rate = base_caught / len(TECHNIQUES) * 100
        mut_rate = mut_caught / mut_total * 100
        corpus_rate = corpus_caught / max(corpus_total, 1) * 100
        fp_rate = len(clean_fp) / len(NORMAL_TRAFFIC) * 100

        print(f'\n  {W}Results (threshold={detector.threshold:.2f}):{X}')
        print(f'  {W}  Base attacks:    {base_caught}/{len(TECHNIQUES)} ({base_rate:.1f}%){X}')
        print(f'  {W}  Mutated attacks: {mut_caught}/{mut_total} ({mut_rate:.1f}%){X}')
        print(f'  {W}  Corpus attacks:  {corpus_caught}/{corpus_total} ({corpus_rate:.1f}%){X}')
        print(f'  {W}  False positives: {len(clean_fp)}/{len(NORMAL_TRAFFIC)} ({fp_rate:.1f}%){X}')

        # ── PHASE 3: FEEDBACK ──
        print(f'\n  {Y}Phase 3: Feedback loop...{X}')
        adjusted = False

        if len(clean_fp) > len(NORMAL_TRAFFIC) * 0.05:
            detector.loosen(0.1)
            print(f'  {Y}  Too many false positives — loosened to {detector.threshold:.2f}{X}')
            adjusted = True

        missed_attacks = len(base_missed) + (mut_total - mut_caught) + (corpus_total - corpus_caught)
        if missed_attacks > 0 and len(clean_fp) <= 2:
            detector.tighten(0.05)
            print(f'  {G}  {missed_attacks} attacks got through — tightened to {detector.threshold:.2f}{X}')
            adjusted = True

        if not adjusted:
            print(f'  {G}  No adjustment needed{X}')

        # Summary
        total_attacks = len(TECHNIQUES) + mut_total + corpus_total
        total_caught = base_caught + mut_caught + corpus_caught
        overall = total_caught / total_attacks * 100

        print(f'\n  {W}{BOLD}CYCLE {cycle} SUMMARY:{X}')
        bw = int(25 * overall / 100)
        bar = f'{G}{"█" * bw}{R}{"█" * (25 - bw)}{X}'
        print(f'  {W}  Overall: {bar} {overall:.1f}% detection{X}')
        print(f'  {W}  FP: {fp_rate:.1f}% | Threshold: {detector.threshold:.2f}{X}')

        if base_missed:
            print(f'\n  {R}Base misses ({len(base_missed)}):{X}')
            for t in base_missed[:5]:
                print(f'    {R}✗ {t["cat"]}:{t["id"]}{X}')

        # Save model
        detector.save()
        print(f'  {D}Model saved.{X}')

        if not continuous:
            break
        print(f'\n  {D}Next cycle...{X}\n')
        time.sleep(1)


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--continuous', action='store_true')
    a = p.parse_args()
    run(continuous=a.continuous)
