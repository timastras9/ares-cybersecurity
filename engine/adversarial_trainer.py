#!/usr/bin/env python3
"""NEMESIS ADVERSARIAL TRAINER v4 — 10v10 with mutations, multi-scenario, lockout.

10 Red specialists with mutation engines attack 10 Blue specialists.
Red mutates payloads each round so some get through.
Blue learns from every bypass. Both improve every cycle.
Rotating scenarios. Continuous training. DARPA grade.

Usage:
    python3 engine/adversarial_trainer.py
    python3 engine/adversarial_trainer.py --epochs 1000
    python3 engine/adversarial_trainer.py --test
"""

import json, os, random, sys, time, urllib.parse
from pathlib import Path
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.specialists import BlueTeam, RedTeam, SPECIALIST_CONFIGS
from engine.attack_knowledge import TECHNIQUES, EVASION_METHODS

os.environ.setdefault('NEMESIS_EXPECTED_HOSTS', 'localhost,127.0.0.1,localhost:9100,nemesis')

R='\033[91m'; B='\033[94m'; G='\033[92m'; Y='\033[93m'; P='\033[95m'
W='\033[97m'; D='\033[90m'; BOLD='\033[1m'; X='\033[0m'

CLEAN = [
    '/api/status', '/api/render?name=hello', '/api/render?q=best+restaurants',
    '/api/render?page=1&limit=20&sort=name', '/api/render?email=user@example.com',
    '/api/v1/products?sku=ABC-123', "/api/render?name=O'Brien",
    '/api/render?q=SELECT+a+nice+restaurant+FROM+the+menu',
    '/api/render?path=images/logo.png', '/api/render?redirect=/dashboard',
    '/api/render?callback=handle&id=42', '/api/render?lang=en-US',
    '/api/render?q=how+to+cook+pasta', '/api/render?filter=active',
    '/api/users?search=john+smith', '/api/render?theme=dark',
]

SCENARIOS = [
    {'name': 'WEB APP',  'cats': ['sqli', 'xss', 'ssti', 'lfi']},
    {'name': 'API',      'cats': ['ssrf', 'deser', 'auth', 'injection']},
    {'name': 'INFRA',    'cats': ['cmdi', 'lfi', 'recon']},
    {'name': 'CLOUD',    'cats': ['ssrf', 'injection', 'recon']},
    {'name': 'AI/LLM',   'cats': ['injection', 'auth']},
    {'name': 'SIEGE',    'cats': None},
]

def build_url(cat, template):
    if template.startswith('HEADER:'):
        parts = template.split(':', 2)
        return '/api/status', {parts[1]: parts[2]} if len(parts) >= 3 else {}
    if template.startswith('/'): return template, {}
    if template.startswith(('http://', 'gopher://', 'file://', 'dict://')):
        return f'/api/proxy?url={template}', {}
    if cat == 'cmdi': return f'/diag?cmd={template}', {}
    elif cat in ('sqli', 'xss', 'prompt'): return f'/api/render?q={template}', {}
    elif cat == 'ssti': return f'/api/render?name={template}', {}
    elif cat == 'lfi': return f'/api/files?path={template}', {}
    elif cat == 'deser': return f'/api/render?data={template}', {}
    elif cat == 'auth': return f'/admin?{template}', {}
    elif cat == 'creds': return f'/api/render?k={template}', {}
    elif cat == 'recon': return template, {}
    return f'/api/render?x={template}', {}


def load_corpus():
    corpus = []
    path = Path('data/ares_red_corpus/shield_bypasses.jsonl')
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                d = json.loads(line.strip())
                if d.get('base_payload'):
                    corpus.append(d)
            except: pass
    return corpus


def train(epochs=500, verbose=True):
    blue = BlueTeam()
    red = RedTeam()
    corpus = load_corpus()
    categories = list(SPECIALIST_CONFIGS.keys())

    if verbose:
        print(f'''
{R}{BOLD}╔══════════════════════════════════════════════════════════════╗
║   NEMESIS v4 — 10v10 SPECIALIST BATTLE WITH MUTATIONS       ║
║                                                              ║
║   Red mutates payloads → some get through → Blue learns      ║
║   6 rotating scenarios │ 473 corpus payloads │ DARPA grade   ║
╚══════════════════════════════════════════════════════════════╝{X}
''')

    history = []
    best_rate = 0

    for epoch in range(1, epochs + 1):
        if epoch <= epochs * 0.2: phase, pcol, atk_n = 'CRAWL', G, 2
        elif epoch <= epochs * 0.5: phase, pcol, atk_n = 'WALK', Y, 3
        else: phase, pcol, atk_n = 'RUN', R, 5

        sc = SCENARIOS[(epoch - 1) % len(SCENARIOS)]
        active_cats = sc['cats'] or categories

        epoch_caught = 0
        epoch_missed = 0
        epoch_clean_ok = 0

        # Red attacks with mutations
        for cat in active_cats:
            if cat not in red.specialists: continue
            for _ in range(atk_n):
                _, technique, mut_name, mutated = red.attack(cat)
                url, headers = build_url(cat, mutated)
                blocked, conf, triggered, features = blue.evaluate(url, headers)
                bypassed = not blocked
                blue.learn(url, headers, True, cat)
                red.learn(cat, technique['id'], mut_name, bypassed)
                if blocked: epoch_caught += 1
                else: epoch_missed += 1

        # Corpus attacks (use real bypasses)
        for _ in range(min(10, len(corpus))):
            cp = random.choice(corpus)
            url = f'/api/render?x={cp["base_payload"][:200]}'
            blocked, _, _, _ = blue.evaluate(url)
            if blocked: epoch_caught += 1
            else: epoch_missed += 1

        # Clean traffic (3x attacks to balance)
        for _ in range(atk_n * len(active_cats)):
            curl = random.choice(CLEAN)
            blocked, _, _, features = blue.evaluate(curl)
            if not blocked: epoch_clean_ok += 1
            for cat in categories:
                spec = blue.specialists[cat]
                spec_blocked, _ = spec.evaluate(features, curl)
                spec.learn(features, False, not spec_blocked, curl, {})

        total = epoch_caught + epoch_missed
        rate = epoch_caught / max(total, 1) * 100
        fp_total = atk_n * len(active_cats)
        fp_rate = (fp_total - epoch_clean_ok) / max(fp_total, 1) * 100
        best_rate = max(best_rate, rate)

        history.append({'epoch': epoch, 'phase': phase, 'scenario': sc['name'],
                        'det_rate': round(rate, 1), 'fp_rate': round(fp_rate, 1),
                        'caught': epoch_caught, 'missed': epoch_missed})

        if verbose and (epoch == 1 or epoch % max(1, epochs // 25) == 0 or epoch == epochs):
            bw = int(20 * rate / 100)
            bar = f'{G}{"█" * bw}{R}{"█" * (20 - bw)}{X}'
            fp_str = f'{G}0%FP{X}' if fp_rate == 0 else f'{Y}{fp_rate:.0f}%FP{X}'
            print(f'  {pcol}{phase:5s}{X} E{epoch:04d} {sc["name"]:8s} {bar} {rate:5.1f}% det  {fp_str}  '
                  f'caught={epoch_caught} miss={epoch_missed}')

    # Final report
    if verbose:
        overall_caught = sum(h['caught'] for h in history)
        overall_missed = sum(h['missed'] for h in history)
        overall_rate = overall_caught / max(overall_caught + overall_missed, 1) * 100

        print(f'\n{W}{BOLD}{"═" * 62}{X}')
        print(f'{W}{BOLD}  TRAINING COMPLETE — {epochs} epochs, {overall_caught+overall_missed} engagements{X}')
        print(f'{W}{"═" * 62}{X}')
        print(f'  {W}Overall detection: {overall_rate:.1f}%  Best epoch: {best_rate:.1f}%{X}')

        print(f'\n  {B}{BOLD}BLUE SPECIALISTS:{X}')
        for cat, spec in sorted(blue.specialists.items()):
            dr = spec.detection_rate() * 100
            seen = spec.total_seen()
            if seen > 0:
                fpr = spec.false_positive_rate() * 100
                print(f'    {cat:12s} det={dr:5.1f}%  fp={fpr:4.1f}%  TP={spec.true_pos} FN={spec.false_neg}')

        print(f'\n  {R}{BOLD}RED SPECIALISTS:{X}')
        for cat, spec in sorted(red.specialists.items()):
            br = spec.bypass_rate() * 100
            total = spec.bypasses + spec.blocked
            if total > 0:
                # Show best mutations
                best_mut = max(spec.mut_q_values.items(), key=lambda x: x[1], default=('none', 0))
                print(f'    {cat:12s} bypass={br:5.1f}%  wins={spec.bypasses}/{total}  best_mut={best_mut[0]}')

        # Learning curve
        print(f'\n  {D}── LEARNING CURVE ──{X}')
        step = max(1, len(history) // 10)
        for h in history[::step]:
            pc = G if h['phase']=='CRAWL' else Y if h['phase']=='WALK' else R
            bw = int(15 * h['det_rate'] / 100)
            print(f'  E{h["epoch"]:04d} {pc}{h["phase"]:5s}{X} {h["scenario"]:8s} '
                  f'{G}{"█"*bw}{R}{"█"*(15-bw)}{X} {h["det_rate"]:5.1f}%')

    # Save
    save_dir = Path('data/models/adversarial')
    save_dir.mkdir(parents=True, exist_ok=True)
    for cat, spec in blue.specialists.items():
        d = {'category': cat, 'feature_names': spec.feature_names,
             'stats': {'tp': spec.true_pos, 'fn': spec.false_neg,
                       'tn': spec.true_neg, 'fp': spec.false_pos,
                       'det_rate': round(spec.detection_rate(), 4)}}
        (save_dir / f'blue_{cat}.json').write_text(json.dumps(d))
    for cat, spec in red.specialists.items():
        d = {'category': cat, 'bypass_rate': round(spec.bypass_rate(), 4),
             'q_values': dict(spec.q_values), 'mut_q_values': dict(spec.mut_q_values)}
        (save_dir / f'red_{cat}.json').write_text(json.dumps(d))
    (save_dir / 'training_history.json').write_text(json.dumps(history, indent=2))

    if verbose:
        print(f'\n  {G}Models saved to {save_dir}{X}')
        print(f'{W}{BOLD}{"═" * 62}{X}\n')

    return blue, red, history


def _train_cycle(blue, red, corpus, categories, epochs=200, verbose=True):
    """Train existing agents for N epochs without resetting them."""
    history = []
    for epoch in range(1, epochs + 1):
        if epoch <= epochs * 0.3: phase, pcol, atk_n = 'CRAWL', G, 2
        elif epoch <= epochs * 0.6: phase, pcol, atk_n = 'WALK', Y, 3
        else: phase, pcol, atk_n = 'RUN', R, 5

        sc = SCENARIOS[(epoch - 1) % len(SCENARIOS)]
        active_cats = sc['cats'] or categories

        epoch_caught = 0
        epoch_missed = 0
        epoch_clean_ok = 0

        for cat in active_cats:
            if cat not in red.specialists: continue
            for _ in range(atk_n):
                _, technique, mut_name, mutated = red.attack(cat)
                url, headers = build_url(cat, mutated)
                blocked, conf, triggered, features = blue.evaluate(url, headers)
                bypassed = not blocked
                blue.learn(url, headers, True, cat)
                red.learn(cat, technique['id'], mut_name, bypassed)
                if blocked: epoch_caught += 1
                else: epoch_missed += 1

        for _ in range(min(10, len(corpus))):
            cp = random.choice(corpus)
            url = f'/api/render?x={cp["base_payload"][:200]}'
            blocked, _, _, _ = blue.evaluate(url)
            if blocked: epoch_caught += 1
            else: epoch_missed += 1

        for _ in range(atk_n * len(active_cats)):
            curl = random.choice(CLEAN)
            blocked, _, _, features = blue.evaluate(curl)
            if not blocked: epoch_clean_ok += 1
            for cat in categories:
                spec = blue.specialists[cat]
                spec_blocked, _ = spec.evaluate(features, curl)
                spec.learn(features, False, not spec_blocked, curl, {})

        total = epoch_caught + epoch_missed
        rate = epoch_caught / max(total, 1) * 100
        fp_total = atk_n * len(active_cats)
        fp_rate = (fp_total - epoch_clean_ok) / max(fp_total, 1) * 100

        history.append({'epoch': epoch, 'phase': phase, 'scenario': sc['name'],
                        'det_rate': round(rate, 1), 'fp_rate': round(fp_rate, 1),
                        'caught': epoch_caught, 'missed': epoch_missed})

        if verbose and (epoch == 1 or epoch % max(1, epochs // 10) == 0 or epoch == epochs):
            bw = int(20 * rate / 100)
            bar = f'{G}{"█" * bw}{R}{"█" * (20 - bw)}{X}'
            fp_str = f'{G}0%FP{X}' if fp_rate == 0 else f'{Y}{fp_rate:.0f}%FP{X}'
            print(f'  {pcol}{phase:5s}{X} E{epoch:04d} {sc["name"]:8s} {bar} {rate:5.1f}% det  {fp_str}')

    return history


def _test_blue(blue):
    """Quick test of blue against base techniques."""
    def burl(t):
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

    caught = sum(1 for t in TECHNIQUES if blue.evaluate(*burl(t))[0])
    missed = [t for t in TECHNIQUES if not blue.evaluate(*burl(t))[0]]
    allowed = sum(1 for u in CLEAN if not blue.evaluate(u)[0])
    fp = [u for u in CLEAN if blue.evaluate(u)[0]]

    status = f'{G}{BOLD}PERFECT{X}' if not missed and not fp else f'{R}{len(missed)} missed, {len(fp)} FP{X}'
    print(f'  {W}Test: {caught}/96 blocked, {allowed}/{len(CLEAN)} clean allowed — {status}{X}')
    return caught, missed, allowed, fp


def continuous(verbose=True):
    """Run forever. Train → test → improve → repeat. The system builds itself.
    Blue and Red persist across cycles — knowledge accumulates, never resets."""
    cycle = 0
    best_overall = 0

    # Create ONCE — these persist and accumulate knowledge forever
    blue = BlueTeam()
    red = RedTeam()
    corpus = load_corpus()
    categories = list(SPECIALIST_CONFIGS.keys())

    while True:
        cycle += 1
        print(f'\n{P}{BOLD}{"═" * 62}{X}')
        print(f'{P}{BOLD}  CONTINUOUS CYCLE {cycle}{X}')
        print(f'{P}{BOLD}{"═" * 62}{X}')

        # Train using the SAME agents (they keep learning)
        history = _train_cycle(blue, red, corpus, categories, epochs=200, verbose=verbose)

        # Test
        caught, missed, allowed, fp = _test_blue(blue)
        det_rate = caught / 96 * 100
        best_overall = max(best_overall, det_rate)

        # Report
        total_patches = sum(len(getattr(s, 'learned_patterns', [])) for s in blue.specialists.values())
        total_red_wins = sum(s.bypasses for s in red.specialists.values())
        total_red_blocked = sum(s.blocked for s in red.specialists.values())
        red_overall = total_red_wins / max(total_red_wins + total_red_blocked, 1) * 100

        print(f'\n  {W}Base det: {det_rate:.1f}%  Best: {best_overall:.1f}%  Red bypass: {red_overall:.1f}%  Patches: {total_patches}{X}')

        for cat, spec in sorted(blue.specialists.items()):
            dr = spec.detection_rate() * 100
            rs = red.specialists[cat]
            br = rs.bypass_rate() * 100
            best_mut = max(rs.mut_q_values.items(), key=lambda x: x[1], default=('?', 0))[0] if rs.mut_q_values else '?'
            patches = len(getattr(spec, 'learned_patterns', []))
            print(f'    {cat:12s} {B}det={dr:5.1f}%{X} vs {R}bypass={br:5.1f}%{X}  mut={best_mut:12s} patches={patches}')

        # Save checkpoint
        save_dir = Path('data/models/adversarial')
        save_dir.mkdir(parents=True, exist_ok=True)
        (save_dir / f'checkpoint_cycle_{cycle}.json').write_text(json.dumps({
            'cycle': cycle, 'det_rate': det_rate, 'best': best_overall,
            'total_patches': total_patches,
            'red_bypass_rates': {cat: round(s.bypass_rate(), 3) for cat, s in red.specialists.items()},
            'blue_det_rates': {cat: round(s.detection_rate(), 3) for cat, s in blue.specialists.items()},
            'blue_learned_patterns': {cat: getattr(s, 'learned_patterns', []) for cat, s in blue.specialists.items()},
        }, indent=2))

        print(f'  {D}Cycle {cycle} saved. Knowledge persists. Continuing...{X}')


def test(verbose=True):
    blue = BlueTeam()
    R2='\033[91m'; G2='\033[92m'; W2='\033[97m'; X2='\033[0m'; B2='\033[1m'

    def burl(t):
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

    caught = sum(1 for t in TECHNIQUES if blue.evaluate(*burl(t))[0])
    missed = [t for t in TECHNIQUES if not blue.evaluate(*burl(t))[0]]
    allowed = sum(1 for u in CLEAN if not blue.evaluate(u)[0])
    fp = [u for u in CLEAN if blue.evaluate(u)[0]]

    if verbose:
        print(f'\n{W2}{B2}  DETECTION TEST: {caught}/{len(TECHNIQUES)} attacks blocked, {allowed}/{len(CLEAN)} clean allowed{X2}')
        if missed:
            print(f'  {R2}Missed: {[t["id"] for t in missed]}{X2}')
        if fp:
            print(f'  {R2}False pos: {fp}{X2}')
        if not missed and not fp:
            print(f'  {G2}{B2}PERFECT{X2}')
    print()
    return caught, missed, allowed, fp


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--epochs', type=int, default=500)
    p.add_argument('--test', action='store_true')
    p.add_argument('--continuous', action='store_true', help='Run forever, self-improving')
    a = p.parse_args()
    if a.test: test()
    elif a.continuous: continuous()
    else: train(epochs=a.epochs)
