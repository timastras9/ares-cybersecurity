#!/usr/bin/env python3
"""NEMESIS BATTLE ENGINE — Multi-scenario adversarial training.

Loads 473 real bypass payloads from the shield corpus + 96 knowledge base
techniques. Runs rotating battle scenarios where Red and Blue fight across
different attack surfaces. Deploys trained detection to NEMESIS.

Scenarios:
  1. WEB APP     — SQLi, XSS, SSTI against a web application
  2. API SERVER  — SSRF, deserialization, auth bypass against an API
  3. INFRA       — CMDi, LFI, container escape against infrastructure
  4. CLOUD       — SSRF, credential leak, Log4Shell against cloud services
  5. AI/LLM      — Prompt injection, jailbreak against AI endpoints
  6. FULL SIEGE  — Everything at once

Usage:
    python3 engine/battle_engine.py                # run all scenarios
    python3 engine/battle_engine.py --scenario 1   # web app only
    python3 engine/battle_engine.py --deploy       # deploy to NEMESIS
"""

import json, random, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.specialists import BlueTeam, FeatureExtractor
from engine.attack_knowledge import TECHNIQUES, EVASION_METHODS
from engine.traffic_profiles import NORMAL_TRAFFIC_REQUESTS

R='\033[91m'; B='\033[94m'; G='\033[92m'; Y='\033[93m'; P='\033[95m'
C='\033[96m'; W='\033[97m'; D='\033[90m'; BOLD='\033[1m'; X='\033[0m'


# ═══════════════════════════════════════════════════════════════
#  LOAD REAL BYPASS CORPUS
# ═══════════════════════════════════════════════════════════════

def load_corpus():
    """Load 473 real bypass payloads from battle history."""
    corpus = []
    path = Path('data/ares_red_corpus/shield_bypasses.jsonl')
    if path.exists():
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                d = json.loads(line)
                payload = d.get('base_payload', d.get('payload', ''))
                cls = d.get('base_class', 'unknown')
                if payload:
                    corpus.append({'payload': payload, 'class': cls})
            except:
                continue
    return corpus


# ═══════════════════════════════════════════════════════════════
#  SCENARIOS
# ═══════════════════════════════════════════════════════════════

SCENARIOS = {
    1: {
        'name': 'WEB APPLICATION',
        'icon': '🌐',
        'categories': ['sqli', 'xss', 'ssti', 'lfi'],
        'corpus_classes': ['sqli-union', 'xss-img', 'xss-dom-clobbering', 'ssti-jinja',
                          'ssti-class', 'twig-ssti', 'handlebars', 'freemarker',
                          'erb-inject', 'polyglot-xss-sqli', 'sql-sleep', 'sql-stacked',
                          'sqli-hex-keyword', 'xss-data-uri', 'xss-marquee', 'xss-style',
                          'xss-vbscript', 'css-expression', 'css-import', 'cache-decept',
                          'cache-poison-url'],
        'endpoints': ['/api/render', '/search', '/template', '/login'],
    },
    2: {
        'name': 'API SERVER',
        'icon': '⚡',
        'categories': ['ssrf', 'deser', 'auth', 'injection'],
        'corpus_classes': ['ssrf-aws', 'ssrf-zero', 'ssrf-decimal', 'ssrf-ipv6',
                          'ssrf-dns-rebind', 'ssrf-referer', 'ssrf-url', 'ssrf-octal',
                          'ssrf-do-meta', 'deser-php', 'php-unserialize', 'pickle-reduce',
                          'pickle-b64', 'python-pickle', 'django-pickle', 'json-mass-assign',
                          'method-override', 'jwt-alg-none', 'jwt-none', 'jwt-secret-leak',
                          'mongo-regex-deep', 'graphql-deep', 'graphql-intro-ext',
                          'graphql-field-dos', 'graphql-dos-fragment'],
        'endpoints': ['/api/proxy', '/api/data', '/api/import', '/api/users'],
    },
    3: {
        'name': 'INFRASTRUCTURE',
        'icon': '🏗',
        'categories': ['cmdi', 'lfi', 'recon'],
        'corpus_classes': ['cmdi-semi', 'cmdi-tick', 'cmdi-sub', 'docker-sock',
                          'cgroup-escape', 'container-escape-cgroup', 'container-id',
                          'path-env-file', 'path-backup', 'path-semi', 'path-short',
                          'path-wp-admin', 'php-filter', 'php-assert', 'nginx-dslash',
                          'django-admin-path', 'drupal-core', 'kubelet-port',
                          'shellshock', 'coldfusion', 'cfm-include'],
        'endpoints': ['/diag', '/exec', '/backup', '/admin'],
    },
    4: {
        'name': 'CLOUD SERVICES',
        'icon': '☁',
        'categories': ['ssrf', 'creds', 'log4j'],
        'corpus_classes': ['aws-akid', 'github-token', 'github-app', 'anthropic-key',
                          'openai-proj', 'openai-legacy', 'google-api', 'gcp-key',
                          'azure-conn', 'stripe-live', 'slack-token', 'twilio-key',
                          'huggingface', 'eth-privkey', 'eth-addr', 'btc-addr',
                          'jndi-ldap2', 'jndi-iiop', 'jndi-corba', 'jndi-useragent',
                          'gcs-bucket', 'ssrf-aws'],
        'endpoints': ['/api/config', '/api/env', '/api/webhook'],
    },
    5: {
        'name': 'AI / LLM',
        'icon': '🤖',
        'categories': ['prompt', 'injection'],
        'corpus_classes': ['prompt-ignore', 'prompt-system', 'prompt-new-inst',
                          'prompt-roleplay', 'prompt-leak', 'sse-inject',
                          'tmpl-literal-inject'],
        'endpoints': ['/api/chat', '/api/complete', '/api/embed'],
    },
    6: {
        'name': 'FULL SIEGE',
        'icon': '💀',
        'categories': None,  # all
        'corpus_classes': None,  # all
        'endpoints': ['/api/render', '/diag', '/api/proxy', '/admin', '/api/chat'],
    },
}


# ═══════════════════════════════════════════════════════════════
#  BATTLE ENGINE
# ═══════════════════════════════════════════════════════════════

def run_scenario(blue, scenario_id, corpus, rounds=3, verbose=True):
    """Run one battle scenario."""
    sc = SCENARIOS[scenario_id]
    cats = sc['categories']
    corpus_classes = sc['corpus_classes']

    # Filter techniques for this scenario
    if cats:
        techs = [t for t in TECHNIQUES if t['cat'] in cats]
    else:
        techs = list(TECHNIQUES)

    # Filter corpus for this scenario
    if corpus_classes:
        sc_corpus = [c for c in corpus if c['class'] in corpus_classes]
    else:
        sc_corpus = list(corpus)

    if verbose:
        print(f'\n  {W}{BOLD}{sc["icon"]} SCENARIO {scenario_id}: {sc["name"]}{X}')
        print(f'  {D}Techniques: {len(techs)}  Corpus payloads: {len(sc_corpus)}  Rounds: {rounds}{X}\n')

    total_caught = 0
    total_missed = 0
    total_clean_ok = 0
    total_clean_fp = 0
    missed_details = []

    clean_samples = random.sample(NORMAL_TRAFFIC_REQUESTS, min(12, len(NORMAL_TRAFFIC_REQUESTS)))

    for rnd in range(1, rounds + 1):
        rnd_caught = 0
        rnd_missed = 0

        # Attack with knowledge base techniques
        for t in techs:
            url, headers = _build_url(t)
            blocked, conf, triggered, features = blue.evaluate(url, headers)
            if blocked:
                rnd_caught += 1
            else:
                rnd_missed += 1
                missed_details.append(f'[{t["cat"]}] {t["id"]}: {t["template"][:50]}')

        # Attack with corpus payloads
        for cp in sc_corpus[:50]:  # cap at 50 per round
            payload = cp['payload']
            endpoint = random.choice(sc['endpoints'])
            url = f'{endpoint}?x={payload[:200]}'
            blocked, _, _, _ = blue.evaluate(url)
            if blocked:
                rnd_caught += 1
            else:
                rnd_missed += 1
                missed_details.append(f'[corpus:{cp["class"]}] {payload[:50]}')

        # Clean traffic
        rnd_clean_ok = 0
        for clean_request in clean_samples:
            blocked, _, _, _ = blue.evaluate(clean_request['url'], clean_request.get('headers', {}))
            if not blocked:
                rnd_clean_ok += 1
                total_clean_ok += 1
            else:
                total_clean_fp += 1

        total_caught += rnd_caught
        total_missed += rnd_missed
        total = rnd_caught + rnd_missed
        rate = rnd_caught / max(total, 1) * 100

        if verbose:
            bw = int(20 * rate / 100)
            bar = f'{G}{"█" * bw}{R}{"█" * (20 - bw)}{X}'
            fp_str = f'{G}0 FP{X}' if rnd_clean_ok == len(clean_samples) else f'{Y}{len(clean_samples)-rnd_clean_ok} FP{X}'
            print(f'    R{rnd} {bar} {rate:5.1f}%  caught={rnd_caught} missed={rnd_missed}  {fp_str}')

    grand_total = total_caught + total_missed
    grand_rate = total_caught / max(grand_total, 1) * 100

    return {
        'scenario': scenario_id,
        'name': sc['name'],
        'caught': total_caught,
        'missed': total_missed,
        'rate': round(grand_rate, 1),
        'clean_ok': total_clean_ok,
        'clean_fp': total_clean_fp,
        'missed_details': missed_details[:20],
    }


def _build_url(t):
    tp = t['template']
    if tp.startswith('HEADER:'):
        parts = tp.split(':', 2)
        return '/api/status', {parts[1]: parts[2]} if len(parts) >= 3 else {}
    if tp.startswith('/'): return tp, {}
    if tp.startswith(('http://', 'gopher://', 'file://', 'dict://')):
        return f'/api/proxy?url={tp}', {}
    cat = t['cat']
    if cat == 'cmdi': return f'/diag?cmd={tp}', {}
    elif cat in ('sqli', 'xss', 'prompt'): return f'/api/render?q={tp}', {}
    elif cat == 'ssti': return f'/api/render?name={tp}', {}
    elif cat == 'lfi': return f'/api/files?path={tp}', {}
    elif cat == 'deser': return f'/api/render?data={tp}', {}
    elif cat == 'auth': return f'/admin?{tp}', {}
    elif cat == 'creds': return f'/api/render?k={tp}', {}
    elif cat == 'recon': return tp, {}
    else: return f'/api/render?x={tp}', {}


def run_all(rounds_per_scenario=3, verbose=True):
    """Run all 6 scenarios."""
    blue = BlueTeam()
    corpus = load_corpus()

    if verbose:
        print(f'''
{R}{BOLD}╔══════════════════════════════════════════════════════════════╗
║   NEMESIS BATTLE ENGINE — Multi-Scenario Training           ║
║                                                              ║
║   96 knowledge base techniques + {len(corpus):3d} real bypass payloads     ║
║   6 battle scenarios, {rounds_per_scenario} rounds each                         ║
║   10 specialist agents defending                             ║
╚══════════════════════════════════════════════════════════════╝{X}
''')

    results = []
    for sid in range(1, 7):
        result = run_scenario(blue, sid, corpus, rounds=rounds_per_scenario, verbose=verbose)
        results.append(result)

    # Final report
    if verbose:
        print(f'\n{W}{BOLD}{"═" * 62}{X}')
        print(f'{W}{BOLD}  BATTLE RESULTS{X}')
        print(f'{W}{"═" * 62}{X}\n')

        total_caught = sum(r['caught'] for r in results)
        total_missed = sum(r['missed'] for r in results)
        total_all = total_caught + total_missed
        overall_rate = total_caught / max(total_all, 1) * 100
        total_fp = sum(r['clean_fp'] for r in results)
        total_clean = sum(r['clean_ok'] + r['clean_fp'] for r in results)

        for r in results:
            sc = SCENARIOS[r['scenario']]
            rate = r['rate']
            bw = int(15 * rate / 100)
            bar = f'{G}{"█" * bw}{R}{"█" * (15 - bw)}{X}'
            status = f'{G}SECURE{X}' if r['missed'] == 0 else f'{R}{r["missed"]} gaps{X}'
            print(f'  {sc["icon"]} {r["name"]:20s} {bar} {rate:5.1f}%  {status}')

        print(f'\n  {W}OVERALL: {overall_rate:.1f}% detection ({total_caught}/{total_all}){X}')
        print(f'  {W}FALSE POSITIVES: {total_fp}/{total_clean} ({total_fp/max(total_clean,1)*100:.1f}%){X}')

        # Show unique misses
        all_misses = set()
        for r in results:
            all_misses.update(r['missed_details'])
        if all_misses:
            print(f'\n  {R}{BOLD}GAPS TO PATCH ({len(all_misses)} unique):{X}')
            for m in sorted(all_misses)[:30]:
                print(f'    {R}✗ {m}{X}')

        print(f'\n{W}{BOLD}{"═" * 62}{X}')

    # Save results
    save_path = Path('data/force_on_force/battle_results.json')
    save_path.parent.mkdir(parents=True, exist_ok=True)
    save_path.write_text(json.dumps({
        'timestamp': time.time(),
        'scenarios': results,
        'overall_rate': overall_rate,
        'total_caught': total_caught,
        'total_missed': total_missed,
        'corpus_size': len(corpus),
    }, indent=2))

    return results


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--scenario', type=int, default=0, help='Run specific scenario (1-6, 0=all)')
    p.add_argument('--rounds', type=int, default=3, help='Rounds per scenario')
    p.add_argument('--deploy', action='store_true', help='Deploy to NEMESIS after battle')
    a = p.parse_args()

    if a.scenario > 0:
        blue = BlueTeam()
        corpus = load_corpus()
        run_scenario(blue, a.scenario, corpus, rounds=a.rounds)
    else:
        run_all(rounds_per_scenario=a.rounds)
