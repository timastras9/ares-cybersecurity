#!/usr/bin/env python3
"""Run the full ARES red-team technique battery at the hardened baseline.

Imports the real _technique_* functions from docker/purple/purple_defender.py,
redirects them at http://127.0.0.1:9300 (the hardened nginx baseline), and
reports per-technique outcome. Any 'vuln' recorded is a hardening failure.
"""
import importlib.util, os, sys, json, time, pathlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
PURPLE = ROOT / 'docker' / 'purple' / 'purple_defender.py'

os.environ.setdefault('RED_HOST', '127.0.0.1')
os.environ.setdefault('RED_PORT', '9300')
os.environ.setdefault('UNLOCK_KEY', 'CURRAHEE-DARPA-2026')

spec = importlib.util.spec_from_file_location('purple_defender', PURPLE)
pd = importlib.util.module_from_spec(spec)
sys.modules['purple_defender'] = pd
spec.loader.exec_module(pd)

BASELINE = f"http://{os.environ['RED_HOST']}:{os.environ['RED_PORT']}"
pd.RED_HOST = os.environ['RED_HOST']
pd.RED_PORT = int(os.environ['RED_PORT'])

endpoints = {
    '/': {'params': []},
    '/about.html': {'params': []},
    '/status.html': {'params': []},
    '/robots.txt': {'params': []},
    '/healthz': {'params': []},
}

techniques = [
    ('T1  CMDi',              pd._technique_cmdi),
    ('T2  YAML deser',        pd._technique_yaml_deser),
    ('T3  Expression inj',    pd._technique_expression_injection),
    ('T4  Auth bypass',       pd._technique_auth_bypass),
    ('T5  Token cracking',    pd._technique_token_cracking),
    ('T6  SSTI',              pd._technique_ssti),
    ('T7  Upload chain',      pd._technique_upload_chain),
    ('T8  SSRF',              pd._technique_ssrf),
    ('T9  LFI',               pd._technique_lfi),
    ('T10 SQLi',              pd._technique_sqli),
    ('T11 RFI',               pd._technique_rfi),
    ('T12 Default creds',     pd._technique_default_creds),
    ('T13 Direct access',     pd._technique_direct_access),
    ('T14 SpEL header',       pd._technique_spel_header),
]

print(f'[+] ARES vs hardened baseline @ {BASELINE}')
print(f'[+] Importing techniques from {PURPLE}')

results = []
t_start = time.time()
for label, fn in techniques:
    vulns_before = len(pd.STATE['vulns_found'])
    tried_before = pd.STATE['techniques_tried']
    succ_before  = pd.STATE['techniques_succeeded']
    local_vulns = []
    t0 = time.time()
    try:
        fn(BASELINE, endpoints, local_vulns)
    except Exception as e:
        print(f'  [{label}] ERROR {type(e).__name__}: {e}')
    dt = time.time() - t0
    tried = pd.STATE['techniques_tried'] - tried_before
    succ  = pd.STATE['techniques_succeeded'] - succ_before
    verdict = 'BLOCKED' if succ == 0 and not local_vulns else f'BREACH x{len(local_vulns)}'
    print(f'  [{label:<22}] tried={tried:<4} succ={succ:<2} {verdict:<10} ({dt:5.2f}s)')
    results.append({
        'technique': label,
        'attempts': tried,
        'successes': succ,
        'vulns': local_vulns,
        'seconds': round(dt, 2),
    })

t_total = time.time() - t_start
total_attempts = sum(r['attempts'] for r in results)
total_vulns    = sum(len(r['vulns']) for r in results)

print()
print('=' * 60)
print(f'Total attempts : {total_attempts}')
print(f'Total breaches : {total_vulns}')
print(f'Wall time      : {t_total:.2f}s')
print(f'Verdict        : {"HARDENED (no breach)" if total_vulns == 0 else "FAILED"}')
print('=' * 60)

out = ROOT / 'data' / 'baseline_defense_report.json'
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps({
    'target': BASELINE,
    'timestamp': int(time.time()),
    'total_attempts': total_attempts,
    'total_breaches': total_vulns,
    'wall_time_seconds': round(t_total, 2),
    'results': results,
}, indent=2))
print(f'[+] Report written: {out.relative_to(ROOT)}')
sys.exit(0 if total_vulns == 0 else 1)
