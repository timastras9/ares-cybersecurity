#!/usr/bin/env python3
"""NEMESIS COMMAND — Star Wars dashboard. http://localhost:8888"""
import sys, json, threading, time, random
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.nemesis_core import NemesisCore
from engine.anomaly_detector import NORMAL_TRAFFIC, NORMAL_TRAFFIC_REQUESTS, MUTATIONS, build_url
from engine.attack_knowledge import TECHNIQUES
from socketserver import ThreadingMixIn
import http.server
from http.server import BaseHTTPRequestHandler

class TS(ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

STATE = {'running':False,'cycle':0,'events':[],'s':{'c':0,'b':0,'ok':0,'fp':0,'lo':0},
         'a':{'ALPHA':{'c':0,'b':0,'l':False,'t':0},'BRAVO':{'c':0,'b':0,'l':False,'t':0},'CHARLIE':{'c':0,'b':0,'l':False,'t':0}}}

print('Loading NemesisCore...')
CORE = NemesisCore()
CORE.train_normal(NORMAL_TRAFFIC_REQUESTS)
print('Core ready.')

HTML = Path(__file__).parent.joinpath('dashboard_html.html').read_text()

def battle():
    ATKS = [
        {'n':'ALPHA','cats':['cmdi','sqli','lfi','ssti']},
        {'n':'BRAVO','cats':['xss','ssrf','deser','injection']},
        {'n':'CHARLIE','cats':['auth','recon','creds','header','prompt','proto','log4j','xxe']},
    ]
    STATE['running'] = True; STATE['cycle'] = 0; STATE['events'] = []
    for k in STATE['s']: STATE['s'][k] = 0
    for a in STATE['a'].values(): a['c']=0;a['b']=0;a['l']=False;a['t']=0

    STATE['events'].append({'t':time.time(),'type':'system','src':'NEMESIS','detail':'NemesisCore online','blocked':None})

    while STATE['running']:
        STATE['cycle'] += 1
        STATE['events'].append({'t':time.time(),'type':'system','src':'NEMESIS','detail':f'Round {STATE["cycle"]}','blocked':None})

        for atk in ATKS:
            n = atk['n']; pool = [t for t in TECHNIQUES if t['cat'] in atk['cats']]
            if not pool: continue
            a = STATE['a'][n]
            if a['l']:
                a['l'] = False; a['t'] = 0
                STATE['events'].append({'t':time.time(),'type':'spawn','src':n,'detail':f'{n} respawned','blocked':None})

            for _ in range(4):
                if not STATE['running']: return
                t = random.choice(pool)
                mn, mf = random.choice(MUTATIONS)
                url, h = build_url({'template': mf(t['template']), 'cat': t['cat']})
                b, l, c, d = CORE.evaluate(url, h)
                if b:
                    a['c'] += 1; a['t'] += 1; STATE['s']['c'] += 1
                    STATE['events'].append({'t':time.time(),'type':'block','src':n,'detail':f'{t["cat"]}:{t["id"]}+{mn}','blocked':True})
                else:
                    a['b'] += 1; STATE['s']['b'] += 1
                    STATE['events'].append({'t':time.time(),'type':'bypass','src':n,'detail':f'{t["cat"]}:{t["id"]}+{mn}','blocked':False})
                if a['t'] >= 5 and not a['l']:
                    a['l'] = True; STATE['s']['lo'] += 1
                    STATE['events'].append({'t':time.time(),'type':'lockout','src':n,'detail':f'{n} LOCKED — PQC sealed','blocked':True})
                time.sleep(0.1)

            for _ in range(6):
                request = random.choice(list(NORMAL_TRAFFIC_REQUESTS))
                b2, _, _, _ = CORE.evaluate(request['url'], request.get('headers', {}))
                if not b2: STATE['s']['ok'] += 1
                else: STATE['s']['fp'] += 1

        if len(STATE['events']) > 200: STATE['events'] = STATE['events'][-200:]

        # Auto-stop when all attackers neutralized
        all_locked = all(STATE['a'][atk['n']]['l'] for atk in ATKS)
        if all_locked:
            STATE['events'].append({'t':time.time(),'type':'system','src':'NEMESIS',
                'detail':'ALL THREATS NEUTRALIZED — battlefield secure','blocked':None})
            STATE['running'] = False
            return

        time.sleep(1.5)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/api/state':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(json.dumps(STATE).encode())
        else:
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(HTML.encode())

    def do_POST(self):
        if self.path == '/api/launch' and not STATE['running']:
            threading.Thread(target=battle, daemon=True).start()
        elif self.path == '/api/stop':
            STATE['running'] = False
        elif self.path == '/api/reset':
            STATE['running'] = False
            STATE['cycle'] = 0; STATE['events'] = []
            for k in STATE['s']: STATE['s'][k] = 0
            for a in STATE['a'].values(): a['c']=0;a['b']=0;a['l']=False;a['t']=0
            # Restart Docker containers in background
            def reset_containers():
                import subprocess
                docker_dir = str(Path(__file__).resolve().parent.parent / 'docker')
                for c in ['ares-red', 'ares-red-bravo', 'ares-red-charlie', 'nemesis']:
                    subprocess.run(['docker', 'rm', '-f', c], capture_output=True, timeout=10)
                subprocess.run(['docker', 'compose', 'up', '-d', '--force-recreate'],
                               cwd=docker_dir, capture_output=True, timeout=120)
                # Reset NEMESIS state
                import urllib.request
                try:
                    req = urllib.request.Request('http://localhost:9100/reset', data=b'{}',
                          headers={'Content-Type':'application/json'}, method='POST')
                    urllib.request.urlopen(req, timeout=5)
                except: pass
                STATE['events'].append({'t':time.time(),'type':'system','src':'NEMESIS',
                    'detail':'Containers rebuilt — battlefield reset','blocked':None})
            threading.Thread(target=reset_containers, daemon=True).start()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, *a): pass

if __name__ == '__main__':
    print(f'\033[95m{"="*50}\033[0m')
    print(f'\033[95m  NEMESIS COMMAND — http://localhost:8888\033[0m')
    print(f'\033[95m  Click LAUNCH to start\033[0m')
    print(f'\033[95m{"="*50}\033[0m')
    TS(('0.0.0.0', 8888), H).serve_forever()
