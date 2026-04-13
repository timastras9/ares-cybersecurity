#!/usr/bin/env python3
"""NEMESIS Dashboard Server
Serves the dashboard + provides /api/reset-red to recreate the Red container.
Run: python3 dashboard/serve.py
Then open: http://localhost:8080
"""

import http.server
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

PORT = 8080
DASHBOARD_DIR = Path(__file__).parent
PROJECT_ROOT = DASHBOARD_DIR.parent
COMPOSE_FILE = PROJECT_ROOT / 'docker' / 'docker-compose.yml'
QUANTUM_REPORTS = PROJECT_ROOT / 'data' / 'quantum_probe'
QUANTUM_PROBE = PROJECT_ROOT / 'scripts' / 'quantum_symbol_probe.py'

# Range targets — name, host, port, description
RANGE_TARGETS = [
    ('hardened-gauntlet', '127.0.0.1', 9090, 'WAF + eval gadget — 14/14 quantum landing'),
    ('hardened-wp',       '127.0.0.1', 9010, 'Hardened WordPress with htaccess WAF'),
    ('baseline',          '127.0.0.1', 9300, 'Hardened nginx (no input surface)'),
    ('blog',              '127.0.0.1', 9001, 'PHP+MySQL — SQLi + LFI + CMDi'),
    ('fileserver',        '127.0.0.1', 9002, 'Flask — SSTI + LFI'),
    ('api-gateway',       '127.0.0.1', 9003, 'Node — CMDi + Proto Pollution + SSRF'),
    ('user-mgmt',         '127.0.0.1', 9004, 'PHP — auth bypass'),
    ('config-panel',      '127.0.0.1', 9005, 'PHP — WAF + CMDi + Deser + Upload'),
    ('java-log4j',        '127.0.0.1', 9006, 'Log4Shell-style'),
    ('node-proto',        '127.0.0.1', 9007, 'Node Proto Pollution'),
    ('php-upload',        '127.0.0.1', 9008, 'PHP File Upload'),
    ('nemesis',           '127.0.0.1', 9100, 'NEMESIS active defender'),
    ('ares-red',          '127.0.0.1', 9200, 'Red attack service'),
]


class DashboardHandler(http.server.SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASHBOARD_DIR), **kwargs)

    def do_GET(self):
        if self.path == '/api/quantum/last':
            self._quantum_last()
            return
        if self.path == '/api/range/status':
            self._range_status()
            return
        return super().do_GET()

    def _quantum_last(self):
        """Return the most recent weaponized run report, normalized."""
        try:
            files = sorted(QUANTUM_REPORTS.glob('weaponized_*.json'),
                           key=lambda p: p.stat().st_mtime, reverse=True)
            if not files:
                self._json_respond(200, {'results': [], 'ts': None})
                return
            latest = files[0]
            data = json.loads(latest.read_text())
            self._json_respond(200, {
                'results': data,
                'ts': int(latest.stat().st_mtime),
                'source': latest.name,
            })
        except Exception as e:
            self._json_respond(500, {'error': str(e)})

    def _range_status(self):
        """Quick TCP connect to each target, return up/down."""
        targets = []
        for name, host, port, desc in RANGE_TARGETS:
            up = False
            try:
                s = socket.create_connection((host, port), timeout=0.6)
                s.close()
                up = True
            except Exception:
                up = False
            targets.append({'name': name, 'port': port, 'desc': desc, 'up': up})
        self._json_respond(200, {'targets': targets, 'ts': int(time.time())})

    def do_POST(self):
        if self.path == '/api/quantum/run':
            self._quantum_run()
            return
        if self.path == '/api/reset-battle':
            print('[DASHBOARD] === RESET BATTLE ===', flush=True)
            try:
                # Kill BOTH containers so the docker network is rebuilt fresh.
                # Recreating only Red leaves a broken bridge between containers.
                print('[DASHBOARD] Killing both containers...', flush=True)
                subprocess.run(['docker', 'rm', '-f', 'nemesis', 'ares-red'],
                               capture_output=True, text=True, timeout=20)

                # Bring up both via compose — fresh network, fresh state
                print('[DASHBOARD] Starting fresh containers...', flush=True)
                result = subprocess.run(
                    ['docker', 'compose', '-f', str(COMPOSE_FILE), 'up', '-d'],
                    capture_output=True, text=True, timeout=45,
                )
                print(f'[DASHBOARD] {result.stdout.strip()}', flush=True)
                if result.stderr:
                    for line in result.stderr.strip().split('\n'):
                        if 'obsolete' not in line and 'orphan' not in line:
                            print(f'[DASHBOARD] {line}', flush=True)

                # Wait for NEMESIS to be ready (PQC keygen takes a few seconds)
                import urllib.request, urllib.error
                for _ in range(30):
                    try:
                        urllib.request.urlopen('http://localhost:9100/health', timeout=1)
                        print('[DASHBOARD] NEMESIS online', flush=True)
                        break
                    except Exception:
                        import time as _t
                        _t.sleep(0.5)

                self._json_respond(200, {
                    'status': 'ok',
                    'nemesis': 'recreated',
                    'red': 'recreated',
                    'message': 'Both containers fresh — battle starting',
                })
            except Exception as e:
                print(f'[DASHBOARD] Error: {e}', flush=True)
                self._json_respond(500, {'error': str(e)})
            return

        self._json_respond(404, {'error': 'not found'})

    def _quantum_run(self):
        """Run the quantum probe in --weaponize mode against the requested target."""
        try:
            length = int(self.headers.get('Content-Length') or 0)
            body = self.rfile.read(length).decode() if length else '{}'
            req = json.loads(body or '{}')
            target = req.get('target', 'http://127.0.0.1:9090')

            print(f'[DASHBOARD] firing quantum probe at {target}', flush=True)
            proc = subprocess.run(
                ['python3', str(QUANTUM_PROBE), target, '--weaponize'],
                capture_output=True, text=True, timeout=60,
                cwd=str(PROJECT_ROOT),
            )
            print(f'[DASHBOARD] probe exit={proc.returncode}', flush=True)

            # The probe wrote a fresh weaponized_<ts>.json — load it.
            files = sorted(QUANTUM_REPORTS.glob('weaponized_*.json'),
                           key=lambda p: p.stat().st_mtime, reverse=True)
            if not files:
                self._json_respond(500, {'error': 'no report file produced',
                                         'stderr': proc.stderr[-500:]})
                return
            data = json.loads(files[0].read_text())
            self._json_respond(200, {
                'results': data,
                'ts': int(files[0].stat().st_mtime),
                'source': files[0].name,
                'target': target,
            })
        except subprocess.TimeoutExpired:
            self._json_respond(500, {'error': 'probe timeout (60s)'})
        except Exception as e:
            self._json_respond(500, {'error': str(e)})

    def _json_respond(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def log_message(self, fmt, *args):
        if '/api/' in (args[0] if args else ''):
            print(f'[DASHBOARD] {fmt % args}')


if __name__ == '__main__':
    print(f'\033[95m')
    print(f'  NEMESIS DASHBOARD')
    print(f'\033[0m')
    print(f'  Dashboard: http://localhost:{PORT}')
    print(f'  NEMESIS:   http://localhost:9100')
    print(f'  Red:       http://localhost:9200')
    print(f'')
    print(f'  Click RESET BATTLE in the dashboard to restart the fight.')
    print(f'')

    server = http.server.HTTPServer(('0.0.0.0', PORT), DashboardHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\n[DASHBOARD] Shutting down.')
