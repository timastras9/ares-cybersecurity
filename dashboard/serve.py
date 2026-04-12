#!/usr/bin/env python3
"""NEMESIS Dashboard Server
Serves the dashboard + provides /api/reset-red to recreate the Red container.
Run: python3 dashboard/serve.py
Then open: http://localhost:8080
"""

import http.server
import json
import os
import subprocess
import sys
from pathlib import Path

PORT = 8080
DASHBOARD_DIR = Path(__file__).parent
COMPOSE_FILE = DASHBOARD_DIR.parent / 'docker' / 'docker-compose.yml'


class DashboardHandler(http.server.SimpleHTTPRequestHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASHBOARD_DIR), **kwargs)

    def do_POST(self):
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
