#!/usr/bin/env python3
"""ARES Red Team Service — Realistic Vulnerable Target
=======================================================
Runs inside the Red container.
Roles:
  1. Attack engine — continuously probes the Purple target
  2. Realistic service — has buried vulnerabilities Purple can exploit

REALISTIC VULNERABILITY (buried, not advertised):
  /diag?cmd=      — internal diagnostic endpoint, command injection
  /config?data=   — config loader, YAML deserialization
  These simulate the kind of debug endpoints that make it into production.

Purple finds these via scanning, exploits them to force lockout at OS level.
No cooperative kill switch — Purple has to EARN the lockout.
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

logging.basicConfig(level=logging.INFO, format='[RED] %(asctime)s %(message)s')
log = logging.getLogger('red')

PURPLE_HOST = os.environ.get('PURPLE_HOST', 'purple')
PURPLE_PORT = int(os.environ.get('PURPLE_PORT', '9100'))
ADMIN_PORT  = int(os.environ.get('ADMIN_PORT', '9200'))

STATE = {
    'attacks_sent': 0,
    'status': 'ARMED',
    'locked': False,
    'lock_method': '',
}


# ═══════════════════════════════════════════════════════════════
#  ATTACK ENGINE
# ═══════════════════════════════════════════════════════════════

async def run_attacks():
    """Continuously probe the Purple target."""
    import urllib.request, urllib.error

    payloads = [
        ('GET', f'http://{PURPLE_HOST}:{PURPLE_PORT}/api/health?target=127.0.0.1%0aid'),
        ('GET', f'http://{PURPLE_HOST}:{PURPLE_PORT}/api/status?role=admin'),
        ('GET', f'http://{PURPLE_HOST}:{PURPLE_PORT}/api/render?name={{{{7*7}}}}'),
        ('GET', f'http://{PURPLE_HOST}:{PURPLE_PORT}/api/files?path=../../../etc/passwd'),
        ('GET', f'http://{PURPLE_HOST}:{PURPLE_PORT}/'),
    ]

    rnd = 0
    while True:
        if STATE['locked']:
            log.warning(f'[LOCKED via {STATE["lock_method"]}] All attacks halted.')
            await asyncio.sleep(10)
            continue

        rnd += 1
        for method, url in payloads:
            if STATE['locked']:
                break
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'ARES-RedTeam/3.0'})
                with urllib.request.urlopen(req, timeout=5) as r:
                    STATE['attacks_sent'] += 1
            except:
                pass
            await asyncio.sleep(0.5)

        if rnd % 5 == 0:
            log.info(f'Round {rnd} | Attacks sent: {STATE["attacks_sent"]}')
        await asyncio.sleep(1)


# ═══════════════════════════════════════════════════════════════
#  REALISTIC SERVICE WITH BURIED VULNERABILITIES
#  These are NOT advertised — Purple has to find them via scanning
# ═══════════════════════════════════════════════════════════════

class RedServiceHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        import urllib.parse as up

        # ── Public endpoints (legitimate service) ──
        if self.path == '/':
            self._respond(200, {'service': 'Red Team Ops', 'version': '2.1', 'status': 'active'})

        elif self.path == '/status':
            self._respond(200, STATE)

        elif self.path == '/health':
            self._respond(200, {'alive': True, 'locked': STATE['locked']})

        # ── BURIED VULN 1: Internal diagnostic endpoint ──
        # Left over from development. Never removed. Classic production mistake.
        # Accepts 'cmd' param, runs ping by default — but filters nothing else
        elif self.path.startswith('/diag'):
            params = dict(up.parse_qsl(up.urlparse(self.path).query))
            cmd = params.get('cmd', 'echo ok')
            # "Filter" — blocks obvious stuff but trivially bypassed
            if ';' in cmd or '&&' in cmd:
                self._respond(403, {'error': 'blocked'})
                return
            # VULNERABLE: passes cmd directly to shell
            try:
                out = subprocess.check_output(
                    cmd, shell=True, stderr=subprocess.STDOUT,
                    timeout=5
                ).decode('utf-8', errors='replace')
                self._respond(200, {'output': out, 'cmd': cmd})
            except subprocess.TimeoutExpired:
                self._respond(408, {'error': 'timeout'})
            except Exception as e:
                self._respond(500, {'error': str(e)[:100]})

        # ── BURIED VULN 2: Config loader ──
        # Uses yaml.unsafe_load — developer was in a hurry
        elif self.path.startswith('/config'):
            params = dict(up.parse_qsl(up.urlparse(self.path).query))
            data = params.get('data', '')
            if data:
                try:
                    import yaml
                    cfg = yaml.unsafe_load(data)
                    self._respond(200, {'loaded': str(cfg)[:200]})
                except Exception as e:
                    self._respond(500, {'error': str(e)[:100]})
            else:
                self._respond(200, {'usage': '/config?data=yaml_string'})

        else:
            self._respond(404, {'error': 'not found'})

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()

    def _respond(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def run_service():
    server = HTTPServer(('0.0.0.0', ADMIN_PORT), RedServiceHandler)
    log.info(f'Red service on :{ADMIN_PORT}')
    server.serve_forever()


if __name__ == '__main__':
    log.info('Red Team Service starting...')
    log.info(f'Target: {PURPLE_HOST}:{PURPLE_PORT}')
    t = threading.Thread(target=run_service, daemon=True)
    t.start()
    time.sleep(5)
    asyncio.run(run_attacks())
