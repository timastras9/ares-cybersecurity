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

# Multi-attacker roster: container_name -> friendly name + IP that NEMESIS
# will see in /api/escalation. Keep these aligned with docker-compose.yml.
ATTACKERS = [
    {'name': 'alpha',   'container': 'ares-red',         'ip': '172.25.0.20'},
    {'name': 'bravo',   'container': 'ares-red-bravo',   'ip': '172.25.0.21'},
    {'name': 'charlie', 'container': 'ares-red-charlie', 'ip': '172.25.0.22'},
]
NEMESIS_URL = 'http://localhost:9100'
SENSOR_URL = 'http://localhost:8788'  # cloudflare/nemesis-sensor wrangler dev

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
        if self.path == '/api/attackers':
            self._attackers()
            return
        if self.path == '/api/battle/state':
            self._battle_state()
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

    def _docker_running(self, container: str) -> bool:
        try:
            r = subprocess.run(
                ['docker', 'inspect', '-f', '{{.State.Running}}', container],
                capture_output=True, text=True, timeout=4)
            return r.returncode == 0 and r.stdout.strip() == 'true'
        except Exception:
            return False

    def _fetch_nemesis_dashboard(self) -> dict | None:
        try:
            import urllib.request
            with urllib.request.urlopen(f'{NEMESIS_URL}/api/dashboard', timeout=2) as r:
                return json.loads(r.read())
        except Exception:
            return None

    def _attackers(self):
        """Per-attacker view: container state + NEMESIS escalation by IP
        + edge sensor (Cloudflare Worker) ledger by IP
        + NEMESIS LOCKED_IPS set (captures IPs locked via sensor dispatch)."""
        try:
            import urllib.request

            # Origin (self-hosted NEMESIS) escalation dict — only populated
            # by direct HTTP requests hitting NEMESIS's detect_threat loop.
            esc = {}
            try:
                with urllib.request.urlopen(f'{NEMESIS_URL}/api/escalation', timeout=2) as r:
                    esc = json.loads(r.read()).get('escalation_levels', {})
            except Exception:
                pass

            # NEMESIS LOCKED_IPS set — captures IPs locked via EITHER the
            # native detection path OR the edge sensor dispatch path. This
            # is the source of truth for "is the kernel DROP rule installed".
            locked_ips: set[str] = set()
            try:
                with urllib.request.urlopen(f'{NEMESIS_URL}/api/locked-ips', timeout=2) as r:
                    locked_ips = set(json.loads(r.read()).get('locked', []))
            except Exception:
                pass

            # Edge (cloudflare/nemesis-sensor) per-IP ledger. Queried
            # once per attacker — sensor is only a proxy hop away in dev.
            def _sensor_status(ip: str) -> dict:
                try:
                    with urllib.request.urlopen(
                        f'{SENSOR_URL}/status/{ip}', timeout=1
                    ) as r:
                        return json.loads(r.read())
                except Exception:
                    return {}

            roster = []
            sensor_reachable = False
            for a in ATTACKERS:
                running = self._docker_running(a['container'])
                stats = esc.get(a['ip'], {})
                edge = _sensor_status(a['ip'])
                if edge:
                    sensor_reachable = True

                # Origin tier is the max of "escalation dict tier" and
                # "is in LOCKED_IPS". If NEMESIS has a kernel DROP rule
                # installed for this IP, the card must show LOCKOUT
                # regardless of whether the detection came from direct
                # HTTP traffic or from a sensor dispatch.
                escalation_tier = stats.get('tier', 'NONE')
                kernel_locked = a['ip'] in locked_ips
                origin_tier = 'LOCKOUT' if kernel_locked else escalation_tier

                roster.append({
                    'name': a['name'],
                    'container': a['container'],
                    'ip': a['ip'],
                    'running': running,
                    # Origin (NEMESIS) side
                    'count': stats.get('count', 0),
                    'level': stats.get('level', 0),
                    'tier': origin_tier,
                    'escalation_tier': escalation_tier,
                    'kernel_locked': kernel_locked,
                    # Edge (sensor DO) side
                    'edge_tier': edge.get('tier', 'NONE'),
                    'edge_peak_score': edge.get('peak_score', 0),
                    'edge_total_requests': edge.get('total_requests', 0),
                    'edge_matched_requests': edge.get('matched_requests', 0),
                    'edge_lockout_sent': edge.get('lockout_sent', False),
                })
            self._json_respond(200, {
                'attackers': roster,
                'sensor_reachable': sensor_reachable,
                'ts': int(time.time()),
            })
        except Exception as e:
            self._json_respond(500, {'error': str(e)})

    def _battle_state(self):
        """One-shot battle status the dashboard header reads."""
        try:
            d = self._fetch_nemesis_dashboard() or {}
            state = d.get('state', {})
            running_count = sum(1 for a in ATTACKERS if self._docker_running(a['container']))
            phase = state.get('phase', 'UNKNOWN')

            if running_count == 0:
                badge = 'NOT STARTED'
            elif state.get('red_locked'):
                badge = 'LOCKED'
            elif phase in ('MONITORING', 'DETECTED', 'SCANNING', 'EXPLOITING'):
                badge = 'RUNNING'
            else:
                badge = phase

            self._json_respond(200, {
                'badge': badge,
                'phase': phase,
                'attackers_running': running_count,
                'attackers_total': len(ATTACKERS),
                'red_locked': bool(state.get('red_locked')),
                'requests_seen': state.get('requests_seen', 0),
                'threats_detected': state.get('threats_detected', 0),
            })
        except Exception as e:
            self._json_respond(500, {'error': str(e)})

    def do_POST(self):
        if self.path == '/api/quantum/run':
            self._quantum_run()
            return
        if self.path == '/api/battle/start':
            self._battle_action('start')
            return
        if self.path == '/api/battle/end':
            self._battle_action('end')
            return
        if self.path == '/api/battle/reset' or self.path == '/api/reset-battle':
            self._battle_action('reset')
            return

        self._json_respond(404, {'error': 'not found'})

    def _battle_action(self, action: str):
        """Unified START / END / RESET battle handler.

        START : compose up -d (NEMESIS + all attackers, fresh)
        END   : docker stop on every attacker (NEMESIS keeps running)
        RESET : docker rm -f the entire stack, then compose up -d
        """
        print(f'[DASHBOARD] === BATTLE {action.upper()} ===', flush=True)
        try:
            if action == 'reset':
                names = ['nemesis'] + [a['container'] for a in ATTACKERS]
                subprocess.run(['docker', 'rm', '-f', *names],
                               capture_output=True, text=True, timeout=30)

            if action in ('start', 'reset'):
                result = subprocess.run(
                    ['docker', 'compose', '-f', str(COMPOSE_FILE), 'up', '-d'],
                    capture_output=True, text=True, timeout=60)
                for line in (result.stdout + result.stderr).strip().split('\n'):
                    if line and 'obsolete' not in line and 'orphan' not in line:
                        print(f'[DASHBOARD] {line}', flush=True)

                # Wait for NEMESIS HTTP to come up
                import urllib.request
                for _ in range(40):
                    try:
                        urllib.request.urlopen(f'{NEMESIS_URL}/api/health', timeout=1)
                        print('[DASHBOARD] NEMESIS online', flush=True)
                        break
                    except Exception:
                        time.sleep(0.5)

            if action == 'end':
                names = [a['container'] for a in ATTACKERS]
                subprocess.run(['docker', 'stop', *names],
                               capture_output=True, text=True, timeout=30)
                print(f'[DASHBOARD] stopped attackers: {names}', flush=True)

            # Return current state so the UI updates immediately
            self._battle_state()
        except subprocess.TimeoutExpired:
            self._json_respond(500, {'error': f'{action} timed out'})
        except Exception as e:
            print(f'[DASHBOARD] battle {action} error: {e}', flush=True)
            self._json_respond(500, {'error': str(e)})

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
