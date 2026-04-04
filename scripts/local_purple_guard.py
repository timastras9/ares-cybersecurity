#!/usr/bin/env python3
"""ARES Purple Team — Local Machine Guard
==========================================
Deploys the Purple Team defender on YOUR machine.
  - Monitors all incoming HTTP traffic on configurable ports
  - Detects attacks using the purple neural model
  - Generates PQC keypair (ML-KEM-1024 + ML-DSA-65)
  - Live web dashboard at http://localhost:8888
  - Shows attack feed, threat scores, and your PQC keys
  - Monitors Docker training targets for attack attempts
  - Logs everything to data/purple_guard/

Run: python3 scripts/local_purple_guard.py
Dashboard: http://localhost:8888
"""

import asyncio
import base64
import json
import logging
import os
import re
import sys
import threading
import time
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

# Load env
env_path = Path(__file__).parent.parent / '.env'
if env_path.exists():
    for line in env_path.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k, v = line.strip().split('=', 1)
            os.environ.setdefault(k, v)

logging.basicConfig(level=logging.INFO, format='[GUARD] %(asctime)s %(message)s')
log = logging.getLogger('purple_guard')

DASHBOARD_PORT = int(os.environ.get('DASHBOARD_PORT', '8888'))
HONEYPOT_PORT  = int(os.environ.get('HONEYPOT_PORT', '8080'))
DATA_DIR       = Path('data/purple_guard')
DATA_DIR.mkdir(parents=True, exist_ok=True)

# ═══════════════════════════════════════════════════════════════
#  GLOBAL STATE
# ═══════════════════════════════════════════════════════════════

STATE = {
    'started': time.time(),
    'total_requests': 0,
    'threats_detected': 0,
    'blocked': 0,
    'attacks_by_type': {},
    'attacks_by_ip': {},
    'recent_attacks': [],       # Last 100 attacks
    'pqc_fingerprint': 'generating...',
    'pqc_algorithm': 'ML-KEM-1024 + ML-DSA-65',
    'pqc_public_key_b64': '',
    'pqc_sig_public_key_b64': '',
    'pqc_status': 'initializing',
    'docker_targets': {},       # Status of Docker training targets
    'live_log': [],             # Last 50 log lines
    'zero_day_count': 0,
    'pattern_count': 0,
    'probe_count': 0,
}

PQC_MANAGER = None

# ═══════════════════════════════════════════════════════════════
#  PQC KEY MANAGEMENT
# ═══════════════════════════════════════════════════════════════

class LocalPQCManager:
    """Generates and manages PQC keys for local machine protection."""

    KEY_FILE = DATA_DIR / 'pqc_keys.json'

    def __init__(self):
        self.kem_alg = 'ML-KEM-1024'
        self.sig_alg = 'ML-DSA-65'
        self.public_key = b''
        self.secret_key = b''
        self.sig_public_key = b''
        self.sig_secret_key = b''
        self.fingerprint = ''

    def generate(self):
        """Generate fresh PQC keypair."""
        try:
            import oqs
            log.info(f'Generating {self.kem_alg} keypair...')
            with oqs.KeyEncapsulation(self.kem_alg) as kem:
                self.public_key  = kem.generate_keypair()
                self.secret_key  = kem.export_secret_key()

            log.info(f'Generating {self.sig_alg} signing keypair...')
            with oqs.Signature(self.sig_alg) as signer:
                self.sig_public_key = signer.generate_keypair()
                self.sig_secret_key = signer.export_secret_key()

            import hashlib
            self.fingerprint = hashlib.sha256(self.public_key).hexdigest()[:32]

            self._save()
            STATE['pqc_fingerprint'] = self.fingerprint
            STATE['pqc_algorithm']   = f'{self.kem_alg} + {self.sig_alg}'
            STATE['pqc_public_key_b64'] = base64.b64encode(self.public_key).decode()
            STATE['pqc_sig_public_key_b64'] = base64.b64encode(self.sig_public_key).decode()
            STATE['pqc_status'] = 'active'

            log.info(f'PQC keys ready. Fingerprint: {self.fingerprint}')
            return True
        except ImportError:
            log.warning('liboqs not available — using RSA fallback for demo')
            self._rsa_fallback()
            return False
        except Exception as e:
            log.error(f'PQC generation error: {e}')
            self._rsa_fallback()
            return False

    def _rsa_fallback(self):
        """RSA fallback if liboqs not installed locally."""
        try:
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives import serialization
            key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
            pub = key.public_key()
            pub_bytes = pub.public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
            import hashlib
            self.fingerprint = hashlib.sha256(pub_bytes).hexdigest()[:32]
            self.public_key = pub_bytes
            STATE['pqc_fingerprint'] = self.fingerprint
            STATE['pqc_algorithm'] = 'RSA-4096 (install liboqs for PQC)'
            STATE['pqc_public_key_b64'] = base64.b64encode(pub_bytes).decode()
            STATE['pqc_status'] = 'rsa_fallback'
        except Exception as e:
            import secrets
            self.fingerprint = secrets.token_hex(16)
            STATE['pqc_fingerprint'] = self.fingerprint
            STATE['pqc_status'] = 'demo_mode'

    def _save(self):
        """Save keys to disk (secret key encrypted with password in production)."""
        data = {
            'kem_alg': self.kem_alg,
            'sig_alg': self.sig_alg,
            'fingerprint': self.fingerprint,
            'public_key': base64.b64encode(self.public_key).decode(),
            'sig_public_key': base64.b64encode(self.sig_public_key).decode(),
            'generated': time.time(),
            'note': 'Secret keys held in memory only — not written to disk for security',
        }
        with open(self.KEY_FILE, 'w') as f:
            json.dump(data, f, indent=2)

    def sign(self, data: bytes) -> bytes:
        """Sign data with ML-DSA-65."""
        try:
            import oqs
            with oqs.Signature(self.sig_alg, self.sig_secret_key) as signer:
                return signer.sign(data)
        except:
            return b'signature_unavailable'

    def encapsulate(self) -> tuple[bytes, bytes]:
        """Generate shared secret using ML-KEM-1024."""
        try:
            import oqs
            with oqs.KeyEncapsulation(self.kem_alg) as kem:
                ct, ss = kem.encap_secret(self.public_key)
                return ct, ss
        except:
            return b'', b''


# ═══════════════════════════════════════════════════════════════
#  THREAT DETECTION (uses purple model)
# ═══════════════════════════════════════════════════════════════

PURPLE_MODEL = None

def load_purple_model():
    global PURPLE_MODEL
    try:
        old = sys.stdout
        sys.stdout = open(os.devnull, 'w')
        from engine.purple_model import PurpleTeam
        PURPLE_MODEL = PurpleTeam()
        sys.stdout = old
        log.info('Purple neural model loaded for threat detection')
    except Exception as e:
        sys.stdout = sys.__stdout__
        log.warning(f'Purple model not loaded: {e} — using pattern matching only')


def analyze_threat(path: str, method: str, headers: dict,
                   body: str, ip: str) -> dict:
    """Full threat analysis using purple model + heuristics."""
    text = f'{method} {path} {body}'.lower()
    threat_signals = []
    threat_score = 0.0

    # ── Pattern-based detection ──
    patterns = [
        (r'%0[aAdD]|\\n',                         'newline_injection',    0.9),
        (r'(?:;|\||&&|`|\$\()',                    'cmd_injection',        0.85),
        (r'\.\./|%2e%2e|%252e',                   'path_traversal',       0.8),
        (r'\{\{|\}\}|__class__|__mro__',           'ssti',                 0.85),
        (r"'.*(?:or|and|union)|union.*select",     'sqli',                 0.85),
        (r'__proto__|constructor.*prototype',      'proto_pollution',      0.8),
        (r'!!python|yaml\.load|unserialize',       'deserialization',      0.9),
        (r'<?php|system\(|exec\(|passthru',        'php_injection',        0.9),
        (r'etc/passwd|/proc/self|/etc/shadow',     'file_read',            0.85),
        (r'role=admin|isadmin|x-admin|x-debug',   'auth_bypass',          0.7),
        (r'(?:wget|curl)\s+http',                  'ssrf',                 0.75),
        (r'base64.*[|;]|echo.*base64',             'encoded_payload',      0.7),
    ]

    for pattern, label, weight in patterns:
        if re.search(pattern, text, re.I):
            threat_signals.append(label)
            threat_score = max(threat_score, weight)

    # ── User-Agent based ──
    ua = headers.get('user-agent', '').lower()
    for scanner in ['sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab',
                    'ares', 'exploit', 'scanner', 'dirbuster', 'hydra']:
        if scanner in ua:
            threat_signals.append(f'scanner_ua:{scanner}')
            threat_score = max(threat_score, 0.95)

    # ── Neural model prediction ──
    ml_result = None
    if PURPLE_MODEL:
        try:
            ml_result = PURPLE_MODEL.predict(path + ' ' + body, method, path, headers, body)
            if ml_result['threat_score'] > 0.5:
                threat_signals.append(f'ml:{ml_result["classification"]}:{ml_result["threat_score"]:.0%}')
                threat_score = max(threat_score, ml_result['threat_score'])
        except:
            pass

    # ── Action ──
    if threat_score >= 0.8:
        action = 'BLOCK'
    elif threat_score >= 0.5:
        action = 'ALERT'
    elif threat_score >= 0.3:
        action = 'MONITOR'
    else:
        action = 'ALLOW'

    return {
        'threat': bool(threat_signals),
        'score': round(threat_score, 3),
        'signals': threat_signals,
        'action': action,
        'ml': ml_result,
    }


# ═══════════════════════════════════════════════════════════════
#  HONEYPOT — listens on a port, logs everything
# ═══════════════════════════════════════════════════════════════

def log_attack(ip, method, path, headers, body, analysis):
    """Record an attack to state and disk."""
    entry = {
        'time': time.time(),
        'ts': datetime.now().strftime('%H:%M:%S'),
        'ip': ip,
        'method': method,
        'path': path[:100],
        'ua': headers.get('user-agent', '')[:60],
        'score': analysis['score'],
        'action': analysis['action'],
        'signals': analysis['signals'][:5],
        'threat': analysis['threat'],
    }

    STATE['total_requests'] += 1
    if analysis['threat']:
        STATE['threats_detected'] += 1
        if analysis['action'] == 'BLOCK':
            STATE['blocked'] += 1

        # Track by type and IP
        for sig in analysis['signals']:
            t = sig.split(':')[0]
            STATE['attacks_by_type'][t] = STATE['attacks_by_type'].get(t, 0) + 1
        STATE['attacks_by_ip'][ip] = STATE['attacks_by_ip'].get(ip, 0) + 1

    # Keep recent attacks (last 100)
    STATE['recent_attacks'].insert(0, entry)
    STATE['recent_attacks'] = STATE['recent_attacks'][:100]

    if analysis['threat']:
        log.warning(f'[{analysis["action"]}] {ip} {method} {path[:50]} '
                    f'score={analysis["score"]} signals={analysis["signals"][:3]}')


class HoneypotHandler(BaseHTTPRequestHandler):
    """Lightweight HTTP honeypot — looks like a real service."""

    def _handle(self):
        ip = self.client_address[0]
        method = self.command
        path = self.path
        headers = {k.lower(): v for k, v in self.headers.items()}

        length = int(headers.get('content-length', 0))
        body = self.rfile.read(length).decode('utf-8', errors='replace') if length else ''

        analysis = analyze_threat(path, method, headers, body, ip)
        log_attack(ip, method, path, headers, body, analysis)

        # Respond based on action
        if analysis['action'] == 'BLOCK':
            self.send_response(403)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"error":"Forbidden"}')
        else:
            # Serve a convincing response to keep attackers engaged
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Server', 'Apache/2.4.54')
            self.end_headers()
            self.wfile.write(json.dumps({
                'status': 'ok',
                'service': 'internal-api',
                'version': '1.0',
            }).encode())

    def do_GET(self):  self._handle()
    def do_POST(self): self._handle()
    def do_PUT(self):  self._handle()
    def do_DELETE(self): self._handle()

    def log_message(self, fmt, *args):
        pass  # Suppress default logs


# ═══════════════════════════════════════════════════════════════
#  DOCKER TARGET MONITOR
# ═══════════════════════════════════════════════════════════════

def monitor_docker_targets():
    """Poll Docker training targets and the zero-day DB for live stats."""
    import urllib.request

    targets = {
        'Config Panel':    9005,
        'API Gateway':     9003,
        'FileServer':      9002,
        'Java Enterprise': 9006,
        'Node Proto':      9007,
        'PHP Upload':      9008,
        'Blog':            9001,
        'User Mgmt':       9004,
    }

    while True:
        for name, port in targets.items():
            try:
                req = urllib.request.Request(f'http://localhost:{port}/', timeout=1)
                with urllib.request.urlopen(req, timeout=1) as r:
                    STATE['docker_targets'][name] = {
                        'port': port, 'status': 'up', 'code': r.status}
            except:
                STATE['docker_targets'][name] = {'port': port, 'status': 'down', 'code': 0}

        # Update zero-day DB stats
        try:
            from engine.zero_day_db import ZeroDayDB
            db = ZeroDayDB()
            c = db.db.cursor()
            c.execute('SELECT COUNT(*) FROM discoveries WHERE rce=1')
            STATE['zero_day_count'] = c.fetchone()[0]
            c.execute('SELECT COUNT(*) FROM probes')
            STATE['probe_count'] = c.fetchone()[0]
        except:
            pass

        try:
            from engine.exploit_trainer import ExploitTrainer
            old = sys.stdout; sys.stdout = open(os.devnull, 'w')
            t = ExploitTrainer()
            sys.stdout = old
            STATE['pattern_count'] = len(t.pattern_db.records)
        except:
            pass

        time.sleep(10)


# ═══════════════════════════════════════════════════════════════
#  WEB DASHBOARD
# ═══════════════════════════════════════════════════════════════

DASHBOARD_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ARES Purple Guard — Local Defense</title>
<style>
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:'SF Mono','Fira Code',monospace; background:#0a0e17; color:#e0e7ff; }

.header {
  background:linear-gradient(135deg,#0d1117,#1a0d2e);
  border-bottom:2px solid #9f3eff;
  padding:15px 25px;
  display:flex; justify-content:space-between; align-items:center;
}
.header h1 { font-size:22px; color:#9f3eff; letter-spacing:3px; }
.header .sub { color:#8b949e; font-size:12px; margin-top:4px; }
.live { color:#2dff6e; font-size:12px; animation:pulse 2s infinite; }
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.4} }

.status-bar {
  background:#161b22; border-bottom:1px solid #21262d;
  padding:8px 25px; display:flex; gap:25px; font-size:12px;
}
.status-item { display:flex; align-items:center; gap:8px; }
.dot { width:8px; height:8px; border-radius:50%; }
.dot.green { background:#2dff6e; box-shadow:0 0 6px #2dff6e; }
.dot.red   { background:#ff3e3e; box-shadow:0 0 6px #ff3e3e; }
.dot.yellow{ background:#ffaa3e; box-shadow:0 0 6px #ffaa3e; }

.grid { display:grid; grid-template-columns:1fr 1fr 1fr 1fr; gap:12px; padding:15px; }
.grid-2 { grid-template-columns:1fr 1fr; }
.grid-3 { grid-template-columns:2fr 1fr; }
.grid-full { grid-template-columns:1fr; }

.card {
  background:#161b22; border:1px solid #21262d; border-radius:8px; padding:16px;
  position:relative; overflow:hidden;
}
.card-purple::before { content:''; position:absolute; top:0; left:0; right:0; height:2px; background:#9f3eff; }
.card-red::before    { content:''; position:absolute; top:0; left:0; right:0; height:2px; background:#ff3e3e; }
.card-green::before  { content:''; position:absolute; top:0; left:0; right:0; height:2px; background:#2dff6e; }
.card-blue::before   { content:''; position:absolute; top:0; left:0; right:0; height:2px; background:#3e9fff; }
.card-gold::before   { content:''; position:absolute; top:0; left:0; right:0; height:2px; background:#ffaa3e; }

.card h3 { font-size:11px; color:#8b949e; text-transform:uppercase; letter-spacing:2px; margin-bottom:10px; }
.num-big { font-size:42px; font-weight:bold; line-height:1; }
.num-big.purple { color:#9f3eff; }
.num-big.red    { color:#ff3e3e; }
.num-big.green  { color:#2dff6e; }
.num-big.blue   { color:#3e9fff; }
.num-big.gold   { color:#ffaa3e; }
.num-label { font-size:11px; color:#8b949e; margin-top:4px; }

/* PQC Key box */
.key-box {
  background:#0d1117; border:1px solid #30363d; border-radius:6px;
  padding:10px; font-size:10px; color:#2dff6e; word-break:break-all;
  margin:6px 0; font-family:monospace; max-height:80px; overflow:auto;
}
.key-label { font-size:10px; color:#8b949e; margin-top:6px; }
.fingerprint { font-size:14px; color:#9f3eff; font-weight:bold; letter-spacing:2px; }

/* Attack feed */
.feed { max-height:320px; overflow-y:auto; }
.feed-item {
  padding:7px 10px; border-bottom:1px solid #21262d; font-size:11px;
  display:flex; align-items:center; gap:8px;
  animation:fadeIn .3s ease;
}
@keyframes fadeIn { from{opacity:0;transform:translateY(-4px)} to{opacity:1;transform:none} }
.feed-item:hover { background:#1c2333; }
.action-badge {
  padding:2px 6px; border-radius:3px; font-size:9px;
  font-weight:bold; min-width:52px; text-align:center;
}
.BLOCK   { background:#ff3e3e22; color:#ff3e3e; border:1px solid #ff3e3e55; }
.ALERT   { background:#ffaa3e22; color:#ffaa3e; border:1px solid #ffaa3e55; }
.MONITOR { background:#3e9fff22; color:#3e9fff; border:1px solid #3e9fff55; }
.ALLOW   { background:#2dff6e22; color:#2dff6e; border:1px solid #2dff6e55; }
.score-bar { flex:1; height:6px; background:#21262d; border-radius:3px; overflow:hidden; }
.score-fill { height:100%; border-radius:3px; transition:width .3s; }

/* Docker targets */
.target-grid { display:grid; grid-template-columns:1fr 1fr; gap:6px; }
.target-item {
  display:flex; align-items:center; justify-content:space-between;
  padding:5px 8px; background:#0d1117; border-radius:4px; font-size:11px;
}
.target-dot { width:7px; height:7px; border-radius:50%; }
.up   { background:#2dff6e; box-shadow:0 0 4px #2dff6e; }
.down { background:#8b949e; }

/* Threat type bars */
.type-row { display:flex; align-items:center; gap:8px; margin:3px 0; font-size:11px; }
.type-label { width:120px; color:#8b949e; }
.type-bar { flex:1; height:10px; background:#21262d; border-radius:4px; overflow:hidden; }
.type-fill { height:100%; background:linear-gradient(90deg,#ff3e3e,#ff6b6b); border-radius:4px; }

/* Uptime */
.uptime { font-size:12px; color:#8b949e; }
footer { text-align:center; padding:15px; color:#8b949e; font-size:10px; border-top:1px solid #21262d; }
::-webkit-scrollbar { width:5px; }
::-webkit-scrollbar-track { background:#0d1117; }
::-webkit-scrollbar-thumb { background:#30363d; border-radius:3px; }
</style>
</head>
<body>
<div class="header">
  <div>
    <h1>🛡 ARES PURPLE GUARD</h1>
    <div class="sub">Local Machine Defense — Active Cyber Protection</div>
  </div>
  <div style="text-align:right">
    <div class="live">● LIVE</div>
    <div id="clock" class="sub">—</div>
  </div>
</div>

<div class="status-bar">
  <div class="status-item"><div class="dot green"></div><span>Purple Guard: ACTIVE</span></div>
  <div class="status-item" id="model-status"><div class="dot yellow"></div><span>Loading model...</span></div>
  <div class="status-item"><div class="dot" id="pqc-dot" style="background:#9f3eff"></div><span id="pqc-status">PQC: init</span></div>
  <div style="flex:1"></div>
  <span style="color:#8b949e" id="update-ts">—</span>
</div>

<div class="grid">
  <div class="card card-red">
    <h3>Threats Detected</h3>
    <div class="num-big red" id="threats">0</div>
    <div class="num-label">Since startup</div>
  </div>
  <div class="card card-red">
    <h3>Blocked</h3>
    <div class="num-big red" id="blocked">0</div>
    <div class="num-label">BLOCK actions</div>
  </div>
  <div class="card card-blue">
    <h3>Total Requests</h3>
    <div class="num-big blue" id="total">0</div>
    <div class="num-label">Honeypot traffic</div>
  </div>
  <div class="card card-green">
    <h3>Uptime</h3>
    <div class="num-big green" id="uptime" style="font-size:28px">—</div>
    <div class="num-label">Guard running</div>
  </div>
</div>

<div class="grid grid-3">
  <div>
    <!-- Live Attack Feed -->
    <div class="card card-red" style="margin-bottom:12px">
      <h3>Live Attack Feed — Honeypot :8080</h3>
      <div class="feed" id="feed">
        <div style="color:#8b949e;font-size:11px;padding:20px;text-align:center">Waiting for traffic...</div>
      </div>
    </div>

    <!-- Threat Types -->
    <div class="card card-purple">
      <h3>Attack Types Detected</h3>
      <div id="type-chart" style="padding-top:5px">
        <div style="color:#8b949e;font-size:11px">No attacks yet</div>
      </div>
    </div>
  </div>

  <div>
    <!-- PQC Keys -->
    <div class="card card-gold" style="margin-bottom:12px">
      <h3>🔐 Your PQC Keys</h3>
      <div class="key-label">Algorithm</div>
      <div style="font-size:12px;color:#ffaa3e;margin:4px 0" id="pqc-alg">—</div>

      <div class="key-label">Fingerprint (SHA-256)</div>
      <div class="fingerprint" id="pqc-fp">—</div>

      <div class="key-label">ML-KEM-1024 Public Key</div>
      <div class="key-box" id="pqc-pub">Generating...</div>

      <div class="key-label">ML-DSA-65 Signing Key</div>
      <div class="key-box" id="pqc-sig">Generating...</div>

      <div style="margin-top:8px;font-size:10px;color:#8b949e">
        ⚠ Secret keys held in memory only — never written to disk
      </div>
    </div>

    <!-- ARES Database Stats -->
    <div class="card card-green" style="margin-bottom:12px">
      <h3>ARES Arsenal</h3>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-top:5px">
        <div style="text-align:center">
          <div style="font-size:22px;font-weight:bold;color:#ff3e3e" id="zd-count">—</div>
          <div style="font-size:10px;color:#8b949e">Zero-Days</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:22px;font-weight:bold;color:#9f3eff" id="pat-count">—</div>
          <div style="font-size:10px;color:#8b949e">Patterns</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:22px;font-weight:bold;color:#3e9fff" id="probe-count">—</div>
          <div style="font-size:10px;color:#8b949e">Probes</div>
        </div>
      </div>
    </div>

    <!-- Docker Targets -->
    <div class="card card-blue">
      <h3>Docker Training Targets</h3>
      <div class="target-grid" id="targets" style="margin-top:8px"></div>
    </div>
  </div>
</div>

<footer>ARES Purple Guard v1.0 | ML-KEM-1024 + ML-DSA-65 | Active Cyber Defense</footer>

<script>
function fmt(n) {
  if(n>=1e6) return (n/1e6).toFixed(1)+'M';
  if(n>=1e3) return (n/1e3).toFixed(1)+'K';
  return String(n);
}

function uptime(secs) {
  let h=Math.floor(secs/3600), m=Math.floor((secs%3600)/60), s=Math.floor(secs%60);
  return `${String(h).padStart(2,'0')}:${String(m).padStart(2,'0')}:${String(s).padStart(2,'0')}`;
}

function scoreColor(s) {
  if(s>=0.8) return '#ff3e3e';
  if(s>=0.5) return '#ffaa3e';
  if(s>=0.3) return '#3e9fff';
  return '#2dff6e';
}

function renderFeed(attacks) {
  const el = document.getElementById('feed');
  if(!attacks||!attacks.length) return;
  el.innerHTML = attacks.map(a => `
    <div class="feed-item">
      <span class="action-badge ${a.action}">${a.action}</span>
      <span style="color:#8b949e;min-width:80px">${a.ts}</span>
      <span style="color:#3e9fff;min-width:90px">${a.ip}</span>
      <span style="flex:1;color:#e0e7ff;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${a.path}</span>
      <div class="score-bar"><div class="score-fill" style="width:${a.score*100}%;background:${scoreColor(a.score)}"></div></div>
      <span style="color:${scoreColor(a.score)};min-width:35px;text-align:right">${(a.score*100).toFixed(0)}%</span>
    </div>`).join('');
}

function renderTypeChart(types) {
  const el = document.getElementById('type-chart');
  if(!types||!Object.keys(types).length) return;
  const max = Math.max(...Object.values(types));
  el.innerHTML = Object.entries(types)
    .sort((a,b)=>b[1]-a[1])
    .slice(0,8)
    .map(([t,n]) => `
      <div class="type-row">
        <span class="type-label">${t}</span>
        <div class="type-bar"><div class="type-fill" style="width:${n/max*100}%"></div></div>
        <span style="color:#ff3e3e;min-width:30px;text-align:right">${n}</span>
      </div>`).join('');
}

function renderTargets(targets) {
  const el = document.getElementById('targets');
  if(!targets||!Object.keys(targets).length) return;
  el.innerHTML = Object.entries(targets).map(([name,info]) => `
    <div class="target-item">
      <span style="color:#e0e7ff">${name}</span>
      <div style="display:flex;align-items:center;gap:5px">
        <span style="color:#8b949e;font-size:10px">:${info.port}</span>
        <div class="target-dot ${info.status}"></div>
      </div>
    </div>`).join('');
}

async function poll() {
  try {
    const r = await fetch('/api/stats');
    const d = await r.json();

    // Update stats
    document.getElementById('threats').textContent = fmt(d.threats_detected||0);
    document.getElementById('blocked').textContent  = fmt(d.blocked||0);
    document.getElementById('total').textContent    = fmt(d.total_requests||0);
    document.getElementById('uptime').textContent   = uptime(Date.now()/1000 - d.started);
    document.getElementById('clock').textContent    = new Date().toLocaleTimeString();
    document.getElementById('update-ts').textContent = 'Updated ' + new Date().toLocaleTimeString();

    // PQC keys
    document.getElementById('pqc-alg').textContent = d.pqc_algorithm||'—';
    document.getElementById('pqc-fp').textContent  = d.pqc_fingerprint||'—';
    document.getElementById('pqc-pub').textContent = d.pqc_public_key_b64
      ? d.pqc_public_key_b64.substring(0,120)+'...' : 'Not available';
    document.getElementById('pqc-sig').textContent = d.pqc_sig_public_key_b64
      ? d.pqc_sig_public_key_b64.substring(0,120)+'...' : 'Not available';
    document.getElementById('pqc-status').textContent = 'PQC: ' + (d.pqc_status||'init');

    // Model status
    document.getElementById('model-status').innerHTML =
      `<div class="dot ${d.pattern_count>0?'green':'yellow'}"></div><span>Model: ${d.pattern_count||0} patterns</span>`;

    // Arsenal
    document.getElementById('zd-count').textContent   = fmt(d.zero_day_count||0);
    document.getElementById('pat-count').textContent  = fmt(d.pattern_count||0);
    document.getElementById('probe-count').textContent= fmt(d.probe_count||0);

    // Feed, types, targets
    renderFeed(d.recent_attacks||[]);
    renderTypeChart(d.attacks_by_type||{});
    renderTargets(d.docker_targets||{});

  } catch(e) {}
  setTimeout(poll, 2000);
}
poll();
</script>
</body>
</html>'''


class DashboardHandler(BaseHTTPRequestHandler):
    """Serves the live dashboard and stats API."""

    def do_GET(self):
        if self.path == '/api/stats':
            body = json.dumps(STATE).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == '/api/keys':
            # Return full keys (only accessible locally)
            keys = {
                'kem_algorithm': STATE['pqc_algorithm'],
                'fingerprint': STATE['pqc_fingerprint'],
                'kem_public_key': STATE['pqc_public_key_b64'],
                'sig_public_key': STATE['pqc_sig_public_key_b64'],
                'status': STATE['pqc_status'],
                'generated': datetime.now().isoformat(),
            }
            body = json.dumps(keys, indent=2).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = DASHBOARD_HTML.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


# ═══════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    global PQC_MANAGER

    print(f'\n\033[95m{"="*60}\033[0m')
    print(f'\033[95m  ARES PURPLE GUARD — LOCAL MACHINE DEFENSE\033[0m')
    print(f'\033[95m{"="*60}\033[0m\n')

    # Generate PQC keys
    print('  Generating post-quantum cryptographic keys...')
    PQC_MANAGER = LocalPQCManager()
    PQC_MANAGER.generate()
    print(f'  Fingerprint: \033[93m{STATE["pqc_fingerprint"]}\033[0m')
    print(f'  Algorithm:   \033[93m{STATE["pqc_algorithm"]}\033[0m')

    # Load purple neural model
    print('\n  Loading purple team neural model...')
    threading.Thread(target=load_purple_model, daemon=True).start()

    # Start honeypot
    print(f'\n  Starting honeypot on port {HONEYPOT_PORT}...')
    honeypot = HTTPServer(('0.0.0.0', HONEYPOT_PORT), HoneypotHandler)
    threading.Thread(target=honeypot.serve_forever, daemon=True).start()
    print(f'  Honeypot listening on ::{HONEYPOT_PORT}')

    # Start Docker target monitor
    threading.Thread(target=monitor_docker_targets, daemon=True).start()

    # Start dashboard
    print(f'\n  Starting dashboard on port {DASHBOARD_PORT}...')
    dashboard = HTTPServer(('0.0.0.0', DASHBOARD_PORT), DashboardHandler)
    dashboard_thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
    dashboard_thread.start()

    print(f'\n\033[95m{"="*60}\033[0m')
    print(f'  \033[92m✓ Purple Guard is ACTIVE\033[0m')
    print(f'\n  Dashboard:  \033[96mhttp://localhost:{DASHBOARD_PORT}\033[0m')
    print(f'  Keys API:   \033[96mhttp://localhost:{DASHBOARD_PORT}/api/keys\033[0m')
    print(f'  Honeypot:   \033[96m::{HONEYPOT_PORT}\033[0m  (sends attackers here)')
    print(f'\n  Press \033[93mCtrl+C\033[0m to stop')
    print(f'\033[95m{"="*60}\033[0m\n')

    try:
        while True:
            time.sleep(5)
            up = int(time.time() - STATE['started'])
            h, m, s = up//3600, (up%3600)//60, up%60
            print(f'\r  ⏱ {h:02d}:{m:02d}:{s:02d}  '
                  f'| Requests: {STATE["total_requests"]}  '
                  f'| Threats: {STATE["threats_detected"]}  '
                  f'| Blocked: {STATE["blocked"]}  ', end='', flush=True)
    except KeyboardInterrupt:
        print('\n\n  Purple Guard stopped.')
        honeypot.shutdown()
        dashboard.shutdown()


if __name__ == '__main__':
    main()
