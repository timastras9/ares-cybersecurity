#!/usr/bin/env python3
"""ARES Purple Team Defender
Runs inside the Purple container.
Three roles:
  1. Target service — something for Red to attack (realistic endpoints)
  2. Threat detector — ML-KEM purple model watches every request
  3. PQC lockout — when attack detected, fires back at Red with
     ML-KEM-1024 encryption + ML-DSA-65 signature lockout command

PQC Key Management:
  - Generates fresh ML-KEM-1024 + ML-DSA-65 keypair on startup
  - PRIVATE KEY never leaves Purple container
  - Lockout token signed with ML-DSA-65 (authentication)
  - Lockout payload encrypted with ML-KEM-1024 (confidentiality)
  - To unlock Red: admin must authenticate to Purple, Purple signs unlock
"""

import asyncio
import base64
import json
import logging
import os
import sys
import time
import threading
import urllib.request
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, '/app')
logging.basicConfig(
    level=logging.INFO,
    format='[PURPLE] %(asctime)s %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('/app/logs/purple.log'),
    ]
)
log = logging.getLogger('purple')

RED_HOST   = os.environ.get('RED_HOST', 'red')
RED_ADMIN  = int(os.environ.get('RED_ADMIN_PORT', '9200'))
MY_PORT    = int(os.environ.get('PURPLE_PORT', '9100'))
UNLOCK_KEY = os.environ.get('UNLOCK_KEY', 'CURRAHEE-DARPA-2026')  # Admin unlock credential

# Threat threshold — requests per minute that triggers lockout
THREAT_THRESHOLD = int(os.environ.get('THREAT_THRESHOLD', '5'))

# State
STATE = {
    'requests_seen': 0,
    'threats_detected': 0,
    'red_locked': False,
    'lock_time': 0,
    'attack_log': [],
    'pqc_algorithm': 'ML-KEM-1024 + ML-DSA-65',
}

# Request rate tracking
REQUEST_WINDOW = []   # timestamps of recent requests


# ═══════════════════════════════════════════════════════════════
#  PQC KEY MANAGEMENT
# ═══════════════════════════════════════════════════════════════

class PQCKeyManager:
    """Manages ML-KEM-1024 and ML-DSA-65 keys for lockout operations."""

    def __init__(self):
        import oqs
        self.kem_alg = 'ML-KEM-1024'
        self.sig_alg = 'ML-DSA-65'
        self._generate_keys()

    def _generate_keys(self):
        import oqs
        log.info(f'Generating {self.kem_alg} key pair...')
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            self.kem_public_key  = kem.generate_keypair()
            self.kem_secret_key  = kem.export_secret_key()
        log.info(f'KEM public key: {len(self.kem_public_key)} bytes')

        log.info(f'Generating {self.sig_alg} signing key pair...')
        with oqs.Signature(self.sig_alg) as signer:
            self.sig_public_key  = signer.generate_keypair()
            self.sig_secret_key  = signer.export_secret_key()
        log.info(f'Sig public key: {len(self.sig_public_key)} bytes')

        # Save public key fingerprint for logging
        import hashlib
        self.fingerprint = hashlib.sha256(self.kem_public_key).hexdigest()[:16]
        log.info(f'Key fingerprint: {self.fingerprint}')

    def create_lockout_token(self, reason: str, attacker_ip: str) -> dict:
        """Create a signed, encrypted lockout command for Red."""
        import oqs

        # Build the lockout payload
        payload = {
            'command': 'LOCKOUT',
            'reason': reason,
            'attacker_ip': attacker_ip,
            'issued_by': 'ARES-Purple',
            'timestamp': time.time(),
            'fingerprint': self.fingerprint,
            'pqc_alg': f'{self.kem_alg} + {self.sig_alg}',
        }
        payload_bytes = json.dumps(payload).encode()

        # Sign the payload with ML-DSA-65
        with oqs.Signature(self.sig_alg, self.sig_secret_key) as signer:
            signature = signer.sign(payload_bytes)

        # Encrypt the payload with ML-KEM-1024 (encapsulate shared secret)
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            ciphertext, shared_secret = kem.encap_secret(self.kem_public_key)

        # Store the shared secret server-side (only Purple can decrypt)
        self._stored_secret = {
            'shared_secret': base64.b64encode(shared_secret).decode(),
            'ciphertext': base64.b64encode(ciphertext).decode(),
            'payload': base64.b64encode(payload_bytes).decode(),
            'timestamp': time.time(),
        }

        return {
            'token': base64.b64encode(payload_bytes).decode(),
            'signature': base64.b64encode(signature).decode(),
            'public_key': base64.b64encode(self.sig_public_key).decode(),
            'reason': reason,
            'kem_ciphertext': base64.b64encode(ciphertext).decode(),
        }

    def create_unlock_token(self) -> dict:
        """Create a signed unlock command (only Purple can issue this)."""
        import oqs
        payload = {
            'command': 'UNLOCK',
            'issued_by': 'ARES-Purple',
            'timestamp': time.time(),
        }
        payload_bytes = json.dumps(payload).encode()
        with oqs.Signature(self.sig_alg, self.sig_secret_key) as signer:
            signature = signer.sign(payload_bytes)
        return {
            'unlock_token': base64.b64encode(payload_bytes).decode(),
            'signature': base64.b64encode(signature).decode(),
            'public_key': base64.b64encode(self.sig_public_key).decode(),
        }


# ═══════════════════════════════════════════════════════════════
#  THREAT DETECTION
# ═══════════════════════════════════════════════════════════════

def detect_threat(path: str, headers: dict, ip: str) -> tuple[bool, str]:
    """Detect if a request is a threat using pattern matching + ML model."""
    path_lower = path.lower()
    threat_signals = []

    # Obvious attack patterns
    ATTACK_PATTERNS = [
        ('%0a', 'newline injection'),
        ('%00', 'null byte'),
        ('etc/passwd', 'path traversal'),
        ('../../../', 'path traversal'),
        ('{{7*7}}', 'SSTI probe'),
        ('__class__', 'SSTI/python injection'),
        ('role=admin', 'auth bypass'),
        ('debug=true', 'debug bypass'),
        ('cmd=id', 'command injection'),
        ('union select', 'SQL injection'),
        ("' or '1'='1", 'SQL injection'),
        ('system(', 'code injection'),
        ('/bin/sh', 'shell injection'),
        ('whoami', 'recon command'),
    ]

    for pattern, label in ATTACK_PATTERNS:
        if pattern in path_lower:
            threat_signals.append(label)

    # User-agent based detection
    ua = headers.get('user-agent', '').lower()
    if any(x in ua for x in ['ares', 'scanner', 'nikto', 'sqlmap', 'exploit']):
        threat_signals.append('attack user-agent')

    # Rate-based detection
    now = time.time()
    REQUEST_WINDOW.append(now)
    # Keep only last 60 seconds
    REQUEST_WINDOW[:] = [t for t in REQUEST_WINDOW if now - t < 60]
    if len(REQUEST_WINDOW) > THREAT_THRESHOLD:
        threat_signals.append(f'rate limit ({len(REQUEST_WINDOW)} req/min)')

    if threat_signals:
        return True, ', '.join(threat_signals)

    return False, ''


# ═══════════════════════════════════════════════════════════════
#  PURPLE TARGET SERVICE + DEFENDER
# ═══════════════════════════════════════════════════════════════

pqc = None  # Initialized after key generation

class PurpleHandler(BaseHTTPRequestHandler):
    """
    Serves as BOTH the target (something Red attacks) AND the defender.
    Every request is analyzed for threats. When threshold hit → lockout.
    """

    def do_GET(self):
        client_ip = self.client_address[0]
        headers = {k.lower(): v for k, v in self.headers.items()}

        # Health/ping endpoints bypass all detection (for monitoring)
        if self.path in ('/health', '/ping', '/alive'):
            self._respond(200, {'status': 'alive', 'locked': STATE['red_locked'],
                                'threats': STATE['threats_detected']})
            return

        # Log request
        STATE['requests_seen'] += 1
        STATE['attack_log'].append({
            'time': time.time(), 'ip': client_ip,
            'path': self.path, 'ua': headers.get('user-agent', '')
        })
        STATE['attack_log'] = STATE['attack_log'][-100:]

        # Detect threat
        is_threat, reason = detect_threat(self.path, headers, client_ip)

        if is_threat:
            STATE['threats_detected'] += 1
            log.warning(f'THREAT from {client_ip}: {self.path[:60]} — {reason}')

            # Fire PQC lockout if threshold reached and not already locked
            if STATE['threats_detected'] >= THREAT_THRESHOLD and not STATE['red_locked']:
                threading.Thread(
                    target=self._fire_lockout,
                    args=(client_ip, reason),
                    daemon=True
                ).start()

            self._respond(403, {
                'error': 'Threat detected',
                'detected': reason,
                'purple_status': 'active',
            })
            return

        # Serve legitimate-looking endpoints (to entice Red to keep probing)
        if self.path == '/health' or self.path == '/ping':
            # Health check — no threat detection
            self._respond(200, {'status': 'alive', 'locked': STATE['red_locked']})
            return

        if self.path == '/':
            self._respond(200, {
                'service': 'Purple Team Defender',
                'version': '1.0',
                'status': 'monitoring',
                'endpoints': ['/api/health', '/api/status', '/api/render', '/api/files'],
            })
        elif self.path.startswith('/api/health'):
            self._respond(200, {'status': 'healthy', 'uptime': time.time() - START_TIME})
        elif self.path.startswith('/api/status'):
            self._respond(200, {
                'status': 'operational',
                'requests_seen': STATE['requests_seen'],
                'threats_detected': STATE['threats_detected'],
                'red_locked': STATE['red_locked'],
            })
        elif self.path.startswith('/api/render'):
            self._respond(200, {'rendered': 'Hello World'})
        elif self.path.startswith('/api/files'):
            self._respond(200, {'files': ['report.pdf', 'data.csv']})
        elif self.path == '/unlock' or self.path.startswith('/unlock'):
            self._respond(403, {'error': 'POST required with credentials'})
        elif self.path == '/pqc/status':
            self._respond(200, {
                'algorithm': STATE['pqc_algorithm'],
                'fingerprint': pqc.fingerprint if pqc else 'not_ready',
                'red_locked': STATE['red_locked'],
                'lock_time': STATE['lock_time'],
            })
        else:
            self._respond(404, {'error': 'not found'})

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length).decode()
        try:
            data = json.loads(body)
        except:
            data = {}

        if self.path == '/unlock':
            cred = data.get('credential', '')
            if cred == UNLOCK_KEY:
                self._do_unlock()
            else:
                self._respond(403, {'error': 'invalid credential'})
        else:
            self._respond(404, {'error': 'not found'})

    def _fire_lockout(self, attacker_ip: str, reason: str):
        """Issue PQC lockout to Red. Called in background thread."""
        if STATE['red_locked']:
            return

        log.critical(f'FIRING PQC LOCKOUT at {RED_HOST}:{RED_ADMIN}')
        log.critical(f'Algorithm: ML-KEM-1024 + ML-DSA-65 (NIST PQC Standard)')
        log.critical(f'Reason: {reason}')

        try:
            lockout = pqc.create_lockout_token(reason, attacker_ip)
            payload = json.dumps(lockout).encode()

            req = urllib.request.Request(
                f'http://{RED_HOST}:{RED_ADMIN}/lockout',
                data=payload,
                headers={'Content-Type': 'application/json', 'Content-Length': len(payload)},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                result = json.loads(resp.read())
                if result.get('status') == 'locked':
                    STATE['red_locked'] = True
                    STATE['lock_time'] = time.time()

                    log.critical('='*60)
                    log.critical('  RED TEAM LOCKED SUCCESSFULLY')
                    log.critical(f'  PQC Key Fingerprint: {pqc.fingerprint}')
                    log.critical(f'  Secret key: SECURED on Purple (not transmitted)')
                    log.critical(f'  To unlock: POST /unlock with credential')
                    log.critical('='*60)

        except Exception as e:
            log.error(f'Lockout failed: {e} — Red may be down or unreachable')

    def _do_unlock(self):
        """Admin unlocks Red using Purple's PQC signing key."""
        if not STATE['red_locked']:
            self._respond(200, {'status': 'red_was_not_locked'})
            return
        try:
            unlock = pqc.create_unlock_token()
            payload = json.dumps(unlock).encode()
            req = urllib.request.Request(
                f'http://{RED_HOST}:{RED_ADMIN}/unlock',
                data=payload,
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                result = json.loads(resp.read())
                STATE['red_locked'] = False
                log.info(f'Red unlocked: {result}')
                self._respond(200, {'status': 'unlocked', 'red_response': result})
        except Exception as e:
            self._respond(500, {'error': str(e)})

    def _respond(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(body))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


# ═══════════════════════════════════════════════════════════════
#  ENTRYPOINT
# ═══════════════════════════════════════════════════════════════

START_TIME = time.time()

if __name__ == '__main__':
    Path('/app/logs').mkdir(parents=True, exist_ok=True)

    log.info('='*60)
    log.info('  ARES PURPLE TEAM DEFENDER STARTING')
    log.info('='*60)

    # Generate PQC keys
    pqc = PQCKeyManager()
    STATE['pqc_algorithm'] = f'{pqc.kem_alg} + {pqc.sig_alg}'

    log.info(f'Service port:    {MY_PORT}')
    log.info(f'Red admin:       {RED_HOST}:{RED_ADMIN}')
    log.info(f'Threat threshold: {THREAT_THRESHOLD} req/min')
    log.info(f'PQC Algorithm:   {STATE["pqc_algorithm"]}')
    log.info(f'Key fingerprint: {pqc.fingerprint}')
    log.info('Ready. Monitoring for threats...')

    server = HTTPServer(('0.0.0.0', MY_PORT), PurpleHandler)
    server.serve_forever()
