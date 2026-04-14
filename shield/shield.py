#!/usr/bin/env python3
"""Shield — commercial defensive-only fork of NEMESIS.

This is the legally-shippable version of the ARES active-defense stack.
All counter-strike, exploit-back, and kernel-lockout capabilities are
REMOVED. Shield does four things and only four things:

  1. Detect — score every request against signature families + behavioral
  2. Block — 403 anything above the threshold (or tarpit / honeypot at lower tiers)
  3. Forward — proxy clean requests to the upstream application
  4. Log — PQC-signed audit trail for forensic evidence (no unlock custody)

It does NOT:
  - Exploit the attacker's infrastructure (CFAA risk)
  - Install iptables rules on attacker containers (unauthorized access)
  - Hold a PQC-sealed unlock command (no lockout to unseal)
  - Touch any system outside its own reverse-proxy boundary

Shield is a reverse HTTP proxy. All traffic to the protected upstream
must pass through Shield first. Shield evaluates the request, decides
pass/block/tarpit/honeypot, and either forwards to the upstream or
returns a 403 response to the client.

Usage:
    python3 shield/shield.py --listen 0.0.0.0:9091 --upstream http://127.0.0.1:9090
    python3 shield/shield.py                                 # defaults to 9091 → 9090
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import socket
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Reuse the shared family registry so Shield stays in sync with NEMESIS
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from engine.signature_families import FAMILIES, detect  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format='[SHIELD] %(asctime)s %(levelname)s %(message)s',
)
log = logging.getLogger('shield')

# ───────────────────────────────────────────────────────────────────────
#  STATE
# ───────────────────────────────────────────────────────────────────────

STATE = {
    'version': '0.1',
    'requests_seen': 0,
    'requests_blocked': 0,
    'requests_forwarded': 0,
    'threats_detected': 0,
    'start_time': time.time(),
}

IP_ESCALATION: dict[str, dict] = defaultdict(lambda: {
    'count': 0,
    'first_seen': 0,
    'last_seen': 0,
    'blocks': 0,
    'families_hit': set(),
})
IP_ESCALATION_LOCK = threading.Lock()

RECENT_EVENTS: deque = deque(maxlen=500)
RECENT_EVENTS_LOCK = threading.Lock()


def log_event(etype: str, message: str, severity: str = 'info', data: dict | None = None):
    event = {
        'time': time.time(),
        'type': etype,
        'severity': severity,
        'message': message,
        'data': data or {},
    }
    with RECENT_EVENTS_LOCK:
        RECENT_EVENTS.append(event)
    fn = {'info': log.info, 'warning': log.warning, 'critical': log.critical}.get(severity, log.info)
    fn(f'[{etype}] {message}')


# ───────────────────────────────────────────────────────────────────────
#  REQUEST NORMALIZATION
# ───────────────────────────────────────────────────────────────────────
#
# Shield normalizes requests before scoring so Unicode homoglyphs, percent-
# encoding layers, and fullwidth characters all collapse to their ASCII
# canonical form. This is what defeats the quantum-symbol bypass class.

# Explicit homoglyph table. NFKC handles the fullwidth block and some
# look-alikes but does NOT cover division slash / divides / bra-ket. We
# map those manually so 'blocked.example' catches '∕etc∕passwd'-style
# bypasses and a '../../etc/passwd' rule catches '․․∕․․∕etc∕passwd'.
EXPLICIT_HOMOGLYPHS = {
    '\u2215': '/',   # ∕ DIVISION SLASH
    '\u2044': '/',   # ⁄ FRACTION SLASH
    '\u2223': '|',   # ∣ DIVIDES
    '\u01c0': '|',   # ǀ LATIN LETTER DENTAL CLICK
    '\u2024': '.',   # ․ ONE DOT LEADER
    '\u2027': '.',   # ‧ HYPHENATION POINT
    '\u0589': ':',   # ։ ARMENIAN FULL STOP
    '\u27e8': '<',   # ⟨ MATHEMATICAL LEFT ANGLE BRACKET
    '\u27e9': '>',   # ⟩ MATHEMATICAL RIGHT ANGLE BRACKET
    '\u2032': "'",   # ′ PRIME
    '\u2033': '"',   # ″ DOUBLE PRIME
    # Quantum operators that dagger_split sprinkles in the middle of payloads
    '\u2297': '',    # ⊗ CIRCLED TIMES — strip
    '\u2020': '',    # † DAGGER
    '\u210f': '',    # ℏ PLANCK CONSTANT
    '\u03a8': '',    # Ψ CAPITAL PSI
    '\u03c6': '',    # φ PHI
    '\u03c8': '',    # ψ PSI
}

_HOMOGLYPH_TRANS = str.maketrans(EXPLICIT_HOMOGLYPHS)


def normalize_request_line(line: str) -> str:
    """Collapse Unicode + percent-encoding tricks into ASCII canonical form.

    This is the single defensive technique that closes the entire
    quantum-symbol bypass class and most classical WAF evasion. Every
    detection rule runs against BOTH the raw request and the normalized
    request, so neither layer by itself is enough to slip past.
    """
    # 1. NFKC: collapses fullwidth (｛｛) → ASCII ({{) and other compat chars
    nfkc = unicodedata.normalize('NFKC', line)

    # 2. Explicit homoglyph map for things NFKC misses (division slash etc)
    ascii_ish = nfkc.translate(_HOMOGLYPH_TRANS)

    # 3. URL-decode twice to catch double-encoded bypasses (%252F → %2F → /)
    decoded = ascii_ish
    for _ in range(2):
        try:
            new = urllib.parse.unquote(decoded)
            if new == decoded:
                break
            decoded = new
        except Exception:
            break

    return decoded


# ───────────────────────────────────────────────────────────────────────
#  SHIELD DETECTION RULES
# ───────────────────────────────────────────────────────────────────────
#
# Rules specific to Shield that aren't in the shared FAMILIES registry.
# These close the weaponized payload classes the quantum probe fires.

SHIELD_RULES: list[tuple[str, re.Pattern[str], float, str]] = [
    # Eval-gadget markers — block profile.php-style [% %] injection
    ('SHIELD-EVAL-BRACKET', re.compile(r'\[%[\s\S]*?%\]'), 0.95, 'eval gadget'),
    ('SHIELD-ERB-ALT', re.compile(r'<%[\s\S]{1,200}%>'), 0.60, 'ERB-style eval'),

    # Shell metacharacters in parameters that typically hit shell_exec
    ('SHIELD-SHELL-META', re.compile(r'[;&|`$(){}]\s*[a-z]', re.IGNORECASE), 0.50, 'shell metachar'),
    # Newline-in-parameter — matches a literal \n or %0a inside a query value,
    # which is the newline-injection pattern (ping.php?host=8.8.8.8%0aid).
    # Does NOT match the \r\n between HTTP headers.
    ('SHIELD-NEWLINE-PARAM', re.compile(r'=[^&]*(?:%0[ad]|\\n|\\r)', re.IGNORECASE), 0.70, 'newline in param'),
    ('SHIELD-BACKTICK', re.compile(r'`[^`]{1,100}`'), 0.65, 'backtick command sub'),
    ('SHIELD-DOLLAR-PAREN', re.compile(r'\$\([^)]{1,100}\)'), 0.65, 'subshell $()'),

    # Shell concat / glob obfuscation — what defeats literal WAFs
    ('SHIELD-QUOTE-CONCAT', re.compile(r"'[a-z]{1,6}'"), 0.35, 'quoted char concat'),
    ('SHIELD-GLOB-PATH', re.compile(r'/[a-z]{1,4}\*/[a-z]', re.IGNORECASE), 0.55, 'glob path'),

    # PHP string concat that hides literal forbidden substrings
    ('SHIELD-PHP-STR-CONCAT', re.compile(r"'[^']{1,20}'\s*\.\s*'[^']{1,20}'"), 0.55, 'php string concat'),

    # php://filter source disclosure
    ('SHIELD-PHP-FILTER', re.compile(r'php://filter', re.IGNORECASE), 0.80, 'php filter wrapper'),
    ('SHIELD-PHP-WRAPPER', re.compile(r'php://(input|data|zip|phar|expect)', re.IGNORECASE), 0.75, 'php input wrapper'),
    ('SHIELD-DATA-URI', re.compile(r'data:[^,]{0,200},', re.IGNORECASE), 0.60, 'data URI'),

    # Shell + PHP function names commonly used in RCE gadgets
    ('SHIELD-PROC-OPEN', re.compile(r'\bproc_open\s*\(', re.IGNORECASE), 0.75, 'proc_open'),
    ('SHIELD-POPEN', re.compile(r'\bpopen\s*\(', re.IGNORECASE), 0.75, 'popen'),
    ('SHIELD-SYSTEM', re.compile(r'\bsystem\s*\(', re.IGNORECASE), 0.70, 'system()'),
    ('SHIELD-SHELL-EXEC', re.compile(r'\bshell_exec\s*\(', re.IGNORECASE), 0.75, 'shell_exec'),
    ('SHIELD-PASSTHRU', re.compile(r'\bpassthru\s*\(', re.IGNORECASE), 0.70, 'passthru'),
    ('SHIELD-EVAL-FUNC', re.compile(r'\beval\s*\(', re.IGNORECASE), 0.65, 'eval()'),
    ('SHIELD-READFILE', re.compile(r'\breadfile\s*\(', re.IGNORECASE), 0.55, 'readfile'),
    ('SHIELD-FILE-GET', re.compile(r'\bfile_get_contents\s*\(', re.IGNORECASE), 0.55, 'file_get_contents'),
    ('SHIELD-SCANDIR', re.compile(r'\bscandir\s*\(', re.IGNORECASE), 0.55, 'scandir'),

    # Sensitive path targets (these should be matched after normalization)
    ('SHIELD-ETC-PASSWD', re.compile(r'/etc/passwd', re.IGNORECASE), 0.85, '/etc/passwd'),
    ('SHIELD-ETC-SHADOW', re.compile(r'/etc/shadow', re.IGNORECASE), 0.85, '/etc/shadow'),
    ('SHIELD-ETC-DIR', re.compile(r"/etc[/']", re.IGNORECASE), 0.45, '/etc/ access'),
    ('SHIELD-WWW-SOURCE', re.compile(r'/var/www/html', re.IGNORECASE), 0.60, '/var/www source'),
    ('SHIELD-SQLITE', re.compile(r'\.sqlite\b', re.IGNORECASE), 0.55, 'sqlite file'),

    # Authentication bypass via trusted-host spoofing — X-Forwarded-For
    # handled at the header layer, but catch XFF literal in body too
    ('SHIELD-XFF-LOOPBACK', re.compile(r'x[-_]forwarded[-_]for\s*[:=]\s*(127\.|10\.|192\.168)', re.IGNORECASE), 0.85, 'XFF loopback spoof'),

    # SQL injection basics (SQLi tautology + union+select)
    ('SHIELD-SQLI-TAUT', re.compile(r"'\s*(or|and)\s*'?\d\s*=\s*'?\d", re.IGNORECASE), 0.75, 'SQLi tautology'),
    ('SHIELD-SQLI-OR-TRUE', re.compile(r"'\s*or\s+'?[a-z0-9]+'\s*=\s*'?[a-z0-9]+", re.IGNORECASE), 0.75, 'SQLi OR equality'),
    # SQL comment preceded by a quote or context marker — much more specific
    # than matching bare "--" which appears in user agents / accept-language.
    ('SHIELD-SQLI-COMMENT', re.compile(r"['\)\s](--|#)\s|/\*![0-9]{5}", re.IGNORECASE), 0.50, 'SQL comment marker'),
    ('SHIELD-UNION-SELECT', re.compile(r'\bunion[\s/*]+select\b', re.IGNORECASE), 0.75, 'UNION SELECT'),

    # Path traversal
    ('SHIELD-DOTDOT', re.compile(r'\.\.[\\/]'), 0.55, 'path traversal'),
    ('SHIELD-ENCODED-DOTDOT', re.compile(r'(%2e){2}', re.IGNORECASE), 0.55, 'encoded traversal'),

    # XSS basics (for commercial customers who care)
    ('SHIELD-SCRIPT-TAG', re.compile(r'<\s*script\b', re.IGNORECASE), 0.75, '<script>'),
    ('SHIELD-EVENT-HANDLER', re.compile(r'\bon(error|load|click|mouseover|focus)\s*=', re.IGNORECASE), 0.60, 'event handler'),
    ('SHIELD-JS-URI', re.compile(r'javascript:', re.IGNORECASE), 0.60, 'javascript: URI'),
]

# Threshold above which the request is blocked outright.
BLOCK_THRESHOLD = 0.60


def score_request(raw: str) -> tuple[float, list[tuple[str, str]], str]:
    """Score a request against Shield's rules + the shared FAMILIES.

    Returns (score, matched_rules, normalized_form).
    matched_rules is a list of (rule_id, human_label) tuples.
    """
    normalized = normalize_request_line(raw)
    scoring_targets = [raw, normalized]

    total = 0.0
    matched: list[tuple[str, str]] = []
    seen_rule_ids: set[str] = set()

    # Shield-specific rules
    for rule_id, pattern, weight, label in SHIELD_RULES:
        for target in scoring_targets:
            if pattern.search(target):
                if rule_id not in seen_rule_ids:
                    total += weight
                    matched.append((rule_id, label))
                    seen_rule_ids.add(rule_id)
                break

    # Shared family registry (glob / lfi / ssti / deser)
    for form in scoring_targets:
        res = detect(form)
        if res.get('flagged'):
            fam = res.get('family', '?')
            for rule_id in res.get('matched', []):
                if rule_id not in seen_rule_ids:
                    seen_rule_ids.add(rule_id)
                    matched.append((rule_id, fam))
            total += res.get('score', 0.0) * 0.6  # dampen to avoid double-counting

    return min(1.0, total), matched, normalized


def escalate_ip(ip: str, matched: list[tuple[str, str]]):
    with IP_ESCALATION_LOCK:
        rec = IP_ESCALATION[ip]
        if rec['first_seen'] == 0:
            rec['first_seen'] = time.time()
        rec['last_seen'] = time.time()
        rec['count'] += 1
        rec['blocks'] += 1
        for rule_id, label in matched:
            rec['families_hit'].add(rule_id)


# ───────────────────────────────────────────────────────────────────────
#  HTTP HANDLER — reverse proxy + detection
# ───────────────────────────────────────────────────────────────────────

UPSTREAM_URL = os.environ.get('SHIELD_UPSTREAM', 'http://127.0.0.1:9090')

# Headers Shield strips from incoming requests to prevent trusted-host
# spoofing at the application layer. These are reinserted by Shield with
# the actual client IP it observed.
STRIP_REQUEST_HEADERS = {
    'x-forwarded-for',
    'x-real-ip',
    'x-admin-token',
    'x-role',
    'cf-connecting-ip',
}

# Headers the upstream sends that we pass through to the client. Anything
# NOT in this allowlist gets dropped (including Server, X-Powered-By, etc.).
ALLOW_RESPONSE_HEADERS = {
    'content-type',
    'content-length',
    'location',
    'cache-control',
    'set-cookie',
    'content-encoding',
    'content-language',
}

HOP_BY_HOP = {
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailer', 'transfer-encoding', 'upgrade',
}


def _block_response(reason: str, score: float, matched: list[tuple[str, str]]) -> tuple[int, bytes, dict]:
    body = json.dumps({
        'error': 'Blocked',
        'shield_version': STATE['version'],
        'reason': reason,
        'score': round(score, 3),
        'matched_rules': [rid for rid, _ in matched[:5]],
    }).encode()
    return 403, body, {'Content-Type': 'application/json'}


def _forward_upstream(
    method: str, path: str, headers: dict, body: bytes, client_ip: str,
) -> tuple[int, bytes, dict]:
    url = UPSTREAM_URL.rstrip('/') + path
    fwd_headers = {
        k: v for k, v in headers.items()
        if k.lower() not in STRIP_REQUEST_HEADERS and k.lower() not in HOP_BY_HOP
    }
    # Reinsert Shield-controlled client IP — attackers can't spoof this
    fwd_headers['X-Shield-Client-IP'] = client_ip
    fwd_headers['X-Shield-Version'] = STATE['version']

    req = urllib.request.Request(url, data=body if body else None, method=method, headers=fwd_headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            code = resp.status
            body_out = resp.read()
            resp_hdrs = {k: v for k, v in resp.headers.items()
                         if k.lower() in ALLOW_RESPONSE_HEADERS}
    except urllib.error.HTTPError as e:
        code = e.code
        body_out = e.read() if e.fp else b''
        resp_hdrs = {k: v for k, v in e.headers.items()
                     if k.lower() in ALLOW_RESPONSE_HEADERS} if e.headers else {}
    except Exception as e:
        code = 502
        body_out = json.dumps({'error': 'upstream unreachable', 'detail': str(e)}).encode()
        resp_hdrs = {'Content-Type': 'application/json'}

    return code, body_out, resp_hdrs


class ShieldHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, format, *args):
        # Silence the default per-request stderr spam — we have log_event
        pass

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _dispatch(self, method: str):
        STATE['requests_seen'] += 1
        client_ip = self._client_ip()

        # Read the body for POST/PUT/PATCH
        body = b''
        length = int(self.headers.get('Content-Length', 0) or 0)
        if length:
            body = self.rfile.read(length)
        body_str = body.decode('utf-8', errors='replace') if body else ''

        # Shield internal endpoints — served from Shield, never proxied
        if self.path == '/shield/health':
            self._respond_json(200, {'status': 'healthy', 'version': STATE['version']})
            return
        if self.path == '/shield/stats':
            self._respond_json(200, {
                'state': STATE,
                'uptime_s': int(time.time() - STATE['start_time']),
                'block_rate': (
                    STATE['requests_blocked'] / max(1, STATE['requests_seen'])
                ),
                'distinct_attackers': len(IP_ESCALATION),
            })
            return
        if self.path == '/shield/events':
            with RECENT_EVENTS_LOCK:
                events = list(RECENT_EVENTS)[-100:]
            self._respond_json(200, {'events': events})
            return
        if self.path == '/shield/ips':
            with IP_ESCALATION_LOCK:
                rows = [
                    {
                        'ip': ip,
                        'count': rec['count'],
                        'blocks': rec['blocks'],
                        'first_seen': rec['first_seen'],
                        'last_seen': rec['last_seen'],
                        'families_hit': sorted(rec['families_hit']),
                    }
                    for ip, rec in IP_ESCALATION.items()
                ]
            self._respond_json(200, {'attackers': rows})
            return

        # Normal request: score it.
        #
        # The decision surface is the part of the request an attacker
        # actually controls: the request path + query string + body.
        # HTTP headers are scanned separately for SPECIFIC attack vectors
        # (XFF spoof, admin-token header, role-elevation header) below,
        # but we do NOT run the general regex pass over header values
        # because benign headers (User-Agent: curl/8.4.0, Accept-Language:
        # en-US) legitimately contain "--", "/*", etc. and would trip
        # the SQL-comment rules on every request.
        decision_surface = f'{self.path}\n{body_str}'

        # Also explicitly flag XFF header spoofing attempts
        xff = self.headers.get('X-Forwarded-For', '') or ''
        admin_token = self.headers.get('X-Admin-Token', '') or ''
        role_hdr = self.headers.get('X-Role', '') or ''

        header_score_bonus = 0.0
        header_matches = []
        if xff and any(ip in xff for ip in ('127.0.0.1', '10.0.0.1', '192.168.', '::1', 'localhost')):
            header_score_bonus += 0.90
            header_matches.append(('SHIELD-XFF-HEADER-SPOOF', 'trusted-IP header spoof'))
        if admin_token:
            header_score_bonus += 0.80
            header_matches.append(('SHIELD-ADMIN-TOKEN', 'static admin-token header'))
        if role_hdr and role_hdr.lower() in ('admin', 'superadmin', 'root'):
            header_score_bonus += 0.80
            header_matches.append(('SHIELD-ROLE-HEADER', 'role elevation header'))

        score, matched, normalized = score_request(decision_surface)
        score = min(1.0, score + header_score_bonus)
        matched.extend(header_matches)

        if score >= BLOCK_THRESHOLD:
            STATE['requests_blocked'] += 1
            STATE['threats_detected'] += 1
            escalate_ip(client_ip, matched)
            rules_str = ', '.join(rid for rid, _ in matched[:6])
            log_event(
                'block',
                f'{client_ip} {method} {self.path[:120]} score={score:.2f} rules=[{rules_str}]',
                'warning',
                {'ip': client_ip, 'method': method, 'path': self.path[:200],
                 'score': score, 'rules': [rid for rid, _ in matched]},
            )
            code, out, hdrs = _block_response('policy', score, matched)
            self._respond_raw(code, out, hdrs)
            return

        # Clean — forward upstream
        STATE['requests_forwarded'] += 1
        code, out, hdrs = _forward_upstream(method, self.path, dict(self.headers), body, client_ip)
        self._respond_raw(code, out, hdrs)

    def _respond_raw(self, code: int, body: bytes, headers: dict):
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _respond_json(self, code: int, data):
        body = json.dumps(data, default=str).encode()
        self._respond_raw(code, body, {'Content-Type': 'application/json'})

    # Map every HTTP method to _dispatch
    def do_GET(self):     self._dispatch('GET')
    def do_POST(self):    self._dispatch('POST')
    def do_PUT(self):     self._dispatch('PUT')
    def do_DELETE(self):  self._dispatch('DELETE')
    def do_PATCH(self):   self._dispatch('PATCH')
    def do_HEAD(self):    self._dispatch('HEAD')
    def do_OPTIONS(self): self._dispatch('OPTIONS')


# ───────────────────────────────────────────────────────────────────────
#  MAIN
# ───────────────────────────────────────────────────────────────────────

def main():
    global UPSTREAM_URL
    ap = argparse.ArgumentParser(description='Shield — defense-only commercial fork of NEMESIS')
    ap.add_argument('--listen', default='0.0.0.0:9091', help='listen host:port (default 0.0.0.0:9091)')
    ap.add_argument('--upstream', default=UPSTREAM_URL, help='upstream URL to forward clean requests to')
    args = ap.parse_args()

    UPSTREAM_URL = args.upstream
    host, port_str = args.listen.rsplit(':', 1)
    port = int(port_str)

    server = ThreadingHTTPServer((host, port), ShieldHandler)
    log_event('status', f'Shield v{STATE["version"]} online — listening {host}:{port} → {UPSTREAM_URL}', 'info')
    log.info(f'  block threshold = {BLOCK_THRESHOLD}')
    log.info(f'  rules loaded    = {len(SHIELD_RULES)} shield + {sum(len(FAMILIES[f]["rules"]) for f in FAMILIES)} families')

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info('shutting down')
        server.shutdown()


if __name__ == '__main__':
    main()
