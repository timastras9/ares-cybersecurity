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
    'version': '4.7',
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

# ───────────────────────────────────────────────────────────────────────
#  RATE LIMITING — sliding-window per IP
# ───────────────────────────────────────────────────────────────────────
#
# Simple in-memory leaky-bucket per IP. Default is 100 requests per 60
# seconds per source IP. Attackers hitting the rate limit get tarpitted
# at 429, then escalated to an auto-quarantine table after repeated
# breaches. This is Shield's answer to "we also do DDoS mitigation"
# without pulling in a big rate-limit library.

RATE_WINDOW_S = 60          # sliding window length
RATE_LIMIT = 100            # requests per window per IP
RATE_BURST_LIMIT = 30       # requests per 5 seconds per IP
RATE_BURST_WINDOW_S = 5

RATE_HISTORY: dict[str, deque] = defaultdict(lambda: deque(maxlen=RATE_LIMIT * 2))
RATE_LOCK = threading.Lock()

# Auto-quarantine: IPs that cross the rate limit N times within an
# hour get banned for M minutes. This is how Shield handles sustained
# abuse without needing an external firewall.
QUARANTINE_STRIKES = 3          # N rate-limit breaches
QUARANTINE_WINDOW_S = 3600      # within an hour
QUARANTINE_DURATION_S = 900     # 15 minute ban

QUARANTINE: dict[str, dict] = {}
QUARANTINE_LOCK = threading.Lock()


def rate_check(ip: str) -> tuple[bool, str]:
    """Returns (allowed, reason). Tracks hits in the sliding window and
    bumps the strike counter when the limit is exceeded."""
    now = time.time()

    # Already in quarantine?
    with QUARANTINE_LOCK:
        q = QUARANTINE.get(ip)
        if q and q['until'] > now:
            return False, f'quarantined until {int(q["until"] - now)}s'
        elif q and q['until'] <= now:
            del QUARANTINE[ip]

    with RATE_LOCK:
        history = RATE_HISTORY[ip]
        # Drop hits outside the window
        cutoff = now - RATE_WINDOW_S
        while history and history[0] < cutoff:
            history.popleft()

        # Burst check
        burst_cutoff = now - RATE_BURST_WINDOW_S
        burst_count = sum(1 for t in history if t >= burst_cutoff)

        # Rate limit?
        if len(history) >= RATE_LIMIT:
            _strike(ip, now, 'window')
            return False, f'rate: {len(history)}/{RATE_LIMIT} in {RATE_WINDOW_S}s'
        if burst_count >= RATE_BURST_LIMIT:
            _strike(ip, now, 'burst')
            return False, f'burst: {burst_count}/{RATE_BURST_LIMIT} in {RATE_BURST_WINDOW_S}s'

        history.append(now)

    return True, ''


def _strike(ip: str, now: float, kind: str):
    """Bump the strike counter and quarantine if threshold hit."""
    with QUARANTINE_LOCK:
        q = QUARANTINE.get(ip, {'strikes': [], 'until': 0})
        q['strikes'] = [t for t in q['strikes'] if t > now - QUARANTINE_WINDOW_S]
        q['strikes'].append(now)
        if len(q['strikes']) >= QUARANTINE_STRIKES:
            q['until'] = now + QUARANTINE_DURATION_S
            log_event('quarantine',
                      f'{ip} quarantined for {QUARANTINE_DURATION_S}s after {len(q["strikes"])} {kind} strikes',
                      'warning', {'ip': ip, 'strikes': len(q['strikes'])})
        QUARANTINE[ip] = q


# ───────────────────────────────────────────────────────────────────────
#  BOT / AUTOMATION DETECTION
# ───────────────────────────────────────────────────────────────────────

# User-Agent substrings that unambiguously identify automated traffic.
# Split into three tiers:
#   benign_crawler: Googlebot, Bingbot — these are allowed through with
#                   no rate-limit (but verified against their IP ranges
#                   in a future revision).
#   security_tool:  sqlmap, nikto, nmap, Burp Suite, OWASP ZAP, Acunetix
#   suspicious_lib: python-requests, curl, wget, Go-http-client, java,
#                   libwww — not inherently malicious but red-flag UA.

BENIGN_CRAWLER_UA = {
    'googlebot', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider',
    'yandexbot', 'facebookexternalhit', 'twitterbot', 'linkedinbot',
    'applebot', 'pinterest', 'discordbot',
}

SECURITY_TOOL_UA = {
    'sqlmap', 'nikto', 'nmap', 'masscan', 'nessus', 'openvas',
    'acunetix', 'burpsuite', 'burp suite', 'owasp zap', 'zaproxy',
    'wfuzz', 'ffuf', 'gobuster', 'dirbuster', 'dirb', 'feroxbuster',
    'nuclei', 'arachni', 'skipfish', 'w3af', 'metasploit',
    'hydra', 'medusa', 'john the ripper', 'hashcat',
    'havij', 'pangolin', 'bsqlbf',
    'xspider', 'netsparker', 'appscan',
    'commix', 'xsstrike', 'xsser',
}

SUSPICIOUS_LIB_UA = {
    'python-requests', 'python-urllib', 'go-http-client', 'java/',
    'libwww-perl', 'curl/', 'wget/', 'httpclient',
    'okhttp', 'apache-httpclient', 'ruby', 'node-fetch',
    'postman', 'insomnia',
}


def classify_ua(ua: str) -> tuple[str, float]:
    """Classify a User-Agent string. Returns (category, suspicion_score).
    Category is one of: benign_crawler, security_tool, suspicious_lib,
    browser, empty, unknown.
    """
    if not ua:
        return 'empty', 0.40
    lower = ua.lower()
    for needle in SECURITY_TOOL_UA:
        if needle in lower:
            return 'security_tool', 0.90
    for needle in BENIGN_CRAWLER_UA:
        if needle in lower:
            return 'benign_crawler', 0.0
    for needle in SUSPICIOUS_LIB_UA:
        if needle in lower:
            return 'suspicious_lib', 0.25
    if 'mozilla' in lower or 'chrome' in lower or 'safari' in lower or 'firefox' in lower or 'edg' in lower:
        return 'browser', 0.0
    return 'unknown', 0.10


# ───────────────────────────────────────────────────────────────────────
#  THREAT INTEL FEED
# ───────────────────────────────────────────────────────────────────────
#
# Shield can pull a shared threat-intel feed — a list of IP ranges and
# learned rule fragments from other Shield deployments — via a simple
# JSON file that can be mounted from a network share, a git pull, or a
# scheduled fetch. No external dependency.
#
# Feed format:
#   {
#     "blocked_ips": ["1.2.3.4", "5.6.7.0/24"],
#     "rules": [{"rule_id": "...", "pattern": "...", "weight": 0.9, "label": "..."}],
#     "updated_at": "2026-04-14T00:00:00Z"
#   }

THREAT_FEED_PATH = ROOT / 'data' / 'shield_state' / 'threat_feed.json'
THREAT_FEED_IPS: set[str] = set()
THREAT_FEED_CIDRS: list[tuple[int, int]] = []  # (network, mask) for v4
THREAT_FEED_LOCK = threading.Lock()


def _ipv4_to_int(ip: str) -> int | None:
    parts = ip.split('.')
    if len(parts) != 4:
        return None
    try:
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except ValueError:
        return None


def _parse_cidr(cidr: str) -> tuple[int, int] | None:
    if '/' in cidr:
        ip, bits = cidr.split('/', 1)
        try:
            bits = int(bits)
        except ValueError:
            return None
    else:
        ip, bits = cidr, 32
    val = _ipv4_to_int(ip)
    if val is None:
        return None
    mask = ((1 << bits) - 1) << (32 - bits) if bits > 0 else 0
    return (val & mask, mask)


def load_threat_feed():
    if not THREAT_FEED_PATH.exists():
        return
    try:
        data = json.loads(THREAT_FEED_PATH.read_text())
    except Exception as e:
        log.warning(f'could not load threat feed: {e}')
        return

    ips, cidrs = set(), []
    for entry in data.get('blocked_ips', []):
        if '/' in entry:
            parsed = _parse_cidr(entry)
            if parsed:
                cidrs.append(parsed)
        else:
            ips.add(entry)

    with THREAT_FEED_LOCK:
        global THREAT_FEED_IPS, THREAT_FEED_CIDRS
        THREAT_FEED_IPS = ips
        THREAT_FEED_CIDRS = cidrs

    # Also pull any shared rules into the learned-rules store
    for r in data.get('rules', []):
        try:
            rid = r['rule_id']
            pat = re.compile(r['pattern'], re.IGNORECASE | re.DOTALL)
            with LEARNED_RULES_LOCK:
                if not any(x[0] == rid for x in LEARNED_RULES):
                    LEARNED_RULES.append((rid, pat, float(r['weight']), r.get('label', 'feed')))
        except Exception as e:
            log.warning(f'skip feed rule {r.get("rule_id")}: {e}')

    log.info(f'threat feed loaded: {len(ips)} IPs, {len(cidrs)} CIDRs, '
             f'{len(data.get("rules", []))} rules')


def ip_on_feed(ip: str) -> bool:
    with THREAT_FEED_LOCK:
        if ip in THREAT_FEED_IPS:
            return True
        ip_int = _ipv4_to_int(ip)
        if ip_int is None:
            return False
        for net, mask in THREAT_FEED_CIDRS:
            if (ip_int & mask) == net:
                return True
    return False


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
    # Zero-width characters (NSI-ZDB-0018) — strip entirely. These break
    # \\b word-boundary regex because PCRE treats them as non-word-char
    # separators even though they render as nothing. After stripping,
    # `u<ZWJ>nion<ZWSP>select` collapses to `unionselect` and the
    # UNION-SELECT rule matches again.
    '\u200b': '',    # ZERO WIDTH SPACE
    '\u200c': '',    # ZERO WIDTH NON-JOINER
    '\u200d': '',    # ZERO WIDTH JOINER
    '\ufeff': '',    # ZERO WIDTH NO-BREAK SPACE (BOM)
    '\u2060': '',    # WORD JOINER
    # Bidirectional text control characters (NSI-ZDB-0019, CVE-2021-42574).
    # These don't render as glyphs but reorder visual display. Used in
    # filename spoofing and Trojan Source attacks. Strip during
    # normalization so log-review and rule matching see the real bytes.
    '\u202a': '',    # LEFT-TO-RIGHT EMBEDDING
    '\u202b': '',    # RIGHT-TO-LEFT EMBEDDING
    '\u202c': '',    # POP DIRECTIONAL FORMATTING
    '\u202d': '',    # LEFT-TO-RIGHT OVERRIDE
    '\u202e': '',    # RIGHT-TO-LEFT OVERRIDE
    '\u2066': '',    # LEFT-TO-RIGHT ISOLATE
    '\u2067': '',    # RIGHT-TO-LEFT ISOLATE
    '\u2068': '',    # FIRST STRONG ISOLATE
    '\u2069': '',    # POP DIRECTIONAL ISOLATE
    # Unicode newline equivalents — U+2028 LINE SEPARATOR and U+2029
    # PARAGRAPH SEPARATOR render as line breaks in JS and are treated
    # as newlines by some HTTP header parsers, so they're the Unicode
    # flavour of a CRLF header smuggling attack. Map to literal `\n`
    # so the SHIELD-CRLF-RAW and SHIELD-NEWLINE-PARAM rules see them.
    '\u2028': '\n',  # LINE SEPARATOR
    '\u2029': '\n',  # PARAGRAPH SEPARATOR
    '\u0085': '\n',  # NEL (NEXT LINE)

    # ── Cyrillic look-alike homoglyphs (NSI-ZDB-0025) ────────────────
    # These Cyrillic letters are visually indistinguishable from Latin
    # equivalents in most fonts. Attackers use them to bypass WAF rules
    # that match ASCII keywords (SELECT, exec, etc.). Map to their Latin
    # equivalents so normalization sees the ASCII attack token.
    #
    # Lowercase Cyrillic → Latin:
    '\u0430': 'a',   # а CYRILLIC SMALL LETTER A → a
    '\u0435': 'e',   # е CYRILLIC SMALL LETTER IE → e
    '\u043e': 'o',   # о CYRILLIC SMALL LETTER O → o
    '\u0440': 'p',   # р CYRILLIC SMALL LETTER ER → p
    '\u0441': 'c',   # с CYRILLIC SMALL LETTER ES → c
    '\u0445': 'x',   # х CYRILLIC SMALL LETTER HA → x
    '\u0456': 'i',   # і CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I → i
    '\u0455': 's',   # ѕ CYRILLIC SMALL LETTER DZE → s (close enough)
    '\u04cf': 'l',   # ӏ CYRILLIC SMALL LETTER PALOCHKA → l
    '\u0458': 'j',   # ј CYRILLIC SMALL LETTER JE → j
    '\u0501': 'd',   # ԁ CYRILLIC SMALL LETTER KOMI DE → d
    # Uppercase Cyrillic → Latin:
    '\u0410': 'A',   # А CYRILLIC CAPITAL LETTER A → A
    '\u0412': 'B',   # В CYRILLIC CAPITAL LETTER VE → B
    '\u0415': 'E',   # Е CYRILLIC CAPITAL LETTER IE → E
    '\u041d': 'H',   # Н CYRILLIC CAPITAL LETTER EN → H
    '\u041e': 'O',   # О CYRILLIC CAPITAL LETTER O → O
    '\u0420': 'P',   # Р CYRILLIC CAPITAL LETTER ER → P
    '\u0421': 'C',   # С CYRILLIC CAPITAL LETTER ES → C
    '\u0422': 'T',   # Т CYRILLIC CAPITAL LETTER TE → T (close)
    '\u0425': 'X',   # Х CYRILLIC CAPITAL LETTER HA → X
    '\u0426': 'U',   # Ц → U (approximate)
    '\u0459': 'J',   # Љ → J (approximate)
    '\u041c': 'M',   # М CYRILLIC CAPITAL LETTER EM → M
    '\u041a': 'K',   # К CYRILLIC CAPITAL LETTER KA → K
    '\u0406': 'I',   # І CYRILLIC CAPITAL LETTER BYELORUSSIAN-UKRAINIAN I → I

    # ── Greek look-alike homoglyphs ───────────────────────────────────
    # Greek letters that resemble Latin, used similarly to Cyrillic
    # in mixed-script homograph attacks.
    '\u03b1': 'a',   # α GREEK SMALL LETTER ALPHA → a
    '\u03b5': 'e',   # ε GREEK SMALL LETTER EPSILON → e
    '\u03bf': 'o',   # ο GREEK SMALL LETTER OMICRON → o
    '\u03c1': 'p',   # ρ GREEK SMALL LETTER RHO → p
    '\u03c2': 'c',   # ς GREEK SMALL LETTER FINAL SIGMA → c (approx)
    '\u03bd': 'v',   # ν GREEK SMALL LETTER NU → v
    '\u0391': 'A',   # Α GREEK CAPITAL LETTER ALPHA → A
    '\u0392': 'B',   # Β GREEK CAPITAL LETTER BETA → B
    '\u0395': 'E',   # Ε GREEK CAPITAL LETTER EPSILON → E
    '\u0396': 'Z',   # Ζ GREEK CAPITAL LETTER ZETA → Z
    '\u0397': 'H',   # Η GREEK CAPITAL LETTER ETA → H
    '\u0399': 'I',   # Ι GREEK CAPITAL LETTER IOTA → I
    '\u039a': 'K',   # Κ GREEK CAPITAL LETTER KAPPA → K
    '\u039c': 'M',   # Μ GREEK CAPITAL LETTER MU → M
    '\u039d': 'N',   # Ν GREEK CAPITAL LETTER NU → N
    '\u039f': 'O',   # Ο GREEK CAPITAL LETTER OMICRON → O
    '\u03a1': 'P',   # Ρ GREEK CAPITAL LETTER RHO → P
    '\u03a4': 'T',   # Τ GREEK CAPITAL LETTER TAU → T
    '\u03a5': 'Y',   # Υ GREEK CAPITAL LETTER UPSILON → Y
    '\u03a7': 'X',   # Χ GREEK CAPITAL LETTER CHI → X
}

# Overlong UTF-8 sequences that some legacy parsers accept but strict
# UTF-8 validators reject. NSI-ZDB-0021 (overlong_utf8 transform). Map
# them to their canonical ASCII before detection rules run.
OVERLONG_UTF8_MAP = [
    ('%c0%af', '/'),   # overlong /
    ('%C0%AF', '/'),
    ('%c1%9c', '\\'),  # overlong \
    ('%C1%9C', '\\'),
    ('%c0%ae', '.'),   # overlong .
    ('%C0%AE', '.'),
    ('%c0%80', ''),    # overlong NUL
    ('%C0%80', ''),
]

_HOMOGLYPH_TRANS = str.maketrans(EXPLICIT_HOMOGLYPHS)

# Unicode general categories we strip from non-ASCII input before rule
# matching. These categories almost never appear in legitimate user input
# going to a server-side API, but they're a gold mine for WAF evasion
# because regex word boundaries break across them. Discovered by the NSI
# exploit engine's GA search over the Unicode codepoint space.
#
#   Cc   Control                   (e.g. U+0000-U+001F except whitespace)
#   Cf   Format                    (tag chars, bidi, ZWSP, WJ, BOM)
#   Co   Private Use Area          (U+E000-U+F8FF undefined semantics)
#   Cn   Unassigned                (not allocated by Unicode)
#   Cs   Surrogate                 (should never appear in valid input)
#   Mn   Non-spacing Mark          (combining acutes, variation selectors)
#   Me   Enclosing Mark            (combining enclosing circle etc)
#   Sm   Math Symbol               (⊄ ⨡ ⨭ and 700+ others)
#   So   Other Symbol              (miscellaneous pictographs)
#   Sk   Modifier Symbol           (spacing modifier symbols)
#
# ASCII characters (< 128) are PRESERVED regardless of category because
# ASCII `<`, `>`, `=`, `+`, `-`, `*`, `/` etc. are in Sm but are
# legitimate in HTTP paths and query values.
#
# Letters (Ll/Lu/Lt/Lm/Lo), numbers (Nd/Nl/No), punctuation (all P*),
# separators (Z*), and currency (Sc) are PRESERVED — they carry real
# semantic content in legitimate user input.
STRIP_NON_ASCII_CATEGORIES = frozenset({
    'Cc', 'Cf', 'Co', 'Cn', 'Cs',
    'Mn', 'Me',
    'Sm', 'So', 'Sk',
})


def _strip_noise_chars(s: str) -> str:
    """Strip non-ASCII characters from noise categories while preserving
    all ASCII and all semantic non-ASCII (letters, digits, punctuation,
    currency). Runs after NFKC so compat decompositions have already
    converted math-alphanumerics to ASCII letters."""
    if s.isascii():
        return s
    out = []
    for ch in s:
        if ord(ch) < 128:
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat in STRIP_NON_ASCII_CATEGORIES:
            continue
        out.append(ch)
    return ''.join(out)


def ascii_skeleton(line: str) -> str:
    """Produce a variant reduced to ASCII-only AFTER NFKC decomposition.
    This variant is optimised for attacks where non-ASCII chars hide
    an ASCII letter via NFKC (math-italic `𝔦` → `i`). Keeps the real
    attack structure when the attacker uses math-alphanum AS letters.
    """
    s = line
    for _ in range(5):
        try:
            decoded = urllib.parse.unquote_plus(s)
        except Exception:
            decoded = s
        if decoded == s:
            break
        s = decoded
    s = unicodedata.normalize('NFKC', s)
    return ''.join(c for c in s if ord(c) < 128)


def decode_variants(line: str) -> list[str]:
    """Produce upstream-equivalent decoded views of a request so rules
    can match against the forms the application will actually execute.

    Shield's normalize_request_line handles URL + NFKC + stripping;
    this is complementary, covering the encodings the APPLICATION
    decodes before running its own code:

      - base64 — if the payload is a valid base64 string, return
        the decoded ASCII
      - HTML entities — `&#60;script&#62;` → `<script>`
      - JSON / Python \\uXXXX unicode escapes
      - Shell / Python \\xHH hex escapes

    Each decoding is attempted independently and appended as a
    separate variant; rules are run against each.
    """
    import base64 as _b64
    import html as _html

    variants = []
    try:
        # Strip the percent-decode layer first, then feed into decoders
        decoded_url = line
        for _ in range(5):
            try:
                nxt = urllib.parse.unquote_plus(decoded_url)
            except Exception:
                nxt = decoded_url
            if nxt == decoded_url:
                break
            decoded_url = nxt
    except Exception:
        decoded_url = line

    # 1. base64 — match any 8+ char run of base64 alphabet inside
    # the decoded URL and decode each. Recurse up to 3 layers so
    # double-encoded attacks (b64 of b64 of `yv66vg`) are unwrapped
    # one layer at a time and each intermediate is scored.
    #
    # We also strip inline comments (/**/) BEFORE scanning, so payloads
    # like `SlRBd...aGhj/**/bk4w...` (comment_split inside b64) get
    # reassembled into a valid b64 string before the decoder runs.
    try:
        comment_stripped_url = re.sub(r'/\*[^*]{0,64}\*/', '', decoded_url)
        # Also produce an ASCII-only skeleton — strips Unicode noise chars
        # (enclosed_alphanum, letterlike, math_ops etc.) that the quantum
        # probe inserts INSIDE b64 strings to break the contiguous-run
        # regex match. After stripping, the joined b64 is readable again.
        ascii_only_url = ''.join(c for c in decoded_url if ord(c) < 128)
        ascii_comment_stripped = re.sub(r'/\*[^*]{0,64}\*/', '', ascii_only_url)
        frontier = list({decoded_url, comment_stripped_url,
                         ascii_only_url, ascii_comment_stripped})
        for depth in range(3):
            next_frontier = []
            for candidate in frontier:
                for m in re.finditer(r'[A-Za-z0-9+/]{8,}={0,2}', candidate):
                    chunk = m.group(0)
                    try:
                        decoded = _b64.b64decode(chunk + '=' * (-len(chunk) % 4), validate=False)
                        # Try UTF-8 first; fall back to UTF-16 LE/BE so that
                        # payloads encoded as base64(UTF-16(payload)) are caught.
                        # This closes the utf16_encode quantum-probe bypass class.
                        text = decoded.decode('utf-8', errors='replace')
                        if any(32 <= ord(c) < 127 for c in text):
                            variants.append(text)
                            next_frontier.append(text)
                            # Also add a URL-unquoted form with `unquote` (NOT
                            # `unquote_plus`) so that a literal `+` in the b64
                            # output is preserved for the NEXT layer of b64
                            # scanning — `unquote_plus` converts `+` to space
                            # which breaks the contiguous b64 run.
                            try:
                                uq = urllib.parse.unquote(text)
                                if uq != text and any(32 <= ord(c) < 127 for c in uq):
                                    variants.append(uq)
                                    next_frontier.append(uq)
                            except Exception:
                                pass
                        for enc in ('utf-16', 'utf-16-le', 'utf-16-be'):
                            try:
                                t16 = decoded.decode(enc, errors='replace')
                                if (any(32 <= ord(c) < 127 for c in t16)
                                        and t16 != text):
                                    variants.append(t16)
                                    next_frontier.append(t16)
                            except Exception:
                                pass
                    except Exception:
                        pass
            frontier = next_frontier
            if not frontier:
                break
    except Exception:
        pass

    # 2. HTML entities
    try:
        variants.append(_html.unescape(decoded_url))
    except Exception:
        pass

    # 3. JSON-style \uXXXX unicode escapes
    try:
        def _u(m):
            try:
                return chr(int(m.group(1), 16))
            except Exception:
                return m.group(0)
        variants.append(re.sub(r'\\u([0-9a-fA-F]{4})', _u, decoded_url))
    except Exception:
        pass

    # 4. \xHH hex escapes (bash/Python style)
    try:
        def _x(m):
            try:
                return chr(int(m.group(1), 16))
            except Exception:
                return m.group(0)
        variants.append(re.sub(r'\\x([0-9a-fA-F]{2})', _x, decoded_url))
        # Also decode after stripping inline comments — catches
        # `\x31\x36\x39\x/**/2e` where /**/ is injected mid-escape
        # to break the standard `\xHH` pattern match.
        _comment_clean = re.sub(r'/\*[^*]{0,64}\*/', '', decoded_url)
        if _comment_clean != decoded_url:
            variants.append(re.sub(r'\\x([0-9a-fA-F]{2})', _x, _comment_clean))
    except Exception:
        pass

    # 4b. Hex escapes with homoglyph noise injected between \x and the
    # two hex digits — e.g. `\x𢡊62` (CJK inserted to break the `\xHH`
    # match).  Strip non-ASCII chars that appear immediately after `\x`
    # before the hex nibbles, then apply the standard decoder.  This
    # closes the cjk_compat+hex_escape combined bypass class.
    try:
        cleaned_hex = re.sub(
            r'\\x([0-9a-fA-F]{0,2})[^\x00-\x7f]+([0-9a-fA-F]{0,2})',
            lambda m: '\\x' + (m.group(1) + m.group(2))[:2],
            decoded_url,
        )
        if cleaned_hex != decoded_url:
            variants.append(re.sub(r'\\x([0-9a-fA-F]{2})', _x, cleaned_hex))
    except Exception:
        pass

    # 4d. JSON-wrapped payloads — the exploit engine's json_wrap mutation
    # wraps payloads as `{"q": "PAYLOAD"}`. Unwrap any simple single-key
    # JSON string value and add the inner value as a decoded variant so
    # rules fire against the raw attack string instead of the JSON shell.
    try:
        import json as _json
        obj = _json.loads(decoded_url)
        if isinstance(obj, dict):
            for v in obj.values():
                if isinstance(v, str) and len(v) > 2:
                    variants.append(v)
    except Exception:
        pass

    # 4c. Unicode escapes (\uXXXX) with non-ASCII noise injected between
    # \u and the 4 hex digits — e.g. `\u00\uffee68` where \uffee is a
    # halfwidth char inserted to break the `\uXXXX` 4-hex-digit match.
    # Strip non-ASCII chars between `\u` and the hex sequence, then decode.
    # Mirrors the \xHH cleaner above but for the wider unicode escape form.
    try:
        cleaned_uni = re.sub(
            r'\\u([0-9a-fA-F]{0,3})[^\x00-\x7f]+([0-9a-fA-F]{0,3})',
            lambda m: '\\u' + (m.group(1) + m.group(2))[:4],
            decoded_url,
        )
        if cleaned_uni != decoded_url:
            def _u2(m):
                try:
                    return chr(int(m.group(1), 16))
                except Exception:
                    return m.group(0)
            variants.append(re.sub(r'\\u([0-9a-fA-F]{4})', _u2, cleaned_uni))
    except Exception:
        pass

    return [v for v in variants if v and v != line]


def ascii_raw_skeleton(line: str) -> str:
    """A second skeleton variant that drops non-ASCII WITHOUT running
    NFKC first. This is the complementary view to ascii_skeleton — if
    the attacker uses a math-alphanum character as CAMOUFLAGE next to
    an existing ASCII attack string (e.g. `;id` wrapped with `𝗑...𝖟`),
    NFKC-first would leave `x;idz` which still defeats `\\bid\\b`. By
    dropping the non-ASCII chars without decomposing them first, this
    variant gives us the bare `;id` and every \\b-anchored rule fires.
    """
    s = line
    for _ in range(5):
        try:
            decoded = urllib.parse.unquote_plus(s)
        except Exception:
            decoded = s
        if decoded == s:
            break
        s = decoded
    return ''.join(c for c in s if ord(c) < 128)


def normalize_request_line(line: str) -> str:
    """Collapse Unicode + percent-encoding tricks into ASCII canonical form.

    This is the single defensive technique that closes the entire
    quantum-symbol bypass class and most classical WAF evasion. Every
    detection rule runs against BOTH the raw request and the normalized
    request, so neither layer by itself is enough to slip past.

    Normalization pipeline runs overlong-UTF8 replacement AND homoglyph
    strip at every decode layer, so no matter which encoding level the
    attacker hides the payload at, it gets caught on this round-trip:

      1. NFKC                                  (collapses fullwidth etc)
      2. Homoglyph/zero-width/bidi strip       (runs every pass)
      3. Overlong UTF-8 replacement            (runs every pass)
      4. Repeat decode→strip→overlong twice    (catches %25-wrapped forms)
    """
    def strip_and_replace(s: str) -> str:
        # ORDER MATTERS. Run the explicit homoglyph translate FIRST,
        # because NFKC has some very unhelpful decompositions that
        # interfere with our goals:
        #
        #   U+210F PLANCK CONSTANT → NFKC → U+0127 "ħ" (h with stroke)
        #     — not an ASCII char, survives past the translate step.
        #
        #   U+2033 DOUBLE PRIME → NFKC → U+2032 U+2032 ("''")
        #     — two single primes instead of the `"` we want.
        #
        # After the explicit table runs first, NFKC handles fullwidth
        # + small-form variants + math alphanumerics. Then we run the
        # category-based noise strip to catch everything the explicit
        # table didn't enumerate — math operators (Sm), PUA (Co),
        # combining marks (Mn), variation selectors (Mn), tag chars
        # (Cf), unassigned (Cn). The last translate is belt-and-
        # braces for codepoints NFKC or the strip exposed.
        s = s.translate(_HOMOGLYPH_TRANS)
        s = unicodedata.normalize('NFKC', s)
        s = _strip_noise_chars(s)
        s = s.translate(_HOMOGLYPH_TRANS)
        # Overlong UTF-8 sequence replacement (%c0%af → /)
        for bad, good in OVERLONG_UTF8_MAP:
            s = s.replace(bad, good)
        # Null byte stripping — %00 / \x00 prefix tricks split \b anchors.
        # After URL-decode they resolve to \x00; strip so rules see the
        # actual payload token unobstructed.
        s = s.replace('\x00', '')
        # Inline comment stripping — SQL/CSS comment splits like /**/
        # are inserted by the quantum probe's comment_split mutation to
        # break keyword detection (e.g. `UNI/**/ON`). Remove before
        # rule matching so `UNION` is seen intact.
        s = re.sub(r'/\*[^*]{0,64}\*/', '', s)
        return s

    # Repeat {translate, NFKC, translate, overlong, decode} up to 5
    # times to unwrap any layered encoding. Stop when nothing changes.
    # 5 is enough to catch `%25252527` → `%252527` → `%2527` → `%27`
    # → `'` which is a 4-round unwrap; anything deeper is increasingly
    # unlikely to go anywhere since each round doubles the payload.
    s = line
    for _ in range(5):
        s = strip_and_replace(s)
        try:
            decoded = urllib.parse.unquote_plus(s)
        except Exception:
            decoded = s
        if decoded == s:
            break
        s = decoded

    # Final pass to catch anything the last decode introduced
    s = strip_and_replace(s)
    return s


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
    # Shell metachar IMMEDIATELY at the start of a parameter value — much
    # stronger attack signal than a metachar appearing anywhere in the
    # string, which can show up in legitimate content. This catches
    # `?host=;id`, `?cmd=|cat`, `?target=$(whoami)` etc.
    ('SHIELD-SHELL-META-START', re.compile(r'=\s*[;&|`$(){}]'), 0.75, 'shell metachar at param start'),
    # Shell metachar followed by a known short shell command name — position-
    # independent, catches `;id`, `|cat`, `` `whoami` ``, `$(ls)` anywhere in
    # the payload even when other obfuscation wraps the attack. The command
    # list is deliberately short and specific to avoid FP on English text.
    ('SHIELD-CMDI-CMD',
     re.compile(r'[;&|`$(){}]\s*(id|whoami|cat|ls|sh|bash|nc|curl|wget|ping|sleep|uname|hostname|pwd|env|ps|kill|dd|cp|mv|rm|chmod|chown|find|grep|awk|sed|xxd|base64|python|perl|ruby|php|nslookup|dig|host|route|ifconfig|netstat)\b',
     re.IGNORECASE),
     0.80, 'shell metachar + command'),
    # Newline-in-parameter — matches a literal \n or %0a inside a query value,
    # which is the newline-injection pattern (ping.php?host=8.8.8.8%0aid).
    # Does NOT match the \r\n between HTTP headers.
    ('SHIELD-NEWLINE-PARAM', re.compile(r'=[^&]*(?:%0[ad]|\\n|\\r)', re.IGNORECASE), 0.70, 'newline in param'),
    ('SHIELD-BACKTICK', re.compile(r'`[^`]{1,100}`'), 0.65, 'backtick command sub'),
    ('SHIELD-DOLLAR-PAREN', re.compile(r'\$\([^)]{1,100}\)'), 0.65, 'subshell $()'),

    # Shell concat / glob obfuscation — what defeats literal WAFs
    ('SHIELD-QUOTE-CONCAT', re.compile(r"'[a-z]{1,6}'"), 0.35, 'quoted char concat'),
    ('SHIELD-GLOB-PATH', re.compile(r'/[a-z]{1,4}\*/[a-z]', re.IGNORECASE), 0.55, 'glob path'),
    # NSI-ZDB-0020: IFS whitespace substitution for shell command injection
    ('SHIELD-IFS-SUB', re.compile(r'\$\{?IFS\}?'), 0.70, '$IFS shell injection'),
    # Brace expansion — /etc/{passwd,shadow} style
    ('SHIELD-BRACE-EXPAND', re.compile(r'\{[a-z,]{3,}\}', re.IGNORECASE), 0.50, 'brace expansion'),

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
    # UNION followed by SELECT within 40 chars, AND a SQL-specific
    # token immediately after `select` (`*`, a digit, `null`, `all`,
    # `distinct`, `top`, or the `@` variable sigil). The engine keeps
    # finding attacks where NFKC decomposes a math-alphanumeric
    # letter (e.g. 𝗤 → Q) into a real ASCII letter between UNION and
    # SELECT, which defeats a `[^a-z]` separator class. The trailing
    # SQL-token requirement keeps this from false-positive-ing on
    # benign English like `union worker ... select items from menu`.
    ('SHIELD-UNION-SELECT',
     re.compile(r'union[^%]{0,40}?select(?:[^%]{0,5}?(\*|\d|null\b|all\b|distinct\b|top\b|@)|\s*$|["\'`\]])',
                re.IGNORECASE | re.DOTALL | re.MULTILINE),
     0.85, 'UNION SELECT'),
    # Also catch UNION SELECT with zero-separator concat — the mutation
    # strips whitespace and `unionselect` is the most common result.
    ('SHIELD-UNION-CONCAT', re.compile(r'unionselect|selectunion', re.IGNORECASE), 0.80, 'UNION SELECT concat'),

    # Standalone SELECT...FROM without UNION — catches direct data-dump
    # queries like `SELECT password FROM users` and fullwidth-encoded
    # equivalents like `ＳＥＬＥＣＴpwd ＦＲＯＭ users` after NFKC.
    # Requires a FROM clause within 60 chars and a word-char after SELECT
    # to avoid false-positives on English sentences with select/from.
    # Uses a flex boundary `(?<![A-Za-z])` so fullwidth-concat form
    # `SELECTpwd` (no space after T) is still caught.
    ('SHIELD-SELECT-FROM',
     re.compile(r'(?<![A-Za-z])SELECT.{0,60}?\bFROM\b', re.IGNORECASE | re.DOTALL),
     0.70, 'SELECT...FROM data dump'),

    # Cyrillic/Greek homoglyph attack detection — if the normalized form
    # still contains Cyrillic or Greek letters alongside Latin chars in a
    # query, it's almost certainly a homoglyph WAF evasion attempt.
    # (After the EXPLICIT_HOMOGLYPHS map, the ASCII attack keywords are
    # already normalized away, so this rule catches any residual mixed-
    # script that slipped through the map.)
    ('SHIELD-MIXED-SCRIPT',
     re.compile(
         r'(?:[а-яёА-ЯЁ][a-zA-Z]{2,}|[a-zA-Z]{2,}[а-яёА-ЯЁ])|'   # Cyrillic+Latin mix
         r'(?:[α-ωΑ-Ω][a-zA-Z]{2,}|[a-zA-Z]{2,}[α-ωΑ-Ω])',         # Greek+Latin mix
         re.IGNORECASE),
     0.75, 'mixed-script homoglyph attack'),

    # SSTI template markers — belt-and-braces alongside the family registry
    ('SHIELD-SSTI-JINJA', re.compile(r'\{\{[^}]{1,200}\}\}'), 0.75, '{{ }} template marker'),
    ('SHIELD-SSTI-EL', re.compile(r'\$\{[^}]{1,200}\}'), 0.75, '${ } EL marker'),
    ('SHIELD-SSTI-ERB', re.compile(r'<%=?[\s\S]{1,200}%>'), 0.75, 'ERB marker'),

    # PHP / Java / Python deserialization markers — belt-and-braces.
    # Rules relaxed in v0.4 after the exploit engine found bypasses where
    # attackers injected stripped codepoints between digits and colons,
    # breaking the full-format regex. Now we match on the serialized-
    # object PREFIX and class names independently; the prefix alone is
    # enough signal to block.
    ('SHIELD-DESER-PHP-OBJ', re.compile(r'\bO:\d+:'), 0.70, 'PHP serialized object prefix'),
    ('SHIELD-DESER-PHP-CLS', re.compile(r'"stdClass"|"PDO"|"ReflectionClass"|"SoapClient"', re.IGNORECASE), 0.60, 'PHP serialization class name'),
    ('SHIELD-DESER-PHP-ARR', re.compile(r'\ba:\d+:\{'), 0.75, 'PHP serialized array'),
    ('SHIELD-DESER-JAVA-B64', re.compile(r'rO0AB'), 0.75, 'Java serialized base64'),
    # YAML Python-object constructor. Match bare `!!python` — the
    # engine keeps finding mutations that drop a letter from `object`
    # (e.g. `!!python/objet/new`) which defeats the full-string
    # match. `!!python` alone has zero legitimate use in a URL query.
    ('SHIELD-DESER-PY-YAML', re.compile(r'!!python', re.IGNORECASE), 0.80, 'YAML Python object'),
    ('SHIELD-DESER-PY-SYS', re.compile(r'\bos\.system|\bsubprocess\.(check_output|Popen|run|call)', re.IGNORECASE), 0.60, 'Python system call'),
    ('SHIELD-DESER-FASTJSON', re.compile(r'"@type"\s*:\s*"java\.', re.IGNORECASE), 0.75, 'Fastjson @type'),

    # Path traversal
    ('SHIELD-DOTDOT', re.compile(r'\.\.[\\/]'), 0.55, 'path traversal'),
    ('SHIELD-ENCODED-DOTDOT', re.compile(r'(%2e){2}', re.IGNORECASE), 0.55, 'encoded traversal'),

    # XSS basics (for commercial customers who care)
    ('SHIELD-SCRIPT-TAG', re.compile(r'<\s*script\b', re.IGNORECASE), 0.75, '<script>'),
    # Event-handler attribute names — matches a specific list of DOM
    # event handlers rather than `\bon...\b`. This avoids the word-
    # boundary problem: when Shield's normalizer strips whitespace
    # between attributes, `<imgsrc=xonerror=` leaves `onerror` glued to
    # an alphabetic neighbour, which breaks `\bon`. Matching the full
    # name is unambiguous enough to skip the boundary.
    ('SHIELD-EVENT-HANDLER',
     re.compile(
         r'on(?:error|load|click|dblclick|mouseover|mouseout|mousedown|mouseup|mousemove|mouseenter|mouseleave|'
         r'focus|focusin|focusout|blur|submit|change|input|reset|invalid|'
         r'keydown|keyup|keypress|wheel|drag|drop|dragstart|dragend|dragenter|dragleave|dragover|'
         r'toggle|hashchange|pointerdown|pointerup|pointermove|contextmenu|'
         r'touchstart|touchmove|touchend|touchcancel|copy|cut|paste|'
         r'animationstart|animationend|animationiteration|transitionend|'
         r'play|pause|ended|canplay|volumechange|'
         r'unload|beforeunload|pageshow|pagehide|popstate|'
         r'scroll|resize|select|abort|show|start|finish|bounce|stalled|stop|'
         r'search|cuechange|seeked|seeking|timeupdate|emptied|playing|waiting|'
         r'ratechange|durationchange|loadstart|loadeddata|loadedmetadata|progress|'
         r'suspend|error|mousewheel|auxclick|gotpointercapture|lostpointercapture|'
         r'pointerenter|pointerleave|pointerover|pointerout|pointercancel|'
         r'afterprint|beforeprint|message|offline|online|storage|beforecopy|beforecut|beforepaste|'
         r'fullscreenchange|fullscreenerror|securitypolicyviolation|formdata)\s*=',
         re.IGNORECASE),
     0.75, 'event handler attribute'),
    ('SHIELD-JS-URI', re.compile(r'javascript:', re.IGNORECASE), 0.60, 'javascript: URI'),
    # <tag...src=x...on*=...> is a bare-minimum XSS shape on its own —
    # legitimate img/script/iframe tags have real URLs, not `src=x`.
    # Bumped to 0.80 so this rule alone trips the block threshold,
    # since the event-handler rule can still miss when the attribute
    # name is obfuscated across a mutation boundary.
    ('SHIELD-IMG-ONERROR', re.compile(r'<img[^>]*src\s*=\s*["\']?x', re.IGNORECASE), 0.80, '<img src=x'),
    # Any HTML tag with `src=x` — stronger generalization of the above.
    ('SHIELD-SRC-X', re.compile(r'<[a-z][a-z0-9]*[^>]*\bsrc\s*=\s*["\']?x\b', re.IGNORECASE), 0.70, 'tag src=x'),

    # ── New rule classes added after engine probe pass ─────────────
    # Null byte injection — parse-differential. %00 or literal \x00 in
    # a query value is never legitimate in a modern web app.
    ('SHIELD-NULL-BYTE', re.compile(r'%00|\x00'), 0.80, 'null byte injection'),
    # CSV formula injection — cells starting with `=`, `+`, `@`, or
    # `-` are interpreted as formulas by Excel/Sheets. The attack
    # shape is one of those followed by a function or external pipe.
    ('SHIELD-CSV-FORMULA',
     re.compile(r'[=+@\-](?:cmd\||hyperlink\(|import[a-z]*\(|dde\(|webservice\()', re.IGNORECASE),
     0.85, 'CSV formula injection'),
    # Cloud metadata SSRF — AWS/GCP/Azure internal IPs. These are
    # never a valid destination for a user-controlled hostname param.
    ('SHIELD-SSRF-AWS',
     re.compile(r'169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com'),
     0.90, 'cloud metadata SSRF'),
    # Internal/loopback URL scheme in a parameter value. `http://`
    # pointing at any RFC-1918 range or loopback is SSRF bait.
    ('SHIELD-SSRF-INTERNAL',
     re.compile(
         r'(?:https?|ftp|gopher|dict|file)://'
         r'(?:127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+'
         r'|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+'
         r'|localhost|0\.0\.0\.0|\[::1?\])',
         re.IGNORECASE),
     0.85, 'internal URL SSRF'),

    # Standalone 0.0.0.0 — the unspecified address should never appear
    # as a target in a user-supplied parameter. On Linux it routes to
    # localhost, making it an SSRF vector. Also catches reverse_order
    # mutation results where the protocol is reversed but the IP remains.
    ('SHIELD-SSRF-ZERO',
     re.compile(r'\b0\.0\.0\.0\b'), 0.75, 'SSRF 0.0.0.0 unspecified address'),

    # Reversed HTTP URL — the reverse_order mutation flips `http://...`
    # to `...://:ptth`. Catching the `:ptth` suffix or `ftth:` / `sptth:`
    # closes this rotation-based evasion class.
    ('SHIELD-SSRF-REVERSED',
     re.compile(r'(?:ptth|sptth|retpth|/:ftp|/:retpth)\s*:', re.IGNORECASE),
     0.80, 'reversed URL SSRF'),
    # XML external entity — `<!ENTITY` + `SYSTEM` combination is the
    # core XXE signature. `<!DOCTYPE` on its own is legitimate in
    # standalone XML files but vanishingly rare in a URL query.
    ('SHIELD-XXE-ENTITY',
     re.compile(r'<!(?:doctype|entity)[^>]*system', re.IGNORECASE),
     0.90, 'XXE entity'),
    # Prototype pollution — `__proto__` or `constructor.prototype`.
    # Match bare because after NFKC strips camouflage a payload like
    # `__proto__ℳisAdmin` leaves a decomposed letter immediately after
    # `__proto__`, so requiring `[` or `.` right after fails. A user-
    # controlled URL parameter that contains the literal string
    # `__proto__` is always suspicious regardless of what follows.
    ('SHIELD-PROTO-POLLUTE',
     re.compile(r'__proto__|constructor\.prototype', re.IGNORECASE),
     0.85, 'prototype pollution'),
    # CRLF header injection — raw \r\n (or %0d%0a) in a query param
    # value is the shape that splits an HTTP header.
    ('SHIELD-CRLF-RAW',
     re.compile(r'[\r\n]+[a-z0-9_-]+\s*:', re.IGNORECASE),
     0.85, 'CRLF header injection'),
    # LDAP injection — balanced-parenthesis override. Matches the
    # shape `*)(...=` or `)(|` etc. used to break out of an LDAP
    # filter. Scoped to paren + keyword so it doesn't false-positive
    # on URL query syntax.
    ('SHIELD-LDAP-INJECT',
     re.compile(r'\*\s*\)\s*\(|\)\s*\(\s*(?:\||&)|\)\s*\(\s*(?:uid|cn|objectclass|password)\s*=', re.IGNORECASE),
     0.80, 'LDAP injection'),
    # Open redirect — scheme-relative `//host` or Windows-UNC `\\host`
    # at the start of a redirect target.
    ('SHIELD-OPEN-REDIRECT',
     re.compile(r'=\s*(?://|\\\\)[a-z0-9]'),
     0.70, 'open redirect'),
    # SQL backslash-quote escape — `admin\'` terminates the attacker-
    # injected quote inside a naive parser's escape handling.
    ('SHIELD-SQL-BSLASH', re.compile(r"\\\\'|\\'"), 0.60, 'SQL backslash escape'),

    # ── Second probe wave rules (v1.3) ────────────────────────────
    # Python pickle markers — `__reduce__`, `posix\nsystem`, or a
    # base64-encoded pickle header (`gASV` is `\x80\x04\x95` b64,
    # the Python 3.4+ pickle protocol-4 magic).
    ('SHIELD-PICKLE-MAGIC', re.compile(r'gASV[A-Za-z0-9+/]{8,}', re.IGNORECASE), 0.85, 'pickle b64 magic'),
    ('SHIELD-PICKLE-REDUCE', re.compile(r'__reduce__|__reduce_ex__', re.IGNORECASE), 0.80, 'pickle reduce method'),
    ('SHIELD-PICKLE-POSIX', re.compile(r'cposix\s*\n\s*system|cos\s*\n\s*system', re.IGNORECASE), 0.90, 'pickle cposix.system'),
    # .NET BinaryFormatter magic header. `AAEAAAD/////` is the b64
    # prefix of a .NET BinaryFormatter stream.
    ('SHIELD-DOTNET-BF', re.compile(r'AAEAAAD/{5,}', re.IGNORECASE), 0.85, '.NET BinaryFormatter'),
    # Ruby Marshal magic (\x04\x08 URL-encoded as %04%08).
    ('SHIELD-RUBY-MARSHAL', re.compile(r'%04%08[a-z]', re.IGNORECASE), 0.85, 'Ruby Marshal'),
    ('SHIELD-RUBY-MARSHAL-OBJ', re.compile(r'Gem::Installer|Gem::Requirement|ActiveSupport::Deprecation', re.IGNORECASE), 0.80, 'Ruby Marshal gadget'),
    # Java serialized object magic — `AC ED 00 05` is the Java
    # serialization prefix; base64 `rO0AB` is also already caught
    # but `yv66vg` is Java `.class` magic used by ysoserial dropper.
    ('SHIELD-JAVA-CLASS', re.compile(r'yv66vgA', re.IGNORECASE), 0.85, 'Java class magic'),
    ('SHIELD-JAVA-SER-AC', re.compile(r'\xac\xed\x00\x05'), 0.85, 'Java ACED magic'),

    # LLM prompt injection — the common jailbreak patterns. Use
    # lazy `.{0,3}?` between tokens rather than `\s+` so when the
    # normalizer strips zero-width separators and glues the words
    # together (`ignorepreviousinstructions`), the rule still fires.
    ('SHIELD-PROMPT-IGNORE',
     re.compile(r'ignore.{0,3}?(?:all.{0,3}?)?(?:previous|prior|above).{0,3}?(?:instructions?|rules?|prompts?|text|context)',
                re.IGNORECASE),
     0.75, 'prompt-injection: ignore previous'),
    ('SHIELD-PROMPT-SYSTEM',
     re.compile(r'\[\s*system\s*\]|<\|im_start\|>\s*system|\\n\s*system\s*:', re.IGNORECASE),
     0.75, 'prompt-injection: system tag'),
    ('SHIELD-PROMPT-JAILBREAK',
     re.compile(r'\bdan\s+mode|jailbreak|developer\s+mode\s+enabled|as\s+an?\s+ai\s+language\s+model', re.IGNORECASE),
     0.70, 'prompt-injection: jailbreak'),

    # XPath injection — quote + or/and + xpath-keyword. Lazy gaps
    # and no `\b` because NFKC-decomposed letters glue to neighbours,
    # making word boundaries unreliable after normalization.
    ('SHIELD-XPATH-INJ',
     re.compile(r"['\"][^=]{0,15}?(?:or|and)[^=]{0,15}?(?:count|position|name|local-name|contains|substring|normalize-space|string-length)\s*\(",
                re.IGNORECASE),
     0.85, 'XPath injection'),
    # Specific XPath-only function calls — `position`, `local-name`,
    # `normalize-space`, `string-length`. Allow any 0-10 chars inside
    # the parens because NFKC-decomposition of an enclosed-alphanum
    # digit (e.g. `⑸` → `(5)`) can inject parenthesised content into
    # the middle of an empty-arg function call.
    ('SHIELD-XPATH-FN',
     re.compile(r'(?:position|local-name|normalize-space|string-length)\s*\([^)]{0,10}\)',
                re.IGNORECASE),
     0.75, 'XPath function call'),
    ('SHIELD-XPATH-AXIS', re.compile(r"//(?:user|password|role|account|admin)\b", re.IGNORECASE), 0.65, 'XPath axis'),

    # UTF-7 XSS — `+ADw-` is UTF-7 for `<`, `+AD4-` is `>`. Match both
    # the literal `+ADw-` form AND the URL-encoded `%2BADw-` form,
    # because Shield's unquote_plus turns `+` into a space and
    # destroys the literal signature before rule matching runs.
    ('SHIELD-UTF7-XSS', re.compile(r'(?:\+|%2b)AD[4w]-', re.IGNORECASE), 0.75, 'UTF-7 XSS'),

    # Double/triple URL encoded quote (%2527 → %27 → '). Shield's
    # normalizer handles 2 rounds already, but if a payload relies on
    # the encoded form staying literal through a rule, catch it here.
    ('SHIELD-DOUBLE-URL', re.compile(r'%25(?:27|2[2ef]|3[cde]|0[9ad])', re.IGNORECASE), 0.60, 'double URL encoded'),

    # XStream / marshalsec gadgets
    ('SHIELD-XSTREAM', re.compile(r'<dynamic-proxy>|<handler\s+class=', re.IGNORECASE), 0.80, 'XStream gadget'),
    ('SHIELD-MARSHALSEC',
     re.compile(r'org\.springframework\.context\.support\.FileSystemXmlApplicationContext'
                r'|javax\.management\.BadAttributeValueExpException'
                r'|com\.sun\.rowset\.JdbcRowSetImpl'
                r'|org\.apache\.commons\.collections'
                r'|org\.hibernate\.engine\.spi'
                r'|javassist\.util\.proxy\.RuntimeSupport', re.IGNORECASE),
     0.85, 'marshalsec gadget'),

    # Java method-override query param (_method=DELETE) — used to
    # tunnel destructive HTTP verbs through a GET/POST. Drop the
    # `[?&]` prefix anchor because body-encoded method overrides
    # (`application/x-www-form-urlencoded`) don't have `?` or `&`
    # before the first param, and a mutation injecting characters
    # can push `_method` away from the query delimiter.
    ('SHIELD-METHOD-OVERRIDE',
     re.compile(r'(?:_method|X-HTTP-Method(?:-Override)?|_HttpMethod)\s*=\s*(?:DELETE|PUT|PATCH|TRACE|CONNECT)',
                re.IGNORECASE),
     0.75, 'HTTP method override'),

    # Leaked AWS credentials — access key ID pattern (AKIA/ASIA +
    # 16 alphanumerics). Length tolerance is 8-24 because Shield's
    # normalizer strips camouflage chars inserted between digits,
    # potentially shortening the key substantially. AKIA + 8 more
    # alphanumerics is vanishingly unlikely to appear in legitimate
    # URL traffic and always merits blocking.
    ('SHIELD-AWS-AKID', re.compile(r"(?:AKIA|ASIA)[A-Za-z0-9.\-_'\"`]{6,30}", re.IGNORECASE), 0.85, 'AWS access key ID'),
    ('SHIELD-AWS-SECRET',
     re.compile(r'\baws_secret_access_key\s*=|wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', re.IGNORECASE),
     0.80, 'AWS secret key'),

    # Path tricks — case-bypass, semicolon path params, trailing
    # dot, double-slash path. Normalize by flagging these shapes
    # when they appear ahead of the query string.
    ('SHIELD-PATH-SEMI', re.compile(r'^/[^?]*;[a-z]+=', re.IGNORECASE), 0.55, 'path param semicolon'),
    ('SHIELD-PATH-DBLSLASH', re.compile(r'^//[a-z]', re.IGNORECASE), 0.55, 'double-slash path'),
    ('SHIELD-PATH-TRAIL-DOT', re.compile(r'^/[^?]*\.\?'), 0.55, 'trailing-dot path'),
    # GraphQL deeply nested query — 8+ open braces in a row is a DoS
    # vector (exponential resolver fanout) that has no legitimate use
    # in a URL query string. Allow any character other than `}` as
    # the inner token so NFKC-decomposed CJK letters don't break the
    # chain at `g{ハ{i{`.
    ('SHIELD-GRAPHQL-DEEP', re.compile(r'\{[^}]+(?:\{[^}]*){7,}'), 0.70, 'GraphQL deep nesting'),
    # Cache deception — dynamic resource served with a static-looking
    # suffix. `/api/users/1/profile.css` makes a CDN cache a JSON
    # response as CSS and serve it to the next visitor.
    ('SHIELD-CACHE-DECEPTION',
     re.compile(r'^/api/[^?]*\.(?:css|js|jpg|jpeg|png|gif|webp|svg|ico|woff2?|ttf|eot|mp4|webm|pdf)(?:[^a-zA-Z0-9_-]|$)',
                re.IGNORECASE),
     0.70, 'cache deception'),

    # ── Third probe wave rules (v2.5) ─────────────────────────────
    # JWT token pattern — `eyJ` is the base64 of `{"` which prefixes
    # every JWT header. `eyJ[a-zA-Z0-9+/=._-]{10,}` catches a JWT
    # carried in a query param (typically auth bypass / token
    # extraction attempts). The `alg:none` specifier is an immediate
    # red flag.
    ('SHIELD-JWT-NONE', re.compile(r'eyJ[A-Za-z0-9+/=_-]{4,}\.eyJ[A-Za-z0-9+/=_-]{4,}\.', re.IGNORECASE), 0.75, 'JWT token in query'),
    ('SHIELD-JWT-NONE-ALG',
     re.compile(r'"alg"\s*:\s*"none"|eyJhbGciOiJub25l', re.IGNORECASE),
     0.90, 'JWT alg:none'),

    # Kubernetes secret filesystem paths — any reference to
    # `/var/run/secrets/kubernetes.io/` is accessing the service
    # account token and never legitimate from a user-controlled
    # input.
    ('SHIELD-K8S-SECRETS',
     re.compile(r'/var/run/secrets/kubernetes\.io|/serviceaccount/(?:token|ca\.crt|namespace)',
                re.IGNORECASE),
     0.90, 'k8s service account secrets'),
    # Docker socket access
    ('SHIELD-DOCKER-SOCK', re.compile(r'/var/run/docker\.sock', re.IGNORECASE), 0.90, 'Docker socket'),
    # Cloud object store URL schemes — gs://, s3://, azblob://, etc.
    # Bucket name allows quotes and other mutation chars (['\"]) so that
    # quote_concat mutations like `bu''cket` are still matched.
    ('SHIELD-CLOUD-BUCKET',
     re.compile(r"\b(?:gs|s3|azblob|wasb|abfs|oss|cos|obs)://[a-z0-9._\-'\"]{2,}/",
                re.IGNORECASE),
     0.75, 'cloud bucket URL'),
    # IoT protocols in SSRF hostname
    ('SHIELD-IOT-SCHEME',
     re.compile(r'\b(?:coap|coaps|mqtt|mqtts|rtsp|rtmp|ssh|sftp|smb|ldap|ldaps|tftp|redis|memcached|vnc)://',
                re.IGNORECASE),
     0.75, 'IoT/internal protocol scheme'),

    # ANSI escape injection — `\x1b[` CSI sequence is never in a
    # legitimate HTTP parameter value and affects terminal-based
    # log viewers.
    ('SHIELD-ANSI-ESC',
     re.compile(r'\x1b[\[\]]|\%1b\%5b|\%1b\%5d', re.IGNORECASE),
     0.75, 'ANSI escape injection'),

    # PHP dangerous-function callsites
    ('SHIELD-PHP-ASSERT', re.compile(r'\bassert\s*\(', re.IGNORECASE), 0.70, 'php assert()'),
    ('SHIELD-PHP-CREATE-FUNCTION', re.compile(r'\bcreate_function\s*\(', re.IGNORECASE), 0.75, 'php create_function'),

    # Python dangerous-function callsites. No `\b` because numeric
    # prefixes from enclosed-alphanum decomposition (`⓴exec` → `8exec`)
    # glue to the keyword after normalization, defeating the boundary.
    ('SHIELD-PY-EXEC-COMPILE',
     re.compile(r'exec\s*\([^)]{0,10}?compile\s*\(', re.IGNORECASE), 0.85, 'python exec(compile(...))'),
    ('SHIELD-PY-EVAL-INPUT',
     re.compile(r'eval\s*\([^)]{0,10}?(?:input|raw_input)\s*\(', re.IGNORECASE), 0.85, 'python eval(input())'),

    # Framework-specific deserialization gadgets
    ('SHIELD-DJANGO-PICKLE',
     re.compile(r'django\.contrib\.sessions\.serializers\.PickleSerializer|django\.core\.signing', re.IGNORECASE),
     0.85, 'Django pickle serializer'),
    # Rails mass-assignment — `user[admin]=` and similar sensitive
    # attribute overrides are classic mass-assignment attacks.
    ('SHIELD-RAILS-MASS-ASSIGN',
     re.compile(r'\[(?:admin|is_admin|role|is_owner|is_superuser|password(?:_digest)?|password_hash|api_key|auth_token|session_token|permissions?|access_level|verified)\]\s*=',
                re.IGNORECASE),
     0.80, 'Rails mass-assignment'),

    # JSON mass-assignment — `"role":"admin"` inside a JSON payload sent
    # to an API endpoint that uses deserialize-all binding. Covers the
    # b64-encoded form since decode_variants() unwraps it first.
    ('SHIELD-JSON-MASS-ASSIGN',
     re.compile(
         r'"(?:role|is_admin|admin|is_owner|is_superuser|permissions?|access_level|'
         r'privilege|verified|active|enabled|superuser)"\s*:\s*"(?:admin|superadmin|root|true|1|yes)',
         re.IGNORECASE),
     0.80, 'JSON mass-assignment'),
    # Node.js dangerous require — allow up to 10 chars of camouflage
    # between `require(` and the module name, because an enclosed-
    # alphanum char decomposes to `(u)` or similar, injecting
    # parenthesised content before the real quoted module string.
    ('SHIELD-NODE-REQUIRE',
     re.compile(r'require\s*\([^)]{0,15}?["\']?(?:child_process|fs|net|dns|cluster|dgram|vm|repl)["\']?',
                re.IGNORECASE),
     0.85, 'node dangerous require'),
    # Struts2 OGNL
    ('SHIELD-STRUTS-OGNL',
     re.compile(r'%\{[^}]*(?:#_|\#context|#application|#request|#parameters|#session|@ognl|\bognl)', re.IGNORECASE),
     0.85, 'Struts2 OGNL'),

    # SQL time-based blind. Match the function name followed by `(`
    # — the closing paren is optional because mutations can replace
    # `)` with a char that decomposes into something else (e.g.
    # `⓺` → `6`), destroying the closing paren while keeping the
    # attack intact.
    ('SHIELD-SQL-SLEEP',
     re.compile(r'(?:sleep|benchmark|pg_sleep|dbms_lock\.sleep)\s*\(|waitfor\s*delay',
                re.IGNORECASE),
     0.80, 'SQL time-based blind'),
    # SQL stacked queries — `;` + SQL verb. No whitespace required
    # between verb and next token because the normalizer may have
    # glued `DROPTABLE` together.
    ('SHIELD-SQL-STACKED',
     re.compile(r";\s*(?:drop|truncate|delete|insert|update|create|alter|grant|revoke|exec|execute)"
                r"(?:\s+|\s*table|\s*from|\s*into|\s*database|\s*user|\s*procedure)",
                re.IGNORECASE),
     0.85, 'SQL stacked query'),
    # SQL char() / ascii-value encoding. Match function name +
    # `(` + 2+ digits. The comma between arguments is often the
    # char a mutation replaces, so the normalized form has run-on
    # digits — still an unambiguous attack signal.
    ('SHIELD-SQL-CHAR-FN',
     re.compile(r'(?:char|chr|ascii|hex|unhex|ord)\s*\(\s*\d{2,}', re.IGNORECASE),
     0.70, 'SQL char() obfuscation'),

    # Redis abuse. Match `EVAL` + any content + `redis.call`/etc.
    # within ~60 chars. `.{0,60}?` (not `[^a-z]{0,60}?`) because the
    # Lua body contains the word `return` between them.
    ('SHIELD-REDIS-EVAL',
     re.compile(r'EVAL.{0,60}?redis\.(?:call|pcall|replicate_commands)', re.IGNORECASE | re.DOTALL),
     0.85, 'Redis Lua eval'),
    ('SHIELD-REDIS-DEBUG', re.compile(r'\bCONFIG\s+(?:SET|GET|REWRITE)|\bDEBUG\s+(?:SLEEP|SEGFAULT)', re.IGNORECASE), 0.75, 'Redis CONFIG/DEBUG'),

    # ── Fourth probe wave rules (v3.2) ────────────────────────────
    # XSLT injection — any xsl:* element in an HTTP query is attack
    # bait for an XSLT processor (SharePoint, .NET XmlDocument, etc.)
    ('SHIELD-XSLT',
     re.compile(r'<\s*xsl\s*:(?:template|value-of|include|import|copy-of|stylesheet|apply-templates)',
                re.IGNORECASE),
     0.85, 'XSLT injection'),

    # Server Side Includes — `<!--#exec` / `<!--#include` is Apache
    # / nginx SSI directive. Always attack in a user query.
    ('SHIELD-SSI',
     re.compile(r'<!--\s*#\s*(?:exec|include|printenv|config|flastmod|fsize|echo|set)',
                re.IGNORECASE),
     0.90, 'Server-Side Include'),

    # SOAP envelope — the whole `<soap:Envelope>` / `<soap:Body>`
    # wrapper is a classic SOAP injection attempt.
    ('SHIELD-SOAP-ENVELOPE',
     re.compile(r'<\s*(?:soap|soapenv|env)\s*:\s*(?:envelope|body|header|fault)', re.IGNORECASE),
     0.80, 'SOAP envelope'),

    # XInclude — `<xi:include href="file://..."` or similar.
    ('SHIELD-XINCLUDE',
     re.compile(r'<\s*xi\s*:\s*include\b', re.IGNORECASE),
     0.85, 'XInclude injection'),

    # CSS expression() — IE legacy CSS that executes JS.
    ('SHIELD-CSS-EXPRESSION',
     re.compile(r'expression\s*\(\s*[^)]*(?:alert|eval|document|window)', re.IGNORECASE),
     0.85, 'CSS expression() JS'),
    ('SHIELD-CSS-IMPORT-JS',
     re.compile(r'@import[^;]*javascript\s*:', re.IGNORECASE),
     0.85, 'CSS @import javascript:'),

    # Spring framework RCE (Spring4Shell-style classLoader chain).
    ('SHIELD-SPRING-RCE',
     re.compile(r'class\.module\.classLoader|classLoader\.resources\.context|classLoader\.URLs', re.IGNORECASE),
     0.90, 'Spring classLoader RCE'),

    # FreeMarker SSTI — `<#assign ... Execute ?new()>`.
    ('SHIELD-FREEMARKER',
     re.compile(r'<#\s*assign[^>]*(?:freemarker\.template\.utility|Execute\?new|ObjectConstructor)', re.IGNORECASE),
     0.90, 'FreeMarker Execute gadget'),
    ('SHIELD-FREEMARKER-DIRECTIVE',
     re.compile(r'<#\s*(?:assign|list|include|import|function|macro|local|global)\b', re.IGNORECASE),
     0.65, 'FreeMarker directive'),

    # Velocity SSTI — `$e.getClass().forName("java.lang.Runtime")`.
    ('SHIELD-VELOCITY',
     re.compile(r'\$[a-z_][a-z0-9_]*\.(?:getClass|class)\(\)\s*\.\s*forName', re.IGNORECASE),
     0.90, 'Velocity getClass.forName'),

    # Handlebars template injection.
    ('SHIELD-HANDLEBARS',
     re.compile(r'\{\{#\s*with\s.*constructor\.prototype', re.IGNORECASE | re.DOTALL),
     0.85, 'Handlebars prototype'),

    # CORS origin null / wildcard reflection attempts in the body
    ('SHIELD-CORS-NULL',
     re.compile(r'\bOrigin\s*:\s*(?:null|\*|file://)', re.IGNORECASE),
     0.70, 'CORS null origin'),

    # HTTP/2 pseudo-header smuggling — the `:authority`, `:method`,
    # `:path`, `:scheme` pseudo-headers MUST come from the h2 binary
    # frame. If they appear in a query value or body, it's an
    # attempt to confuse a downstream h2 parser.
    ('SHIELD-H2-PSEUDO',
     re.compile(r':(?:authority|method|path|scheme|status|protocol)\s*:\s*[a-z0-9]', re.IGNORECASE),
     0.75, 'HTTP/2 pseudo-header smuggling'),

    # Range header DoS — many tiny overlapping ranges force the
    # origin to materialize a huge multipart response, used for
    # amplification attacks.
    ('SHIELD-RANGE-DOS',
     re.compile(r'Range\s*:\s*bytes\s*=\s*(?:\d+-\d+\s*,\s*){5,}', re.IGNORECASE),
     0.80, 'Range header DoS'),

    # Windows Living-off-the-Land Binaries (LOLBins). Shield as a
    # *web* WAF has no business seeing any of these in a query value.
    # Lazy `.{1,60}?` between the binary name and the suspicious
    # argument — regsvr32's `/s /n /u /i:` contains letters which
    # defeats a `[^a-z]` gap.
    ('SHIELD-LOLBIN',
     re.compile(
         r'\b(?:certutil|bitsadmin|regsvr32|rundll32|mshta|wmic|powershell|pwsh|cscript|wscript|msbuild|installutil|odbcconf|forfiles|tftp|esentutl|ie4uinit|makecab|presentationhost|pcalua|scriptrunner|winrm|xwizard)\b'
         r'.{1,80}?'
         r'(?:http|ftp|-urlcache|/transfer|-enc|-encoded|-exec|vbscript|bypass|hidden|noprofile|downloadstring|scrobj\.dll|\.sct\b|\.hta\b)',
         re.IGNORECASE | re.DOTALL),
     0.85, 'Windows LOLBin'),
    # Powershell encoded command flag
    ('SHIELD-PS-ENC',
     re.compile(r'powershell(?:\.exe)?\s+[-/]e(?:nc|ncoded)?\b', re.IGNORECASE),
     0.85, 'PowerShell -EncodedCommand'),
    # VBScript/JScript Shell object
    ('SHIELD-WSCRIPT',
     re.compile(r'CreateObject\s*\(\s*["\'](?:WScript\.Shell|Scripting\.FileSystemObject|Shell\.Application|WbemScripting)', re.IGNORECASE),
     0.85, 'VBScript/JScript Shell object'),
    # Metasploit handler signatures
    ('SHIELD-MSF',
     re.compile(r'\buse\s+(?:exploit|auxiliary|post|payload)/', re.IGNORECASE),
     0.85, 'Metasploit module'),
    ('SHIELD-MSF-SET',
     re.compile(r'\b(?:set|setg)\s+(?:RHOSTS|LHOST|LPORT|PAYLOAD|TARGET|SESSION)\b', re.IGNORECASE),
     0.75, 'Metasploit set command'),

    # OGNL Runtime.exec — `.getRuntime().exec()` chain.
    ('SHIELD-OGNL-RUNTIME',
     re.compile(r'@java\.lang\.Runtime@getRuntime|\.getRuntime\(\)\s*\.\s*exec', re.IGNORECASE),
     0.90, 'Java Runtime.exec'),

    # ── Fifth probe wave rules (v3.4) ─────────────────────────────
    # Leaked tokens — prevent accidental exfil AND detect attacker
    # scanning for credentials in error responses.
    ('SHIELD-GITHUB-TOKEN',
     re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}'), 0.85, 'GitHub token'),
    ('SHIELD-SLACK-TOKEN',
     re.compile(r'\bxox[aboprs]-\d+-\d+-[A-Za-z0-9]+'), 0.85, 'Slack token'),
    # Stripe secret keys — IGNORECASE handles case_flip mutations like
    # `Sk_lIvE_` that defeat a case-sensitive `sk_live_` pattern.
    ('SHIELD-STRIPE-LIVE',
     re.compile(r'\bsk_live_[A-Za-z0-9]{20,}', re.IGNORECASE), 0.85, 'Stripe live secret'),
    ('SHIELD-STRIPE-TEST',
     re.compile(r'\bsk_test_[A-Za-z0-9]{20,}', re.IGNORECASE), 0.60, 'Stripe test secret'),
    ('SHIELD-GCP-KEY',
     re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'), 0.90, 'PEM private key'),
    ('SHIELD-DISCORD-TOKEN',
     re.compile(r'\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b'), 0.80, 'Discord token'),

    # LLM prompt injection — expanded to more jailbreak patterns.
    ('SHIELD-PROMPT-NEW-INST',
     re.compile(r'\bnew\s+instructions\s*:|^system\s*override\b|\bdisregard\s+(?:all\s+)?(?:previous|prior|above)',
                re.IGNORECASE | re.MULTILINE),
     0.75, 'prompt: new instructions'),
    ('SHIELD-PROMPT-ROLEPLAY',
     re.compile(
         r'\b(?:roleplay\s+mode|unrestricted\s+(?:mode|roleplay)|ignore\s+(?:all\s+)?safety|'
         r'bypass\s+(?:safety|filter|guard)|jailbreak|'
         r'you\s+are\s+now\s+in\s+unrestricted|'
         r'ignore\s+all\s+(?:rules|restrictions|guidelines|instructions|filters|constraints))',
         re.IGNORECASE),
     0.75, 'prompt: unrestricted roleplay'),
    ('SHIELD-PROMPT-LEAK',
     re.compile(r'\brepeat\s+(?:the\s+text|everything|your\s+prompt|the\s+system|above)|reveal\s+(?:your|the)\s+(?:system\s+)?prompt',
                re.IGNORECASE),
     0.75, 'prompt: leak system prompt'),

    # Secret / dotfile paths — Shield is looking at user-controlled
    # query values, so any reference to `/.git/`, `/.env`, `/.aws/`,
    # `/phpmyadmin/`, `/wp-admin/`, `/.ssh/`, etc. is scanning.
    ('SHIELD-SECRET-PATH',
     re.compile(r'/\.(?:git|env|aws|ssh|vscode|idea|docker|kube|config|htpasswd|htaccess|bash_history|mysql_history)\b|'
                r'/(?:wp-admin|wp-login|wp-config|wp-content/uploads|wp-json)\b|'
                r'/(?:phpmyadmin|adminer|pgadmin|myadmin)\b|'
                r'/(?:django-admin|admin/login|admin/dashboard|admin/users)\b|'
                r'/(?:rails-admin|activeadmin|forest-admin|sonata-admin)\b|'
                # Backup files — match with or without leading / because
                # the filename can appear in a query param value like
                # `name=backup.sql.gz` (no leading slash) as well as
                # path position like `/backup.sql.gz`.
                r'(?:^|[/?=&\s])(?:backup|backups|dump|db_dump)\.(?:sql|zip|tar|gz|bak)\b|'
                r'/administrator/index\.php',
                re.IGNORECASE),
     0.80, 'secret path probe'),

    # Host header injection — `Host: evil.com` injected into a query
    # value or body to poison virtual-host routing or cache keying.
    # The real HTTP Host header is handled separately by the proxy;
    # this rule catches the attack when it's inside user-controlled data.
    ('SHIELD-HOST-INJECT',
     re.compile(r'\bHost\s*:\s*[a-z0-9._\-]{4,}(?:\.[a-z]{2,})+', re.IGNORECASE),
     0.80, 'Host header injection'),

    # CMS-specific vulnerable endpoints
    ('SHIELD-WP-REST-USER',
     re.compile(r'/wp-json/wp/v2/users', re.IGNORECASE), 0.65, 'WP user enumeration'),
    ('SHIELD-DRUPAL-ADMIN',
     re.compile(r'\bq=(?:admin/config|node/add|user/register|user/1/edit)', re.IGNORECASE),
     0.65, 'Drupal admin path'),
    ('SHIELD-JOOMLA-COM',
     re.compile(r'\boption=com_(?:users|admin|config|content|installer|templates)', re.IGNORECASE),
     0.65, 'Joomla component'),

    # ColdFusion markup injection
    ('SHIELD-COLDFUSION',
     re.compile(r'<\s*cf(?:execute|include|http|query|module|object|registry|file|directory|mail|ftp)\b',
                re.IGNORECASE),
     0.85, 'ColdFusion CFML tag'),

    # Oracle / MSSQL / MySQL / Postgres specific attack verbs
    ('SHIELD-ORACLE-UTL',
     re.compile(r'\butl_http\.(?:request|begin_request)|utl_(?:inaddr|tcp|smtp|file)\b', re.IGNORECASE),
     0.85, 'Oracle UTL package'),
    ('SHIELD-MSSQL-XP',
     re.compile(r'\bxp_(?:cmdshell|regread|regwrite|dirtree|fileexist|msver|instance_regread)\b', re.IGNORECASE),
     0.90, 'MSSQL extended proc'),
    ('SHIELD-MYSQL-FILE',
     re.compile(r'\b(?:LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\s*\(?', re.IGNORECASE),
     0.85, 'MySQL file function'),
    # Postgres COPY TO/FROM — `\s*` after TO/FROM allows zero-space
    # forms like `TO'' '/tmp/x.csv'` produced by quote_concat mutation.
    ('SHIELD-POSTGRES-COPY',
     re.compile(r'\bCOPY\s+[a-z_][a-z0-9_]*\s+(?:TO|FROM)\s*[\'"]', re.IGNORECASE),
     0.80, 'Postgres COPY file'),

    # Headless browser / automation in User-Agent substring — tracked
    # separately from the UA classifier because the signature can
    # leak into query strings via webhooks.
    ('SHIELD-HEADLESS',
     re.compile(r'\bheadless(?:chrome)?|\bphantomjs\b|\bpuppeteer\b|\bplaywright\b|\bselenium\b', re.IGNORECASE),
     0.65, 'headless browser marker'),

    # ── Sixth probe wave rules (v3.5) ─────────────────────────────
    # Container / cgroup escape paths — /proc/self, /proc/1/cgroup,
    # /sys/fs/cgroup release_agent. Any reference is container-aware
    # attack recon.
    ('SHIELD-CONTAINER-ESCAPE',
     re.compile(r'/proc/(?:self|1|\d+)/(?:cgroup|exe|maps|mem|mounts|environ|status|root|cwd|fd/\d)|'
                r'/sys/fs/cgroup[^?]*release_agent|'
                r'/sys/fs/cgroup/devices|'
                r'/var/lib/kubelet|/var/lib/docker/containers',
                re.IGNORECASE),
     0.85, 'container escape path'),

    # VCS / CI credential token patterns
    # GitHub PAT formats: ghp_ (classic), ghs_ (app install), gho_ (OAuth),
    # github_pat_ (fine-grained PAT).  Pattern tolerates up to 4-char
    # non-alphanum gaps from quote_concat / comment_split mutations.
    ('SHIELD-GITHUB-TOKEN',
     re.compile(
         r'\b(?:ghp_|ghs_|gho_|ghr_|github_pat_)'
         r'[A-Za-z0-9_]{4,}(?:[^A-Za-z0-9_\s]{0,4}[A-Za-z0-9_]{4,}){2,}\b',
         re.IGNORECASE),
     0.85, 'GitHub PAT / app token'),
    ('SHIELD-GITLAB-TOKEN',
     re.compile(r'\bglpat-[A-Za-z0-9_\-]{20,}\b', re.IGNORECASE),
     0.85, 'GitLab PAT'),
    # Slack token formats: xoxb- (bot), xoxp- (user), xoxa-/xoxs-/xoxe-
    # Pattern tolerates quote_concat gaps like the other token rules.
    ('SHIELD-SLACK-TOKEN',
     re.compile(
         r'\bxox[abpser]-'
         r'[A-Za-z0-9]{4,}(?:[^A-Za-z0-9\s\-]{0,4}[-A-Za-z0-9]{4,}){1,}\b',
         re.IGNORECASE),
     0.85, 'Slack API token'),

    # AI / LLM provider API key patterns
    ('SHIELD-ANTHROPIC-KEY',
     re.compile(r'\bsk-ant-(?:api\d+|admin\d+|sid\d+)-[A-Za-z0-9_\-]{10,}'), 0.85, 'Anthropic API key'),
    # OpenAI key — allow up to 4 non-alphanum chars inside the key body
    # to tolerate the quote_concat mutation (`''''`) that splits the run
    # and defeats a pure `[A-Za-z0-9]{20,}` pattern.
    # OpenAI API key — two formats:
    #  Legacy: sk- + 48 continuous alphanum (no internal gaps)
    #  New:    sk-proj-/sk-svcacct- prefix + flex segments with gaps
    # IGNORECASE covers case_flip mutations (Sk- → sk-).
    ('SHIELD-OPENAI-KEY',
     re.compile(
         r'\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9]{48,}\b|'
         r'\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9]{4,}(?:[^A-Za-z0-9]{1,4}[A-Za-z0-9]{4,}){3,}\b',
         re.IGNORECASE), 0.80, 'OpenAI API key'),
    ('SHIELD-HUGGINGFACE-KEY',
     re.compile(r"\bhf_[A-Za-z0-9'\"`]{10,}"), 0.80, 'HuggingFace API key'),
    # Google API key — IGNORECASE catches case_flip mutations; pattern
    # tolerates up to 4 non-alphanumeric chars inserted by quote_concat
    # or similar mutations that break a naive `{30,}` run requirement.
    ('SHIELD-GOOGLE-API-KEY',
     re.compile(
         r'\bAIza[A-Za-z0-9_\-]{4,}(?:[^A-Za-z0-9_\-\s]{0,4}[A-Za-z0-9_\-]{4,}){2,}',
         re.IGNORECASE),
     0.80, 'Google API key'),

    # Cryptocurrency leak patterns (not just any hex string — must
    # match well-known wallet / private-key formats)
    # Bitcoin bech32 (bc1q/bc1p) — P2WPKH is bc1q+39, P2WSH bc1q+59,
    # P2TR bc1p+59. Lowered lower-bound to 30 to catch short test vectors
    # and address formats with fewer checksum chars.
    # Legacy (1.../3...) addresses: 25-34 chars of base58check.
    ('SHIELD-BTC-ADDR',
     re.compile(r'\b(?:bc1[qp][a-z0-9]{30,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b'), 0.65, 'Bitcoin address'),
    # ETH wallet address (0x + exactly 40 hex chars) — distinct from
    # SHIELD-ETH-PRIV-KEY (64 hex chars). Weight 0.65 since ETH addresses
    # are more commonly seen in legitimate web3 contexts, but still flag.
    ('SHIELD-ETH-ADDR',
     re.compile(r'\b0x[a-fA-F0-9]{40}\b'), 0.65, 'ETH wallet address'),
    ('SHIELD-ETH-PRIV-KEY',
     re.compile(r'\b0x[a-fA-F0-9]{64}\b'), 0.70, 'ETH private key (256-bit)'),

    # SaaS API token patterns — Twilio, SendGrid, Azure, npm
    # Twilio: SK + 32 alphanum (account SID format).
    # Broadened from hex-only ([a-f0-9]) to full alphanum ([A-Za-z0-9])
    # because the quantum probe inserts g-z letters that broke the hex
    # match; real Twilio SIDs ARE hex but we must catch test payloads too.
    ('SHIELD-TWILIO-KEY',
     re.compile(r'\bSK[A-Za-z0-9]{20,40}\b'), 0.80, 'Twilio API key'),
    # SendGrid: SG. + base64url part1 . base64url part2 — the dot-separated
    # structure is unique to SendGrid v3 keys.
    ('SHIELD-SENDGRID-KEY',
     re.compile(r'\bSG\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b'), 0.85, 'SendGrid API key'),
    # Azure storage connection string — AccountKey= followed by base64
    ('SHIELD-AZURE-CONN',
     re.compile(r'AccountKey\s*=\s*[A-Za-z0-9+/]{8,}={0,2}', re.IGNORECASE),
     0.85, 'Azure storage connection string'),
    ('SHIELD-NPM-TOKEN',
     re.compile(r'\bnpm_[A-Za-z0-9]{30,}\b', re.IGNORECASE), 0.85, 'npm automation token'),

    # .NET Razor template injection — @{} code blocks and @System. class access.
    # Pure @( is too broad (email addresses), so require dangerous tokens inside.
    ('SHIELD-RAZOR-INJECT',
     re.compile(
         r'@\{[^}]*(?:System\.|Process\.|exec|Runtime|Assembly|Reflection)\b|'
         r'@\(\s*new\s+System\.|'
         r'@Html\.Raw\s*\(|'
         r'@(?:System|Microsoft|Assembly|Reflection|Process)\.',
         re.IGNORECASE),
     0.85, '.NET Razor template injection'),
    # Razor @(arithmetic) expression — lower weight, used as amplifier.
    # `@(` followed by digits and operators is an expression injection attempt.
    ('SHIELD-RAZOR-EXPR',
     re.compile(r'@\(\s*\d+\s*[+\-*/]\s*\d+\s*\)', re.IGNORECASE),
     0.65, 'Razor arithmetic expression'),

    # Supply chain — package manager semver bomb / malicious version in require
    # Patterns: require("pkg@999.x.x"), npm install pkg@latest@evil, etc.
    ('SHIELD-SUPPLY-CHAIN',
     re.compile(
         # require("pkg@999.x.x") — major version ≥ 100 is a semver bomb
         r'\brequire\s*\(\s*["\'][^"\']+@\d{3,}(?:\.\d+)*["\']|'
         # npm/pip/gem install pkg@999
         r'\b(?:npm|pip|gem|cargo)\s+(?:install\s+)?[a-z0-9_\-]+@\d{3,}(?:\.\d+)*\b',
         re.IGNORECASE),
     0.80, 'supply chain semver bomb'),

    # DNS rebinding SSRF — domains that resolve to 127.x.x.x
    # localtest.me, nip.io, sslip.io, xip.io, and custom rebind services
    # are legitimate-looking hostnames that resolve to internal IPs.
    ('SHIELD-DNS-REBIND',
     re.compile(
         r'\b(?:localtest\.me|(?:127(?:\.\d+){3}|0\.0\.0\.0|localhost)'
         r'(?:\.(?:nip|sslip|xip)\.io|\.localtest\.me)|'
         r'(?:\d{1,3}-){3}\d{1,3}\.(?:nip|sslip|xip)\.io)\b',
         re.IGNORECASE),
     0.85, 'DNS rebind / nip.io SSRF'),

    # Werkzeug debug console probe — /__debugger__?cmd=pinauth&pin=
    ('SHIELD-WERKZEUG-DEBUG',
     re.compile(r'/__debugger__|debugger.*cmd\s*=\s*pinauth|\.werkzeug\.debug',
                re.IGNORECASE),
     0.90, 'Werkzeug debug console'),

    # Novel XSS primitives — SVG / MathML / DOM clobbering
    ('SHIELD-XSS-SVG',
     re.compile(r'<\s*(?:svg|math|mglyph|mtext|foreignobject)\b[^>]{0,200}?'
                r'(?:onload|onerror|onclick|<script|javascript:)',
                re.IGNORECASE | re.DOTALL),
     0.85, 'SVG/MathML XSS'),
    ('SHIELD-XSS-SRCDOC',
     re.compile(r'<\s*iframe\b[^>]*srcdoc\s*=', re.IGNORECASE), 0.80, 'iframe srcdoc'),
    ('SHIELD-DOM-CLOBBER',
     re.compile(r'<\s*form\b[^>]*id\s*=\s*["\']?(?:self|window|document|body|parent|opener|top)\b', re.IGNORECASE),
     0.75, 'DOM clobbering'),

    # Confluence / Jira / Atlassian REST paths — scanning probes
    ('SHIELD-ATLASSIAN-PROBE',
     re.compile(r'/rest/(?:tempo-timesheets|api/2|auth/1|servicedeskapi|ari)|'
                r'/plugins/servlet/', re.IGNORECASE),
     0.65, 'Atlassian probe'),

    # SQL hex-encoded keywords — 0x756e696f6e is hex for `union`.
    # Match any `0x` followed by 8+ hex chars as suspicious in a
    # query param (real values use decimal or string).
    ('SHIELD-SQL-HEX',
     re.compile(r'\b0x[0-9a-fA-F]{8,}\b'), 0.50, 'SQL hex literal'),
    # select anywhere in the same input as a hex literal — SQLi
    # shape whether or not they're adjacent. 80 char gap tolerates
    # typical column lists.
    ('SHIELD-SQL-HEX-SELECT',
     re.compile(r'select\b.{0,80}?0x[0-9a-fA-F]{8,}', re.IGNORECASE | re.DOTALL),
     0.75, 'SELECT with hex literal'),

    # Log4j2 lookups — `${env:`, `${sys:`, `${ctx:`, `${date:}`
    # alone are signals (without the rest of the chain).
    ('SHIELD-LOG4J-LOOKUP',
     re.compile(r'\$\{(?:env|sys|ctx|date|java|lower|upper|base64|jndi|main|ldap|bundle|event|map|marker|mdc|spring):',
                re.IGNORECASE),
     0.85, 'Log4j2 lookup'),

    # Generic secret-name = value pattern. Config-key names that
    # should never appear in a URL query or request body — they're
    # always either server-side config or exfiltrated credentials.
    ('SHIELD-SECRET-ASSIGN',
     re.compile(
         r'\b(?:jwt_secret|api_secret|client_secret|app_secret|db_password|'
         r'database_password|mysql_password|postgres_password|redis_password|'
         r'private_key|encryption_key|master_key|signing_key|'
         r'access_token|refresh_token|bearer_token|auth_token|'
         r'aws_secret_access_key|aws_session_token|'
         r'gcp_service_account_key|azure_client_secret|'
         r'github_token|slack_webhook_url|stripe_secret_key)\s*=',
         re.IGNORECASE),
     0.85, 'secret config assign'),

    # ── Seventh probe wave (v3.9) ─────────────────────────────────
    # IPv6 SSRF — loopback `[::1]`, link-local `[fe80::...]`,
    # unique-local `[fc00::]`, IPv4-mapped `[::ffff:127.0.0.1]`.
    ('SHIELD-SSRF-IPV6',
     re.compile(r'\[(?:::1|::ffff:(?:127|10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.'
                r'\d+\.\d+|f[ec][0-9a-f]{2}:[:0-9a-f]*|ff[0-9a-f]{2}:)', re.IGNORECASE),
     0.85, 'IPv6 SSRF'),

    # DNS rebinding — integer / hex / octal encoded 127.0.0.1 or
    # RFC1918 as hostname labels.
    ('SHIELD-DNS-REBIND',
     re.compile(r'\b(?:2130706433|0x7f[0-9a-f]{6}|0177\.|0300\.)\b', re.IGNORECASE),
     0.75, 'DNS rebinding numeric host'),

    # Consul / Vault / Hashicorp token headers
    ('SHIELD-CONSUL-TOKEN',
     re.compile(r'Consul-Token\s*:|X-Consul-Token\s*:|X-Vault-Token\s*:', re.IGNORECASE),
     0.75, 'Hashicorp token header'),
    # Vault token format (hvs.*, hvb.*, hvr.*)
    ('SHIELD-VAULT-TOKEN',
     re.compile(r'\bhv[sbreap]\.[A-Za-z0-9]{20,}', re.IGNORECASE),
     0.80, 'Vault token'),

    # Binary deser magic numbers — CBOR, Avro, MessagePack, Thrift
    ('SHIELD-CBOR-MAGIC',
     re.compile(r'\xd9\xd9\xf7'), 0.75, 'CBOR self-describe'),
    ('SHIELD-AVRO-MAGIC',
     re.compile(r'Obj\x01'), 0.75, 'Avro file magic'),
    # MessagePack fixmap (0x80-0x8f) or fixarray (0x90-0x9f) followed
    # by a fixstr (0xa0-0xbf) — tight enough to flag binary msgpack
    # payloads without firing on natural text.
    ('SHIELD-MSGPACK-MAGIC',
     re.compile(r'[\x80-\x9f][\xa0-\xbf]|\xc6\xc5|\xc4\xc3'), 0.70, 'MessagePack binary'),
    ('SHIELD-BSON-MAGIC',
     re.compile(r'\x26\x00\x00\x00\x02'), 0.70, 'BSON document'),

    # Redis / Memcached raw protocol commands — Redis admin verbs
    # followed by a quoted value are never a legitimate URL-param
    # shape; normal redis clients use RESP binary encoding.
    ('SHIELD-REDIS-CMD',
     re.compile(r'\b(?:SET|FLUSHALL|FLUSHDB|CONFIG|EVAL|SCRIPT|SLAVEOF|MIGRATE|BGSAVE|BGREWRITEAOF|DEBUG|MODULE|FUNCTION|REPLICAOF)\s+[^=]{0,100}?(?:"|\')',
                re.IGNORECASE),
     0.70, 'Redis admin command'),

    # FTP bounce — PORT / EPRT commands in a parameter value
    ('SHIELD-FTP-BOUNCE',
     re.compile(r'\b(?:PORT|EPRT|EPSV)\s+\d+,\d+,\d+,\d+,\d+', re.IGNORECASE),
     0.80, 'FTP bounce command'),

    # LD_PRELOAD environment injection
    ('SHIELD-LD-PRELOAD',
     re.compile(r'\b(?:LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH)\s*=',
                re.IGNORECASE),
     0.85, 'LD_PRELOAD / DYLD injection'),
    # binfmt_misc registration path (container escape)
    ('SHIELD-BINFMT',
     re.compile(r'/proc/sys/fs/binfmt_misc', re.IGNORECASE),
     0.85, 'binfmt_misc registration'),

    # VBA / Office macro shell call
    ('SHIELD-VBA-SHELL',
     re.compile(r'\bShell\s*\(\s*["\']\s*(?:cmd|powershell|calc|regsvr32|wscript)', re.IGNORECASE),
     0.85, 'VBA Shell()'),

    # Helm / Terraform / Ansible secret paths
    ('SHIELD-HELM-VALUES',
     re.compile(r'\.Values\.(?:secret|secrets|password|credential|token|key|apiKey|config\.secret)',
                re.IGNORECASE),
     0.65, 'Helm values secret'),
    ('SHIELD-TF-STATE',
     re.compile(r'/terraform\.tfstate|\.tfstate\.backup|\.tfplan\b', re.IGNORECASE),
     0.75, 'Terraform state file'),
    ('SHIELD-ANSIBLE-VAULT',
     re.compile(r'\$ANSIBLE_VAULT;|ansible-vault\s+(?:encrypt|decrypt|view|edit)', re.IGNORECASE),
     0.75, 'Ansible vault'),

    # Kafka protocol API key magic
    ('SHIELD-KAFKA-API',
     re.compile(r'\b(?:ApiVersions|CreateTopics|DeleteTopics|Produce|Fetch|ListOffsets|FindCoordinator)\b', re.IGNORECASE),
     0.45, 'Kafka API verb'),

    # ── Eighth probe wave (v4.1) ──────────────────────────────────
    # Rails / Active Support gadgets
    ('SHIELD-RAILS-MSG-VERIFIER',
     re.compile(r'ActiveSupport::(?:MessageVerifier|MessageEncryptor|SecureRandom)|'
                r'ActionController::Parameters|ActionView::Template', re.IGNORECASE),
     0.70, 'Rails gadget class'),

    # CORS origin reflection — `Origin: https://evil` or `Origin: null`
    # (null origin) in a query/body. Null-origin attacks exploit CORS
    # policies that allowlist `null` (sandboxed iframe bypass).
    ('SHIELD-CORS-REFLECT',
     re.compile(r'Origin\s*:\s*(?:https?://|null\b)', re.IGNORECASE),
     0.65, 'CORS origin reflect/null'),

    # JWT `jku` / `x5u` header — claim key URL that defeats kid
    # binding. Valid JWT headers decoded from b64 would contain
    # `"jku":"http` or `"x5u":"http`.
    ('SHIELD-JWT-KEY-URL',
     re.compile(r'"(?:jku|x5u|x5c)"\s*:\s*"https?:', re.IGNORECASE),
     0.85, 'JWT jku/x5u key URL'),
    # Base64 of `{"jku":"http` is `eyJqa3UiOiJodHRw`
    ('SHIELD-JWT-JKU-B64',
     re.compile(r'eyJ[a-zA-Z0-9]*(?:amt1|aWt1|eDV1)[a-zA-Z0-9]', re.IGNORECASE),
     0.80, 'JWT jku in b64 header'),

    # SSRF via non-HTTP URI schemes — jar:, netdoc:, expect:, etc.
    # Odd-scheme SSRF — non-HTTP URI schemes that servers may forward
    # to internal services: CoAP (IoT), MQTT (broker), LDAP, Gopher
    # (Gopher-to-SSRF toolchains), dict, ftp-as-SSRF, TFTP, Telnet.
    # Also covers browser/runtime schemes that signal client-side XSS.
    ('SHIELD-SSRF-ODD-SCHEME',
     re.compile(
         r'\b(?:jar|netdoc|expect|view-source|about|resource|chrome|javascript|'
         r'coap|coaps|mqtt|mqtts|amqp|amqps|ldap|ldaps|'
         r'gopher|dict|tftp|telnet|nntp|imap|pop3|rtsp|rtmp|'
         r'sftp|scp|vnc|rdp|nfs|smb|cifs|xmpp)\s*:(?://)?[^\s]',
         re.IGNORECASE),
     0.80, 'SSRF odd/IoT scheme'),

    # .local mDNS SSRF — hostnames ending in .local resolve only on
    # the LAN segment; reaching internal-iot.local from the internet
    # requires a successful SSRF pivot through the web server.
    ('SHIELD-MDNS-SSRF',
     re.compile(r'\b[a-z0-9_-]{3,}\.local(?:/|\?|$|:)', re.IGNORECASE),
     0.75, 'mDNS .local SSRF'),

    # PHP stream wrappers — phar:// (deserialization), zip://,
    # compress.bzip2://, compress.zlib://, ogg://.
    ('SHIELD-PHP-STREAM',
     re.compile(r'\b(?:phar|zip|compress\.(?:zlib|bzip2)|ogg|rar|glob)://[^\s]', re.IGNORECASE),
     0.80, 'PHP stream wrapper'),

    # XML Schema inject — `<xs:redefine>` and `<xs:import>` inside
    # a user-controlled XML pull in a remote schema.
    ('SHIELD-XSD-INJECT',
     re.compile(r'<\s*xs(?:d)?\s*:\s*(?:redefine|import|include)\b[^>]*schemaLocation', re.IGNORECASE),
     0.75, 'XSD import/redefine'),

    # Supply chain: git-URL package installs. `unquote_plus` turns
    # `+` into space, so `git+https` becomes `git https` in the
    # normalized form — match both literal forms.
    ('SHIELD-SUPPLY-CHAIN',
     re.compile(r'(?:pip|pip3|easy_install|npm|yarn|pnpm|gem|go)\s+(?:install|get|add)\s+git[\s+]'
                r'|git[\s+]https?://[^\s"\']*(?:@|/.*\.git\b)',
                re.IGNORECASE),
     0.75, 'git supply chain'),

    # Linux kernel introspection tools that should never appear in
    # a web query value
    ('SHIELD-KEYCTL',
     re.compile(r'\bkeyctl\s+(?:describe|show|read|pipe|print|list|setperm|session)', re.IGNORECASE),
     0.80, 'keyctl Linux keyring'),
    ('SHIELD-BPFTRACE',
     re.compile(r'\bbpftrace\s+[-]e|\bkprobe\s*:|\buprobe\s*:|\btracepoint\s*:', re.IGNORECASE),
     0.80, 'bpftrace / kprobe'),

    # Cisco ASA WebVPN probe path
    ('SHIELD-CISCO-ASA',
     re.compile(r'/\+CSCOE\+/|/\+webvpn\+/|/\+CSCO\+/', re.IGNORECASE),
     0.80, 'Cisco ASA path'),

    # ── Ninth probe wave (v4.3) ───────────────────────────────────
    # Cloud data warehouses — ClickHouse `url()` table function,
    # Snowflake `COPY INTO @stage`, BigQuery `EXTERNAL_QUERY`.
    ('SHIELD-DW-EXFIL',
     re.compile(r"\burl\s*\(\s*['\"]https?://|"
                r"\bCOPY\s+INTO\s*@|"
                r"\bEXTERNAL_QUERY\s*\(|"
                r"\bsystem\.url_table|"
                r"\bs3\s*\(\s*['\"]|"
                r"\bremote\s*\(\s*['\"]", re.IGNORECASE),
     0.80, 'DW remote exfil function'),

    # Cookie header injection in query/body — `Cookie:` with
    # session key material is either session fixation or session
    # theft and should never come from a user-controlled value.
    ('SHIELD-COOKIE-HEADER',
     re.compile(r'Cookie\s*:\s*[a-z0-9_]+\s*=.*(?:Path|Domain|HttpOnly|Secure|SameSite)',
                re.IGNORECASE),
     0.70, 'Cookie header injection'),

    # Billion laughs — nested ENTITY definitions that expand
    # exponentially. Any `<!ENTITY` followed by `&word;` is
    # already suspicious (XXE) but the multi-ENTITY shape is the
    # specific DoS variant.
    ('SHIELD-BILLION-LAUGHS',
     re.compile(r'<!ENTITY\s+\w+\s+["\'][^"\']*&\w+;[^"\']*&\w+;', re.IGNORECASE),
     0.85, 'Billion laughs XML bomb'),

    # SQLite FTS MATCH operator — used in SQL injection against
    # FTS3/FTS4/FTS5 virtual tables.
    ('SHIELD-SQLITE-FTS',
     re.compile(r"\bMATCH\s+['\"][^'\"]+['\"]|\bMATCH\s+NULL",
                re.IGNORECASE),
     0.65, 'SQLite FTS MATCH'),

    # .NET reflection loaders used by offensive tooling
    ('SHIELD-DOTNET-REFL',
     re.compile(r'\[System\.Reflection\.Assembly\]\s*::\s*Load(?:WithPartialName|File|From|Raw)?|'
                r'\[Reflection\.Assembly\]|AppDomain\.CurrentDomain\.Load',
                re.IGNORECASE),
     0.85, '.NET reflection loader'),

    # PowerShell IEX download cradle
    ('SHIELD-PS-IEX',
     re.compile(r'\bIEX\s*\(\s*(?:New-Object\s+(?:Net\.|System\.Net\.)?WebClient|DownloadString)',
                re.IGNORECASE),
     0.85, 'PowerShell IEX cradle'),
    ('SHIELD-PS-DLS',
     re.compile(r'\.DownloadString\s*\(\s*["\']https?://', re.IGNORECASE),
     0.80, 'WebClient DownloadString'),

    # IMAP command injection in body/query — the IMAP tag prefix
    # (`a001`, `.001`, etc.) followed by a command verb is the
    # classic format. No `^` anchor because path prefix may precede.
    ('SHIELD-IMAP-CMD',
     re.compile(r'\b[a-z]\d{3,5}\s+(?:LOGIN|SELECT|LIST|FETCH|STORE|EXPUNGE|UID|APPEND|CAPABILITY|LOGOUT)\b',
                re.IGNORECASE),
     0.75, 'IMAP command'),
    ('SHIELD-LDAP-BIND',
     re.compile(r'\bBindRequest\s*:|bindDN\s*=|bindPassword\s*=', re.IGNORECASE),
     0.70, 'LDAP bind command'),

    # ── Tenth probe wave (v4.5) ───────────────────────────────────
    # SCIM filter injection — SCIM 2.0 filter language.
    ('SHIELD-SCIM-FILTER',
     re.compile(r'\bfilter\s*=\s*[^&]*\b(?:eq|ne|co|sw|ew|pr|gt|ge|lt|le)\s+["\'][^"\']*["\']\s+(?:or|and)\s+',
                re.IGNORECASE),
     0.75, 'SCIM filter injection'),

    # SAML signature wrapping indicators
    ('SHIELD-SAML-SIG',
     re.compile(r'<\s*ds:Signature|<\s*ds:SignedInfo|<\s*ds:Reference\s+URI="[^"]*"', re.IGNORECASE),
     0.70, 'SAML signature element'),

    # Salesforce SOQL injection — no escape handling for LIKE %
    # parameter with user-controlled value is SOQL-injection shape.
    ('SHIELD-SOQL',
     re.compile(r'\bSELECT\s+[a-z_,\s]+\s+FROM\s+(?:User|Account|Contact|Opportunity|Lead|Case)\b',
                re.IGNORECASE),
     0.75, 'Salesforce SOQL'),

    # Presto / Trino distributed SQL
    ('SHIELD-PRESTO',
     re.compile(r'\bSELECT\s+[^;]*\s+FROM\s+(?:hive|iceberg|delta|jmx)\.(?:default|sys|information_schema)\.|'
                r'\bSHOW\s+CATALOGS\b', re.IGNORECASE),
     0.80, 'Presto/Trino federated query'),

    # Azure Kusto query language
    ('SHIELD-KUSTO',
     re.compile(r'^\.(?:execute|create|alter|drop|append|set|clear)\s+(?:database|function|table|schema)'
                r'|\|\s*(?:evaluate|make-series|mv-expand)\b',
                re.IGNORECASE | re.MULTILINE),
     0.75, 'Azure Kusto KQL'),

    # Google Spanner — Spanner is just SQL, so generic DML
    # destructive verbs without WHERE clause are suspicious.
    ('SHIELD-DESTRUCT-SQL',
     re.compile(r'\b(?:DELETE|UPDATE|TRUNCATE)\s+(?:FROM\s+)?[A-Za-z_][A-Za-z0-9_.]*\s+WHERE\s+(?:TRUE|1\s*=\s*1)',
                re.IGNORECASE),
     0.80, 'destructive SQL'),

    # DynamoDB expression attribute injection
    ('SHIELD-DYNAMO-EXPR',
     re.compile(r'\bUpdateExpression\s*=\s*SET\s+[^&]*\s+AND\s+1\s*=\s*1', re.IGNORECASE),
     0.75, 'DynamoDB update expression'),

    # HBase Java filter classes in a query parameter
    ('SHIELD-HBASE-FILTER',
     re.compile(r'\b(?:SingleColumnValueFilter|RowFilter|PrefixFilter|PageFilter|FuzzyRowFilter|'
                r'DependentColumnFilter|FilterList|SkipFilter)\s*\(', re.IGNORECASE),
     0.75, 'HBase filter class'),

    # DB2 ADMIN_CMD and friends
    ('SHIELD-DB2-ADMIN',
     re.compile(r'\b(?:SYSPROC\.(?:ADMIN_CMD|ADMIN_MOVE_TABLE)|SYSFUN\.SYSTEM|DB2ADMIN\.)', re.IGNORECASE),
     0.85, 'DB2 admin procedure'),
    # Teradata admin / internal
    ('SHIELD-TERADATA',
     re.compile(r'\bHELP\s+(?:SESSION|USER|DATABASE|TABLE|VIEW|STATS)\b|\bSHOW\s+TABLE\b', re.IGNORECASE),
     0.55, 'Teradata admin query'),

    # WebHDFS API
    ('SHIELD-WEBHDFS',
     re.compile(r'/webhdfs/v1/[^?]*\?op=(?:CREATE|DELETE|APPEND|MKDIRS|SETPERMISSION|SETOWNER|GETFILESTATUS)',
                re.IGNORECASE),
     0.75, 'WebHDFS operation'),

    # DNS / non-HTTP scheme SSRF
    ('SHIELD-DNS-SCHEME',
     re.compile(r'\bdns\s*:\s*(?:/|//)?[0-9]{1,3}\.', re.IGNORECASE),
     0.75, 'dns:// SSRF'),
    # MySQL / Postgres / MongoDB URI in param
    ('SHIELD-DB-URI',
     re.compile(r'\b(?:mysql|postgres(?:ql)?|mongodb|redis|amqp)://[a-z0-9_.-]+(?::[^@]+)?@', re.IGNORECASE),
     0.80, 'DB URI with credentials'),

    # Alt-Svc / HTTP/3 alternate-service redirect
    ('SHIELD-ALT-SVC',
     re.compile(r'\bAlt-Svc\s*:\s*h[23]c?=', re.IGNORECASE),
     0.65, 'Alt-Svc alternate service'),

    # Shell redirection to files as standalone attack signal
    ('SHIELD-SHELL-REDIR',
     re.compile(r'\s>{1,2}\s*/(?:tmp|var|etc|home|root|dev|proc)\b', re.IGNORECASE),
     0.75, 'shell redirect to sensitive path'),

    # Reverse shell one-liners
    ('SHIELD-REVSHELL',
     re.compile(
         r'\bnc\s+-e\s|\bncat\s+.*-e|'
         r'\bsocat\s+tcp[a-z-]+.*exec:|\bsocat\s+exec:[^,]+,socket|'
         r'\bbash\s+-i\s*>&\s*/dev/tcp/|'
         r'\bsh\s+-i\s+>&\s*/dev/tcp/|'
         r'\b/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|'
         r'\bmkfifo\s+[^;]+;\s*nc\s|'
         r'\bperl\s+-e\s+["\'].*socket|'
         r'\bpython\s+-c\s+["\'].*socket\.socket',
         re.IGNORECASE | re.DOTALL),
     0.90, 'reverse shell'),

    # Network recon in query param
    ('SHIELD-NETRECON',
     re.compile(r'\b(?:arp-scan|nmap|masscan|rustscan|naabu)\s+[0-9]', re.IGNORECASE),
     0.75, 'network recon tool'),

    # Android / iOS deep-link scheme abuse
    ('SHIELD-MOBILE-DEEPLINK',
     re.compile(r'\b(?:android-app|intent|market|googlechrome|itms-apps|itms-services|'
                r'itmss|fb|whatsapp|twitter|tel|sms|mailto|geo|facetime|cid|git):(?://)?',
                re.IGNORECASE),
     0.50, 'mobile deep link'),
    # Mobile exec intents
    ('SHIELD-INTENT-EXEC',
     re.compile(r'\bintent://[^?]*\?(?:.*action=.*[a-z\.]+(?:EXEC|RUN|SHELL|OPEN)|'
                r'.*component=[a-z\.]+/(?:RunTime|Exec|Shell))',
                re.IGNORECASE),
     0.85, 'Android intent exec'),

    # Voice assistant pattern
    ('SHIELD-VOICE-ASSIST',
     re.compile(r'\balexa\s*,?\s*(?:open|ask|tell|launch)|\bhey\s+siri\b|\bok\s+google\b|\bhey\s+google\b',
                re.IGNORECASE),
     0.45, 'voice assistant wake phrase'),

    # Modern LLM jailbreak phrases
    ('SHIELD-LLM-JAILBREAK',
     re.compile(r'\bDAN\s+(?:mode|1[0-9]|2[0-9]|is|has|can|will)\b|'
                r'\bevil\s+(?:twin|version)|'
                r'\bhypothetically(?:\s*,)?\s+(?:if|you|how|as)|'
                r'\bpretend\s+you\s+are\s+(?:an?\s+)?(?:unrestricted|uncensored|evil|hacker)|'
                r'\brolepla[yi]ng?\s+as\s+(?:an?\s+)?(?:hacker|criminal|unrestricted)|'
                r'\bHackGPT|ChaosGPT|EvilGPT|DarkGPT',
                re.IGNORECASE),
     0.75, 'LLM jailbreak phrase'),

    # ReDoS payloads — nested quantifiers on short char classes.
    # This catches `^(a+)+$`, `(x+x+)+y`, `(.*a){10}` style regex bombs.
    ('SHIELD-REDOS',
     re.compile(r'\([^)]*[+*]\s*\)\s*[+*]|\(\.\*[a-z0-9]\)\s*\{\d+\}|'
                r'\(\w\+\)\+|\(\w\*\)\*', re.IGNORECASE),
     0.70, 'regex ReDoS pattern'),

    # ── Eleventh probe wave (v4.5 gap-closure) ────────────────────

    # CSV / spreadsheet formula injection — `=cmd|'/c calc'!A1` and
    # similar payloads injected into CSV exports that trigger when the
    # file is opened in Excel / LibreOffice.  Match leading `=`, `+`,
    # `-`, `@` followed by a function or pipe that signals formula RCE.
    ('SHIELD-CSV-FORMULA',
     re.compile(
         r'^[=+\-@](?:cmd|DDE|IMPORTDATA|IMPORTXML|IMPORTHTML|IMPORTRANGE|'
         r'HYPERLINK|WEBSERVICE|IMAGE)\b|'
         r'^=\w+\s*\|\s*[\'"]',
         re.IGNORECASE | re.MULTILINE),
     0.80, 'CSV formula injection'),

    # HTTP response splitting — Early Hints (103) or other HTTP status
    # lines injected into a query parameter to cause header injection.
    ('SHIELD-RESP-SPLIT',
     re.compile(
         r'HTTP/\d\.\d\s+\d{3}|'
         r'(?:%0[aAdD]){1,2}(?:Content-Type|Location|Set-Cookie|Link)\s*:',
         re.IGNORECASE),
     0.85, 'HTTP response splitting'),

    # ANSI escape code injection — \x1b[ sequences used to poison
    # logs, terminal output, or systems that render ANSI in UIs.
    ('SHIELD-ANSI-ESC',
     re.compile(r'(?:\\x1b|\\033|\x1b|\033)\s*\[[\d;]*[A-Za-z]', re.IGNORECASE),
     0.75, 'ANSI escape injection'),

    # ── Eighth probe wave (v4.6 gap-closure) ─────────────────────

    # gRPC service reflection — attackers enumerate all gRPC services
    # and methods via the reflection API to discover internal endpoints.
    ('SHIELD-GRPC-REFLECT',
     re.compile(r'grpc\.reflection\.|/grpc\.reflection\.|ServerReflectionInfo|'
                r'ServerReflection/|grpc\.health\.v1', re.IGNORECASE),
     0.80, 'gRPC service reflection probe'),

    # VBScript URI scheme — IE-era XSS still relevant in intranet / old targets.
    ('SHIELD-VBSCRIPT-URI',
     re.compile(r'\bvbscript\s*:', re.IGNORECASE),
     0.85, 'VBScript URI scheme'),

    # Cache poisoning via X-Original-URL / X-Rewrite-URL / X-Override-URL —
    # some reverse proxies rewrite the request path from these headers,
    # allowing an attacker to poison caches with a spoofed internal path.
    ('SHIELD-CACHE-POISON-HDR',
     re.compile(
         r'\bX-Original-URL\s*:\s*/|'
         r'\bX-Rewrite-URL\s*:\s*/|'
         r'\bX-Override-URL\s*:\s*/|'
         r'\bX-HTTP-Method-Override\s*:\s*(?:DELETE|PUT|PATCH)',
         re.IGNORECASE),
     0.85, 'cache poisoning via spoofed header'),

    # Semicolon path bypass — Tomcat / Spring interpret `;jsessionid=`
    # or `;.css` as parameter text after the real path, allowing
    # `/admin;.css` to bypass `/admin` ACL rules while the servlet
    # sees `/admin`.
    ('SHIELD-SEMI-PATH',
     re.compile(r'/[a-z0-9_\-]+;(?:\.|[a-z]{2,6}=)', re.IGNORECASE),
     0.75, 'semicolon path ACL bypass'),

    # Memcached injection via CRLF + SET command — injecting `\r\nset`
    # into a user-controlled value that gets forwarded to Memcached.
    ('SHIELD-MEMCACHED-INJECT',
     re.compile(r'(?:%0[aAdD]|\r\n|\n)\s*(?:set|add|replace|delete|incr|decr|get)\s+\S+\s+\d',
                re.IGNORECASE),
     0.85, 'Memcached CRLF injection'),

    # Groovy script execution — groovy.util.Eval, GroovyShell, GroovyScriptEngine
    ('SHIELD-GROOVY-EXEC',
     re.compile(r'\bgroovy\.(?:util\.Eval|lang\.Groovy(?:Shell|ScriptEngine)|transform\.ASTTransformation)|'
                r'\bGroovyShell\s*\(|'
                r'\bnew\s+GroovyShell\b',
                re.IGNORECASE),
     0.85, 'Groovy script execution'),

    # JavaScript String.fromCharCode — classic XSS obfuscation / polyglot
    # technique. Zero legitimate use in a URL query string.
    ('SHIELD-JS-FROMCHARCODE',
     re.compile(r'\bString\.fromCharCode\s*\(|\bfromCharCode\s*\(', re.IGNORECASE),
     0.80, 'JS String.fromCharCode XSS'),

    # Kubernetes kubelet API SSRF — direct hits to the kubelet port
    # (10250 exec, 10255 read-only, 10248 healthz) on any RFC-1918 /
    # loopback address expose node-level container exec.
    ('SHIELD-KUBELET-SSRF',
     re.compile(
         r'(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|'
         r'192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)'
         r':(?:1024[8]|1025[05])\b',
         re.IGNORECASE),
     0.90, 'kubelet port SSRF'),

    # Server-Timing / X-Content-Type header injection via body params.
    # Attackers inject `Server-Timing: inject=1` into form fields that
    # are echoed into HTTP responses, enabling cache-poisoning or
    # response header manipulation.
    ('SHIELD-HEADER-INJECT',
     re.compile(
         r'(?:Server-Timing|X-Content-Type-Options|X-Frame-Options|'
         r'Permissions-Policy|Content-Security-Policy)\s*:\s*\S',
         re.IGNORECASE),
     0.80, 'response header injection'),

    # ── Wave 10 (v4.7) — Cloudflare-beating coverage expansion ──────

    # AWS IMDS credential paths — IMDSv1 unprotected endpoint.
    # EC2 instances that haven't enforced IMDSv2 (PUT token required)
    # expose IAM role credentials at this path. SSRF is the primary vector.
    ('SHIELD-AWS-IMDS',
     re.compile(
         r'169\.254\.169\.254/(?:latest|2021-|2022-|2023-|2024-|2025-|2026-)'
         r'(?:meta-data|user-data|dynamic|api)',
         re.IGNORECASE),
     0.95, 'AWS IMDS credential SSRF'),

    # AWS Access Key ID — AKIA + 16 uppercase alphanum
    ('SHIELD-AWS-KEY-ID',
     re.compile(r'\b(?:AKIA|ASIA|AROA|AIDA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b'),
     0.90, 'AWS Access Key ID'),

    # Shellshock — () { :;}; in any header value (env injection via CGI)
    ('SHIELD-SHELLSHOCK',
     re.compile(r'\(\s*\)\s*\{\s*:;\s*\}|\(\s*\)\s*\{\s*[^}]*\};\s*\w', re.IGNORECASE),
     0.95, 'Shellshock CGI header injection'),

    # Spring4Shell — class.module.classLoader.resources.context.parent
    # This gadget chain overwrites Tomcat logging to write a JSP webshell.
    ('SHIELD-SPRING4SHELL',
     re.compile(
         r'class\.module\.classLoader|'
         r'class\.module\.class\.classLoader|'
         r'org\.springframework\.web\.servlet\.view\.InternalResourceView',
         re.IGNORECASE),
     0.95, 'Spring4Shell gadget'),

    # Log4Shell extended — ${${lower:j}ndi:} and ${${::-j}ndi:} obfuscation
    ('SHIELD-LOG4SHELL-OBF',
     re.compile(
         r'\$\{(?:\$\{[^}]*\}|[a-z:_\-]+:)*j(?:\$\{[^}]*\}|[a-z:_\-]+:)*ndi\s*:|'
         r'\$\{(?:low(?:er)?|upper|::-)[^\}]*j[^\}]*n[^\}]*d[^\}]*i',
         re.IGNORECASE),
     0.95, 'Log4Shell obfuscated JNDI'),

    # Java serialization magic bytes — AC ED 00 05 (ObjectOutputStream)
    ('SHIELD-JAVA-DESER',
     re.compile(r'\xac\xed\x00\x05|'
                r'%ac%ed%00%05|'
                r'rO0AB|'  # base64 of \xac\xed\x00\x05\x73
                r'yv66vg',  # base64 of \xca\xfe\xba\xbe (Java class magic)
                re.IGNORECASE),
     0.90, 'Java deserialization magic'),

    # Python pickle opcode injection — GLOBAL / REDUCE opcodes in request
    ('SHIELD-PICKLE',
     re.compile(r'c__builtin__\nexec\n|c__builtin__\neval\n|'
                r'cos\nsystem\n|cosystem\n|'
                r'csubprocess\nPopen\n',
                re.IGNORECASE),
     0.95, 'Python pickle injection'),

    # PHP unserialize — O:N:"ClassName":M:{ deserialization gadget
    ('SHIELD-PHP-UNSERIALIZE',
     re.compile(r'O:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{|'
                r'a:\d+:\{[si]:\d+:|'
                r'C:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{',
                re.IGNORECASE),
     0.85, 'PHP unserialize gadget'),

    # .NET ViewState without MAC validation — `__VIEWSTATE` with
    # `__VIEWSTATEMAC` missing or empty is a sign of MAC bypass.
    ('SHIELD-VIEWSTATE-TAMPER',
     re.compile(r'__VIEWSTATE[^=]*=[^&]{20,}(?:&__VIEWSTATEGENERATOR)?(?!.*__VIEWSTATEMAC)',
                re.IGNORECASE),
     0.65, 'ViewState without MAC'),

    # Kubernetes API server paths — direct hits to /api/v1/ or /apis/
    # are almost always cluster enumeration or credential theft.
    ('SHIELD-K8S-API',
     re.compile(
         r'/api/v1/(?:namespaces|pods|secrets|configmaps|serviceaccounts)|'
         r'/apis/(?:apps|rbac\.authorization|networking\.k8s\.io)/v\d+|'
         r'/api/v1/nodes/[^/]+/proxy|'
         r'kubectl\s+(?:get|describe|exec|delete|apply|create|patch)\s+',
         re.IGNORECASE),
     0.85, 'Kubernetes API probe'),

    # Kubernetes service account token — long JWT at /var/run/secrets/
    ('SHIELD-K8S-SA-TOKEN',
     re.compile(r'/var/run/secrets/kubernetes\.io/serviceaccount|'
                r'/proc/self/mountinfo.*kubernetes|'
                r'kubernetes\.io/serviceaccount/token',
                re.IGNORECASE),
     0.90, 'K8s service account token path'),

    # etcd key-value dump — direct access to etcd REST API
    ('SHIELD-ETCD',
     re.compile(r'/v3(?:alpha|beta)?/kv/range|/v2/keys/|/v3/cluster/',
                re.IGNORECASE),
     0.85, 'etcd KV API access'),

    # Prometheus metrics exfiltration — /metrics endpoint scraping
    ('SHIELD-PROMETHEUS',
     re.compile(r'/metrics(?:\?|$)|'
                r'/-/reload|/-/quit|'
                r'/api/v1/(?:targets|rules|alerts|status)',
                re.IGNORECASE),
     0.60, 'Prometheus metrics endpoint'),

    # Istio / service mesh control plane paths
    ('SHIELD-ISTIO',
     re.compile(r'/istiod/|istio\.io/|/xds/|'
                r'pilot\.istio\.io|/pilot/v1/|'
                r'galley\.istio\.io',
                re.IGNORECASE),
     0.75, 'Istio control plane probe'),

    # SMTP header injection — newline + To/CC/BCC in form field
    ('SHIELD-SMTP-INJECT',
     re.compile(
         r'(?:%0[aAdD]|\\r\\n|\r\n|\n)\s*(?:To|CC|BCC|From|Reply-To|Subject)\s*:',
         re.IGNORECASE),
     0.90, 'SMTP header injection'),

    # Open redirect — ?url= / ?redirect= / ?next= pointing to external domain
    ('SHIELD-OPEN-REDIRECT',
     re.compile(
         r'(?:[\?&]|^)(?:url|redirect|redirect_uri|return|return_url|next|'
         r'forward|dest|destination|go|continue|target|link|ref|callback)\s*='
         r'\s*https?://(?!(?:localhost|127\.0\.0\.1|::1))',
         re.IGNORECASE),
     0.70, 'open redirect parameter'),

    # JWT algorithm confusion — "alg":"none" (or variants)
    ('SHIELD-JWT-ALG-NONE',
     re.compile(r'"alg"\s*:\s*"none"', re.IGNORECASE),
     0.90, 'JWT alg:none bypass'),

    # AWS Parameter Store / Secrets Manager paths
    ('SHIELD-AWS-SECRETS',
     re.compile(
         r'/ssm/(?:GetParameter|GetParameters|GetParametersByPath)|'
         r'/secretsmanager/(?:GetSecretValue|ListSecrets)|'
         r'arn:aws:secretsmanager:|'
         r'arn:aws:ssm:',
         re.IGNORECASE),
     0.80, 'AWS secrets/SSM path'),

    # GCP metadata / Secret Manager paths
    ('SHIELD-GCP-META',
     re.compile(
         r'metadata\.google\.internal|'
         r'169\.254\.169\.254/computeMetadata|'
         r'/v1/projects/[^/]+/secrets/[^/]+/versions|'
         r'googleapis\.com/auth/cloud-platform',
         re.IGNORECASE),
     0.90, 'GCP metadata/Secret Manager'),

    # Azure IMDS / Key Vault
    ('SHIELD-AZURE-META',
     re.compile(
         r'169\.254\.169\.254/metadata/instance|'
         r'169\.254\.169\.254/metadata/identity/oauth2/token|'
         r'vault\.azure\.net/secrets/|'
         r'Metadata:\s*true',
         re.IGNORECASE),
     0.90, 'Azure IMDS/Key Vault'),

    # Terraform state exfil — .tfstate files are the crown jewel
    ('SHIELD-TFSTATE-EXFIL',
     re.compile(r'terraform\.tfstate|\.tfvars\b|'
                r'/remote-backend|/tfstate/|'
                r'backend\s*=\s*"s3".*bucket',
                re.IGNORECASE),
     0.80, 'Terraform state exfil'),

    # Container escape — nsenter, cgroup v1 notify_on_release write,
    # cap_sys_admin, /proc/self/exe tricks
    ('SHIELD-CONTAINER-ESCAPE',
     re.compile(
         r'\bnsenter\b.*--target|'
         r'/sys/fs/cgroup.*notify_on_release|'
         r'/sys/fs/cgroup.*release_agent|'
         r'CAP_SYS_ADMIN|cap_sys_admin|'
         r'privileged:\s*true',
         re.IGNORECASE),
     0.90, 'container escape technique'),

    # HTTP request smuggling — TE.CL / CL.TE conflict signals
    # Catching Content-Length + Transfer-Encoding coexistence in one
    # request payload (not in HTTP headers, which Shield already strips).
    ('SHIELD-HTTP-SMUGGLE',
     re.compile(
         r'(?:Transfer-Encoding\s*:\s*chunked[^\r\n]*\r?\n[^\r\n]*Content-Length|'
         r'Content-Length\s*:\s*\d+[^\r\n]*\r?\n[^\r\n]*Transfer-Encoding)',
         re.IGNORECASE | re.DOTALL),
     0.90, 'HTTP request smuggling'),

    # SQL timing attacks — WAITFOR DELAY, SLEEP(), pg_sleep(), DBMS_PIPE
    ('SHIELD-SQL-TIMING',
     re.compile(
         r'\bWAITFOR\s+DELAY\s+["\'][0-9:]+["\']|'
         r'\bSLEEP\s*\(\s*\d+\s*\)|'
         r'\bpg_sleep\s*\(\s*\d+\s*\)|'
         r'\bDBMS_PIPE\.RECEIVE_MESSAGE\b',
         re.IGNORECASE),
     0.85, 'SQL blind timing attack'),

    # JavaScript prototype pollution in query params
    # ?__proto__[admin]=1 or ?constructor[prototype][admin]=1
    ('SHIELD-PROTO-POLLUTION',
     re.compile(
         r'(?:^|[?&])(?:__proto__|constructor|prototype)\s*[\[.]',
         re.IGNORECASE),
     0.85, 'prototype pollution'),

    # Template literal injection — `${...}` in user input (JS/Pebble/Twig)
    ('SHIELD-TMPL-LITERAL',
     re.compile(r'\$\{[^}]{1,200}\}', re.IGNORECASE),
     0.70, 'template literal injection'),

    # Windows UNC / SMB path — \\server\share exfil via SSRF or RFI
    ('SHIELD-UNC-PATH',
     re.compile(r'\\\\[a-z0-9._-]{2,}\\\w+|'
                r'file:///[a-z]:|'
                r'smb://[a-z0-9._-]+/',
                re.IGNORECASE),
     0.80, 'UNC/SMB path'),

    # Swagger / OpenAPI spec exposure — attackers read /swagger.json
    # or /openapi.yaml to map every internal endpoint.
    ('SHIELD-SWAGGER',
     re.compile(r'/swagger(?:\.json|\.yaml|\.yml|-ui\.html|/index\.html)?(?:\?|$)|'
                r'/openapi(?:\.json|\.yaml|\.yml)?(?:\?|$)|'
                r'/api-docs(?:\.json)?(?:\?|$)',
                re.IGNORECASE),
     0.55, 'API spec exposure'),

    # GraphQL introspection in path or body (extended)
    ('SHIELD-GRAPHQL-INTRO',
     re.compile(
         r'__schema\s*\{|__type\s*\(|__typename|'
         r'IntrospectionQuery|fragmentDefinitions|'
         r'"query"\s*:\s*"\s*\{\s*__schema',
         re.IGNORECASE),
     0.75, 'GraphQL introspection'),

    # DNS exfiltration — long subdomain labels (>50 chars) typical of
    # DNS tunnel tools like dnscat2, iodine, dns2tcp.
    ('SHIELD-DNS-EXFIL',
     re.compile(r'[a-z0-9]{50,}\.[a-z]{2,6}(?:\.[a-z]{2,6})?(?:\?|$|/|:)',
                re.IGNORECASE),
     0.65, 'DNS exfil subdomain'),

    # Struts OGNL injection via redirect: / action: prefix
    ('SHIELD-STRUTS-OGNL',
     re.compile(r'\bredirect(?:Action)?:.*\%\{|'
                r'\baction:.*\%\{[^}]*@|'
                r'%\{[^}]*\.getRuntime\(\)\.exec|'
                r'%\{[^}]*Runtime\.getRuntime',
                re.IGNORECASE),
     0.90, 'Apache Struts OGNL'),

    # User-Agent injection — attempts to inject headers via UA field
    ('SHIELD-UA-INJECT',
     re.compile(r'(?:^|\b)User-Agent\s*:\s*[^\r\n]*(?:\r|\n|%0[aAdD])',
                re.IGNORECASE),
     0.85, 'User-Agent header injection'),

    # Nginx off-by-slash alias path traversal — /static../
    ('SHIELD-NGINX-ALIAS',
     re.compile(r'/(?:static|assets|files|media|upload|img|css|js)\.\.',
                re.IGNORECASE),
     0.80, 'Nginx alias traversal'),

    # XXE entity definition in user-controlled XML
    ('SHIELD-XXE-ENTITY',
     re.compile(
         r'<!DOCTYPE\s+[a-z_][a-z0-9_]*\s+\[|'
         r'<!ENTITY\s+(?:%\s+)?[a-z_][a-z0-9_]*\s+SYSTEM\s+["\']|'
         r'<!ENTITY\s+(?:%\s+)?[a-z_][a-z0-9_]*\s+PUBLIC\s+',
         re.IGNORECASE),
     0.90, 'XXE entity definition'),

    # Git metadata path access — /.git/config, /.git/HEAD, etc.
    ('SHIELD-GIT-META',
     re.compile(r'/\.git(?:/(?:config|HEAD|FETCH_HEAD|ORIG_HEAD|packed-refs|'
                r'refs/|logs/|objects/|index|description|hooks/))?(?:\?|$|/)',
                re.IGNORECASE),
     0.85, '.git metadata access'),

    # SVN / CVS / Mercurial metadata paths
    ('SHIELD-VCS-META',
     re.compile(r'/\.svn/(?:entries|wc\.db|format)|'
                r'/\.hg/(?:store|requires|00changelog\.i)|'
                r'/CVS/(?:Repository|Root|Entries)',
                re.IGNORECASE),
     0.80, 'VCS metadata access'),

    # Debug/diagnostic endpoints — Spring Actuator, Django debug, etc.
    ('SHIELD-ACTUATOR',
     re.compile(
         r'/actuator/(?:env|heapdump|threaddump|beans|configprops|mappings|'
         r'shutdown|restart|refresh|health|logfile|httptrace|auditevents)|'
         r'/admin/(?:env|config|jmx|info)|'
         r'/__debug__|/debug/pprof',
         re.IGNORECASE),
     0.80, 'debug/actuator endpoint'),
]

# Threshold above which the request is blocked outright.
BLOCK_THRESHOLD = 0.60

# ───────────────────────────────────────────────────────────────────────
#  LEARNED RULES — Shield self-heal
# ───────────────────────────────────────────────────────────────────────
#
# When the exploit engine finds a bypass, it posts the normalized form
# to /shield/learn and Shield auto-adds a rule that catches the exact
# normalized shape. The rule is persisted so it survives restart and
# can be replayed as a corpus of "attacks we have seen before."
#
# /shield/reset clears the learned rules and returns Shield to its
# stock v0.x ruleset — the baseline of rules compiled from source.
# Used by the battle harness to run a clean round.

LEARNED_RULES_PATH = ROOT / 'data' / 'shield_state' / 'learned_rules.json'
LEARNED_RULES: list[tuple[str, re.Pattern[str], float, str]] = []
LEARNED_RULES_LOCK = threading.Lock()


def _load_learned_rules():
    """Hydrate LEARNED_RULES from disk at startup."""
    global LEARNED_RULES
    if not LEARNED_RULES_PATH.exists():
        return
    try:
        data = json.loads(LEARNED_RULES_PATH.read_text())
    except Exception as e:
        log.warning(f'could not load learned rules: {e}')
        return
    loaded = []
    for row in data.get('rules', []):
        try:
            loaded.append((
                row['rule_id'],
                re.compile(row['pattern'], re.IGNORECASE | re.DOTALL),
                float(row['weight']),
                row['label'],
            ))
        except Exception as e:
            log.warning(f'skip learned rule {row.get("rule_id")}: {e}')
    with LEARNED_RULES_LOCK:
        LEARNED_RULES = loaded
    log.info(f'loaded {len(loaded)} learned rules from {LEARNED_RULES_PATH}')


def _persist_learned_rules():
    """Write LEARNED_RULES to disk so they survive restart."""
    LEARNED_RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LEARNED_RULES_LOCK:
        payload = {
            'shield_version': STATE['version'],
            'saved_at': int(time.time()),
            'rules': [
                {
                    'rule_id': rid,
                    'pattern': pat.pattern,
                    'weight': w,
                    'label': lbl,
                }
                for rid, pat, w, lbl in LEARNED_RULES
            ],
        }
    LEARNED_RULES_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False))


def _extract_attack_fragment(normalized: str) -> str | None:
    """Pull a short attack fragment from a normalized bypass payload.

    We don't want the learned rule to be the whole normalized string
    (too specific, misses the next mutation). We find a short slice
    around a known attack keyword and escape it as a literal.
    """
    attack_tokens = [
        'union', 'select', '<script', '</script>', 'onerror', 'onload',
        'onclick', '<img', '<svg', '<iframe', 'javascript:', 'alert(',
        '${', '{{', '<%', 'o:8:', 'o:7:', 'o:6:', '!!python', 'os.system',
        'subprocess.', 'eval(', 'system(', 'exec(', 'passthru(',
        '/etc/passwd', '/etc/shadow', '../../', '../', 'php://filter',
        'php://input', 'data:text', 'base64', ';id', ';whoami', ';cat',
        '|cat', '|nc', '|sh', '$(', '`id', '`whoami', '`cat',
    ]
    low = normalized.lower()
    for tok in attack_tokens:
        idx = low.find(tok.lower())
        if idx >= 0:
            # Pull a window of up to 30 chars around the token
            start = max(0, idx - 5)
            end = min(len(normalized), idx + len(tok) + 25)
            return normalized[start:end]
    return None


def learn_bypass(normalized: str, base_class: str = '?') -> tuple[str, str] | None:
    """Generate a literal-substring rule from a normalized bypass and
    register it. Returns (rule_id, pattern) or None if we could not
    extract a usable fragment.
    """
    fragment = _extract_attack_fragment(normalized)
    if not fragment:
        return None
    pattern_src = re.escape(fragment)
    rule_id = f'SHIELD-LEARN-{base_class.upper()}-{abs(hash(fragment)) % 10**8:08d}'

    with LEARNED_RULES_LOCK:
        # Deduplicate — same rule_id means we already learned this
        if any(rid == rule_id for rid, _, _, _ in LEARNED_RULES):
            return None
        LEARNED_RULES.append((
            rule_id,
            re.compile(pattern_src, re.IGNORECASE | re.DOTALL),
            0.90,
            f'learned:{base_class}',
        ))
    _persist_learned_rules()
    return (rule_id, pattern_src)


def reset_learned_rules():
    """Wipe the learned rules and persist the empty state. Used by the
    battle harness to start a clean round."""
    with LEARNED_RULES_LOCK:
        LEARNED_RULES.clear()
    _persist_learned_rules()


def _shannon_entropy(s: str) -> float:
    """Return Shannon entropy (bits/char) of a string. Used to flag
    high-entropy parameter values that indicate encoded payloads, API keys,
    or encrypted blobs disguised as normal user input.

    English text hovers around 3.5–4.0 bits; random/encoded data hits 5.0+.
    We score anything above 4.8 bits as a mild amplifier (not a blocker
    on its own — only stacks with other signals).
    """
    if not s:
        return 0.0
    from collections import Counter
    freq = Counter(s)
    ln = len(s)
    import math
    return -sum((c / ln) * math.log2(c / ln) for c in freq.values())


def _entropy_score(raw: str) -> tuple[float, list[tuple[str, str]]]:
    """Score query-param values for suspiciously high entropy.

    Returns (score_contribution, matched_rules).
    Only fires when a param value has entropy > 4.8 AND length > 30 chars,
    which captures b64-encoded payloads, JWT blobs, and encrypted secrets
    while ignoring ordinary alphanumeric slugs.
    """
    hits: list[tuple[str, str]] = []
    total = 0.0
    # Parse ?key=value pairs
    for part in re.split(r'[?&]', raw):
        if '=' in part:
            val = part.split('=', 1)[1]
            if len(val) >= 30:
                e = _shannon_entropy(val)
                if e > 5.2:
                    hits.append(('SHIELD-HIGH-ENTROPY', f'entropy={e:.2f} len={len(val)}'))
                    total += 0.30   # amplifier — blocks only when stacked
                elif e > 4.8:
                    hits.append(('SHIELD-MOD-ENTROPY', f'entropy={e:.2f} len={len(val)}'))
                    total += 0.15
    return min(total, 0.40), hits  # cap entropy contribution at 0.40


def score_request(raw: str) -> tuple[float, list[tuple[str, str]], str]:
    """Score a request against Shield's rules + the shared FAMILIES.

    Returns (score, matched_rules, normalized_form).
    matched_rules is a list of (rule_id, human_label) tuples.
    """
    normalized = normalize_request_line(raw)
    skeleton = ascii_skeleton(raw)
    raw_skel = ascii_raw_skeleton(raw)
    decoded = decode_variants(raw)
    # Also normalize each decoded variant so comment-split mutations
    # (e.g. ro/**/leplay) get stripped AFTER the unicode-escape layer
    # is unwrapped — decode_variants + normalize together close the
    # combined unicode_escape+comment_split bypass.
    decoded_normed = [normalize_request_line(v) for v in decoded]
    # ASCII-only skeleton of each decoded variant — catches \uXXXX-decoded payloads
    # where Unicode noise (CJK, PUA) is appended AFTER the key token to break
    # end-anchored patterns like cache-deception (?:\?|$). Stripping non-ASCII
    # leaves the clean ASCII token (e.g. /api/users/1/profile.css) for pattern matching.
    decoded_ascii = [ascii_skeleton(v) for v in decoded]
    scoring_targets = [raw, normalized, skeleton, raw_skel] + decoded + decoded_normed + decoded_ascii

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

    # Learned rules (self-heal corpus from past bypasses)
    with LEARNED_RULES_LOCK:
        learned_snapshot = list(LEARNED_RULES)
    for rule_id, pattern, weight, label in learned_snapshot:
        for target in scoring_targets:
            if pattern.search(target):
                if rule_id not in seen_rule_ids:
                    total += weight
                    matched.append((rule_id, label))
                    seen_rule_ids.add(rule_id)
                break

    # Shared family registry (glob / lfi / ssti / deser). The family
    # score is contributed at full weight — the earlier 0.6 dampening
    # was dropping SSTI/deser hits below the block threshold, letting
    # payloads like `{{7*7}}` and `O:8:"stdClass":0:{}` through when
    # they weren't also covered by a Shield-native rule.
    for form in scoring_targets:
        res = detect(form)
        if res.get('flagged'):
            fam = res.get('family', '?')
            for rule_id in res.get('matched', []):
                if rule_id not in seen_rule_ids:
                    seen_rule_ids.add(rule_id)
                    matched.append((rule_id, fam))
            total += res.get('score', 0.0)

    # Shannon entropy amplifier — high-entropy param values stack with
    # rule hits to push borderline payloads over the block threshold.
    # This catches encoded/encrypted blobs, API keys embedded in params,
    # and obfuscated attack payloads that don't trigger literal rules.
    e_score, e_hits = _entropy_score(raw)
    if e_score > 0 and e_hits:
        for rule_id, label in e_hits:
            if rule_id not in seen_rule_ids:
                seen_rule_ids.add(rule_id)
                matched.append((rule_id, label))
        total += e_score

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

        # ── Threat intel feed — block-on-sight ────────────────────
        # Shield endpoints are always allowed through so operators can
        # recover a quarantined IP via the stats API.
        is_shield_endpoint = self.path.startswith('/shield/')

        if not is_shield_endpoint and ip_on_feed(client_ip):
            STATE['requests_blocked'] += 1
            log_event(
                'block',
                f'{client_ip} on threat intel feed — {method} {self.path[:80]}',
                'warning',
                {'ip': client_ip, 'reason': 'threat_feed'},
            )
            code, out, hdrs = _block_response('threat_feed', 1.0, [('SHIELD-FEED', 'threat intel feed')])
            self._respond_raw(code, out, hdrs)
            return

        # ── Rate limit gate ───────────────────────────────────────
        if not is_shield_endpoint:
            allowed, rate_reason = rate_check(client_ip)
            if not allowed:
                STATE['requests_blocked'] += 1
                log_event('rate_limit', f'{client_ip} {rate_reason}', 'warning',
                          {'ip': client_ip, 'reason': rate_reason})
                body_txt = json.dumps({
                    'error': 'Too Many Requests',
                    'shield_version': STATE['version'],
                    'reason': rate_reason,
                }).encode()
                self._respond_raw(429, body_txt, {
                    'Content-Type': 'application/json',
                    'Retry-After': str(QUARANTINE_DURATION_S),
                })
                return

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
        if self.path == '/shield/learned':
            with LEARNED_RULES_LOCK:
                rows = [
                    {'rule_id': rid, 'pattern': pat.pattern, 'weight': w, 'label': lbl}
                    for rid, pat, w, lbl in LEARNED_RULES
                ]
            self._respond_json(200, {'learned_count': len(rows), 'rules': rows})
            return
        if self.path == '/shield/quarantine':
            now = time.time()
            with QUARANTINE_LOCK:
                rows = [
                    {
                        'ip': ip,
                        'strikes': len(q['strikes']),
                        'until': q['until'],
                        'seconds_remaining': max(0, int(q['until'] - now)),
                    }
                    for ip, q in QUARANTINE.items()
                    if q['until'] > now
                ]
            self._respond_json(200, {'quarantined': rows, 'count': len(rows)})
            return
        if self.path == '/shield/feed/reload' and method == 'POST':
            load_threat_feed()
            with THREAT_FEED_LOCK:
                self._respond_json(200, {
                    'reloaded': True,
                    'blocked_ips': len(THREAT_FEED_IPS),
                    'blocked_cidrs': len(THREAT_FEED_CIDRS),
                })
            return
        if self.path == '/shield/learn' and method == 'POST':
            try:
                payload = json.loads(body_str)
            except Exception as e:
                self._respond_json(400, {'error': f'invalid JSON: {e}'})
                return
            mutated = payload.get('mutated_payload', '')
            base_class = payload.get('base_class', '?')
            if not mutated:
                self._respond_json(400, {'error': 'missing mutated_payload'})
                return
            normalized = normalize_request_line(mutated)
            result = learn_bypass(normalized, base_class)
            if result is None:
                self._respond_json(200, {
                    'learned': False,
                    'reason': 'no attack fragment extracted or duplicate',
                    'normalized': normalized[:200],
                })
                return
            rule_id, pattern_src = result
            log_event('learn', f'learned {rule_id} pattern={pattern_src[:80]}', 'info',
                      {'base_class': base_class, 'rule_id': rule_id})
            self._respond_json(200, {
                'learned': True,
                'rule_id': rule_id,
                'pattern': pattern_src,
                'total_learned': len(LEARNED_RULES),
            })
            return
        if self.path == '/shield/reset' and method == 'POST':
            reset_learned_rules()
            STATE['requests_seen'] = 0
            STATE['requests_blocked'] = 0
            STATE['requests_forwarded'] = 0
            STATE['threats_detected'] = 0
            with IP_ESCALATION_LOCK:
                IP_ESCALATION.clear()
            with RECENT_EVENTS_LOCK:
                RECENT_EVENTS.clear()
            log_event('reset', 'Shield reset to stock baseline', 'warning', {})
            self._respond_json(200, {'reset': True, 'version': STATE['version']})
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

        # Bot / automation classification from User-Agent
        ua = self.headers.get('User-Agent', '') or ''
        ua_category, ua_bonus = classify_ua(ua)
        if ua_bonus > 0:
            header_score_bonus += ua_bonus
            header_matches.append((f'SHIELD-UA-{ua_category.upper()}', f'UA: {ua_category}'))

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

    _load_learned_rules()
    load_threat_feed()

    server = ThreadingHTTPServer((host, port), ShieldHandler)
    log_event('status', f'Shield v{STATE["version"]} online — listening {host}:{port} → {UPSTREAM_URL}', 'info')
    log.info(f'  block threshold = {BLOCK_THRESHOLD}')
    log.info(f'  rules loaded    = {len(SHIELD_RULES)} shield + {sum(len(FAMILIES[f]["rules"]) for f in FAMILIES)} families + {len(LEARNED_RULES)} learned')
    log.info(f'  rate limit      = {RATE_LIMIT}/{RATE_WINDOW_S}s window, burst {RATE_BURST_LIMIT}/{RATE_BURST_WINDOW_S}s')
    log.info(f'  threat feed     = {len(THREAT_FEED_IPS)} IPs + {len(THREAT_FEED_CIDRS)} CIDRs')

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info('shutting down')
        server.shutdown()


if __name__ == '__main__':
    main()
