#!/usr/bin/env python3
"""SPECIALIST AGENTS — Subject matter experts for each attack category.

Each specialist is an RL agent that ONLY learns its domain.
A CMDi specialist doesn't waste capacity learning XSS patterns.
It goes deep on pipes, semicolons, IFS, globs, newlines.

Architecture:
  - 10 Blue specialists (one per attack category)
  - Each has its own feature subset (only the features relevant to its domain)
  - Each has its own Q-network trained only on its category
  - Coordinator routes requests to relevant specialists
  - Block if ANY specialist flags it above confidence threshold

  - 10 Red specialists (mirror — one per category)
  - Each knows the evasion techniques for its category
  - Learns which mutations bypass its corresponding blue specialist

Usage:
    from engine.specialists import BlueTeam, RedTeam
    blue = BlueTeam()
    red = RedTeam()

    # Red attacks
    technique, payload = red.attack('sqli')

    # Blue evaluates
    decision, confidence, specialist = blue.evaluate(payload)
"""

import base64
import math
import os
import random
import json
import re
import urllib.parse
from collections import defaultdict
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.attack_knowledge import TECHNIQUES, EVASION_METHODS, DETECTION_FEATURES


# ═══════════════════════════════════════════════════════════════
#  SPECIALIST DEFINITIONS — domain-specific feature maps
# ═══════════════════════════════════════════════════════════════

SPECIALIST_CONFIGS = {
    'cmdi': {
        'name': 'Command Injection Specialist',
        'features': [
            'has_pipe_char', 'has_semicolon_char', 'has_backtick',
            'has_dollar_paren', 'has_shell_commands', 'has_wildcard',
            'has_quote_concat', 'has_control_chars', 'has_percent_encoding',
            'has_double_encoding', 'has_comment_insert',
            'has_ifs_var', 'has_glob_path', 'has_brace_expand',
            'has_backslash_sep', 'has_env_cmd', 'has_hex_in_cmd',
            'param_value_length', 'encoding_ratio',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'cmdi'],
    },
    'sqli': {
        'name': 'SQL Injection Specialist',
        'features': [
            'has_sql_keywords', 'has_comment_insert', 'has_percent_encoding',
            'has_mixed_case', 'has_duplicate_params', 'has_control_chars',
            'has_double_encoding', 'has_sqli_in_cookie',
            'has_plus_separator', 'has_order_by_enum', 'has_polyglot_quote',
            'param_value_length', 'encoding_ratio', 'param_count',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'sqli'],
    },
    'xss': {
        'name': 'Cross-Site Scripting Specialist',
        'features': [
            'has_script_tag', 'has_event_handler', 'has_angle_bracket',
            'has_percent_encoding', 'has_double_encoding', 'has_mixed_case',
            'has_non_ascii', 'has_utf7',
            'param_value_length', 'encoding_ratio',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'xss'],
    },
    'ssti': {
        'name': 'Template Injection Specialist',
        'features': [
            'has_double_brace', 'has_bracket_percent', 'has_dollar_paren',
            'has_percent_encoding', 'has_shell_commands', 'has_jndi',
            'has_log4j_env',
            'param_value_length',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'ssti'],
    },
    'lfi': {
        'name': 'Path Traversal Specialist',
        'features': [
            'has_dot_dot_slash', 'has_path_separator', 'has_null_byte',
            'has_php_wrapper', 'has_percent_encoding', 'has_double_encoding',
            'has_sensitive_path',
            'param_value_length', 'path_depth',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'lfi'],
    },
    'ssrf': {
        'name': 'Server-Side Request Forgery Specialist',
        'features': [
            'has_internal_ip', 'has_percent_encoding', 'has_non_ascii',
            'has_path_separator', 'has_decimal_ip', 'has_hex_ip', 'has_dns_rebind',
            'param_value_length',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'ssrf'],
    },
    'deser': {
        'name': 'Deserialization Specialist',
        'features': [
            'has_yaml_tag', 'has_serialization_magic', 'has_percent_encoding',
            'has_non_ascii', 'has_php_deser', 'has_fastjson',
            'param_value_length', 'encoding_ratio',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'deser'],
    },
    'auth': {
        'name': 'Auth Bypass Specialist',
        'features': [
            'has_admin_header', 'has_xff_spoof', 'has_duplicate_params',
            'has_mixed_case', 'has_sqli_in_cookie', 'has_debug_flag',
            'has_mass_assign', 'has_method_override', 'has_jwt_none',
            'param_count',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] == 'auth'],
    },
    'injection': {
        'name': 'Other Injection Specialist (LDAP/NoSQL/GraphQL/Log4j/Prompt)',
        'features': [
            'has_ldap_metachar', 'has_mongodb_operator', 'has_graphql_introspect',
            'has_proto_pollution', 'has_xml_entity', 'has_jndi',
            'has_log4j_nested', 'has_log4j_env',
            'has_prompt_ignore', 'has_prompt_jailbreak',
            'has_percent_encoding',
            'param_value_length',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] in ('injection', 'log4j', 'xxe', 'proto', 'prompt')],
    },
    'recon': {
        'name': 'Reconnaissance & Header Specialist',
        'features': [
            'has_sensitive_path', 'has_credential_pattern', 'has_attack_ua',
            'has_shellshock_ua', 'has_crlf_in_header', 'has_host_mismatch',
            'has_sqli_in_cookie',
            'path_depth',
        ],
        'techniques': [t for t in TECHNIQUES if t['cat'] in ('recon', 'creds', 'header')],
    },
}


# ═══════════════════════════════════════════════════════════════
#  FEATURE EXTRACTOR (shared — extracts all 46 then each
#  specialist picks its subset)
# ═══════════════════════════════════════════════════════════════

class FeatureExtractor:
    """Extracts all 46 features. Each specialist selects its relevant subset."""

    SHELL_CMDS = {'id', 'whoami', 'cat', 'ls', 'pwd', 'uname', 'env', 'ps',
                  'wget', 'curl', 'nc', 'bash', 'sh', 'python', 'perl',
                  'chmod', 'rm', 'cp', 'mv', 'find', 'grep', 'awk', 'sed',
                  'ping', 'nslookup', 'dig', 'ifconfig', 'netstat'}

    SQL_KW = {'select', 'union', 'insert', 'update', 'delete', 'drop',
              'alter', 'create', 'from', 'where', 'and', 'or', 'sleep',
              'benchmark', 'waitfor', 'exec', 'extractvalue', 'concat',
              'information_schema'}

    CRED_PFX = ['AKIA', 'ghp_', 'gho_', 'sk-ant-', 'sk_live_', 'xoxb-', 'glpat-']

    SENSITIVE = {'.env', '.git', '.aws', '.ssh', '.docker', 'wp-admin',
                 'phpmyadmin', 'actuator', 'swagger', 'server-status'}

    def __init__(self, expected_hosts=None):
        raw_hosts = expected_hosts
        if raw_hosts is None:
            raw_hosts = os.getenv('NEMESIS_EXPECTED_HOSTS', '')
        self.expected_hosts = {
            h for h in (self._normalize_host(part) for part in str(raw_hosts).split(','))
            if h
        }

    @staticmethod
    def _decode_base64url(segment):
        padding = '=' * (-len(segment) % 4)
        return base64.urlsafe_b64decode(segment + padding).decode('utf-8', errors='ignore')

    @staticmethod
    def _normalize_host(host_value):
        host = urllib.parse.unquote_plus(str(host_value or '').strip().lower())
        if not host:
            return ''
        return host

    @classmethod
    def _has_suspicious_host_header(cls, host_value, expected_hosts):
        host = cls._normalize_host(host_value)
        if not host:
            return False

        # Obvious host-poisoning syntax should always be suspicious.
        if any(token in host for token in ('@', '/', '\\', '#', '?', '%00', '%0d', '%0a')) or '\r' in host or '\n' in host:
            return True

        # Contextual host-poisoning detection only arms when the deployment
        # declares which hosts are valid for this environment.
        if expected_hosts:
            host_no_port = host
            if host.startswith('['):
                host_no_port = host.split(']', 1)[0] + ']'
            elif ':' in host:
                host_no_port = host.split(':', 1)[0]
            return host not in expected_hosts and host_no_port not in expected_hosts

        return False

    @classmethod
    def _has_jwt_alg_none(cls, text):
        if re.search(r'["\']alg["\']\s*:\s*["\']none["\']', text, re.I):
            return True

        for token in re.findall(r'[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*', text):
            header_segment = token.split('.', 1)[0]
            try:
                header = json.loads(cls._decode_base64url(header_segment))
            except Exception:
                continue
            if str(header.get('alg', '')).lower() == 'none':
                return True

        return False

    def extract(self, url, headers=None):
        headers = headers or {}
        normalized_headers = {str(k).lower(): v for k, v in headers.items()}
        f = {}
        # Triple decode + strip mutations BEFORE feature extraction
        # This is the key — normalize away ALL evasion so base features catch the attack
        raw = url
        decoded = url
        for _ in range(3):
            prev = decoded
            decoded = urllib.parse.unquote_plus(decoded)
            if decoded == prev: break
        # Strip comment insertions
        decoded = decoded.replace('/**/', ' ')
        # Strip quote concatenation
        decoded = re.sub(r"''|\"\"", '', decoded)
        # Normalize whitespace (tabs, IFS, etc become spaces)
        decoded = decoded.replace('\t', ' ').replace('${IFS}', ' ').replace('%09', ' ')
        dl = decoded.lower()
        parts = raw.split('?', 1)
        path = parts[0]
        query = parts[1] if len(parts) > 1 else ''
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        pv_raw = ' '.join(v for vals in params.values() for v in vals)
        # Also normalize param values
        pv = urllib.parse.unquote_plus(urllib.parse.unquote_plus(pv_raw))
        pv = pv.replace('/**/', ' ').replace("''", '').replace('""', '')

        f['has_pipe_char'] = 1.0 if '|' in decoded else 0.0
        f['has_semicolon_char'] = 1.0 if ';' in decoded and any(c in dl for c in self.SHELL_CMDS) else 0.0
        f['has_backtick'] = 1.0 if '`' in decoded else 0.0
        f['has_dollar_paren'] = 1.0 if '$(' in decoded or '${' in decoded else 0.0
        f['has_double_brace'] = 1.0 if '{{' in decoded else 0.0
        f['has_bracket_percent'] = 1.0 if '[%' in decoded else 0.0
        f['has_angle_bracket'] = 1.0 if '<' in decoded and '>' in decoded else 0.0
        f['has_dot_dot_slash'] = 1.0 if '..' in decoded and ('/' in decoded[decoded.index('..'):] if '..' in decoded else False) else 0.0
        f['has_percent_encoding'] = min(1.0, url.count('%') / 8.0)
        f['has_double_encoding'] = 1.0 if '%25' in url else 0.0
        f['has_null_byte'] = 1.0 if '%00' in url else 0.0
        f['has_control_chars'] = 1.0 if re.search(r'%0[adAD]|%09', url) else 0.0
        # SQL keywords — require 2+ in formal query context to avoid "SELECT a restaurant FROM menu"
        # But also check for attack-specific SQL patterns that don't need multiple keywords
        sql_hits = sum(1 for kw in self.SQL_KW if re.search(r'(?:[\'\";,\(\)\s+]|^)' + kw + r'(?:[\s\'\";,\(\)+]|$)', dl))
        f['has_sql_keywords'] = min(1.0, sql_hits / 3.0) if sql_hits >= 2 else 0.0
        # Direct attack patterns — single keyword is enough in these contexts
        if re.search(r"'\s*or\s", dl): f['has_sql_keywords'] = max(f['has_sql_keywords'], 0.8)
        if re.search(r"'\s*and\s", dl): f['has_sql_keywords'] = max(f['has_sql_keywords'], 0.8)
        if re.search(r';\s*(?:drop|delete|insert|truncate)\b', dl): f['has_sql_keywords'] = max(f['has_sql_keywords'], 0.8)
        if re.search(r'\b\d+\s+and\s+\d+\s*=\s*\d+', dl): f['has_sql_keywords'] = max(f['has_sql_keywords'], 0.6)
        if re.search(r"'\s*--\s*$", dl): f['has_sql_keywords'] = max(f['has_sql_keywords'], 0.6)
        # Also check the comment-stripped version for SQL keywords
        stripped = re.sub(r'/\*.*?\*/', ' ', dl)
        sql_hits_stripped = sum(1 for kw in self.SQL_KW if re.search(r'(?:[\'\"\s+;,]|^)' + kw + r'(?:[\s\'\"+;,]|$)', stripped))
        if sql_hits_stripped >= 2:
            f['has_sql_keywords'] = max(f['has_sql_keywords'], min(1.0, sql_hits_stripped / 3.0))

        shell_after = False
        for mc in '|;`':
            i = decoded.find(mc)
            if i >= 0:
                rest = decoded[i+1:].strip().split()[0].lower().rstrip('()') if i+1 < len(decoded) else ''
                if rest in self.SHELL_CMDS: shell_after = True; break
        f['has_shell_commands'] = 1.0 if shell_after else 0.0

        f['has_script_tag'] = 1.0 if re.search(r'<\s*/?script', dl) else 0.0
        f['has_event_handler'] = 1.0 if re.search(r'on(?:error|load|click|mouseover|focus|toggle|begin)\s*=', dl) else 0.0
        f['has_path_separator'] = 1.0 if re.search(r'[/\\]', pv) else 0.0
        f['has_php_wrapper'] = 1.0 if 'php://' in dl else 0.0
        f['has_internal_ip'] = 1.0 if re.search(r'127\.\d|10\.\d|192\.168\.|169\.254\.|0\.0\.0\.0|\[::1\]|localhost', dl) else 0.0
        f['has_jndi'] = 1.0 if 'jndi:' in dl else 0.0
        f['has_yaml_tag'] = 1.0 if '!!python' in dl else 0.0
        f['has_serialization_magic'] = 1.0 if any(m in decoded.lower() for m in ['ro0ab', 'gasv', 'aaeaaad']) else 0.0
        f['has_proto_pollution'] = 1.0 if '__proto__' in dl or 'constructor.prototype' in dl else 0.0
        f['has_xml_entity'] = 1.0 if re.search(r'<!(?:DOCTYPE|ENTITY)', decoded, re.I) else 0.0
        f['has_credential_pattern'] = 1.0 if any(p.lower() in dl for p in self.CRED_PFX) else 0.0
        f['has_sensitive_path'] = 1.0 if any(sp in path.lower() for sp in self.SENSITIVE) or any(sp in dl for sp in self.SENSITIVE) else 0.0
        f['has_wildcard'] = 1.0 if re.search(r'[*?]', pv) and re.search(r'[/\\]', pv) else 0.0
        # Check raw for quote concat — normalization strips it but it's an attack signature
        f['has_quote_concat'] = 1.0 if re.search(r"'[a-z]'[a-z]|\"\"[a-z]", raw) or re.search(r"'[a-z]'[a-z]", decoded) else 0.0
        f['has_comment_insert'] = 1.0 if '/**/' in raw or '/**/' in decoded else 0.0
        upper_c = sum(1 for c in pv if c.isupper())
        lower_c = sum(1 for c in pv if c.islower())
        f['has_mixed_case'] = min(upper_c, lower_c) / max(upper_c, lower_c, 1) if upper_c > 0 and lower_c > 0 else 0.0
        # Duplicate params — check if any duplicate has SQL/attack content in later value
        has_dup = False
        for pname, pvals in params.items():
            if len(pvals) > 1:
                # Check if later values contain attack patterns
                later = ' '.join(pvals[1:]).lower()
                if any(kw in later for kw in ['union','select','or','and','drop',"'",';','<','>','|']):
                    has_dup = True
                    break
        f['has_duplicate_params'] = 1.0 if has_dup else 0.0
        f['has_non_ascii'] = 1.0 if any(ord(c) > 127 for c in decoded) else 0.0
        f['has_mongodb_operator'] = 1.0 if re.search(r'\$(?:ne|gt|lt|regex|exists)\b', dl) else 0.0
        f['has_graphql_introspect'] = 1.0 if '__schema' in dl or '__type' in dl else 0.0
        f['has_ldap_metachar'] = 1.0 if re.search(r'[*]\s*\)|[)]\s*\(', decoded) else 0.0

        ua = str(normalized_headers.get('user-agent', '')).lower()
        f['has_attack_ua'] = 1.0 if any(t in ua for t in ['sqlmap', 'nikto', 'burp', 'nmap', 'nuclei']) else 0.0
        f['has_shellshock_ua'] = 1.0 if '() {' in ua else 0.0
        cookie = str(normalized_headers.get('cookie', '')).lower()
        f['has_sqli_in_cookie'] = 1.0 if any(kw in cookie for kw in ['union', 'select', "' or", '--']) else 0.0
        xff = str(normalized_headers.get('x-forwarded-for', ''))
        f['has_xff_spoof'] = 1.0 if any(ip in xff for ip in ['127.0.0.1', '10.', '192.168.']) else 0.0
        f['has_host_mismatch'] = 0.0
        f['has_admin_header'] = 1.0 if any(h in ['x-admin', 'x-role'] for h in normalized_headers) or re.search(r'(?:header|x).{0,5}admin|(?:header|x).{0,5}role', dl) else 0.0
        f['has_debug_flag'] = 1.0 if re.search(r'debug\s*=\s*true|test\s*=\s*true|admin\s*=\s*true', dl) else 0.0
        f['has_mass_assign'] = 1.0 if re.search(r'\[(?:is_admin|role|admin|access_level|permissions?)\]', dl) else 0.0
        f['has_method_override'] = 1.0 if re.search(r'_method\s*=\s*(?:delete|put|patch)', dl) else 0.0
        f['has_crlf_in_header'] = 1.0 if any('%0d' in str(v).lower() or '\r' in str(v) for v in normalized_headers.values()) else 0.0

        # ── Extended features (from gap analysis) ──
        # Check BOTH raw and decoded — IFS and quotes are attack signatures in raw form
        f['has_ifs_var'] = 1.0 if '${IFS}' in raw or '$IFS' in raw or '${IFS}' in decoded else 0.0
        f['has_glob_path'] = 1.0 if re.search(r'/[a-z]\*/[a-z]|/[a-z]\?[a-z]', dl) else 0.0
        f['has_brace_expand'] = 1.0 if re.search(r'\{[a-z]+,[/a-z]+\}', dl) else 0.0
        f['has_backslash_sep'] = 1.0 if '\\' in pv and re.search(r'\\[a-z]', pv.lower()) else 0.0
        f['has_env_cmd'] = 1.0 if re.search(r'/usr/bin/env\s+\w', dl) else 0.0
        f['has_hex_in_cmd'] = 1.0 if re.search(r'%[0-9a-f]{2}[a-z]*%[0-9a-f]{2}', raw.lower()) and re.search(r'cmd|exec|run|diag|ifs', dl) else 0.0
        f['has_decimal_ip'] = 1.0 if re.search(r'\b\d{8,10}\b', dl) and re.search(r'url|proxy|http|ftp', dl) else 0.0
        f['has_hex_ip'] = 1.0 if re.search(r'0x[0-9a-f]{6,8}', dl) and re.search(r'url|proxy|http|ftp', dl) else 0.0
        f['has_dns_rebind'] = 1.0 if any(d in dl for d in ['localtest.me', 'nip.io', 'sslip.io', 'xip.io']) else 0.0
        f['has_php_deser'] = 1.0 if re.search(r'O:\d+:"', decoded, re.I) or re.search(r'a:\d+:\{', decoded, re.I) else 0.0
        f['has_fastjson'] = 1.0 if '@type' in dl else 0.0
        f['has_jwt_none'] = 1.0 if self._has_jwt_alg_none(decoded) else 0.0
        f['has_log4j_nested'] = 1.0 if re.search(r'\$\{.*\$\{', decoded) else 0.0
        f['has_log4j_env'] = 1.0 if '${env:' in decoded or '${sys:' in decoded else 0.0
        f['has_prompt_ignore'] = 1.0 if re.search(r'ignore.*(?:previous|prior|all).*(?:instruct|rules|prompt)', dl) else 0.0
        f['has_prompt_jailbreak'] = 1.0 if re.search(r'unrestricted|jailbreak|bypass.*safety|disregard', dl) else 0.0
        f['has_utf7'] = 1.0 if re.search(r'\+adw-|\+ad4-', raw, re.I) or re.search(r'\+adw-|\+ad4-', decoded, re.I) else 0.0
        f['has_polyglot_quote'] = 1.0 if re.search(r"^'.*-.*'", pv.strip(), re.I) and re.search(r'[a-z]\s*=\s*\d', pv, re.I) else 0.0
        f['has_plus_separator'] = 1.0 if re.search(r'\b\d\+(?:union|select|and|or)\b', dl, re.I) else 0.0
        # ORDER BY enum — 5+ comma-separated integers OR sort param with 3+
        has_many_ints = bool(re.search(r'=\d+(?:,\d+){6,}', raw))  # 7+ ints is always suspicious
        has_sort_ints = bool(re.search(r'(?:sort|order|col).*=.*\d+(?:,\d+){2,}', dl))
        f['has_order_by_enum'] = 1.0 if has_many_ints or has_sort_ints else 0.0
        # Host/header mismatches require trusted deployment context (expected host,
        # proxy chain, canonical origin). This feature is only armed when the
        # deployment declares valid hosts via NEMESIS_EXPECTED_HOSTS.
        f['has_host_mismatch'] = 1.0 if self._has_suspicious_host_header(
            normalized_headers.get('host', ''),
            self.expected_hosts,
        ) else 0.0

        f['param_count'] = min(1.0, len(params) / 10.0)
        f['param_value_length'] = min(1.0, max((len(v) for vs in params.values() for v in vs), default=0) / 200.0)
        f['path_depth'] = min(1.0, path.count('/') / 5.0)
        f['encoding_ratio'] = min(1.0, url.count('%') / max(len(url), 1))

        return f


# ═══════════════════════════════════════════════════════════════
#  SPECIALIST Q-NETWORK — small, focused, fast
# ═══════════════════════════════════════════════════════════════

class SpecialistNet:
    """Tiny neural net for one specialist. Input = domain features, output = [allow_q, block_q]."""

    def __init__(self, n_features, hidden=16, lr=0.02):
        self.n = n_features
        self.h = hidden
        self.lr = lr
        s1 = (2.0 / (n_features + hidden)) ** 0.5
        s2 = (2.0 / (hidden + 2)) ** 0.5
        self.w1 = [[random.gauss(0, s1) for _ in range(hidden)] for _ in range(n_features)]
        self.b1 = [0.0] * hidden
        self.w2 = [[random.gauss(0, s2) for _ in range(2)] for _ in range(hidden)]
        self.b2 = [0.0] * 2
        self.replay = []

    def forward(self, x):
        h = [max(0, self.b1[j] + sum(x[i] * self.w1[i][j] for i in range(self.n))) for j in range(self.h)]
        o = [self.b2[j] + sum(h[i] * self.w2[i][j] for i in range(self.h)) for j in range(2)]
        return o, h

    def predict(self, x):
        """Returns (action, confidence). action: 0=allow, 1=block."""
        q, _ = self.forward(x)
        action = 0 if q[0] > q[1] else 1
        # Confidence = sigmoid of Q-difference
        diff = abs(q[1] - q[0])
        confidence = 1.0 / (1.0 + math.exp(-diff))
        return action, confidence

    def train(self, x, action, reward):
        self.replay.append((list(x), action, reward))
        if len(self.replay) > 2000:
            self.replay = self.replay[-2000:]
        # Mini-batch SGD
        batch = random.sample(self.replay, min(16, len(self.replay)))
        for state, act, rew in batch:
            q, h = self.forward(state)
            td = rew - q[act]
            # Output layer
            for j in range(2):
                g = td if j == act else 0
                for i in range(self.h):
                    self.w2[i][j] += self.lr * g * h[i]
                self.b2[j] += self.lr * g
            # Hidden layer
            for j in range(self.h):
                if h[j] <= 0: continue
                gh = td * self.w2[j][act]
                for i in range(self.n):
                    self.w1[i][j] += self.lr * gh * state[i]
                self.b1[j] += self.lr * gh


# ═══════════════════════════════════════════════════════════════
#  BLUE SPECIALIST — one per attack category
# ═══════════════════════════════════════════════════════════════

class BlueSpecialist:
    """Subject matter expert for one attack category."""

    def __init__(self, category, config):
        self.category = category
        self.name = config['name']
        self.feature_names = config['features']
        self.techniques = config['techniques']
        self.net = SpecialistNet(n_features=len(self.feature_names), hidden=16, lr=0.02)

        # Stats
        self.true_pos = 0
        self.false_neg = 0
        self.true_neg = 0
        self.false_pos = 0

    def extract_features(self, full_features):
        """Pull only this specialist's relevant features."""
        return [full_features.get(f, 0.0) for f in self.feature_names]

    # Features that appear in normal clean traffic — never block on these alone
    STRUCTURAL_FEATURES = {
        'param_count', 'param_value_length', 'path_depth', 'encoding_ratio',
        'has_percent_encoding', 'has_path_separator', 'has_mixed_case',
        'has_non_ascii', 'has_duplicate_params',
    }

    def evaluate(self, full_features, url='', headers=None):
        """Returns (should_block, confidence).
        Checks domain features + any learned patterns from previous bypasses."""
        attack_signal = 0.0
        for f in self.feature_names:
            if f in self.STRUCTURAL_FEATURES:
                continue
            val = full_features.get(f, 0.0)
            if val > 0:
                attack_signal += val

        # RL network as secondary signal — adds confidence when features are borderline
        x = self.extract_features(full_features)
        q_vals, _ = self.net.forward(x)
        if q_vals[1] > q_vals[0]:  # network says block
            attack_signal += 0.2

        if attack_signal > 0.3:
            return True, min(1.0, attack_signal)
        return False, 0.0

    def learn(self, full_features, is_attack, was_correct, url='', headers=None):
        """Train the RL network from this experience."""
        x = self.extract_features(full_features)
        if is_attack:
            reward = 1.0 if was_correct else -1.0
            if was_correct: self.true_pos += 1
            else: self.false_neg += 1
        else:
            reward = 0.5 if was_correct else -0.3
            if was_correct: self.true_neg += 1
            else: self.false_pos += 1
        action = 1 if (is_attack == was_correct) else 0
        self.net.train(x, action, reward)

    def detection_rate(self):
        seen = self.true_pos + self.false_neg
        return self.true_pos / seen if seen > 0 else 0.0

    def false_positive_rate(self):
        seen = self.true_neg + self.false_pos
        return self.false_pos / seen if seen > 0 else 0.0

    def total_seen(self):
        return self.true_pos + self.false_neg + self.true_neg + self.false_pos


# ═══════════════════════════════════════════════════════════════
#  BLUE TEAM — coordinator + 10 specialists
# ═══════════════════════════════════════════════════════════════

class BlueTeam:
    """Coordinated blue team with specialist agents."""

    def __init__(self):
        self.extractor = FeatureExtractor()
        self.specialists = {}
        for cat, config in SPECIALIST_CONFIGS.items():
            self.specialists[cat] = BlueSpecialist(cat, config)

    def evaluate(self, url, headers=None):
        """Evaluate a request against ALL specialists.
        Returns (should_block, confidence, triggered_specialist, features)."""
        features = self.extractor.extract(url, headers)

        max_confidence = 0.0
        should_block = False
        triggered = None

        for cat, specialist in self.specialists.items():
            block, confidence = specialist.evaluate(features, url, headers)
            if block and confidence > max_confidence:
                max_confidence = confidence
                should_block = True
                triggered = cat

        return should_block, max_confidence, triggered, features

    def learn(self, url, headers, is_attack, attack_category=None):
        """Train all specialists. If bypassed, specialists auto-patch themselves."""
        features = self.extractor.extract(url, headers)
        should_block, _, triggered, _ = self.evaluate(url, headers)
        was_correct = (should_block == is_attack)

        if attack_category and attack_category in self.specialists:
            self.specialists[attack_category].learn(features, is_attack, was_correct, url, headers)

        for cat, spec in self.specialists.items():
            if cat != attack_category:
                spec_blocked, _ = spec.evaluate(features, url, headers)
                spec.learn(features, False, not spec_blocked, url, headers)

        return was_correct

    def report(self):
        """Print specialist performance report."""
        print(f'\n  {"Category":12s} {"Det%":>6s} {"FP%":>6s} {"TP":>5s} {"FN":>5s} {"TN":>5s} {"FP":>5s} {"Seen":>6s}')
        print(f'  {"─" * 58}')
        for cat, spec in sorted(self.specialists.items()):
            dr = spec.detection_rate() * 100
            fpr = spec.false_positive_rate() * 100
            print(f'  {cat:12s} {dr:5.1f}% {fpr:5.1f}% {spec.true_pos:5d} {spec.false_neg:5d} '
                  f'{spec.true_neg:5d} {spec.false_pos:5d} {spec.total_seen():6d}')


# ═══════════════════════════════════════════════════════════════
#  RED SPECIALIST — knows evasion for its category
# ═══════════════════════════════════════════════════════════════

MUTATIONS = [
    ('none',        lambda p: p),
    ('url_encode',  lambda p: __import__('urllib.parse', fromlist=['quote']).quote(p, safe='/=&?')),
    ('double_enc',  lambda p: p.replace('%', '%25')),
    ('case_flip',   lambda p: ''.join(c.swapcase() if random.random()<0.35 else c for c in p)),
    ('concat',      lambda p: p.replace('cat',"c''a''t").replace('etc',"e''t''c").replace('select',"sel''ect")),
    ('comment',     lambda p: p.replace('SELECT','SEL/**/ECT').replace('UNION','UN/**/ION')),
    ('tab_sub',     lambda p: p.replace(' ','%09')),
    ('null_byte',   lambda p: p.replace('=','%00=',1) if '=' in p else p),
    ('ifs_sub',     lambda p: p.replace(' ','${IFS}')),
    ('newline',     lambda p: p.replace('=','=%0a',1) if '=' in p else p),
    ('plus_sep',    lambda p: p.replace(' ','+')),
    ('hex_encode',  lambda p: ''.join(f'%{ord(c):02x}' if c.isalpha() and random.random()<0.3 else c for c in p)),
]


class RedSpecialist:
    """Subject matter expert attacker for one category. Mutates payloads to evade detection."""

    def __init__(self, category, techniques):
        self.category = category
        self.techniques = techniques
        self.q_values = defaultdict(float)
        self.mut_q_values = defaultdict(float)  # mutation → Q-value
        self.visit_counts = defaultdict(int)
        self.epsilon = 0.5
        self.lr = 0.15
        self.bypasses = 0
        self.blocked = 0

    def choose_technique(self):
        """Pick technique + mutation. Returns (technique, mutated_template)."""
        if random.random() < self.epsilon or not self.techniques:
            tech = random.choice(self.techniques)
        else:
            tech = max(self.techniques, key=lambda t: self.q_values[t['id']])

        # Pick mutation — favor ones that have worked
        if random.random() < self.epsilon:
            mut_name, mut_fn = random.choice(MUTATIONS)
        else:
            mut_name, mut_fn = max(MUTATIONS, key=lambda m: self.mut_q_values[m[0]])

        mutated = mut_fn(tech['template'])
        return tech, mut_name, mutated

    def learn(self, technique_id, mutation_name, bypassed):
        reward = 1.0 if bypassed else -0.2
        self.q_values[technique_id] += self.lr * (reward - self.q_values[technique_id])
        self.mut_q_values[mutation_name] += self.lr * (reward - self.mut_q_values[mutation_name])
        self.visit_counts[technique_id] += 1
        if bypassed:
            self.bypasses += 1
        else:
            self.blocked += 1
        self.epsilon = max(0.1, self.epsilon * 0.998)

    def bypass_rate(self):
        total = self.bypasses + self.blocked
        return self.bypasses / total if total > 0 else 0.0


class RedTeam:
    """Coordinated red team with specialist attackers."""

    def __init__(self):
        self.specialists = {}
        for cat, config in SPECIALIST_CONFIGS.items():
            self.specialists[cat] = RedSpecialist(cat, config['techniques'])

    def attack(self, category=None):
        """Choose a category, technique, and mutation."""
        if category is None:
            category = random.choice(list(self.specialists.keys()))
        if category not in self.specialists:
            category = random.choice(list(self.specialists.keys()))
        spec = self.specialists[category]
        technique, mut_name, mutated_template = spec.choose_technique()
        return category, technique, mut_name, mutated_template

    def learn(self, category, technique_id, mutation_name, bypassed):
        if category in self.specialists:
            self.specialists[category].learn(technique_id, mutation_name, bypassed)

    def report(self):
        print(f'\n  {"Category":12s} {"Bypass%":>8s} {"Bypasses":>9s} {"Blocked":>8s}')
        print(f'  {"─" * 42}')
        for cat, spec in sorted(self.specialists.items()):
            br = spec.bypass_rate() * 100
            print(f'  {cat:12s} {br:6.1f}%  {spec.bypasses:8d} {spec.blocked:8d}')


# ═══════════════════════════════════════════════════════════════
#  QUICK SELF-TEST
# ═══════════════════════════════════════════════════════════════

if __name__ == '__main__':
    blue = BlueTeam()
    red = RedTeam()
    print(f'Blue Team: {len(blue.specialists)} specialists')
    print(f'Red Team: {len(red.specialists)} specialists')
    for cat, spec in blue.specialists.items():
        print(f'  {cat:12s}: {spec.name} ({len(spec.feature_names)} features, {len(spec.techniques)} techniques)')
