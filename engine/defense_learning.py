#!/usr/bin/env python3
"""BLUE AGENT — Feature extraction + RL-based detection learning.

Takes the 46 detection features from attack_knowledge.py and builds
a model that learns which feature combinations indicate an attack.

Instead of regex pattern matching, this extracts BEHAVIORAL features
from each request and feeds them to an RL agent that learns:
  - Which features correlate with attacks
  - What threshold separates clean from malicious
  - How to adapt when new evasion methods appear

The agent starts with NO rules. It learns everything from training.
"""

import math
import random
import re
import json
import urllib.parse
from collections import defaultdict
from pathlib import Path
import sys, os
sys.path.insert(0, str(Path(__file__).parent.parent))
from engine.attack_knowledge import TECHNIQUES, EVASION_METHODS, DETECTION_FEATURES


# ═══════════════════════════════════════════════════════════════
#  FEATURE EXTRACTOR — turns an HTTP request into a feature vector
# ═══════════════════════════════════════════════════════════════

class FeatureExtractor:
    """Extracts the 46 detection features from a request."""

    # Shell commands that indicate RCE
    SHELL_CMDS = {'id', 'whoami', 'cat', 'ls', 'pwd', 'uname', 'env', 'ps',
                  'wget', 'curl', 'nc', 'bash', 'sh', 'python', 'perl', 'ruby',
                  'chmod', 'chown', 'rm', 'cp', 'mv', 'find', 'grep', 'awk',
                  'sed', 'dd', 'ping', 'nslookup', 'dig', 'ifconfig', 'netstat'}

    SQL_KEYWORDS = {'select', 'union', 'insert', 'update', 'delete', 'drop',
                    'alter', 'create', 'from', 'where', 'and', 'or', 'sleep',
                    'benchmark', 'waitfor', 'exec', 'execute', 'extractvalue',
                    'concat', 'char', 'information_schema', 'table_name'}

    SENSITIVE_PATHS = {'.env', '.git', '.aws', '.ssh', '.docker', '.kube',
                       'wp-admin', 'wp-login', 'phpmyadmin', 'adminer',
                       'actuator', 'swagger', 'server-status', 'web.config'}

    CRED_PREFIXES = ['AKIA', 'ghp_', 'gho_', 'ghs_', 'sk-ant-', 'sk_live_',
                     'sk_test_', 'xoxb-', 'xoxp-', 'glpat-', 'hf_']

    def extract(self, url: str, headers: dict = None) -> dict:
        """Extract all 46 features from a request. Returns dict of feature_name → value."""
        headers = headers or {}
        features = {}

        # Decode URL
        decoded = urllib.parse.unquote(urllib.parse.unquote(url))
        decoded_lower = decoded.lower()

        # Split into path and params
        parts = url.split('?', 1)
        path = parts[0] if parts else url
        query = parts[1] if len(parts) > 1 else ''
        params = urllib.parse.parse_qs(query, keep_blank_values=True) if query else {}
        param_values = ' '.join(v for vals in params.values() for v in vals)
        param_values_decoded = urllib.parse.unquote(urllib.parse.unquote(param_values)).lower()

        # ── String-level features ──────────────────────────────
        features['has_pipe_char'] = 1.0 if '|' in decoded else 0.0
        features['has_semicolon_char'] = 1.0 if ';' in decoded and any(
            c in decoded_lower for c in self.SHELL_CMDS) else 0.0
        features['has_backtick'] = 1.0 if '`' in decoded else 0.0
        features['has_dollar_paren'] = 1.0 if '$(' in decoded else 0.0
        features['has_double_brace'] = 1.0 if '{{' in decoded else 0.0
        features['has_bracket_percent'] = 1.0 if '[%' in decoded else 0.0
        features['has_angle_bracket'] = 1.0 if '<' in decoded and '>' in decoded else 0.0
        features['has_dot_dot_slash'] = 1.0 if '..' in decoded and ('/' in decoded or '\\' in decoded) else 0.0
        features['has_percent_encoding'] = min(1.0, url.count('%') / 10.0) if '%' in url else 0.0
        features['has_double_encoding'] = 1.0 if '%25' in url else 0.0
        features['has_null_byte'] = 1.0 if '%00' in url else 0.0
        features['has_control_chars'] = 1.0 if any(f'%0{c}' in url.lower() for c in 'adAD') else 0.0

        # SQL
        sql_count = sum(1 for kw in self.SQL_KEYWORDS if kw in decoded_lower)
        features['has_sql_keywords'] = min(1.0, sql_count / 3.0)

        # Shell
        shell_after_meta = False
        for meta in '|;`':
            idx = decoded.find(meta)
            if idx >= 0:
                after = decoded[idx+1:].strip().split()[0] if idx+1 < len(decoded) else ''
                if after.lower().rstrip('()') in self.SHELL_CMDS:
                    shell_after_meta = True
                    break
        if '$(' in decoded:
            inner = decoded[decoded.index('$(')+2:].split(')')[0] if ')' in decoded else ''
            if inner.strip().split()[0].lower() in self.SHELL_CMDS if inner.strip() else False:
                shell_after_meta = True
        features['has_shell_commands'] = 1.0 if shell_after_meta else 0.0

        features['has_script_tag'] = 1.0 if re.search(r'<\s*script', decoded_lower) else 0.0
        features['has_event_handler'] = 1.0 if re.search(
            r'on(?:error|load|click|mouseover|focus|blur|submit|toggle|begin)\s*=',
            decoded_lower) else 0.0
        features['has_path_separator'] = 1.0 if re.search(r'[/\\]', param_values) else 0.0
        features['has_php_wrapper'] = 1.0 if 'php://' in decoded_lower else 0.0

        # Internal IPs
        features['has_internal_ip'] = 1.0 if re.search(
            r'127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.|169\.254\.|'
            r'0\.0\.0\.0|\[::1\]|localhost',
            decoded_lower) else 0.0

        features['has_jndi'] = 1.0 if 'jndi:' in decoded_lower or '${jndi' in decoded_lower else 0.0
        features['has_yaml_tag'] = 1.0 if '!!python' in decoded_lower else 0.0
        features['has_serialization_magic'] = 1.0 if any(
            m in decoded for m in ['rO0AB', 'gASV', 'AAEAAAD']) else 0.0
        features['has_proto_pollution'] = 1.0 if '__proto__' in decoded or 'constructor.prototype' in decoded else 0.0
        features['has_xml_entity'] = 1.0 if re.search(r'<!(?:DOCTYPE|ENTITY)', decoded, re.I) else 0.0
        features['has_credential_pattern'] = 1.0 if any(
            p in decoded for p in self.CRED_PREFIXES) else 0.0

        features['has_sensitive_path'] = 1.0 if any(
            sp in path.lower() for sp in self.SENSITIVE_PATHS) else 0.0
        features['has_wildcard'] = 1.0 if re.search(r'[*?]', param_values) else 0.0
        features['has_quote_concat'] = 1.0 if re.search(r"'[a-z]'[a-z]'|\"\"[a-z]\"\"", decoded) else 0.0
        features['has_comment_insert'] = 1.0 if '/**/' in decoded else 0.0
        features['has_mixed_case'] = 0.0
        if param_values:
            upper_count = sum(1 for c in param_values if c.isupper())
            lower_count = sum(1 for c in param_values if c.islower())
            if upper_count > 0 and lower_count > 0:
                ratio = min(upper_count, lower_count) / max(upper_count, lower_count, 1)
                features['has_mixed_case'] = ratio if ratio > 0.2 else 0.0

        features['has_duplicate_params'] = 1.0 if any(
            len(v) > 1 for v in params.values()) else 0.0
        features['has_non_ascii'] = 1.0 if any(ord(c) > 127 for c in decoded) else 0.0
        features['has_mongodb_operator'] = 1.0 if re.search(r'\$(?:ne|gt|lt|gte|lte|regex|exists|in|nin)\b', decoded) else 0.0
        features['has_graphql_introspect'] = 1.0 if '__schema' in decoded or '__type' in decoded else 0.0
        features['has_ldap_metachar'] = 1.0 if re.search(r'[*]\s*\)|[)]\s*\(', decoded) else 0.0

        # ── Header-level features ──────────────────────────────
        ua = headers.get('User-Agent', headers.get('user-agent', '')).lower()
        features['has_attack_ua'] = 1.0 if any(t in ua for t in [
            'sqlmap', 'nikto', 'burp', 'nmap', 'masscan', 'gobuster',
            'ffuf', 'wfuzz', 'hydra', 'nuclei', 'acunetix']) else 0.0
        features['has_shellshock_ua'] = 1.0 if '() {' in ua else 0.0

        cookie = headers.get('Cookie', headers.get('cookie', ''))
        features['has_sqli_in_cookie'] = 1.0 if any(
            kw in cookie.lower() for kw in ['union', 'select', "' or", "' and", '--']) else 0.0

        xff = headers.get('X-Forwarded-For', headers.get('x-forwarded-for', ''))
        features['has_xff_spoof'] = 1.0 if any(
            ip in xff for ip in ['127.0.0.1', '10.', '192.168.', 'localhost']) else 0.0

        features['has_host_mismatch'] = 0.0  # would need server context
        features['has_admin_header'] = 1.0 if any(
            h.lower() in ['x-admin', 'x-role'] for h in headers) else 0.0

        features['has_crlf_in_header'] = 1.0 if any(
            '%0d' in str(v).lower() or '%0a' in str(v).lower() or '\r' in str(v) or '\n' in str(v)
            for v in headers.values()) else 0.0

        # ── Structural features ────────────────────────────────
        features['param_count'] = min(1.0, len(params) / 10.0)
        features['param_value_length'] = min(1.0, max(
            (len(v) for vals in params.values() for v in vals), default=0) / 200.0)
        features['path_depth'] = min(1.0, path.count('/') / 5.0)
        features['encoding_ratio'] = min(1.0, url.count('%') / max(len(url), 1))

        return features

    def to_vector(self, features: dict) -> list:
        """Convert feature dict to ordered float vector for RL agent."""
        return [features.get(f, 0.0) for f in DETECTION_FEATURES]

    def vector_size(self):
        return len(DETECTION_FEATURES)


# ═══════════════════════════════════════════════════════════════
#  RL BLUE AGENT — learns which features → BLOCK
# ═══════════════════════════════════════════════════════════════

class BlueRLAgent:
    """Reinforcement learning agent that learns to detect attacks.

    Architecture:
      - Input: 46-dim feature vector from FeatureExtractor
      - Hidden: 32 neurons (ReLU)
      - Output: 2 values (Q-value for ALLOW, Q-value for BLOCK)
      - Training: Q-learning with experience replay

    The agent learns a policy: given these features, should I block?
    """

    def __init__(self, input_size=46, hidden_size=32, lr=0.01):
        self.input_size = input_size
        self.hidden_size = hidden_size
        self.lr = lr
        self.epsilon = 0.3  # exploration rate

        # Xavier-initialized weights
        s1 = (2.0 / (input_size + hidden_size)) ** 0.5
        s2 = (2.0 / (hidden_size + 2)) ** 0.5
        self.w1 = [[random.gauss(0, s1) for _ in range(hidden_size)] for _ in range(input_size)]
        self.b1 = [0.0] * hidden_size
        self.w2 = [[random.gauss(0, s2) for _ in range(2)] for _ in range(hidden_size)]
        self.b2 = [0.0] * 2

        # Experience replay buffer
        self.replay_buffer = []
        self.max_buffer = 5000
        self.batch_size = 32

        # Stats
        self.true_pos = 0   # correctly blocked attacks
        self.true_neg = 0   # correctly allowed clean
        self.false_pos = 0  # blocked clean (false alarm)
        self.false_neg = 0  # allowed attack (miss)
        self.total_decisions = 0

        # Feature importance tracking
        self.feature_importance = [0.0] * input_size

    def forward(self, x):
        """Forward pass through the network."""
        h = []
        for j in range(self.hidden_size):
            val = self.b1[j]
            for i in range(len(x)):
                val += x[i] * self.w1[i][j]
            h.append(max(0, val))  # ReLU

        out = []
        for j in range(2):
            val = self.b2[j]
            for i in range(len(h)):
                val += h[i] * self.w2[i][j]
            out.append(val)

        return out, h  # [Q_allow, Q_block], hidden activations

    def decide(self, features_vec):
        """Decide: allow (0) or block (1). Returns (action, Q_values)."""
        q_values, _ = self.forward(features_vec)

        if random.random() < self.epsilon:
            action = random.randint(0, 1)
        else:
            action = 0 if q_values[0] > q_values[1] else 1

        return action, q_values

    def learn(self, features_vec, action, reward, is_attack):
        """Update the model from this experience."""
        self.replay_buffer.append((list(features_vec), action, reward))
        if len(self.replay_buffer) > self.max_buffer:
            self.replay_buffer = self.replay_buffer[-self.max_buffer:]

        # Track stats
        self.total_decisions += 1
        blocked = (action == 1)
        if is_attack and blocked:
            self.true_pos += 1
        elif is_attack and not blocked:
            self.false_neg += 1
        elif not is_attack and blocked:
            self.false_pos += 1
        elif not is_attack and not blocked:
            self.true_neg += 1

        # Track which features contributed to this decision
        for i, f in enumerate(features_vec):
            if f > 0 and is_attack:
                self.feature_importance[i] += 0.1

        # Mini-batch update from replay buffer
        if len(self.replay_buffer) >= self.batch_size:
            batch = random.sample(self.replay_buffer, self.batch_size)
            for state, act, rew in batch:
                self._update_weights(state, act, rew)

    def _update_weights(self, x, action, reward):
        """Single gradient step on one experience."""
        q_values, h = self.forward(x)

        # TD target: just the immediate reward (no next state in this formulation)
        target = reward
        td_error = target - q_values[action]

        # Gradient for output layer
        grad_out = [0.0, 0.0]
        grad_out[action] = td_error

        for j in range(2):
            for i in range(self.hidden_size):
                self.w2[i][j] += self.lr * grad_out[j] * h[i]
            self.b2[j] += self.lr * grad_out[j]

        # Gradient for hidden layer (backprop through ReLU)
        for j in range(self.hidden_size):
            if h[j] <= 0:
                continue  # ReLU derivative = 0
            grad_h = sum(grad_out[k] * self.w2[j][k] for k in range(2))
            for i in range(len(x)):
                self.w1[i][j] += self.lr * grad_h * x[i]
            self.b1[j] += self.lr * grad_h

    def decay_epsilon(self, min_eps=0.05):
        self.epsilon = max(min_eps, self.epsilon * 0.998)

    def get_accuracy(self):
        if self.total_decisions == 0:
            return 0.0
        return (self.true_pos + self.true_neg) / self.total_decisions

    def get_detection_rate(self):
        attacks_seen = self.true_pos + self.false_neg
        if attacks_seen == 0:
            return 0.0
        return self.true_pos / attacks_seen

    def get_false_positive_rate(self):
        clean_seen = self.true_neg + self.false_pos
        if clean_seen == 0:
            return 0.0
        return self.false_pos / clean_seen

    def get_top_features(self, n=10):
        indexed = [(DETECTION_FEATURES[i], self.feature_importance[i])
                   for i in range(len(DETECTION_FEATURES))]
        return sorted(indexed, key=lambda x: -x[1])[:n]

    def save(self, path):
        data = {
            'w1': self.w1, 'b1': self.b1,
            'w2': self.w2, 'b2': self.b2,
            'epsilon': self.epsilon,
            'feature_importance': self.feature_importance,
            'stats': {
                'true_pos': self.true_pos, 'true_neg': self.true_neg,
                'false_pos': self.false_pos, 'false_neg': self.false_neg,
                'total': self.total_decisions,
            },
        }
        Path(path).write_text(json.dumps(data))

    def load(self, path):
        data = json.loads(Path(path).read_text())
        self.w1, self.b1 = data['w1'], data['b1']
        self.w2, self.b2 = data['w2'], data['b2']
        self.epsilon = data.get('epsilon', 0.05)
        self.feature_importance = data.get('feature_importance', [0.0] * self.input_size)


# ═══════════════════════════════════════════════════════════════
#  CLEAN REQUEST GENERATOR — for false positive training
# ═══════════════════════════════════════════════════════════════

CLEAN_REQUESTS = [
    '/api/status',
    '/api/render?name=hello',
    '/api/render?name=John+Smith',
    '/api/render?page=1&limit=20',
    '/api/users?search=tim',
    '/api/render?format=json',
    '/api/render?lang=en-US',
    '/api/files?path=reports/monthly.pdf',
    '/api/render?q=best+restaurants+near+me',
    '/api/render?callback=handleResponse&id=12345',
    '/api/render?sort=name&order=asc',
    '/api/render?category=electronics&price=100-500',
    '/api/health',
    '/api/render?date=2026-04-15',
    '/api/render?email=user@example.com',
    '/api/render?redirect=/dashboard',
    '/api/v1/products?sku=ABC-123',
    '/api/render?q=how+to+train+a+machine+learning+model',
    '/api/render?filter=active&type=premium',
    '/api/render?name=O%27Brien',  # legitimate Irish name with quote
]


if __name__ == '__main__':
    extractor = FeatureExtractor()
    print(f'Feature vector size: {extractor.vector_size()}')
    print()

    # Test on an attack
    attack_url = "/api/render?q=' UNION SELECT 1,2,3--"
    features = extractor.extract(attack_url)
    active = {k: v for k, v in features.items() if v > 0}
    print(f'Attack: {attack_url}')
    print(f'  Active features ({len(active)}):')
    for k, v in sorted(active.items()):
        print(f'    {k}: {v:.2f}')

    print()

    # Test on a clean request
    clean_url = '/api/render?name=hello&page=1'
    features = extractor.extract(clean_url)
    active = {k: v for k, v in features.items() if v > 0}
    print(f'Clean: {clean_url}')
    print(f'  Active features ({len(active)}):')
    for k, v in sorted(active.items()):
        print(f'    {k}: {v:.2f}')
