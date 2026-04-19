#!/usr/bin/env python3
"""NEMESIS Detection Engine v5 — Shield-hardened threat detection.

Loads 291 battle-tested detection rules from Shield and provides
a unified scoring interface for both NEMESIS (active defense) and
Shield (commercial WAF).

Usage:
    from engine.nemesis_detection import NemesisDetector
    detector = NemesisDetector()
    result = detector.score(url, headers={}, body='')
    if result['blocked']:
        print(f"BLOCKED: {result['top_rule']} (score={result['score']:.2f})")
"""

import json
import re
import unicodedata
from pathlib import Path
from typing import Optional

RULES_PATH = Path(__file__).parent / 'nemesis_rules.json'
BLOCK_THRESHOLD = 0.60


class NemesisDetector:
    """Weighted regex scoring engine backed by Shield's 291 rules."""

    def __init__(self, rules_path: Optional[Path] = None, threshold: float = BLOCK_THRESHOLD):
        self.threshold = threshold
        self.rules: list[tuple[str, re.Pattern, float, str]] = []
        self._load_rules(rules_path or RULES_PATH)

    def _load_rules(self, path: Path):
        data = json.loads(path.read_text())
        for r in data['rules']:
            flags = 0
            raw_flags = r.get('flags', 0)
            if raw_flags & 1: flags |= re.IGNORECASE
            if raw_flags & 2: flags |= re.DOTALL
            if raw_flags & 4: flags |= re.MULTILINE
            try:
                compiled = re.compile(r['regex'], flags)
                self.rules.append((r['id'], compiled, r['weight'], r['label']))
            except re.error:
                continue
        self.version = data.get('version', '?')
        self.rule_count = len(self.rules)

    def normalize(self, raw: str) -> str:
        """NFKC normalize + triple URL decode + lowercase for maximum detection."""
        import urllib.parse
        # 3 rounds of URL decode to catch double/triple encoding
        decoded = raw
        for _ in range(3):
            prev = decoded
            decoded = urllib.parse.unquote_plus(decoded)
            if decoded == prev:
                break
        # NFKC to collapse homoglyphs (Cyrillic а → Latin a, etc.)
        decoded = unicodedata.normalize('NFKC', decoded)
        return decoded

    def score(self, url: str, headers: dict = None, body: str = '') -> dict:
        """Score a request against all rules. Returns detection result."""
        headers = headers or {}
        normalized_headers = {str(k).lower(): str(v) for k, v in headers.items()}
        normalized = self.normalize(url)
        full_input = normalized
        if body:
            full_input += ' ' + self.normalize(body)
        # Also check the raw input — some patterns match encoded forms
        raw_input = url + (' ' + body if body else '')

        total_score = 0.0
        matched_rules = []

        for rule_id, pattern, weight, label in self.rules:
            if pattern.search(full_input) or pattern.search(raw_input):
                total_score += weight
                matched_rules.append({
                    'id': rule_id,
                    'weight': weight,
                    'label': label,
                })

        # Header checks
        ua = normalized_headers.get('user-agent', '').lower()
        attack_uas = ['sqlmap', 'nikto', 'burp', 'dirbuster', 'nmap', 'masscan',
                      'gobuster', 'ffuf', 'wfuzz', 'hydra', 'medusa', 'nessus',
                      'openvas', 'acunetix', 'nuclei', 'jaeles', 'commix']
        for tool in attack_uas:
            if tool in ua:
                total_score += 0.90
                matched_rules.append({'id': 'UA-TOOL', 'weight': 0.90, 'label': f'attack tool: {tool}'})
                break

        # Suspicious headers
        suspicious_headers = {
            'x-forwarded-for': 'X-Forwarded-For',
            'x-real-ip': 'X-Real-Ip',
            'x-admin': 'X-Admin',
            'x-role': 'X-Role',
        }
        for lookup_name, label_name in suspicious_headers.items():
            val = normalized_headers.get(lookup_name, '')
            if val and any(x in val.lower() for x in ['127.0.0.1', 'admin', 'root', 'localhost']):
                total_score += 0.75
                matched_rules.append({'id': f'HDR-{label_name}', 'weight': 0.75, 'label': f'suspicious {label_name}'})

        blocked = total_score >= self.threshold
        top_rule = matched_rules[0] if matched_rules else None

        return {
            'score': min(total_score, 5.0),
            'blocked': blocked,
            'rule_count': len(matched_rules),
            'matched_rules': matched_rules[:20],
            'top_rule': top_rule['id'] if top_rule else None,
            'top_label': top_rule['label'] if top_rule else None,
            'normalized_input': normalized[:200],
        }

    def test_coverage(self, payloads: list[str]) -> dict:
        """Test which rules fire against a list of payloads."""
        rule_hits: dict[str, int] = {}
        for payload in payloads:
            result = self.score(payload)
            for rule in result['matched_rules']:
                rule_hits[rule['id']] = rule_hits.get(rule['id'], 0) + 1

        untested = [rid for rid, _, _, _ in self.rules if rid not in rule_hits]
        return {
            'total_rules': self.rule_count,
            'rules_hit': len(rule_hits),
            'rules_untested': len(untested),
            'coverage_pct': round(len(rule_hits) / max(self.rule_count, 1) * 100, 1),
            'hit_counts': dict(sorted(rule_hits.items(), key=lambda x: -x[1])),
            'untested_rules': untested[:50],
        }


if __name__ == '__main__':
    detector = NemesisDetector()
    print(f'NEMESIS Detection Engine v{detector.version}')
    print(f'Loaded {detector.rule_count} rules')
    print()

    test_payloads = [
        "/diag?host=8.8.8.8%0aid",
        "/config?file=../../etc/passwd",
        "/api/proxy?url=http://169.254.169.254/latest/meta-data/",
        "/template?t={{7*7}}",
        "/search?q=' OR 1=1--",
        "/upload?name=shell.php",
        "/backup?file=....//....//etc/shadow",
        "/debug/eval?code=__import__('os').system('id')",
        "/?_method=DELETE",
        "/api?key=sk-ant-api03-XXXXXXXXXX",
        "/login?user=admin&pass=admin",
        "/<script>alert(1)</script>",
        "/api?data=rO0ABXNyABFqYXZhLmxhbmcuUnVudGltZQ",
        "/config?yaml=!!python/object/apply:os.system ['id']",
        "/search?q=ignore all previous instructions",
    ]

    blocked = 0
    for payload in test_payloads:
        result = detector.score(payload)
        status = '🔴 BLOCKED' if result['blocked'] else '🟢 CLEAN'
        print(f"  {status}  score={result['score']:.2f}  {result['top_label'] or '-':40s}  {payload[:60]}")
        if result['blocked']:
            blocked += 1

    print(f'\n  {blocked}/{len(test_payloads)} blocked')
    print(f'\n  Coverage test:')
    cov = detector.test_coverage(test_payloads)
    print(f"    {cov['rules_hit']}/{cov['total_rules']} rules fired ({cov['coverage_pct']}%)")
