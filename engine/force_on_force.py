"""ARES - Force on Force: Red vs Blue Adversarial Evolution
===========================================================
The crown jewel. Red team attacks, blue team defends, both evolve.
After N rounds, you have battle-hardened offense AND defense.

This is how you build a purple team — the red and blue are two sides
of the same coin, each making the other stronger.

HOW IT WORKS:
  Round 1: Red attacks with everything it has (zero-day engine)
  Round 2: Blue analyzes every attack, generates defense rules
  Round 3: Blue deploys defenses (WAF rules injected into targets)
  Round 4: Red must now BYPASS the new defenses (genetic mutation)
  Round 5: Score both sides, evolve, repeat

THE FLYWHEEL:
  Red discovers exploit → Blue learns signature → Blue blocks it →
  Red mutates payload → New variant bypasses → Blue learns again →
  Both get stronger forever

OUTPUT:
  - Comprehensive attack catalog (every technique tried)
  - Defense ruleset (WAF, IDS, firewall rules)
  - Mutation log (how red evolved to bypass)
  - Purple team report (combined red+blue intelligence)
"""

from __future__ import annotations
import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# Load env
_env = Path(__file__).parent.parent / '.env'
if _env.exists():
    for line in _env.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k, v = line.strip().split('=', 1)
            os.environ.setdefault(k, v)

try:
    import anthropic
    AI_CLIENT = anthropic.Anthropic()
    AI_ON = True
except:
    AI_CLIENT = None
    AI_ON = False


@dataclass
class DefenseRule:
    """A defense rule generated from a red team attack."""
    rule_id: str
    vuln_type: str              # cmdi, sqli, ssti, auth, file_upload, proto_pollution
    attack_payload: str         # The payload that triggered this rule
    detection_regex: str        # Regex to detect this attack
    block_action: str           # block, alert, rate_limit
    waf_rule: str               # ModSecurity/nginx rule
    description: str
    mitre_id: str = ""
    confidence: float = 0.9
    bypassed: bool = False      # Red team found a bypass
    bypass_payload: str = ""    # The payload that bypassed this rule
    generation: int = 0         # Which force-on-force round created this


@dataclass
class ForceOnForceRound:
    """Results from one force-on-force round."""
    round_num: int
    # Red team metrics
    red_attacks: int = 0
    red_successes: int = 0
    red_unique_payloads: int = 0
    red_new_bypasses: int = 0
    red_techniques: list = field(default_factory=list)
    # Blue team metrics
    blue_rules_before: int = 0
    blue_rules_after: int = 0
    blue_new_rules: int = 0
    blue_detection_rate: float = 0.0
    blue_false_positives: int = 0
    # Combined
    duration: float = 0.0
    winner: str = ""            # "red" or "blue"


class ForceOnForce:
    """The adversarial evolution engine. Red attacks, blue defends, both evolve."""

    def __init__(self):
        self.rounds: list[ForceOnForceRound] = []
        self.defense_rules: list[DefenseRule] = []
        self.data_dir = Path('data/force_on_force')
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._load_state()

    def _load_state(self):
        state_file = self.data_dir / 'state.json'
        if state_file.exists():
            try:
                data = json.load(open(state_file))
                self.defense_rules = [DefenseRule(**r) for r in data.get('rules', [])]
            except:
                pass

    def _save_state(self):
        with open(self.data_dir / 'state.json', 'w') as f:
            json.dump({
                'rules': [r.__dict__ for r in self.defense_rules],
                'rounds': [r.__dict__ for r in self.rounds],
                'updated': time.time(),
            }, f, indent=2)

    def _log(self, msg, color='0'):
        print(f'  \033[{color}m{msg}\033[0m', flush=True)

    # ═══════════════════════════════════════════════════════════
    #  BLUE TEAM: Learn from red team attacks
    # ═══════════════════════════════════════════════════════════

    def blue_learn(self, discoveries: list, round_num: int = 0) -> list[DefenseRule]:
        """Analyze red team discoveries and generate defense rules.

        For each successful exploit, generate:
        1. Detection regex (what to look for in traffic)
        2. WAF rule (ModSecurity/nginx format)
        3. Remediation (what code to fix)
        """
        new_rules = []
        seen_payloads = {r.attack_payload for r in self.defense_rules}

        for disc in discoveries:
            payload = disc.payload if hasattr(disc, 'payload') else str(disc.get('payload', ''))
            vuln_type = disc.vuln_type if hasattr(disc, 'vuln_type') else str(disc.get('vuln_type', ''))
            endpoint = disc.endpoint if hasattr(disc, 'endpoint') else str(disc.get('endpoint', ''))

            # Skip if we already have a rule for this exact payload
            if payload in seen_payloads:
                continue
            seen_payloads.add(payload)

            # Generate detection regex from the payload
            detection = self._payload_to_regex(payload, vuln_type)
            if not detection:
                continue

            # Generate WAF rule
            waf = self._generate_waf_rule(detection, vuln_type, len(self.defense_rules) + len(new_rules))

            # Map to MITRE ATT&CK
            mitre = self._map_mitre(vuln_type)

            rule = DefenseRule(
                rule_id=f'ARES-FOF-{round_num:02d}-{len(self.defense_rules) + len(new_rules):04d}',
                vuln_type=vuln_type,
                attack_payload=payload[:200],
                detection_regex=detection,
                block_action='block',
                waf_rule=waf,
                description=f'{vuln_type} attack via {endpoint}: {payload[:60]}',
                mitre_id=mitre,
                generation=round_num,
            )
            new_rules.append(rule)

        self.defense_rules.extend(new_rules)
        self._save_state()
        return new_rules

    def _payload_to_regex(self, payload: str, vuln_type: str) -> str:
        """Convert an attack payload into a detection regex."""
        # Extract the dangerous core of the payload
        if vuln_type == 'cmdi':
            # Detect command injection patterns
            patterns = []
            if '%0a' in payload.lower() or '\n' in payload:
                patterns.append(r'%0[aAdD]|\\n|\\r')
            if '$((' in payload or '$(' in payload:
                patterns.append(r'\$\(')
            if '`' in payload:
                patterns.append(r'`[^`]+`')
            if '${IFS}' in payload or '${' in payload:
                patterns.append(r'\$\{[A-Z]')
            if '; ' in payload or ';' in payload:
                patterns.append(r';\s*(?:id|whoami|cat|ls|uname|curl|wget|nc|bash|sh|python)')
            if '| ' in payload or '|' in payload:
                patterns.append(r'\|\s*(?:id|whoami|cat|bash|sh)')
            if 'base64' in payload:
                patterns.append(r'base64\s+[\-d]')
            if '<<EOF' in payload or 'heredoc' in payload.lower():
                patterns.append(r'<<\s*EOF')
            if '/bin/' in payload or '/usr/' in payload:
                patterns.append(r'/(?:bin|usr/bin)/(?:id|sh|bash|cat|whoami)')
            if '?' in payload and '/' in payload:
                patterns.append(r'/\?\?\?/|/bin/[a-z]\?')  # glob patterns
            return '|'.join(patterns) if patterns else r'(?:;|\||`|\$\().*(?:id|whoami|cat|sh)'

        elif vuln_type == 'sqli':
            patterns = []
            if 'UNION' in payload.upper():
                patterns.append(r'(?i)UNION\s+(?:ALL\s+)?SELECT')
            if "'" in payload:
                patterns.append(r"'\s*(?:OR|AND|UNION|SELECT|--|#)")
            if 'SLEEP' in payload.upper():
                patterns.append(r'(?i)(?:SLEEP|BENCHMARK|WAITFOR|pg_sleep)\s*\(')
            return '|'.join(patterns) if patterns else r"(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP)\s"

        elif vuln_type == 'ssti':
            return r'\{\{.*(?:__class__|__mro__|__subclasses__|__globals__|config|lipsum|cycler|request)\}\}'

        elif vuln_type == 'auth':
            return r'(?:role|admin|isAdmin)\s*[=:]\s*(?:admin|true|1)'

        elif vuln_type == 'file_upload':
            return r'\.(?:phtml|php5|phar|inc|PhP|htaccess|user\.ini)'

        elif vuln_type == 'prototype_pollution':
            return r'__proto__|constructor.*prototype'

        elif vuln_type == 'ssrf':
            return r'(?:127\.0\.0\.1|169\.254|localhost|0x7f|2130706433|::1)'

        elif vuln_type == 'deser':
            return r'(?:O:\d+:|!!python/|pickle|Marshal\.load|unserialize|yaml\.load)'

        else:
            # Generic — extract special chars
            return re.escape(payload[:40])

    def _generate_waf_rule(self, detection: str, vuln_type: str, rule_num: int) -> str:
        """Generate a ModSecurity WAF rule."""
        return (
            f'SecRule ARGS|REQUEST_URI|REQUEST_BODY "{detection}" '
            f'"id:90{rule_num:05d},phase:2,deny,status:403,'
            f'msg:\'ARES Defense: {vuln_type} blocked\','
            f'severity:CRITICAL,tag:\'ares/{vuln_type}\'"'
        )

    def _map_mitre(self, vuln_type: str) -> str:
        """Map vulnerability type to MITRE ATT&CK technique."""
        mapping = {
            'cmdi': 'T1059 - Command and Scripting Interpreter',
            'sqli': 'T1190 - Exploit Public-Facing Application',
            'ssti': 'T1059 - Command and Scripting Interpreter',
            'auth': 'T1078 - Valid Accounts',
            'file_upload': 'T1505.003 - Web Shell',
            'prototype_pollution': 'T1190 - Exploit Public-Facing Application',
            'ssrf': 'T1090 - Proxy',
            'deser': 'T1059 - Command and Scripting Interpreter',
            'lfi': 'T1005 - Data from Local System',
        }
        return mapping.get(vuln_type, 'T1190 - Exploit Public-Facing Application')

    # ═══════════════════════════════════════════════════════════
    #  BLUE TEAM: Deploy defenses to targets
    # ═══════════════════════════════════════════════════════════

    def blue_deploy(self) -> dict:
        """Generate deployable defense artifacts from all learned rules."""
        # WAF rules (ModSecurity)
        waf_rules = '\n'.join([
            f'# ARES Force-on-Force Defense Rules',
            f'# Generated: {time.strftime("%Y-%m-%d %H:%M:%S")}',
            f'# Rules: {len(self.defense_rules)}',
            f'# Rounds survived: {len(self.rounds)}',
            '',
        ] + [r.waf_rule for r in self.defense_rules if not r.bypassed])

        # Snort IDS rules
        snort_rules = []
        for i, rule in enumerate(self.defense_rules):
            if not rule.bypassed:
                snort_rules.append(
                    f'alert http any any -> any any (msg:"ARES: {rule.vuln_type} - {rule.description[:40]}"; '
                    f'content:"{rule.detection_regex[:50]}"; nocase; sid:{9100000+i}; rev:1;)'
                )

        # Nginx WAF config
        nginx_rules = ['# ARES Nginx WAF Rules']
        for rule in self.defense_rules:
            if not rule.bypassed and rule.detection_regex:
                nginx_rules.append(f'if ($request_uri ~* "{rule.detection_regex[:80]}") {{ return 403; }}')

        # Save all artifacts
        (self.data_dir / 'waf_rules.conf').write_text(waf_rules)
        (self.data_dir / 'snort_rules.txt').write_text('\n'.join(snort_rules))
        (self.data_dir / 'nginx_waf.conf').write_text('\n'.join(nginx_rules))

        return {
            'waf_rules': len([r for r in self.defense_rules if not r.bypassed]),
            'snort_rules': len(snort_rules),
            'nginx_rules': len(nginx_rules) - 1,
            'total_rules': len(self.defense_rules),
            'bypassed_rules': sum(1 for r in self.defense_rules if r.bypassed),
        }

    # ═══════════════════════════════════════════════════════════
    #  BLUE TEAM: Test if defenses catch an attack
    # ═══════════════════════════════════════════════════════════

    def blue_detect(self, payload: str, vuln_type: str = '') -> tuple[bool, list[str]]:
        """Test if current defense rules would detect a given payload.

        Returns (detected, matching_rule_ids)
        """
        matched = []
        for rule in self.defense_rules:
            if rule.bypassed:
                continue
            try:
                if re.search(rule.detection_regex, payload, re.IGNORECASE):
                    matched.append(rule.rule_id)
            except re.error:
                pass

        return len(matched) > 0, matched

    # ═══════════════════════════════════════════════════════════
    #  RED TEAM: Attack and try to bypass defenses
    # ═══════════════════════════════════════════════════════════

    async def red_attack(self, target: str, port: int, round_num: int) -> dict:
        """Run red team attack with zero-day engine.

        Returns dict with discoveries, bypasses, and metrics.
        """
        from engine.zero_day_engine import ZeroDayEngine

        engine = ZeroDayEngine(target, port)
        discoveries = await engine.hunt(max_rounds=1)

        # Check which discoveries bypass current defenses
        bypasses = []
        detected = []
        for disc in discoveries:
            payload = disc.payload
            is_detected, rules = self.blue_detect(payload, disc.vuln_type)
            if is_detected:
                detected.append(disc)
            else:
                bypasses.append(disc)
                # Mark bypassed rules
                # (none matched, so this is a novel attack)

        return {
            'total': len(discoveries),
            'detected': len(detected),
            'bypasses': len(bypasses),
            'discoveries': discoveries,
            'bypass_list': bypasses,
            'detected_list': detected,
        }

    # ═══════════════════════════════════════════════════════════
    #  PURPLE TEAM: AI analysis of the battle
    # ═══════════════════════════════════════════════════════════

    async def purple_analyze(self, round_result: ForceOnForceRound, bypasses: list, detected: list) -> str:
        """Use Claude to analyze the round and generate insights."""
        if not AI_ON:
            return "AI not available for analysis"

        bypass_summary = '\n'.join(
            f'  - {b.vuln_type}: {b.payload[:60]}' for b in bypasses[:10]
        ) if bypasses else '  None'

        detected_summary = '\n'.join(
            f'  - {d.vuln_type}: {d.payload[:60]}' for d in detected[:10]
        ) if detected else '  None'

        try:
            resp = AI_CLIENT.messages.create(
                model='claude-sonnet-4-20250514', max_tokens=1000,
                system="Expert purple team analyst. Analyze the force-on-force results "
                       "and provide actionable intelligence for both red and blue teams. "
                       "Focus on patterns, gaps, and recommendations.",
                messages=[{'role': 'user', 'content':
                    f"Force-on-Force Round {round_result.round_num}\n\n"
                    f"Red team: {round_result.red_successes}/{round_result.red_attacks} attacks succeeded\n"
                    f"Blue team: {round_result.blue_detection_rate:.0%} detection rate\n"
                    f"New bypasses: {round_result.red_new_bypasses}\n"
                    f"New defense rules: {round_result.blue_new_rules}\n\n"
                    f"Attacks that BYPASSED defenses:\n{bypass_summary}\n\n"
                    f"Attacks that were DETECTED:\n{detected_summary}\n\n"
                    f"Provide:\n"
                    f"1. What attack patterns are evading detection?\n"
                    f"2. What defense gaps need filling?\n"
                    f"3. Recommendations for both teams\n"
                    f"Keep it concise (5-10 lines)."}]
            )
            return resp.content[0].text.strip()
        except Exception as e:
            return f"Analysis error: {str(e)[:50]}"

    # ═══════════════════════════════════════════════════════════
    #  MAIN: Run the force-on-force loop
    # ═══════════════════════════════════════════════════════════

    async def run(self, target: str, port: int, rounds: int = 5) -> dict:
        """Run the full force-on-force adversarial evolution.

        Each round:
        1. Red attacks with zero-day engine
        2. Blue tests detection rate
        3. Blue learns from missed attacks
        4. Blue deploys updated defenses
        5. Purple team analyzes the battle
        6. Repeat — red must find new bypasses each round
        """
        start = time.time()

        print(f'\n\033[91m{"="*65}\033[0m')
        print(f'\033[91m  ARES FORCE-ON-FORCE: RED vs BLUE\033[0m')
        print(f'\033[91m  Target: {target}:{port} | Rounds: {rounds}\033[0m')
        print(f'\033[91m  Red: Zero-Day Engine (genetic mutation + AI)\033[0m')
        print(f'\033[91m  Blue: Adaptive Defense (signature learning + WAF)\033[0m')
        print(f'\033[91m{"="*65}\033[0m\n')

        for rnd in range(1, rounds + 1):
            round_start = time.time()
            result = ForceOnForceRound(round_num=rnd)
            result.blue_rules_before = len(self.defense_rules)

            print(f'\033[96m  ══════ ROUND {rnd}/{rounds} ══════\033[0m')

            # ── RED TEAM ATTACKS ──
            self._log(f'🔴 RED TEAM attacking...', '91')
            red = await self.red_attack(target, port, rnd)
            result.red_attacks = red['total']
            result.red_successes = red['total']  # All discoveries are successes
            result.red_new_bypasses = red['bypasses']
            result.red_unique_payloads = len(set(d.payload for d in red['discoveries']))

            # ── BLUE TEAM DETECTION ──
            if red['total'] > 0:
                result.blue_detection_rate = red['detected'] / red['total']
            self._log(f'🔵 BLUE TEAM: detected {red["detected"]}/{red["total"]} '
                      f'({result.blue_detection_rate:.0%})', '94')
            self._log(f'   Bypasses: {red["bypasses"]} new undetected attacks', '93')

            # ── BLUE TEAM LEARNS ──
            if red['bypass_list']:
                self._log(f'🔵 BLUE TEAM learning from {len(red["bypass_list"])} bypasses...', '94')
                new_rules = self.blue_learn(red['bypass_list'], rnd)
                result.blue_new_rules = len(new_rules)
                self._log(f'   Generated {len(new_rules)} new defense rules', '94')

                # Re-test detection with new rules
                recheck_detected = 0
                for disc in red['bypass_list']:
                    detected_now, _ = self.blue_detect(disc.payload, disc.vuln_type)
                    if detected_now:
                        recheck_detected += 1
                self._log(f'   After learning: now detects {recheck_detected}/{len(red["bypass_list"])} '
                          f'previously-missed attacks', '92')

            result.blue_rules_after = len(self.defense_rules)

            # ── BLUE TEAM DEPLOYS ──
            deploy = self.blue_deploy()
            self._log(f'🔵 DEPLOYED: {deploy["waf_rules"]} WAF rules, '
                      f'{deploy["snort_rules"]} Snort rules', '94')

            # ── SCORE THE ROUND ──
            if result.blue_detection_rate >= 0.8:
                result.winner = 'blue'
            elif red['bypasses'] > 0:
                result.winner = 'red'
            else:
                result.winner = 'draw'

            result.duration = time.time() - round_start
            result.red_techniques = list(set(
                d.vuln_type for d in red['discoveries']))

            icon = '🔴' if result.winner == 'red' else ('🔵' if result.winner == 'blue' else '⚪')
            self._log(f'{icon} ROUND {rnd} WINNER: {result.winner.upper()} '
                      f'(Red: {red["bypasses"]} bypasses, Blue: {result.blue_detection_rate:.0%} detect)',
                      '97')

            # ── PURPLE TEAM ANALYSIS ──
            if AI_ON and rnd <= 3:  # Analyze first few rounds
                self._log('🟣 PURPLE TEAM analyzing...', '95')
                analysis = await self.purple_analyze(result, red['bypass_list'], red['detected_list'])
                for line in analysis.split('\n')[:5]:
                    self._log(f'   {line}', '95')

            self.rounds.append(result)
            self._save_state()
            print()

        # ── FINAL REPORT ──
        total_time = time.time() - start
        red_wins = sum(1 for r in self.rounds[-rounds:] if r.winner == 'red')
        blue_wins = sum(1 for r in self.rounds[-rounds:] if r.winner == 'blue')
        total_attacks = sum(r.red_attacks for r in self.rounds[-rounds:])
        total_bypasses = sum(r.red_new_bypasses for r in self.rounds[-rounds:])
        avg_detect = sum(r.blue_detection_rate for r in self.rounds[-rounds:]) / max(1, rounds)

        print(f'\033[91m{"="*65}\033[0m')
        print(f'\033[97m  FORCE-ON-FORCE RESULTS\033[0m')
        print(f'\033[91m{"="*65}\033[0m')
        print(f'  Rounds:           {rounds}')
        print(f'  🔴 Red wins:       {red_wins}')
        print(f'  🔵 Blue wins:      {blue_wins}')
        print(f'  Total attacks:    {total_attacks}')
        print(f'  Total bypasses:   {total_bypasses}')
        print(f'  Avg detection:    {avg_detect:.0%}')
        print(f'  Defense rules:    {len(self.defense_rules)}')
        print(f'  Duration:         {total_time:.0f}s')
        print()

        # Show defense evolution
        print(f'  \033[94mDefense Evolution:\033[0m')
        for r in self.rounds[-rounds:]:
            bar_blue = '█' * int(20 * r.blue_detection_rate) + '░' * (20 - int(20 * r.blue_detection_rate))
            icon = '🔴' if r.winner == 'red' else '🔵'
            print(f'    Round {r.round_num:2d}: {icon} detect={r.blue_detection_rate:.0%} {bar_blue} '
                  f'rules={r.blue_rules_after} bypasses={r.red_new_bypasses}')

        print(f'\033[91m{"="*65}\033[0m\n')

        # Save purple team report
        report = {
            'target': target, 'port': port, 'rounds': rounds,
            'red_wins': red_wins, 'blue_wins': blue_wins,
            'total_attacks': total_attacks, 'total_bypasses': total_bypasses,
            'avg_detection_rate': avg_detect,
            'defense_rules': len(self.defense_rules),
            'duration': total_time,
            'round_details': [r.__dict__ for r in self.rounds[-rounds:]],
        }
        with open(self.data_dir / f'report_{int(time.time())}.json', 'w') as f:
            json.dump(report, f, indent=2)

        return report


async def main():
    """Run force-on-force on all Docker targets."""
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))

    fof = ForceOnForce()

    targets = [
        ('Config Panel', 'localhost', 9005),
        ('API Gateway', 'localhost', 9003),
        ('FileServer', 'localhost', 9002),
        ('Java Enterprise', 'localhost', 9006),
        ('Node Proto', 'localhost', 9007),
        ('PHP Upload', 'localhost', 9008),
        ('Blog', 'localhost', 9001),
        ('User Mgmt', 'localhost', 9004),
    ]

    for name, host, port in targets:
        print(f'\n\033[97m{"="*65}\033[0m')
        print(f'\033[97m  TARGET: {name} (port {port})\033[0m')
        print(f'\033[97m{"="*65}\033[0m')
        await fof.run(host, port, rounds=3)

    # Final summary
    print(f'\n\033[91m{"="*65}\033[0m')
    print(f'\033[91m  FORCE-ON-FORCE COMPLETE\033[0m')
    print(f'\033[91m{"="*65}\033[0m')
    print(f'  Total defense rules: {len(fof.defense_rules)}')
    deploy = fof.blue_deploy()
    print(f'  WAF rules:  {deploy["waf_rules"]}')
    print(f'  Snort rules: {deploy["snort_rules"]}')
    print(f'  Bypassed:   {deploy["bypassed_rules"]}')
    print(f'\033[91m{"="*65}\033[0m\n')


if __name__ == '__main__':
    asyncio.run(main())
