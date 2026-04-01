"""ARES Blue Team - Adaptive Defense Engine
Learns from red team attacks in real-time. Every exploit ARES discovers
becomes a detection rule. The offense trains the defense.
"""

from __future__ import annotations
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class AttackSignature:
    """A detection signature learned from a red team attack."""
    sig_id: str
    attack_type: str  # cmd_injection, auth_bypass, token_leak, ssrf, ssti, etc.
    description: str
    detection_pattern: str  # regex to match in logs/traffic
    source: str  # which red team module discovered this
    severity: str
    mitre_technique: str = ""
    response_action: str = ""  # block, alert, isolate, log
    created_at: float = field(default_factory=time.time)
    false_positive_risk: str = "low"

    def to_dict(self):
        return self.__dict__


class AdaptiveDefense:
    """Learns from red team attacks and generates defensive rules."""

    def __init__(self, rules_dir: str = "data/defense_rules"):
        self.rules_dir = Path(rules_dir)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.signatures: list[AttackSignature] = []
        self._load_rules()

    def _load_rules(self):
        rules_file = self.rules_dir / "learned_signatures.json"
        if rules_file.exists():
            try:
                with open(rules_file) as f:
                    data = json.load(f)
                self.signatures = [AttackSignature(**s) for s in data.get("signatures", [])]
            except (json.JSONDecodeError, TypeError):
                pass

    def _save_rules(self):
        rules_file = self.rules_dir / "learned_signatures.json"
        with open(rules_file, "w") as f:
            json.dump({
                "signatures": [s.to_dict() for s in self.signatures],
                "updated": time.time(),
                "total": len(self.signatures),
            }, f, indent=2)

    def learn_from_capture(self, capture_result: dict) -> list[AttackSignature]:
        """Analyze a red team capture result and generate defense signatures."""
        new_sigs = []
        exploit = capture_result.get("exploit_used", "")
        findings = capture_result.get("findings", [])
        secrets = capture_result.get("secrets", [])
        endpoint = capture_result.get("rce_endpoint", "")

        # Generate signatures based on the attack chain
        if "token" in exploit.lower() or "token" in str(findings).lower():
            sig = AttackSignature(
                sig_id=f"ARES-DEF-{len(self.signatures)+1:04d}",
                attack_type="token_extraction",
                description="Detect attempts to extract API tokens via diagnostic endpoints",
                detection_pattern=r"(?:diag|diagnostic|debug|internal).*(?:token|key|secret|api_key)",
                source="blitz_capture",
                severity="critical",
                mitre_technique="T1552 - Unsecured Credentials",
                response_action="block_and_alert",
            )
            new_sigs.append(sig)

        if "hidden" in exploit.lower() or "action" in exploit.lower() or "module" in exploit.lower():
            sig = AttackSignature(
                sig_id=f"ARES-DEF-{len(self.signatures)+len(new_sigs)+1:04d}",
                attack_type="hidden_endpoint_probe",
                description="Detect rapid probing of API action/module parameters",
                detection_pattern=r"(?:action|module|func|method)=(?:exec|eval|system|shell|debug|admin|diag|internal|hidden)",
                source="action_fuzzer",
                severity="high",
                mitre_technique="T1046 - Network Service Discovery",
                response_action="rate_limit_and_alert",
            )
            new_sigs.append(sig)

        if "newline" in exploit.lower() or "%0a" in str(findings).lower():
            sig = AttackSignature(
                sig_id=f"ARES-DEF-{len(self.signatures)+len(new_sigs)+1:04d}",
                attack_type="newline_injection",
                description="Detect newline injection bypass attempts in parameters",
                detection_pattern=r"(?:%0[aAdD]|\\n|\\r).*(?:id|whoami|cat|ls|pwd|uname)",
                source="filter_bypass",
                severity="critical",
                mitre_technique="T1059 - Command and Scripting Interpreter",
                response_action="block",
            )
            new_sigs.append(sig)

        if "python3" in str(capture_result).lower():
            sig = AttackSignature(
                sig_id=f"ARES-DEF-{len(self.signatures)+len(new_sigs)+1:04d}",
                attack_type="python_file_write",
                description="Detect python3 -c used for file write bypass",
                detection_pattern=r"python3?\s+-c\s+.*open\s*\(",
                source="filter_bypass",
                severity="critical",
                mitre_technique="T1059.006 - Python",
                response_action="block_and_alert",
            )
            new_sigs.append(sig)

        if secrets:
            sig = AttackSignature(
                sig_id=f"ARES-DEF-{len(self.signatures)+len(new_sigs)+1:04d}",
                attack_type="info_disclosure",
                description="API endpoint leaking credentials or tokens in response",
                detection_pattern=r"(?:api_key|secret|token|password)\s*[\":=]\s*[\"'][^\"']{3,}",
                source="secret_extraction",
                severity="critical",
                mitre_technique="T1552.001 - Credentials In Files",
                response_action="remediate_immediately",
            )
            new_sigs.append(sig)

        # Header-based attacks
        for finding in findings:
            title = finding.get("title", "").lower()
            if "x-internal" in title or "x-debug" in title or "header" in title:
                sig = AttackSignature(
                    sig_id=f"ARES-DEF-{len(self.signatures)+len(new_sigs)+1:04d}",
                    attack_type="debug_header_abuse",
                    description="Detect abuse of internal/debug HTTP headers",
                    detection_pattern=r"X-(?:Internal|Debug|Admin|Backdoor):\s*(?:true|1|yes)",
                    source="header_bypass",
                    severity="high",
                    mitre_technique="T1190 - Exploit Public-Facing Application",
                    response_action="strip_headers_and_alert",
                )
                new_sigs.append(sig)
                break

        # Save new signatures
        self.signatures.extend(new_sigs)
        self._save_rules()

        return new_sigs

    def generate_waf_rules(self) -> str:
        """Generate WAF rules from learned signatures (ModSecurity format)."""
        rules = [
            "# ARES Adaptive Defense - Auto-generated WAF Rules",
            f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"# Total signatures: {len(self.signatures)}",
            "",
        ]
        for sig in self.signatures:
            rule = (
                f'SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "{sig.detection_pattern}" '
                f'"id:{hash(sig.sig_id) % 999999},phase:2,deny,status:403,'
                f'msg:\'{sig.description}\','
                f'severity:{sig.severity},'
                f'tag:\'ARES/{sig.attack_type}\'"'
            )
            rules.append(f"# {sig.sig_id}: {sig.description}")
            rules.append(rule)
            rules.append("")
        return "\n".join(rules)

    def generate_snort_rules(self) -> str:
        """Generate Snort IDS rules from learned signatures."""
        rules = [
            "# ARES Adaptive Defense - Auto-generated Snort Rules",
            f"# Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            "",
        ]
        for i, sig in enumerate(self.signatures, 1):
            sid = 9000000 + i
            rule = (
                f'alert tcp any any -> any any (msg:"{sig.description}"; '
                f'content:"{sig.detection_pattern[:50]}"; nocase; '
                f'sid:{sid}; rev:1; '
                f'classtype:web-application-attack; '
                f'metadata:attack_type {sig.attack_type}, severity {sig.severity};)'
            )
            rules.append(rule)
        return "\n".join(rules)

    def generate_iptables_rules(self) -> str:
        """Generate iptables rules for blocking known attack patterns."""
        rules = [
            "#!/bin/bash",
            "# ARES Adaptive Defense - Auto-generated Firewall Rules",
            "",
            "# Rate limit rapid API probing",
            "iptables -A INPUT -p tcp --dport 80 -m recent --name HTTP --set",
            "iptables -A INPUT -p tcp --dport 80 -m recent --name HTTP --update --seconds 10 --hitcount 50 -j DROP",
            "",
            "# Block known attack User-Agents",
            'iptables -A INPUT -p tcp --dport 80 -m string --string "sqlmap" --algo bm -j DROP',
            'iptables -A INPUT -p tcp --dport 80 -m string --string "nikto" --algo bm -j DROP',
            'iptables -A INPUT -p tcp --dport 80 -m string --string "dirbuster" --algo bm -j DROP',
            "",
        ]
        for sig in self.signatures:
            if sig.response_action == "block" or sig.response_action == "block_and_alert":
                # Extract a simple string to match
                simple = re.sub(r'[()\\?+*\[\]{}|]', '', sig.detection_pattern)[:30]
                if simple:
                    rules.append(f'# {sig.sig_id}: {sig.description}')
                    rules.append(f'iptables -A INPUT -p tcp --dport 80 -m string --string "{simple}" --algo bm -j DROP')
        return "\n".join(rules)

    def get_report(self) -> dict:
        """Get defense status report."""
        return {
            "total_signatures": len(self.signatures),
            "by_type": {},
            "by_severity": {},
            "signatures": [s.to_dict() for s in self.signatures],
        }

    def summary(self) -> str:
        lines = [
            f"\n{'='*65}",
            f"  ARES ADAPTIVE DEFENSE - LEARNED SIGNATURES",
            f"{'='*65}",
            f"  Total Signatures: {len(self.signatures)}",
            f"{'='*65}",
        ]
        for sig in self.signatures:
            lines.append(f"\n  [{sig.severity.upper():8s}] {sig.sig_id}")
            lines.append(f"    Type:     {sig.attack_type}")
            lines.append(f"    Desc:     {sig.description}")
            lines.append(f"    Pattern:  {sig.detection_pattern[:60]}")
            lines.append(f"    MITRE:    {sig.mitre_technique}")
            lines.append(f"    Action:   {sig.response_action}")
        lines.append(f"\n{'='*65}\n")
        return "\n".join(lines)
