"""ARES Blue Team - Network Monitor & Intrusion Detection System
Real-time network monitoring with signature and behavioral detection.
For authorized defensive cybersecurity exercises only.
"""

from __future__ import annotations
import asyncio
import json
import os
import re
import socket
import subprocess
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field, asdict
from typing import Callable, Optional
from enum import Enum


class AlertSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertCategory(Enum):
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    EXPLOITATION = "exploitation"
    DATA_EXFIL = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"
    C2_COMMUNICATION = "c2_communication"
    ARP_SPOOF = "arp_spoofing"
    DNS_TUNNEL = "dns_tunneling"
    ANOMALY = "anomaly"
    POLICY_VIOLATION = "policy_violation"
    RECONNAISSANCE = "reconnaissance"


@dataclass
class IDSAlert:
    alert_id: str
    timestamp: float
    severity: AlertSeverity
    category: AlertCategory
    title: str
    description: str
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""
    evidence: str = ""
    mitre_attack: str = ""
    recommended_action: str = ""
    false_positive_risk: str = "low"

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "severity": self.severity.value,
            "category": self.category.value,
            "title": self.title,
            "description": self.description,
            "src_ip": self.src_ip, "dst_ip": self.dst_ip,
            "src_port": self.src_port, "dst_port": self.dst_port,
            "protocol": self.protocol, "evidence": self.evidence,
            "mitre_attack": self.mitre_attack,
            "recommended_action": self.recommended_action,
            "false_positive_risk": self.false_positive_risk,
        }


# === IDS Signature Rules ===

@dataclass
class IDSRule:
    rule_id: str
    name: str
    pattern: str  # regex pattern to match
    severity: AlertSeverity
    category: AlertCategory
    description: str
    mitre_attack: str = ""
    ports: list[int] = field(default_factory=list)
    protocol: str = "tcp"
    direction: str = "any"  # inbound, outbound, any
    enabled: bool = True


DEFAULT_RULES = [
    IDSRule("SIG-001", "Nmap SYN Scan", r"Flags \[S\].*Flags \[S\]",
            AlertSeverity.MEDIUM, AlertCategory.PORT_SCAN,
            "Multiple SYN packets detected - possible port scan",
            "T1046 - Network Service Discovery"),
    IDSRule("SIG-002", "SSH Brute Force", r"ssh.*Failed password",
            AlertSeverity.HIGH, AlertCategory.BRUTE_FORCE,
            "Multiple failed SSH authentication attempts",
            "T1110 - Brute Force", ports=[22]),
    IDSRule("SIG-003", "SQL Injection Attempt", r"(?:union\s+select|or\s+1\s*=\s*1|drop\s+table|--\s*$)",
            AlertSeverity.HIGH, AlertCategory.EXPLOITATION,
            "SQL injection pattern detected in network traffic",
            "T1190 - Exploit Public-Facing Application", ports=[80, 443, 8080]),
    IDSRule("SIG-004", "Reverse Shell", r"(?:/bin/(?:ba)?sh|cmd\.exe|powershell).*(?:\d+\.\d+\.\d+\.\d+)",
            AlertSeverity.CRITICAL, AlertCategory.EXPLOITATION,
            "Possible reverse shell command detected",
            "T1059 - Command and Scripting Interpreter"),
    IDSRule("SIG-005", "Large DNS Query", r"",
            AlertSeverity.MEDIUM, AlertCategory.DNS_TUNNEL,
            "Unusually large DNS query - possible DNS tunneling",
            "T1071.004 - Application Layer Protocol: DNS", ports=[53]),
    IDSRule("SIG-006", "Metasploit Meterpreter", r"(?:meterpreter|msf|reverse_tcp|bind_tcp)",
            AlertSeverity.CRITICAL, AlertCategory.C2_COMMUNICATION,
            "Metasploit/Meterpreter signature detected",
            "T1219 - Remote Access Software"),
    IDSRule("SIG-007", "ICMP Tunnel", r"",
            AlertSeverity.MEDIUM, AlertCategory.DATA_EXFIL,
            "High volume ICMP traffic - possible ICMP tunnel",
            "T1095 - Non-Application Layer Protocol"),
    IDSRule("SIG-008", "Cobalt Strike Beacon", r"(?:beacon|cobaltstrike|cs_|sleeptime)",
            AlertSeverity.CRITICAL, AlertCategory.C2_COMMUNICATION,
            "Cobalt Strike beacon signature detected",
            "T1071.001 - Web Protocols"),
    IDSRule("SIG-009", "Pass-the-Hash", r"(?:mimikatz|sekurlsa|logonpasswords)",
            AlertSeverity.CRITICAL, AlertCategory.LATERAL_MOVEMENT,
            "Credential dumping tool signature detected",
            "T1550.002 - Pass the Hash"),
    IDSRule("SIG-010", "Data Exfiltration via HTTP", r"",
            AlertSeverity.HIGH, AlertCategory.DATA_EXFIL,
            "Large outbound HTTP transfer detected",
            "T1048 - Exfiltration Over Alternative Protocol"),
]


class NetworkMonitor:
    """Real-time network monitoring with IDS capabilities."""

    def __init__(self):
        self.alerts: list[IDSAlert] = []
        self.rules: list[IDSRule] = list(DEFAULT_RULES)
        self.alert_counter = 0
        self.running = False
        self.on_alert: Optional[Callable] = None

        # Behavioral baselines
        self._connection_tracker: dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self._port_scan_tracker: dict[str, set] = defaultdict(set)
        self._auth_fail_tracker: dict[str, int] = defaultdict(int)
        self._data_transfer_tracker: dict[str, int] = defaultdict(int)
        self._dns_query_tracker: dict[str, int] = defaultdict(int)
        self._baseline_established = False

    def add_rule(self, rule: IDSRule):
        """Add a custom IDS rule."""
        self.rules.append(rule)

    def _generate_alert_id(self) -> str:
        self.alert_counter += 1
        return f"ARES-{self.alert_counter:06d}"

    def _create_alert(self, severity: AlertSeverity, category: AlertCategory,
                     title: str, description: str, **kwargs) -> IDSAlert:
        alert = IDSAlert(
            alert_id=self._generate_alert_id(),
            timestamp=time.time(),
            severity=severity,
            category=category,
            title=title,
            description=description,
            **kwargs,
        )
        self.alerts.append(alert)
        if self.on_alert:
            self.on_alert(alert)
        return alert

    def analyze_connection(self, src_ip: str, dst_ip: str, dst_port: int,
                          protocol: str = "tcp", payload: bytes = b"",
                          packet_size: int = 0) -> list[IDSAlert]:
        """Analyze a connection/packet for threats. Returns any triggered alerts."""
        new_alerts = []

        # Track connection
        self._connection_tracker[src_ip].append({
            "dst": dst_ip, "port": dst_port, "time": time.time(), "size": packet_size
        })

        # === Behavioral Detection ===

        # 1. Port scan detection
        self._port_scan_tracker[src_ip].add(dst_port)
        recent_ports = self._port_scan_tracker[src_ip]
        if len(recent_ports) > 20:
            alert = self._create_alert(
                AlertSeverity.HIGH, AlertCategory.PORT_SCAN,
                f"Port Scan from {src_ip}",
                f"Host {src_ip} has probed {len(recent_ports)} unique ports on {dst_ip}",
                src_ip=src_ip, dst_ip=dst_ip, protocol=protocol,
                evidence=f"Ports scanned: {sorted(list(recent_ports))[:20]}...",
                mitre_attack="T1046 - Network Service Discovery",
                recommended_action=f"Block {src_ip} at firewall, investigate source",
            )
            new_alerts.append(alert)
            self._port_scan_tracker[src_ip].clear()

        # 2. Brute force detection
        if dst_port in (22, 3389, 21, 23, 5900):
            conns = [c for c in self._connection_tracker[src_ip]
                    if c["port"] == dst_port and time.time() - c["time"] < 60]
            if len(conns) > 10:
                alert = self._create_alert(
                    AlertSeverity.HIGH, AlertCategory.BRUTE_FORCE,
                    f"Brute Force Attack on port {dst_port}",
                    f"{len(conns)} connections from {src_ip} to {dst_ip}:{dst_port} in 60s",
                    src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol,
                    evidence=f"{len(conns)} rapid connections to auth service",
                    mitre_attack="T1110 - Brute Force",
                    recommended_action=f"Block {src_ip}, enable account lockout, check for compromised creds",
                )
                new_alerts.append(alert)

        # 3. Data exfiltration detection
        self._data_transfer_tracker[f"{src_ip}->{dst_ip}"] += packet_size
        transfer = self._data_transfer_tracker[f"{src_ip}->{dst_ip}"]
        if transfer > 50_000_000:  # 50MB threshold
            alert = self._create_alert(
                AlertSeverity.HIGH, AlertCategory.DATA_EXFIL,
                f"Large Data Transfer: {src_ip} -> {dst_ip}",
                f"{transfer / 1_000_000:.1f}MB transferred from {src_ip} to {dst_ip}",
                src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                evidence=f"{transfer:,} bytes total",
                mitre_attack="T1048 - Exfiltration Over Alternative Protocol",
                recommended_action="Investigate data transfer, check for sensitive data",
            )
            new_alerts.append(alert)
            self._data_transfer_tracker[f"{src_ip}->{dst_ip}"] = 0

        # 4. DNS tunneling detection
        if dst_port == 53:
            self._dns_query_tracker[src_ip] += 1
            if self._dns_query_tracker[src_ip] > 100:
                if packet_size > 200:  # Large DNS queries
                    alert = self._create_alert(
                        AlertSeverity.MEDIUM, AlertCategory.DNS_TUNNEL,
                        f"Possible DNS Tunneling from {src_ip}",
                        f"Excessive DNS queries ({self._dns_query_tracker[src_ip]}) with large payloads",
                        src_ip=src_ip, dst_ip=dst_ip, dst_port=53,
                        mitre_attack="T1071.004 - DNS",
                        recommended_action="Inspect DNS query content, check for encoded data",
                    )
                    new_alerts.append(alert)
                    self._dns_query_tracker[src_ip] = 0

        # === Signature Detection ===
        if payload:
            payload_str = payload.decode("utf-8", errors="replace")
            for rule in self.rules:
                if not rule.enabled or not rule.pattern:
                    continue
                if rule.ports and dst_port not in rule.ports:
                    continue
                try:
                    if re.search(rule.pattern, payload_str, re.IGNORECASE):
                        alert = self._create_alert(
                            rule.severity, rule.category,
                            f"[{rule.rule_id}] {rule.name}",
                            rule.description,
                            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                            protocol=protocol,
                            evidence=f"Matched rule {rule.rule_id}: {rule.pattern[:60]}",
                            mitre_attack=rule.mitre_attack,
                            recommended_action="Investigate and contain",
                        )
                        new_alerts.append(alert)
                except re.error:
                    pass

        return new_alerts

    def get_threat_summary(self) -> dict:
        """Get current threat landscape summary."""
        severity_counts = Counter(a.severity.value for a in self.alerts)
        category_counts = Counter(a.category.value for a in self.alerts)
        src_ip_counts = Counter(a.src_ip for a in self.alerts if a.src_ip)

        return {
            "total_alerts": len(self.alerts),
            "by_severity": dict(severity_counts),
            "by_category": dict(category_counts),
            "top_attackers": dict(src_ip_counts.most_common(10)),
            "rules_active": len([r for r in self.rules if r.enabled]),
            "recent_alerts": [a.to_dict() for a in self.alerts[-20:]],
        }

    def get_alerts(self, severity: str = "", category: str = "",
                  limit: int = 100) -> list[IDSAlert]:
        """Get filtered alerts."""
        filtered = self.alerts
        if severity:
            filtered = [a for a in filtered if a.severity.value == severity]
        if category:
            filtered = [a for a in filtered if a.category.value == category]
        return filtered[-limit:]

    def export_alerts(self, filepath: str, format: str = "json"):
        """Export alerts to file."""
        alerts_data = [a.to_dict() for a in self.alerts]
        if format == "json":
            with open(filepath, "w") as f:
                json.dump({"alerts": alerts_data, "exported_at": time.time()}, f, indent=2)
        elif format == "csv":
            import csv
            with open(filepath, "w", newline="") as f:
                if alerts_data:
                    writer = csv.DictWriter(f, fieldnames=alerts_data[0].keys())
                    writer.writeheader()
                    writer.writerows(alerts_data)


async def monitor_connections(interface: str = "any", duration: int = 60,
                             on_alert: Optional[Callable] = None) -> NetworkMonitor:
    """Monitor network connections in real-time using netstat/ss polling."""
    monitor = NetworkMonitor()
    monitor.on_alert = on_alert
    monitor.running = True

    seen_connections = set()
    end_time = time.time() + duration

    while monitor.running and time.time() < end_time:
        try:
            # Get current connections
            result = subprocess.run(
                ["netstat", "-an"],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                # Parse: tcp  0  0  src:port  dst:port  state
                match = re.search(
                    r"(?:tcp|udp)\w*\s+\d+\s+\d+\s+"
                    r"(\d+\.\d+\.\d+\.\d+)[.:](\d+)\s+"
                    r"(\d+\.\d+\.\d+\.\d+)[.:](\d+)\s+"
                    r"(\w+)",
                    line
                )
                if match:
                    src_ip, src_port, dst_ip, dst_port, state = (
                        match.group(1), int(match.group(2)),
                        match.group(3), int(match.group(4)),
                        match.group(5)
                    )
                    conn_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
                    if conn_key not in seen_connections:
                        seen_connections.add(conn_key)
                        monitor.analyze_connection(src_ip, dst_ip, dst_port, "tcp")

        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        await asyncio.sleep(2)

    monitor.running = False
    return monitor


async def check_listening_ports() -> list[dict]:
    """Check what ports are listening on this host."""
    listeners = []
    try:
        # macOS / Linux
        result = subprocess.run(
            ["lsof", "-i", "-P", "-n"],
            capture_output=True, text=True, timeout=10
        )
        for line in result.stdout.splitlines()[1:]:  # skip header
            parts = line.split()
            if len(parts) >= 9 and "LISTEN" in line:
                name = parts[0]
                pid = parts[1]
                addr_match = re.search(r"(\S+):(\d+)", parts[8])
                if addr_match:
                    listeners.append({
                        "process": name,
                        "pid": pid,
                        "address": addr_match.group(1),
                        "port": int(addr_match.group(2)),
                        "full": parts[8],
                    })
    except (FileNotFoundError, subprocess.TimeoutExpired):
        try:
            result = subprocess.run(
                ["ss", "-tlnp"],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    addr_match = re.search(r"(\S+):(\d+)", parts[3])
                    if addr_match:
                        listeners.append({
                            "address": addr_match.group(1),
                            "port": int(addr_match.group(2)),
                        })
        except Exception:
            pass

    return listeners


def alert_summary(alerts: list[IDSAlert]) -> str:
    """Generate human-readable alert summary."""
    lines = [
        f"\n{'='*70}",
        f"  ARES IDS ALERT SUMMARY",
        f"{'='*70}",
        f"  Total Alerts: {len(alerts)}",
    ]

    severity_counts = Counter(a.severity.value for a in alerts)
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = severity_counts.get(sev, 0)
        if count:
            lines.append(f"    {sev.upper():10s}: {count}")

    lines.append(f"{'='*70}")

    for alert in alerts:
        sev_mark = {"critical": "[!!!]", "high": "[!! ]", "medium": "[!  ]",
                    "low": "[.  ]", "info": "[   ]"}
        lines.append(
            f"  {sev_mark.get(alert.severity.value, '[   ]')} "
            f"{alert.alert_id} | {alert.title}"
        )
        if alert.src_ip:
            lines.append(f"       {alert.src_ip}:{alert.src_port} -> {alert.dst_ip}:{alert.dst_port}")
        lines.append(f"       {alert.description}")
        if alert.mitre_attack:
            lines.append(f"       MITRE: {alert.mitre_attack}")
        if alert.recommended_action:
            lines.append(f"       Action: {alert.recommended_action}")
        lines.append("")

    lines.append(f"{'='*70}\n")
    return "\n".join(lines)
