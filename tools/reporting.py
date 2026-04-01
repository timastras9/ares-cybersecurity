"""ARES - Mission Reporting & MITRE ATT&CK Mapping
Generates professional penetration testing reports with ATT&CK mapping.
"""

from __future__ import annotations
import json
import os
import time
from dataclasses import dataclass, field
from typing import Optional


# MITRE ATT&CK Tactics and Techniques
MITRE_TACTICS = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command and Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

MITRE_TECHNIQUES = {
    "T1046": {"name": "Network Service Discovery", "tactic": "TA0007"},
    "T1110": {"name": "Brute Force", "tactic": "TA0006"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "TA0001"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "TA0002"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "TA0011"},
    "T1071.001": {"name": "Web Protocols", "tactic": "TA0011"},
    "T1071.004": {"name": "DNS", "tactic": "TA0011"},
    "T1021": {"name": "Remote Services", "tactic": "TA0008"},
    "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "TA0008"},
    "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "TA0008"},
    "T1021.004": {"name": "SSH", "tactic": "TA0008"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "TA0010"},
    "T1083": {"name": "File and Directory Discovery", "tactic": "TA0007"},
    "T1095": {"name": "Non-Application Layer Protocol", "tactic": "TA0011"},
    "T1189": {"name": "Drive-by Compromise", "tactic": "TA0001"},
    "T1210": {"name": "Exploitation of Remote Services", "tactic": "TA0008"},
    "T1219": {"name": "Remote Access Software", "tactic": "TA0011"},
    "T1499": {"name": "Endpoint Denial of Service", "tactic": "TA0040"},
    "T1550.002": {"name": "Pass the Hash", "tactic": "TA0008"},
    "T1557": {"name": "Adversary-in-the-Middle", "tactic": "TA0006"},
    "T1588.004": {"name": "Digital Certificates", "tactic": "TA0042"},
    "T1592": {"name": "Gather Victim Host Information", "tactic": "TA0043"},
    "T1609": {"name": "Container Administration Command", "tactic": "TA0002"},
}


@dataclass
class MissionReport:
    """Professional penetration testing report."""
    mission_id: str = ""
    target: str = ""
    operator: str = "ARES v1.0"
    classification: str = "UNCLASSIFIED"
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
    executive_summary: str = ""
    scope: list[str] = field(default_factory=list)
    methodology: str = "PTES (Penetration Testing Execution Standard)"
    findings: list[dict] = field(default_factory=list)
    mitre_mapping: list[dict] = field(default_factory=list)
    recommendations: list[dict] = field(default_factory=list)
    resolution_data: dict = field(default_factory=dict)
    scan_data: dict = field(default_factory=dict)
    vuln_data: dict = field(default_factory=dict)
    risk_score: float = 0.0  # 0-100

    def calculate_risk_score(self):
        """Calculate overall risk score based on findings."""
        if not self.findings:
            self.risk_score = 0.0
            return

        severity_weights = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
        total_weight = sum(severity_weights.get(f.get("severity", "info"), 0) for f in self.findings)
        max_possible = len(self.findings) * 40
        self.risk_score = min(100, round(total_weight / max(max_possible, 1) * 100, 1))

    def build_mitre_mapping(self):
        """Map findings to MITRE ATT&CK framework."""
        technique_ids = set()
        for finding in self.findings:
            mitre = finding.get("mitre_attack", "")
            if mitre:
                # Extract technique ID
                tech_id = mitre.split(" - ")[0].strip()
                if tech_id in MITRE_TECHNIQUES:
                    technique_ids.add(tech_id)

        self.mitre_mapping = []
        for tech_id in sorted(technique_ids):
            tech = MITRE_TECHNIQUES[tech_id]
            tactic_id = tech["tactic"]
            self.mitre_mapping.append({
                "technique_id": tech_id,
                "technique_name": tech["name"],
                "tactic_id": tactic_id,
                "tactic_name": MITRE_TACTICS.get(tactic_id, "Unknown"),
                "findings": [f for f in self.findings if tech_id in f.get("mitre_attack", "")],
            })

    def build_recommendations(self):
        """Generate prioritized remediation recommendations."""
        seen = set()
        for finding in sorted(self.findings, key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f.get("severity", "info"), 5)):
            rem = finding.get("remediation", "")
            if rem and rem not in seen:
                seen.add(rem)
                self.recommendations.append({
                    "priority": finding.get("severity", "info"),
                    "action": rem,
                    "related_finding": finding.get("title", ""),
                    "effort": "low" if "configure" in rem.lower() or "disable" in rem.lower() else "medium",
                })

    def generate_executive_summary(self):
        """Auto-generate executive summary."""
        severity_counts = {}
        for f in self.findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        critical = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        total = len(self.findings)
        open_ports = self.scan_data.get("open_ports", 0) if self.scan_data else 0

        risk_level = "LOW"
        if critical > 0:
            risk_level = "CRITICAL"
        elif high > 0:
            risk_level = "HIGH"
        elif severity_counts.get("medium", 0) > 0:
            risk_level = "MEDIUM"

        self.executive_summary = (
            f"ARES conducted an authorized security assessment of {self.target}. "
            f"The assessment identified {total} findings across {open_ports} open services. "
            f"Overall risk level: {risk_level} (score: {self.risk_score}/100). "
        )
        if critical > 0:
            self.executive_summary += (
                f"CRITICAL: {critical} critical vulnerabilities require immediate remediation. "
            )
        if high > 0:
            self.executive_summary += (
                f"{high} high-severity findings should be addressed within 48 hours. "
            )

        techniques_used = len(self.mitre_mapping)
        if techniques_used:
            self.executive_summary += (
                f"Findings map to {techniques_used} MITRE ATT&CK techniques across "
                f"{len(set(m['tactic_name'] for m in self.mitre_mapping))} tactics."
            )

    def to_dict(self) -> dict:
        return {
            "mission_id": self.mission_id,
            "classification": self.classification,
            "target": self.target,
            "operator": self.operator,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "executive_summary": self.executive_summary,
            "risk_score": self.risk_score,
            "scope": self.scope,
            "methodology": self.methodology,
            "findings": self.findings,
            "mitre_attack_mapping": self.mitre_mapping,
            "recommendations": self.recommendations,
            "resolution": self.resolution_data,
            "port_scan": self.scan_data,
            "vulnerability_scan": self.vuln_data,
        }

    def export_json(self, filepath: str):
        with open(filepath, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    def export_text(self, filepath: str = "") -> str:
        """Generate human-readable text report."""
        lines = []
        lines.append("=" * 80)
        lines.append(f"  {self.classification}")
        lines.append(f"  ARES PENETRATION TEST REPORT")
        lines.append(f"  Mission: {self.mission_id}")
        lines.append("=" * 80)
        lines.append(f"  Target:       {self.target}")
        lines.append(f"  Operator:     {self.operator}")
        lines.append(f"  Date:         {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(self.start_time))}")
        lines.append(f"  Risk Score:   {self.risk_score}/100")
        lines.append(f"  Methodology:  {self.methodology}")
        lines.append("=" * 80)

        # Executive Summary
        lines.append("\n1. EXECUTIVE SUMMARY")
        lines.append("-" * 40)
        lines.append(f"  {self.executive_summary}")

        # Target Resolution
        if self.resolution_data:
            lines.append("\n2. TARGET INTELLIGENCE")
            lines.append("-" * 40)
            r = self.resolution_data
            if r.get("ipv4_addresses"):
                lines.append(f"  IPv4: {', '.join(r['ipv4_addresses'])}")
            if r.get("ipv6_addresses"):
                lines.append(f"  IPv6: {', '.join(r['ipv6_addresses'])}")
            if r.get("geo"):
                g = r["geo"]
                lines.append(f"  Location: {g.get('city', '')}, {g.get('region', '')}, {g.get('country', '')}")
                lines.append(f"  ISP: {g.get('isp', '')}  ASN: {g.get('asn', '')}")

        # Findings
        lines.append(f"\n3. FINDINGS ({len(self.findings)} total)")
        lines.append("-" * 40)
        for i, f in enumerate(sorted(self.findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.get("severity", "info"), 5)), 1):
            sev = f.get("severity", "info").upper()
            lines.append(f"\n  3.{i} [{sev}] {f.get('title', 'Unknown')}")
            lines.append(f"      Port:     {f.get('port', 'N/A')}/tcp")
            lines.append(f"      CVE:      {f.get('cve', 'N/A')}")
            lines.append(f"      CVSS:     {f.get('cvss', 'N/A')}")
            lines.append(f"      Desc:     {f.get('description', '')}")
            if f.get("evidence"):
                lines.append(f"      Evidence: {f['evidence'][:80]}")
            if f.get("remediation"):
                lines.append(f"      Fix:      {f['remediation']}")
            if f.get("mitre_attack"):
                lines.append(f"      MITRE:    {f['mitre_attack']}")

        # MITRE ATT&CK Mapping
        if self.mitre_mapping:
            lines.append(f"\n4. MITRE ATT&CK MAPPING")
            lines.append("-" * 40)
            for m in self.mitre_mapping:
                lines.append(f"  {m['technique_id']:12s} {m['technique_name']}")
                lines.append(f"  {'':12s} Tactic: {m['tactic_name']}")
                lines.append(f"  {'':12s} Findings: {len(m['findings'])}")

        # Recommendations
        if self.recommendations:
            lines.append(f"\n5. RECOMMENDATIONS (Priority Order)")
            lines.append("-" * 40)
            for i, rec in enumerate(self.recommendations, 1):
                lines.append(f"  {i}. [{rec['priority'].upper()}] {rec['action']}")
                lines.append(f"     Related: {rec['related_finding']}")

        lines.append("\n" + "=" * 80)
        lines.append(f"  END OF REPORT - {self.classification}")
        lines.append("=" * 80)

        report_text = "\n".join(lines)

        if filepath:
            with open(filepath, "w") as f:
                f.write(report_text)

        return report_text


def build_mission_report(
    target: str,
    resolution_data: dict = None,
    scan_data: dict = None,
    vuln_data: dict = None,
    mission_id: str = "",
) -> MissionReport:
    """Build a complete mission report from scan results."""
    if not mission_id:
        mission_id = f"ARES-{time.strftime('%Y%m%d-%H%M%S')}"

    report = MissionReport(
        mission_id=mission_id,
        target=target,
        scope=[target],
    )

    if resolution_data:
        report.resolution_data = resolution_data
    if scan_data:
        report.scan_data = scan_data
    if vuln_data:
        report.vuln_data = vuln_data
        report.findings = vuln_data.get("findings", [])

    report.calculate_risk_score()
    report.build_mitre_mapping()
    report.build_recommendations()
    report.generate_executive_summary()
    report.end_time = time.time()

    return report
