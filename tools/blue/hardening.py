"""ARES Blue Team - System Hardening Auditor
Automated security configuration assessment and hardening recommendations.
For authorized defensive cybersecurity exercises only.
"""

from __future__ import annotations
import asyncio
import os
import platform
import re
import subprocess
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class HardeningCheck:
    check_id: str
    category: str
    title: str
    status: str  # pass, fail, warning, info, error
    severity: str  # critical, high, medium, low, info
    description: str
    current_value: str = ""
    expected_value: str = ""
    remediation: str = ""
    cis_benchmark: str = ""  # CIS benchmark reference
    stig_id: str = ""  # DISA STIG reference

    def to_dict(self):
        return asdict(self)


@dataclass
class HardeningReport:
    hostname: str = ""
    os_info: str = ""
    scan_time: float = field(default_factory=time.time)
    checks: list[HardeningCheck] = field(default_factory=list)

    def to_dict(self):
        passed = len([c for c in self.checks if c.status == "pass"])
        failed = len([c for c in self.checks if c.status == "fail"])
        warnings = len([c for c in self.checks if c.status == "warning"])
        total = len(self.checks)
        return {
            "hostname": self.hostname,
            "os_info": self.os_info,
            "scan_time": self.scan_time,
            "checks": [c.to_dict() for c in self.checks],
            "summary": {
                "total": total,
                "passed": passed,
                "failed": failed,
                "warnings": warnings,
                "score": round(passed / max(total, 1) * 100, 1),
            },
        }

    def summary(self) -> str:
        d = self.to_dict()["summary"]
        lines = [
            f"\n{'='*70}",
            f"  ARES HARDENING AUDIT - {self.hostname}",
            f"{'='*70}",
            f"  OS:         {self.os_info}",
            f"  Score:      {d['score']}% ({d['passed']}/{d['total']} checks passed)",
            f"  Failed:     {d['failed']}  Warnings: {d['warnings']}",
            f"{'='*70}",
        ]

        # Group by category
        categories = {}
        for c in self.checks:
            categories.setdefault(c.category, []).append(c)

        for cat, checks in sorted(categories.items()):
            lines.append(f"\n  [{cat.upper()}]")
            for c in checks:
                icon = {"pass": "OK", "fail": "FAIL", "warning": "WARN", "info": "INFO", "error": "ERR"}
                lines.append(f"    [{icon.get(c.status, '?'):4s}] {c.title}")
                if c.status == "fail":
                    lines.append(f"           Current: {c.current_value}")
                    lines.append(f"           Fix: {c.remediation}")

        lines.append(f"\n{'='*70}\n")
        return "\n".join(lines)


def _run(cmd: list[str], timeout: int = 10) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


async def audit_system() -> HardeningReport:
    """Run comprehensive hardening audit."""
    report = HardeningReport()
    report.hostname = _run(["hostname"])
    report.os_info = platform.platform()

    is_macos = platform.system() == "Darwin"
    is_linux = platform.system() == "Linux"

    # === NETWORK SECURITY ===

    # Check firewall status
    if is_macos:
        fw = _run(["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"])
        report.checks.append(HardeningCheck(
            "NET-001", "network", "Firewall Enabled",
            "pass" if fw in ("1", "2") else "fail", "high",
            "System firewall should be enabled",
            current_value=f"State: {fw}", expected_value="1 or 2",
            remediation="Enable firewall: System Preferences > Security & Privacy > Firewall",
            cis_benchmark="CIS macOS 2.5.1",
        ))
    elif is_linux:
        iptables = _run(["iptables", "-L", "-n"])
        has_rules = iptables and "Chain" in iptables and iptables.count("\n") > 6
        report.checks.append(HardeningCheck(
            "NET-001", "network", "Firewall Rules Active",
            "pass" if has_rules else "fail", "high",
            "iptables/nftables should have active rules",
            current_value="Active" if has_rules else "No rules",
            remediation="Configure iptables rules or enable ufw: sudo ufw enable",
            cis_benchmark="CIS Linux 3.5",
        ))

    # IP forwarding
    if is_linux:
        ipfwd = _run(["sysctl", "net.ipv4.ip_forward"])
        disabled = "= 0" in ipfwd
        report.checks.append(HardeningCheck(
            "NET-002", "network", "IP Forwarding Disabled",
            "pass" if disabled else "warning", "medium",
            "IP forwarding should be disabled unless acting as router",
            current_value=ipfwd, expected_value="net.ipv4.ip_forward = 0",
            remediation="sysctl -w net.ipv4.ip_forward=0",
            cis_benchmark="CIS Linux 3.1.1",
        ))

    # Check for open ports
    listeners = _run(["lsof", "-i", "-P", "-n"]) if is_macos else _run(["ss", "-tlnp"])
    listen_count = listeners.count("LISTEN") if listeners else 0
    report.checks.append(HardeningCheck(
        "NET-003", "network", "Listening Services Audit",
        "warning" if listen_count > 10 else "pass", "medium",
        f"Found {listen_count} listening services",
        current_value=f"{listen_count} services listening",
        remediation="Review and disable unnecessary listening services",
    ))

    # === AUTHENTICATION ===

    # SSH configuration
    ssh_config = ""
    for path in ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/"]:
        if os.path.exists(path):
            if os.path.isfile(path):
                try:
                    with open(path) as f:
                        ssh_config = f.read()
                except PermissionError:
                    ssh_config = _run(["cat", path])
            break

    if ssh_config:
        # Root login
        root_login = re.search(r"^\s*PermitRootLogin\s+(\S+)", ssh_config, re.MULTILINE)
        root_val = root_login.group(1) if root_login else "default(yes)"
        report.checks.append(HardeningCheck(
            "AUTH-001", "authentication", "SSH Root Login Disabled",
            "pass" if root_val.lower() in ("no", "prohibit-password") else "fail", "critical",
            "Direct root SSH login should be disabled",
            current_value=f"PermitRootLogin {root_val}", expected_value="no",
            remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config",
            cis_benchmark="CIS Linux 5.2.10", stig_id="V-238215",
        ))

        # Password authentication
        pw_auth = re.search(r"^\s*PasswordAuthentication\s+(\S+)", ssh_config, re.MULTILINE)
        pw_val = pw_auth.group(1) if pw_auth else "default(yes)"
        report.checks.append(HardeningCheck(
            "AUTH-002", "authentication", "SSH Key-Only Authentication",
            "pass" if pw_val.lower() == "no" else "warning", "high",
            "SSH should use key-based authentication only",
            current_value=f"PasswordAuthentication {pw_val}", expected_value="no",
            remediation="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config",
            cis_benchmark="CIS Linux 5.2.14",
        ))

        # SSH protocol version
        protocol = re.search(r"^\s*Protocol\s+(\S+)", ssh_config, re.MULTILINE)
        if protocol and protocol.group(1) != "2":
            report.checks.append(HardeningCheck(
                "AUTH-003", "authentication", "SSH Protocol v2 Only",
                "fail", "critical",
                "Only SSH Protocol 2 should be used",
                current_value=f"Protocol {protocol.group(1)}", expected_value="2",
                remediation="Set 'Protocol 2' in /etc/ssh/sshd_config",
                stig_id="V-238216",
            ))

    # === SYSTEM INTEGRITY ===

    # Check for world-writable directories
    world_writable = _run(["find", "/", "-maxdepth", "3", "-type", "d", "-perm", "-o+w",
                           "-not", "-path", "/tmp*", "-not", "-path", "/var/tmp*",
                           "-not", "-path", "/proc*", "-not", "-path", "/sys*",
                           "-not", "-path", "/dev*"], timeout=15)
    ww_count = len(world_writable.strip().splitlines()) if world_writable.strip() else 0
    report.checks.append(HardeningCheck(
        "SYS-001", "system", "World-Writable Directories",
        "pass" if ww_count == 0 else "warning", "medium",
        "Non-standard world-writable directories",
        current_value=f"{ww_count} found",
        remediation="Review and fix permissions on world-writable directories",
        cis_benchmark="CIS Linux 6.1.10",
    ))

    # Check for SUID binaries
    suid = _run(["find", "/usr", "/bin", "/sbin", "-perm", "-4000", "-type", "f"], timeout=15)
    suid_count = len(suid.strip().splitlines()) if suid.strip() else 0
    report.checks.append(HardeningCheck(
        "SYS-002", "system", "SUID Binaries Audit",
        "info", "medium",
        f"Found {suid_count} SUID binaries",
        current_value=f"{suid_count} SUID binaries",
        remediation="Review SUID binaries and remove unnecessary ones",
        cis_benchmark="CIS Linux 6.1.13",
    ))

    # Automatic updates
    if is_macos:
        auto_update = _run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"])
        report.checks.append(HardeningCheck(
            "SYS-003", "system", "Automatic Updates Enabled",
            "pass" if auto_update == "1" else "fail", "high",
            "Automatic security updates should be enabled",
            current_value=auto_update, expected_value="1",
            remediation="Enable automatic updates in System Preferences",
            cis_benchmark="CIS macOS 1.2",
        ))

    # === LOGGING ===

    # Check if audit logging is enabled
    if is_linux:
        auditd = _run(["systemctl", "is-active", "auditd"])
        report.checks.append(HardeningCheck(
            "LOG-001", "logging", "Audit Daemon Active",
            "pass" if "active" in auditd else "fail", "high",
            "auditd should be running for security auditing",
            current_value=auditd, expected_value="active",
            remediation="sudo systemctl enable --now auditd",
            cis_benchmark="CIS Linux 4.1.1.1", stig_id="V-230386",
        ))

    # Check syslog
    for syslog_path in ["/var/log/syslog", "/var/log/messages", "/var/log/system.log"]:
        if os.path.exists(syslog_path):
            report.checks.append(HardeningCheck(
                "LOG-002", "logging", "System Logging Active",
                "pass", "medium",
                f"System log found at {syslog_path}",
                current_value=syslog_path,
            ))
            break

    # === ENCRYPTION ===

    # Disk encryption
    if is_macos:
        fv = _run(["fdesetup", "status"])
        report.checks.append(HardeningCheck(
            "ENC-001", "encryption", "Full Disk Encryption (FileVault)",
            "pass" if "On" in fv else "fail", "critical",
            "Full disk encryption should be enabled",
            current_value=fv[:60], expected_value="FileVault is On",
            remediation="Enable FileVault in System Preferences > Security & Privacy",
            cis_benchmark="CIS macOS 2.6.1",
        ))

    return report


if __name__ == "__main__":
    report = asyncio.run(audit_system())
    print(report.summary())
