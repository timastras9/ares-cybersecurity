"""ARES Blue Team - Digital Forensics & Incident Response
System forensic capture, analysis, and evidence preservation.
For authorized defensive cybersecurity exercises only.
"""

from __future__ import annotations
import asyncio
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


@dataclass
class ForensicArtifact:
    artifact_type: str  # process, connection, file, user, log, cron, env
    name: str
    details: dict = field(default_factory=dict)
    suspicious: bool = False
    reason: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return asdict(self)


@dataclass
class ForensicReport:
    hostname: str = ""
    os_info: str = ""
    capture_time: float = field(default_factory=time.time)
    artifacts: list[ForensicArtifact] = field(default_factory=list)
    indicators_of_compromise: list[dict] = field(default_factory=list)
    timeline: list[dict] = field(default_factory=list)
    evidence_hashes: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "hostname": self.hostname,
            "os_info": self.os_info,
            "capture_time": self.capture_time,
            "artifacts": [a.to_dict() for a in self.artifacts],
            "iocs": self.indicators_of_compromise,
            "timeline": self.timeline,
            "evidence_hashes": self.evidence_hashes,
            "summary": {
                "total_artifacts": len(self.artifacts),
                "suspicious_artifacts": len([a for a in self.artifacts if a.suspicious]),
                "ioc_count": len(self.indicators_of_compromise),
            }
        }

    def summary(self) -> str:
        suspicious = [a for a in self.artifacts if a.suspicious]
        lines = [
            f"\n{'='*70}",
            f"  ARES FORENSIC REPORT",
            f"{'='*70}",
            f"  Host:       {self.hostname}",
            f"  OS:         {self.os_info}",
            f"  Captured:   {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.capture_time))}",
            f"  Artifacts:  {len(self.artifacts)} total, {len(suspicious)} suspicious",
            f"  IOCs:       {len(self.indicators_of_compromise)}",
            f"{'='*70}",
        ]
        if suspicious:
            lines.append("\n  SUSPICIOUS FINDINGS:")
            for a in suspicious:
                lines.append(f"    [{a.artifact_type.upper()}] {a.name}")
                lines.append(f"      Reason: {a.reason}")
                for k, v in a.details.items():
                    lines.append(f"      {k}: {v}")
                lines.append("")

        if self.indicators_of_compromise:
            lines.append("  INDICATORS OF COMPROMISE:")
            for ioc in self.indicators_of_compromise:
                lines.append(f"    [{ioc.get('type', 'unknown')}] {ioc.get('value', '')}")
                lines.append(f"      Context: {ioc.get('context', '')}")
            lines.append("")

        lines.append(f"{'='*70}\n")
        return "\n".join(lines)


def _run_cmd(cmd: list[str], timeout: int = 15) -> str:
    """Run a command and return stdout."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


async def capture_processes() -> list[ForensicArtifact]:
    """Capture running process information."""
    artifacts = []
    output = _run_cmd(["ps", "aux"])

    suspicious_patterns = [
        (r"nc\s+-l", "Netcat listener - possible reverse shell"),
        (r"ncat\s+", "Ncat connection - possible C2"),
        (r"python.*-c.*import\s+socket", "Python socket code - possible reverse shell"),
        (r"bash\s+-i", "Interactive bash - possible reverse shell"),
        (r"perl.*socket", "Perl socket - possible reverse shell"),
        (r"ruby.*socket", "Ruby socket - possible reverse shell"),
        (r"/tmp/\.", "Hidden file execution from /tmp"),
        (r"curl.*\|\s*(?:ba)?sh", "Curl piped to shell - dropper pattern"),
        (r"wget.*\|\s*(?:ba)?sh", "Wget piped to shell - dropper pattern"),
        (r"base64\s+-d", "Base64 decode - possible encoded payload"),
        (r"cryptominer|xmrig|minerd", "Cryptominer detected"),
        (r"socat\s+", "Socat - possible tunnel/relay"),
        (r"chisel|ligolo|sshuttle", "Tunneling tool detected"),
        (r"mimikatz|lazagne|secretsdump", "Credential dumping tool"),
        (r"bloodhound|sharphound", "Active Directory recon tool"),
    ]

    for line in output.splitlines()[1:]:  # skip header
        parts = line.split(None, 10)
        if len(parts) < 11:
            continue

        user, pid, cpu, mem = parts[0], parts[1], parts[2], parts[3]
        command = parts[10]

        artifact = ForensicArtifact(
            artifact_type="process",
            name=command[:100],
            details={"user": user, "pid": pid, "cpu": cpu, "mem": mem, "full_cmd": command},
        )

        # Check against suspicious patterns
        for pattern, reason in suspicious_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                artifact.suspicious = True
                artifact.reason = reason
                break

        # High CPU/memory processes
        try:
            if float(cpu) > 80:
                artifact.suspicious = True
                artifact.reason = f"Extremely high CPU usage ({cpu}%)"
            if float(mem) > 50:
                artifact.suspicious = True
                artifact.reason = f"High memory usage ({mem}%)"
        except ValueError:
            pass

        # Processes running from unusual locations
        if any(p in command for p in ["/tmp/", "/dev/shm/", "/var/tmp/"]):
            artifact.suspicious = True
            artifact.reason = "Process running from temporary/world-writable directory"

        artifacts.append(artifact)

    return artifacts


async def capture_network_connections() -> list[ForensicArtifact]:
    """Capture active network connections."""
    artifacts = []

    # Try lsof first, then netstat
    output = _run_cmd(["lsof", "-i", "-P", "-n"])
    if not output:
        output = _run_cmd(["netstat", "-an"])

    suspicious_ports = {4444, 4445, 5555, 1234, 31337, 6666, 6667, 9001, 9002, 1337}
    c2_indicators = {
        443: "High volume HTTPS could indicate C2",
        8443: "Non-standard HTTPS port",
        8080: "Common proxy/C2 port",
    }

    for line in output.splitlines():
        # Parse lsof output
        if "ESTABLISHED" in line or "LISTEN" in line:
            artifact = ForensicArtifact(
                artifact_type="connection",
                name=line.strip()[:100],
                details={"raw": line.strip()},
            )

            # Extract port numbers
            port_matches = re.findall(r":(\d+)", line)
            for port_str in port_matches:
                port = int(port_str)
                if port in suspicious_ports:
                    artifact.suspicious = True
                    artifact.reason = f"Connection on suspicious port {port}"
                    break

            # Check for connections to unusual destinations
            ip_matches = re.findall(r"(\d+\.\d+\.\d+\.\d+)", line)
            for ip in ip_matches:
                if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
                    continue
                if ip not in ("127.0.0.1", "0.0.0.0"):
                    artifact.details["external_ip"] = ip

            artifacts.append(artifact)

    return artifacts


async def capture_users() -> list[ForensicArtifact]:
    """Capture user account information."""
    artifacts = []

    # Currently logged in users
    output = _run_cmd(["who"])
    for line in output.splitlines():
        artifact = ForensicArtifact(
            artifact_type="user",
            name=f"logged_in: {line.strip()[:60]}",
            details={"raw": line.strip(), "type": "active_session"},
        )
        artifacts.append(artifact)

    # Recent auth attempts (macOS/Linux)
    auth_log = ""
    for log_path in ["/var/log/auth.log", "/var/log/secure"]:
        if os.path.exists(log_path):
            auth_log = _run_cmd(["tail", "-100", log_path])
            break

    if auth_log:
        failed_logins = re.findall(r"Failed password for (\S+) from (\S+)", auth_log)
        if len(failed_logins) > 5:
            artifact = ForensicArtifact(
                artifact_type="user",
                name="Multiple failed login attempts detected",
                details={
                    "count": len(failed_logins),
                    "users": list(set(u for u, _ in failed_logins)),
                    "sources": list(set(ip for _, ip in failed_logins)),
                },
                suspicious=True,
                reason=f"{len(failed_logins)} failed login attempts detected",
            )
            artifacts.append(artifact)

    # Check for new/suspicious users
    output = _run_cmd(["dscl", ".", "-list", "/Users"])
    if not output:
        # Linux fallback
        try:
            with open("/etc/passwd", "r") as f:
                output = f.read()
        except (FileNotFoundError, PermissionError):
            pass

    # Look for UID 0 accounts (besides root)
    if os.path.exists("/etc/passwd"):
        try:
            with open("/etc/passwd") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
                        artifact = ForensicArtifact(
                            artifact_type="user",
                            name=f"UID 0 account: {parts[0]}",
                            details={"username": parts[0], "uid": 0, "shell": parts[-1] if parts else ""},
                            suspicious=True,
                            reason="Non-root account with UID 0 - possible backdoor account",
                        )
                        artifacts.append(artifact)
        except PermissionError:
            pass

    return artifacts


async def capture_scheduled_tasks() -> list[ForensicArtifact]:
    """Capture cron jobs and scheduled tasks."""
    artifacts = []

    # User crontab
    output = _run_cmd(["crontab", "-l"])
    if output and "no crontab" not in output.lower():
        for line in output.splitlines():
            if line.strip() and not line.startswith("#"):
                artifact = ForensicArtifact(
                    artifact_type="cron",
                    name=f"User cron: {line.strip()[:80]}",
                    details={"entry": line.strip(), "type": "user_crontab"},
                )
                # Check for suspicious cron entries
                if any(p in line.lower() for p in ["/tmp/", "curl", "wget", "base64", "python -c"]):
                    artifact.suspicious = True
                    artifact.reason = "Cron job with suspicious command pattern"
                artifacts.append(artifact)

    # System cron directories
    for cron_dir in ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly"]:
        if os.path.isdir(cron_dir):
            for f in os.listdir(cron_dir):
                filepath = os.path.join(cron_dir, f)
                if os.path.isfile(filepath):
                    artifact = ForensicArtifact(
                        artifact_type="cron",
                        name=f"System cron: {filepath}",
                        details={"path": filepath, "type": "system_cron"},
                    )
                    artifacts.append(artifact)

    # macOS LaunchAgents/LaunchDaemons
    for la_dir in [
        os.path.expanduser("~/Library/LaunchAgents"),
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
    ]:
        if os.path.isdir(la_dir):
            for f in os.listdir(la_dir):
                if f.endswith(".plist"):
                    filepath = os.path.join(la_dir, f)
                    artifact = ForensicArtifact(
                        artifact_type="cron",
                        name=f"LaunchAgent: {f}",
                        details={"path": filepath, "type": "launch_agent"},
                    )
                    # Check for non-Apple launch agents
                    if not f.startswith("com.apple."):
                        artifact.details["note"] = "Third-party launch agent"
                    artifacts.append(artifact)

    return artifacts


async def capture_filesystem_anomalies() -> list[ForensicArtifact]:
    """Check for suspicious filesystem artifacts."""
    artifacts = []

    # Recently modified files in sensitive locations
    suspicious_dirs = ["/tmp", "/var/tmp", "/dev/shm"]
    for d in suspicious_dirs:
        if not os.path.isdir(d):
            continue
        output = _run_cmd(["find", d, "-type", "f", "-mtime", "-1", "-maxdepth", "2"])
        for filepath in output.strip().splitlines():
            if not filepath:
                continue
            try:
                stat = os.stat(filepath)
                artifact = ForensicArtifact(
                    artifact_type="file",
                    name=f"Recent file: {filepath}",
                    details={
                        "path": filepath,
                        "size": stat.st_size,
                        "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stat.st_mtime)),
                        "mode": oct(stat.st_mode),
                    },
                )
                # Executable in temp dir
                if stat.st_mode & 0o111:
                    artifact.suspicious = True
                    artifact.reason = "Executable file in temporary directory"
                # Hidden files
                if os.path.basename(filepath).startswith("."):
                    artifact.suspicious = True
                    artifact.reason = "Hidden file in temporary directory"
                artifacts.append(artifact)
            except (OSError, PermissionError):
                pass

    # Check for SUID/SGID binaries in unusual locations
    output = _run_cmd(["find", "/tmp", "/var/tmp", "/home", "-perm", "-4000", "-type", "f"], timeout=10)
    for filepath in output.strip().splitlines():
        if filepath:
            artifact = ForensicArtifact(
                artifact_type="file",
                name=f"SUID binary: {filepath}",
                details={"path": filepath, "type": "suid_binary"},
                suspicious=True,
                reason="SUID binary found in user-writable directory - possible privilege escalation",
            )
            artifacts.append(artifact)

    return artifacts


async def capture_environment() -> list[ForensicArtifact]:
    """Capture system environment information."""
    artifacts = []

    # System info
    uname = _run_cmd(["uname", "-a"])
    artifacts.append(ForensicArtifact(
        artifact_type="env", name="System Info",
        details={"uname": uname.strip()},
    ))

    # Uptime
    uptime = _run_cmd(["uptime"])
    artifacts.append(ForensicArtifact(
        artifact_type="env", name="Uptime",
        details={"uptime": uptime.strip()},
    ))

    # Disk usage
    df = _run_cmd(["df", "-h"])
    artifacts.append(ForensicArtifact(
        artifact_type="env", name="Disk Usage",
        details={"df": df.strip()[:500]},
    ))

    # Environment variables (check for suspicious ones)
    suspicious_env = ["LD_PRELOAD", "LD_LIBRARY_PATH", "http_proxy", "https_proxy"]
    for var in suspicious_env:
        val = os.environ.get(var, "")
        if val:
            artifact = ForensicArtifact(
                artifact_type="env", name=f"Env: {var}={val}",
                details={"variable": var, "value": val},
            )
            if var == "LD_PRELOAD":
                artifact.suspicious = True
                artifact.reason = "LD_PRELOAD set - possible library injection/rootkit"
            artifacts.append(artifact)

    return artifacts


async def full_forensic_capture(output_dir: str = "") -> ForensicReport:
    """Run comprehensive forensic capture of the system."""
    report = ForensicReport()
    report.hostname = socket.gethostname()
    report.os_info = platform.platform()

    # Run all captures concurrently
    results = await asyncio.gather(
        capture_processes(),
        capture_network_connections(),
        capture_users(),
        capture_scheduled_tasks(),
        capture_filesystem_anomalies(),
        capture_environment(),
        return_exceptions=True,
    )

    for result in results:
        if isinstance(result, list):
            report.artifacts.extend(result)
        elif isinstance(result, Exception):
            report.artifacts.append(ForensicArtifact(
                artifact_type="error",
                name=f"Capture error: {str(result)}",
                details={"error": str(result)},
            ))

    # Build IOCs from suspicious findings
    for artifact in report.artifacts:
        if artifact.suspicious:
            ioc = {
                "type": artifact.artifact_type,
                "value": artifact.name,
                "context": artifact.reason,
                "details": artifact.details,
            }
            report.indicators_of_compromise.append(ioc)

    # Save report if output dir specified
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        report_path = os.path.join(output_dir, f"forensic_{report.hostname}_{timestamp}.json")
        with open(report_path, "w") as f:
            json.dump(report.to_dict(), f, indent=2)

        # Hash the report file
        with open(report_path, "rb") as f:
            report.evidence_hashes[report_path] = hashlib.sha256(f.read()).hexdigest()

    return report


if __name__ == "__main__":
    import sys
    output_dir = sys.argv[1] if len(sys.argv) > 1 else ""
    report = asyncio.run(full_forensic_capture(output_dir))
    print(report.summary())
