"""ARES Red Team - Vulnerability Scanner
Checks discovered services against known CVE signatures and misconfigurations.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import re
import ssl
import socket
import time
from dataclasses import dataclass, field, asdict
from typing import Optional

from tools.red.port_scanner import ScanResult, PortResult


@dataclass
class VulnFinding:
    vuln_id: str
    cve: str
    title: str
    severity: str  # critical, high, medium, low, info
    cvss: float
    service: str
    port: int
    description: str
    evidence: str = ""
    remediation: str = ""
    mitre_attack: str = ""  # MITRE ATT&CK technique ID
    references: list[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


@dataclass
class VulnScanResult:
    target: str
    findings: list[VulnFinding] = field(default_factory=list)
    checks_run: int = 0
    scan_start: float = field(default_factory=time.time)
    scan_end: float = 0.0

    def to_dict(self):
        return {
            "target": self.target,
            "findings": [f.to_dict() for f in self.findings],
            "checks_run": self.checks_run,
            "scan_duration": round(self.scan_end - self.scan_start, 2),
            "summary": {
                "critical": len([f for f in self.findings if f.severity == "critical"]),
                "high": len([f for f in self.findings if f.severity == "high"]),
                "medium": len([f for f in self.findings if f.severity == "medium"]),
                "low": len([f for f in self.findings if f.severity == "low"]),
                "info": len([f for f in self.findings if f.severity == "info"]),
            }
        }

    def summary(self) -> str:
        d = self.to_dict()
        s = d["summary"]
        lines = [
            f"\n{'='*70}",
            f"  ARES VULNERABILITY SCAN - {self.target}",
            f"{'='*70}",
            f"  Checks Run: {self.checks_run}",
            f"  Duration:   {d['scan_duration']:.2f}s",
            f"  Findings:   {len(self.findings)} total",
            f"    CRITICAL: {s['critical']}  HIGH: {s['high']}  MEDIUM: {s['medium']}  LOW: {s['low']}  INFO: {s['info']}",
            f"{'='*70}",
        ]
        for f in sorted(self.findings, key=lambda x: x.cvss, reverse=True):
            sev_color = {"critical": "!!!", "high": "!! ", "medium": "!  ", "low": ".  ", "info": "   "}
            lines.append(f"  [{sev_color.get(f.severity, '   ')}] {f.severity.upper():8s} {f.port:>5}/tcp  {f.title}")
            if f.cve:
                lines.append(f"          CVE: {f.cve}  CVSS: {f.cvss}")
            if f.evidence:
                lines.append(f"          Evidence: {f.evidence[:80]}")
            if f.mitre_attack:
                lines.append(f"          MITRE: {f.mitre_attack}")
            lines.append("")
        lines.append(f"{'='*70}\n")
        return "\n".join(lines)


# === Vulnerability Checks ===

async def check_ssh(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check SSH for known vulnerabilities and misconfigurations."""
    findings = []
    banner = port_result.banner or ""
    version = port_result.version or ""

    # OpenSSH version checks
    ver_match = re.search(r"OpenSSH[_\s](\d+)\.(\d+)", banner + version)
    if ver_match:
        major, minor = int(ver_match.group(1)), int(ver_match.group(2))

        # CVE-2024-6387 - regreSSHion
        if major == 8 and minor >= 5 or (major == 9 and minor < 8):
            findings.append(VulnFinding(
                vuln_id="ARES-SSH-001", cve="CVE-2024-6387",
                title="OpenSSH regreSSHion RCE", severity="critical", cvss=8.1,
                service="SSH", port=port_result.port,
                description="Race condition in sshd signal handler allows unauthenticated RCE on glibc-based Linux systems",
                evidence=f"Version: {version}",
                remediation="Upgrade to OpenSSH 9.8 or later",
                mitre_attack="T1190 - Exploit Public-Facing Application",
                references=["https://nvd.nist.gov/vuln/detail/CVE-2024-6387"],
            ))

        # Old OpenSSH
        if major < 8:
            findings.append(VulnFinding(
                vuln_id="ARES-SSH-002", cve="",
                title="Outdated OpenSSH Version", severity="medium", cvss=5.0,
                service="SSH", port=port_result.port,
                description=f"OpenSSH {major}.{minor} is outdated and may have known vulnerabilities",
                evidence=f"Version: {version}",
                remediation="Upgrade to latest OpenSSH release",
                mitre_attack="T1190",
            ))

    # Check for password authentication (banner-based heuristic)
    if "password" not in banner.lower():
        findings.append(VulnFinding(
            vuln_id="ARES-SSH-010", cve="",
            title="SSH Service Detected", severity="info", cvss=0.0,
            service="SSH", port=port_result.port,
            description="SSH service is running",
            evidence=f"Banner: {banner[:80]}",
            mitre_attack="T1021.004 - Remote Services: SSH",
        ))

    return findings


async def check_http(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check HTTP services for vulnerabilities."""
    findings = []
    banner = port_result.banner or ""
    version = port_result.version or ""

    # Server header disclosure
    if version:
        findings.append(VulnFinding(
            vuln_id="ARES-HTTP-001", cve="",
            title="HTTP Server Version Disclosure", severity="low", cvss=2.0,
            service="HTTP", port=port_result.port,
            description="Server header reveals software version information",
            evidence=f"Server: {version}",
            remediation="Configure server to suppress version in Server header",
            mitre_attack="T1592 - Gather Victim Host Information",
        ))

    # Apache version checks
    apache_match = re.search(r"Apache/(\d+)\.(\d+)\.(\d+)", version)
    if apache_match:
        a_major, a_minor, a_patch = int(apache_match.group(1)), int(apache_match.group(2)), int(apache_match.group(3))
        if a_major == 2 and a_minor == 4 and a_patch < 58:
            findings.append(VulnFinding(
                vuln_id="ARES-HTTP-010", cve="CVE-2023-43622",
                title="Apache HTTP/2 DoS Vulnerability", severity="high", cvss=7.5,
                service="HTTP", port=port_result.port,
                description="Apache HTTP Server HTTP/2 stream handling vulnerability",
                evidence=f"Version: Apache/{a_major}.{a_minor}.{a_patch}",
                remediation="Upgrade to Apache 2.4.58 or later",
                mitre_attack="T1499 - Endpoint Denial of Service",
            ))

    # Nginx version checks
    nginx_match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", version)
    if nginx_match:
        n_major, n_minor, n_patch = int(nginx_match.group(1)), int(nginx_match.group(2)), int(nginx_match.group(3))
        if n_major == 1 and n_minor < 25:
            findings.append(VulnFinding(
                vuln_id="ARES-HTTP-020", cve="CVE-2023-44487",
                title="Nginx HTTP/2 Rapid Reset Attack", severity="high", cvss=7.5,
                service="HTTP", port=port_result.port,
                description="HTTP/2 rapid reset can cause excessive resource consumption",
                evidence=f"Version: nginx/{n_major}.{n_minor}.{n_patch}",
                remediation="Upgrade to nginx 1.25.3 or later",
                mitre_attack="T1499",
            ))

    # Check for common misconfigurations via HTTP response
    if banner:
        # Directory listing
        if "Index of /" in banner:
            findings.append(VulnFinding(
                vuln_id="ARES-HTTP-030", cve="",
                title="Directory Listing Enabled", severity="medium", cvss=5.3,
                service="HTTP", port=port_result.port,
                description="Web server has directory listing enabled, exposing file structure",
                evidence="Response contains 'Index of /'",
                remediation="Disable directory listing in web server configuration",
                mitre_attack="T1083 - File and Directory Discovery",
            ))

        # Missing security headers (check from response)
        if "X-Frame-Options" not in banner and "HTTP/" in banner:
            findings.append(VulnFinding(
                vuln_id="ARES-HTTP-040", cve="",
                title="Missing X-Frame-Options Header", severity="low", cvss=2.0,
                service="HTTP", port=port_result.port,
                description="Response missing X-Frame-Options header, may allow clickjacking",
                remediation="Add X-Frame-Options: DENY or SAMEORIGIN header",
                mitre_attack="T1189 - Drive-by Compromise",
            ))

    return findings


async def check_tls(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check TLS configuration for vulnerabilities."""
    findings = []

    if not port_result.tls:
        # Try TLS connection
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port_result.port, ssl=ctx),
                timeout=3.0,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj:
                port_result.tls = True
                port_result.tls_version = ssl_obj.version() or ""
                cipher = ssl_obj.cipher()
                if cipher:
                    port_result.tls_cipher = cipher[0]
            writer.close()
            await writer.wait_closed()
        except Exception:
            return findings

    if port_result.tls:
        # Check TLS version
        if port_result.tls_version in ("TLSv1", "TLSv1.0", "SSLv3", "SSLv2"):
            findings.append(VulnFinding(
                vuln_id="ARES-TLS-001", cve="",
                title=f"Deprecated TLS Version: {port_result.tls_version}", severity="high", cvss=7.4,
                service="TLS", port=port_result.port,
                description=f"Server supports deprecated {port_result.tls_version}",
                evidence=f"TLS Version: {port_result.tls_version}",
                remediation="Disable TLS 1.0/1.1 and SSLv3. Use TLS 1.2+ only",
                mitre_attack="T1557 - Adversary-in-the-Middle",
            ))
        elif port_result.tls_version == "TLSv1.1":
            findings.append(VulnFinding(
                vuln_id="ARES-TLS-002", cve="",
                title="TLS 1.1 Supported (Deprecated)", severity="medium", cvss=5.0,
                service="TLS", port=port_result.port,
                description="TLS 1.1 is deprecated per RFC 8996",
                evidence=f"TLS Version: {port_result.tls_version}",
                remediation="Disable TLS 1.1. Use TLS 1.2+ only",
                mitre_attack="T1557",
            ))

        # Weak ciphers
        weak_ciphers = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon"]
        if port_result.tls_cipher:
            for weak in weak_ciphers:
                if weak in port_result.tls_cipher.upper():
                    findings.append(VulnFinding(
                        vuln_id="ARES-TLS-010", cve="",
                        title=f"Weak TLS Cipher: {port_result.tls_cipher}", severity="high", cvss=7.4,
                        service="TLS", port=port_result.port,
                        description=f"Server uses weak cipher suite: {port_result.tls_cipher}",
                        remediation="Configure server to use strong cipher suites only",
                        mitre_attack="T1557",
                    ))
                    break

        # Self-signed or missing cert
        if port_result.tls_cert_subject:
            findings.append(VulnFinding(
                vuln_id="ARES-TLS-020", cve="",
                title="TLS Certificate Information", severity="info", cvss=0.0,
                service="TLS", port=port_result.port,
                description=f"Certificate CN: {port_result.tls_cert_subject}",
                evidence=f"Subject: {port_result.tls_cert_subject}, Cipher: {port_result.tls_cipher}, Version: {port_result.tls_version}",
                mitre_attack="T1588.004",
            ))

    return findings


async def check_smb(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check SMB for vulnerabilities."""
    findings = []
    banner = port_result.banner or ""

    findings.append(VulnFinding(
        vuln_id="ARES-SMB-001", cve="",
        title="SMB Service Exposed", severity="medium", cvss=5.0,
        service="SMB", port=port_result.port,
        description="SMB service is accessible, potential for relay attacks or enumeration",
        evidence=f"Port {port_result.port} open",
        remediation="Restrict SMB access via firewall, disable SMBv1",
        mitre_attack="T1021.002 - Remote Services: SMB",
    ))

    # Check for SMBv1 (dangerous)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port_result.port), timeout=3.0
        )
        # SMBv1 negotiate
        negotiate = (
            b"\x00\x00\x00\x85"  # NetBIOS
            b"\xff\x53\x4d\x42"  # SMB magic
            b"\x72"              # Negotiate
            b"\x00\x00\x00\x00"  # Status
            b"\x18\x53\xc0"     # Flags
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\xff\xff\xff\xfe\x00\x00\x00\x00"
            b"\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54"
            b"\x57\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52"
            b"\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41"
            b"\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57"
            b"\x69\x6e\x64\x6f\x77\x73\x20\x66\x6f\x72"
            b"\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70"
            b"\x73\x20\x33\x2e\x31\x61\x00\x02\x4c\x4d"
            b"\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4c"
            b"\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02"
            b"\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32"
            b"\x00"
        )
        writer.write(negotiate)
        await writer.drain()
        response = await asyncio.wait_for(reader.read(1024), timeout=3.0)
        if response and b"\xff\x53\x4d\x42" in response:
            findings.append(VulnFinding(
                vuln_id="ARES-SMB-010", cve="CVE-2017-0144",
                title="SMBv1 Enabled (EternalBlue Risk)", severity="critical", cvss=9.8,
                service="SMB", port=port_result.port,
                description="SMBv1 is enabled. This protocol version is vulnerable to EternalBlue and should be disabled.",
                evidence="Server responded to SMBv1 negotiate request",
                remediation="Disable SMBv1 immediately. Use SMBv3 with signing.",
                mitre_attack="T1210 - Exploitation of Remote Services",
            ))
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass

    return findings


async def check_database(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check database services for misconfigurations."""
    findings = []
    service = port_result.service.upper()
    banner = port_result.banner or ""

    # Database exposed to network
    findings.append(VulnFinding(
        vuln_id=f"ARES-DB-001-{port_result.port}", cve="",
        title=f"{service} Database Exposed", severity="high", cvss=7.5,
        service=service, port=port_result.port,
        description=f"{service} database is accessible over the network",
        evidence=f"Port {port_result.port} open, banner: {banner[:60]}",
        remediation=f"Restrict {service} access to localhost or trusted IPs only",
        mitre_attack="T1190",
    ))

    # Redis without auth
    if port_result.port == 6379:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, 6379), timeout=3.0
            )
            writer.write(b"INFO server\r\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            if response and b"redis_version" in response:
                findings.append(VulnFinding(
                    vuln_id="ARES-DB-010", cve="CVE-2022-0543",
                    title="Redis Unauthenticated Access", severity="critical", cvss=10.0,
                    service="Redis", port=6379,
                    description="Redis accepts commands without authentication - allows RCE",
                    evidence=response[:100].decode("utf-8", errors="replace"),
                    remediation="Enable requirepass in redis.conf, bind to localhost",
                    mitre_attack="T1190",
                ))
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    return findings


async def check_rdp(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check RDP for vulnerabilities."""
    findings = []

    findings.append(VulnFinding(
        vuln_id="ARES-RDP-001", cve="",
        title="RDP Service Exposed", severity="high", cvss=7.0,
        service="RDP", port=port_result.port,
        description="Remote Desktop Protocol is accessible - common target for brute force and exploitation",
        evidence=f"Port {port_result.port} open",
        remediation="Use VPN for RDP access, enable NLA, use strong passwords, consider removing from internet",
        mitre_attack="T1021.001 - Remote Services: RDP",
    ))

    return findings


async def check_docker(ip: str, port_result: PortResult) -> list[VulnFinding]:
    """Check exposed Docker API."""
    findings = []

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port_result.port), timeout=3.0
        )
        writer.write(b"GET /version HTTP/1.1\r\nHost: target\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(2048), timeout=2.0)
        text = response.decode("utf-8", errors="replace")
        if "ApiVersion" in text or "docker" in text.lower():
            findings.append(VulnFinding(
                vuln_id="ARES-DOCKER-001", cve="",
                title="Docker API Exposed Without Authentication", severity="critical", cvss=9.8,
                service="Docker", port=port_result.port,
                description="Docker daemon API is accessible without authentication. Full container and host compromise possible.",
                evidence=text[:120],
                remediation="Never expose Docker socket to network. Use TLS mutual auth if remote access needed.",
                mitre_attack="T1609 - Container Administration Command",
            ))
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass

    return findings


# === Service-to-checker mapping ===

SERVICE_CHECKS = {
    "SSH": check_ssh,
    "HTTP": check_http,
    "HTTPS": check_http,
    "HTTP-Proxy": check_http,
    "HTTP-Alt": check_http,
    "SMB": check_smb,
    "NetBIOS": check_smb,
    "MySQL": check_database,
    "PostgreSQL": check_database,
    "Redis": check_database,
    "MongoDB": check_database,
    "MSSQL": check_database,
    "Oracle": check_database,
    "RDP": check_rdp,
    "Docker": check_docker,
    "Elasticsearch": check_database,
}

# Always run TLS check on these ports
TLS_CHECK_PORTS = {443, 8443, 993, 995, 636, 989, 990, 9443, 10443}


async def vuln_scan(target: str, scan_result: ScanResult | None = None) -> VulnScanResult:
    """Run vulnerability checks against discovered services.

    Args:
        target: IP or hostname
        scan_result: Optional pre-existing port scan result. If None, runs port scan first.
    """
    from tools.red.port_scanner import scan_host

    result = VulnScanResult(target=target)

    if scan_result is None:
        scan_result = await scan_host(target, ports="top100")

    ip = scan_result.ip

    for port_result in scan_result.ports:
        if port_result.state != "open":
            continue

        # Run service-specific checks
        service = port_result.service
        checker = SERVICE_CHECKS.get(service)
        if checker:
            findings = await checker(ip, port_result)
            result.findings.extend(findings)
            result.checks_run += 1

        # TLS checks
        if port_result.port in TLS_CHECK_PORTS or port_result.tls:
            tls_findings = await check_tls(ip, port_result)
            result.findings.extend(tls_findings)
            result.checks_run += 1

    result.scan_end = time.time()
    return result


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    result = asyncio.run(vuln_scan(target))
    print(result.summary())
