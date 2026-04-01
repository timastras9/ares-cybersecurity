"""ARES Red Team - Advanced Port Scanner with Service Fingerprinting
Real TCP/UDP port scanning with banner grabbing and version detection.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import re
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


# Well-known service signatures for fingerprinting
SERVICE_SIGNATURES = {
    "SSH": re.compile(rb"SSH-\d+\.\d+-(.+)", re.IGNORECASE),
    "HTTP": re.compile(rb"HTTP/\d\.\d\s+\d+", re.IGNORECASE),
    "FTP": re.compile(rb"220[\s-](.+)", re.IGNORECASE),
    "SMTP": re.compile(rb"220\s+(.+?)(?:\s+ESMTP|\r\n)", re.IGNORECASE),
    "POP3": re.compile(rb"\+OK(.+)", re.IGNORECASE),
    "IMAP": re.compile(rb"\* OK(.+)", re.IGNORECASE),
    "MySQL": re.compile(rb".*mysql", re.IGNORECASE),
    "PostgreSQL": re.compile(rb".*PostgreSQL", re.IGNORECASE),
    "Redis": re.compile(rb".*redis", re.IGNORECASE),
    "MongoDB": re.compile(rb".*MongoDB|.*mongod", re.IGNORECASE),
    "RDP": re.compile(rb"\x03\x00", re.IGNORECASE),
    "SMB": re.compile(rb"\x00\x00\x00.\xffSMB", re.IGNORECASE),
    "DNS": re.compile(rb".*", re.IGNORECASE),  # fallback
    "HTTPS": re.compile(rb"\x16\x03", re.IGNORECASE),  # TLS handshake
}

# Common port-to-service mapping
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    2049: "NFS", 2375: "Docker", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
    6443: "K8s API", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9090: "Prometheus", 9200: "Elasticsearch",
    9418: "Git", 11211: "Memcached", 27017: "MongoDB",
}

# HTTP probes for service identification
HTTP_PROBE = b"GET / HTTP/1.1\r\nHost: target\r\nUser-Agent: ARES-Scanner/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"


@dataclass
class PortResult:
    port: int
    state: str  # open, closed, filtered
    service: str = ""
    version: str = ""
    banner: str = ""
    protocol: str = "tcp"
    response_time_ms: float = 0.0
    tls: bool = False
    tls_version: str = ""
    tls_cipher: str = ""
    tls_cert_subject: str = ""

    def to_dict(self):
        d = asdict(self)
        # Remove empty fields
        return {k: v for k, v in d.items() if v}


@dataclass
class ScanResult:
    target: str
    ip: str = ""
    hostname: str = ""
    ports: list[PortResult] = field(default_factory=list)
    os_guess: str = ""
    scan_start: float = field(default_factory=time.time)
    scan_end: float = 0.0
    scan_type: str = ""
    total_ports_scanned: int = 0

    def to_dict(self):
        return {
            "target": self.target,
            "ip": self.ip,
            "hostname": self.hostname,
            "ports": [p.to_dict() for p in self.ports],
            "os_guess": self.os_guess,
            "scan_duration": round(self.scan_end - self.scan_start, 2),
            "scan_type": self.scan_type,
            "total_ports_scanned": self.total_ports_scanned,
            "open_ports": len([p for p in self.ports if p.state == "open"]),
        }

    def summary(self) -> str:
        open_ports = [p for p in self.ports if p.state == "open"]
        lines = [
            f"\n{'='*70}",
            f"  ARES PORT SCAN - {self.target}",
            f"{'='*70}",
            f"  IP:         {self.ip}",
            f"  Hostname:   {self.hostname or 'N/A'}",
            f"  OS Guess:   {self.os_guess or 'Unknown'}",
            f"  Duration:   {self.scan_end - self.scan_start:.2f}s",
            f"  Scanned:    {self.total_ports_scanned} ports",
            f"  Open:       {len(open_ports)} ports",
            f"{'='*70}",
            f"  {'PORT':<8} {'STATE':<10} {'SERVICE':<15} {'VERSION/BANNER'}",
            f"  {'-'*64}",
        ]
        for p in open_ports:
            version = p.version or p.banner[:40] if p.banner else ""
            tls_mark = " [TLS]" if p.tls else ""
            lines.append(f"  {p.port:<8} {p.state:<10} {p.service:<15} {version}{tls_mark}")
        lines.append(f"{'='*70}\n")
        return "\n".join(lines)


async def tcp_connect_scan(
    ip: str, port: int, timeout: float = 2.0, grab_banner: bool = True
) -> PortResult:
    """TCP connect scan with banner grabbing."""
    result = PortResult(port=port, state="closed", service=COMMON_PORTS.get(port, ""))

    try:
        start = time.time()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
        result.response_time_ms = (time.time() - start) * 1000
        result.state = "open"

        if grab_banner:
            await _grab_banner(reader, writer, ip, port, result, timeout)

        writer.close()
        await writer.wait_closed()

    except asyncio.TimeoutError:
        result.state = "filtered"
    except ConnectionRefusedError:
        result.state = "closed"
    except OSError:
        result.state = "filtered"

    return result


async def _grab_banner(reader, writer, ip, port, result, timeout):
    """Grab service banner and fingerprint."""
    try:
        # Some services send banner immediately
        try:
            banner_data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
        except asyncio.TimeoutError:
            banner_data = b""

        # If no banner, send probe
        if not banner_data and port in (80, 443, 8080, 8443, 8888, 9090):
            probe = HTTP_PROBE.replace(b"target", ip.encode())
            writer.write(probe)
            await writer.drain()
            try:
                banner_data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
            except asyncio.TimeoutError:
                banner_data = b""

        if banner_data:
            result.banner = banner_data[:256].decode("utf-8", errors="replace").strip()

            # Fingerprint service
            _fingerprint_service(banner_data, result)

            # Extract version info from common services
            _extract_version(banner_data, result)

    except Exception:
        pass


def _fingerprint_service(data: bytes, result: PortResult):
    """Identify service from banner data."""
    for service, pattern in SERVICE_SIGNATURES.items():
        if service == "DNS":
            continue
        match = pattern.search(data)
        if match:
            result.service = service
            return

    # Fallback to port-based identification
    if not result.service:
        result.service = COMMON_PORTS.get(result.port, "unknown")


def _extract_version(data: bytes, result: PortResult):
    """Extract version information from banner."""
    text = data.decode("utf-8", errors="replace")

    # SSH version
    ssh_match = re.search(r"SSH-\d+\.\d+-(\S+)", text)
    if ssh_match:
        result.version = ssh_match.group(1)
        result.service = "SSH"
        return

    # HTTP Server header
    server_match = re.search(r"Server:\s*(.+?)[\r\n]", text, re.IGNORECASE)
    if server_match:
        result.version = server_match.group(1).strip()
        return

    # FTP banner
    ftp_match = re.search(r"220[\s-]+(.+?)[\r\n]", text)
    if ftp_match:
        result.version = ftp_match.group(1).strip()[:60]
        return

    # SMTP banner
    smtp_match = re.search(r"220\s+(\S+)", text)
    if smtp_match and result.port == 25:
        result.version = smtp_match.group(1)
        return

    # Generic version extraction
    ver_match = re.search(r"[Vv]ersion[:\s]+(\S+)", text)
    if ver_match:
        result.version = ver_match.group(1)


async def tls_probe(ip: str, port: int, timeout: float = 3.0) -> PortResult:
    """Probe a port for TLS/SSL information."""
    result = PortResult(port=port, state="closed", service=COMMON_PORTS.get(port, ""))

    try:
        start = time.time()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx),
            timeout=timeout,
        )
        result.response_time_ms = (time.time() - start) * 1000
        result.state = "open"
        result.tls = True

        # Get TLS info
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj:
            result.tls_version = ssl_obj.version() or ""
            cipher = ssl_obj.cipher()
            if cipher:
                result.tls_cipher = cipher[0]
            cert = ssl_obj.getpeercert()
            if cert and "subject" in cert:
                for rdn in cert["subject"]:
                    for attr, val in rdn:
                        if attr == "commonName":
                            result.tls_cert_subject = val

        # Try HTTP over TLS
        probe = HTTP_PROBE.replace(b"target", ip.encode())
        writer.write(probe)
        await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
            if data:
                result.banner = data[:256].decode("utf-8", errors="replace").strip()
                _extract_version(data, result)
        except asyncio.TimeoutError:
            pass

        if not result.service or result.service == COMMON_PORTS.get(port, ""):
            result.service = "HTTPS"

        writer.close()
        await writer.wait_closed()

    except (asyncio.TimeoutError, ssl.SSLError, ConnectionRefusedError, OSError):
        # Not a TLS port, try regular scan
        return await tcp_connect_scan(ip, port, timeout)

    return result


async def scan_host(
    target: str,
    ports: str = "top100",
    timeout: float = 2.0,
    concurrency: int = 100,
    banner_grab: bool = True,
    check_tls: bool = True,
) -> ScanResult:
    """Full port scan of a target host.

    Args:
        target: IP address or hostname
        ports: "top100", "top1000", "all", "1-1024", "22,80,443", etc.
        timeout: timeout per port in seconds
        concurrency: max concurrent port scans
        banner_grab: attempt banner grabbing
        check_tls: check for TLS on HTTPS ports
    """
    # Resolve target
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        ip = target

    hostname = ""
    try:
        hostname = socket.getfqdn(target)
        if hostname == target:
            hostname = ""
    except Exception:
        pass

    result = ScanResult(target=target, ip=ip, hostname=hostname, scan_type="tcp_connect")

    # Parse port range
    port_list = _parse_ports(ports)
    result.total_ports_scanned = len(port_list)

    # TLS ports
    tls_ports = {443, 8443, 993, 995, 636, 989, 990}

    sem = asyncio.Semaphore(concurrency)

    async def scan_port(port: int):
        async with sem:
            if check_tls and port in tls_ports:
                return await tls_probe(ip, port, timeout)
            return await tcp_connect_scan(ip, port, timeout, banner_grab)

    # Run all port scans
    tasks = [scan_port(p) for p in port_list]
    port_results = await asyncio.gather(*tasks)

    result.ports = sorted(
        [p for p in port_results if p.state == "open"],
        key=lambda p: p.port
    )
    result.scan_end = time.time()

    # OS guess from open ports
    result.os_guess = _guess_os_from_ports(result.ports)

    return result


def _parse_ports(ports_str: str) -> list[int]:
    """Parse port specification string."""
    TOP_100 = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
        995, 1433, 1521, 1723, 2049, 2375, 3306, 3389, 5432, 5900, 5985,
        6379, 6443, 8080, 8443, 8888, 9090, 9200, 9418, 11211, 27017,
        49152, 49153, 49154, 49155, 49156, 49157,
        # Additional common ports
        81, 88, 161, 179, 389, 427, 465, 500, 514, 515, 548, 554, 587,
        631, 636, 646, 873, 902, 990, 1080, 1194, 1434, 1701, 1883,
        2049, 2082, 2083, 2086, 2087, 2096, 2222, 3000, 3128, 3268,
        3269, 3690, 4000, 4443, 4444, 4848, 5000, 5001, 5060, 5222,
        5353, 5601, 5672, 5901, 5984, 6000, 6001, 6667, 7001, 7002,
        7077, 7199, 7443, 7474, 8000, 8008, 8009, 8081, 8088, 8161,
        8291, 8333, 8500, 8834, 8880, 8983, 9000, 9001, 9042, 9091,
        9160, 9300, 9443, 9999, 10000, 10250, 10443, 15672, 27018,
    ]

    if ports_str == "top100":
        return TOP_100[:100]
    elif ports_str == "top1000":
        return list(range(1, 1001))
    elif ports_str == "all":
        return list(range(1, 65536))
    elif "," in ports_str:
        return [int(p.strip()) for p in ports_str.split(",")]
    elif "-" in ports_str:
        start, end = ports_str.split("-", 1)
        return list(range(int(start.strip()), int(end.strip()) + 1))
    else:
        try:
            return [int(ports_str)]
        except ValueError:
            return TOP_100[:100]


def _guess_os_from_ports(ports: list[PortResult]) -> str:
    """Guess OS from open port patterns."""
    port_nums = {p.port for p in ports}
    banners = " ".join(p.banner.lower() for p in ports if p.banner)

    if "windows" in banners or "microsoft" in banners:
        return "Windows"
    if "ubuntu" in banners or "debian" in banners:
        return "Linux (Debian/Ubuntu)"
    if "centos" in banners or "red hat" in banners or "rhel" in banners:
        return "Linux (RHEL/CentOS)"
    if "freebsd" in banners:
        return "FreeBSD"

    # Port-based heuristics
    windows_ports = {135, 139, 445, 3389, 5985}
    linux_indicators = {22}
    if port_nums & windows_ports:
        return "Windows (probable)"
    if 22 in port_nums and not (port_nums & windows_ports):
        return "Linux/Unix (probable)"

    return "Unknown"


# === CLI Entry Point ===

async def run_scan(target: str, ports: str = "top100") -> ScanResult:
    """Main scan entry point."""
    return await scan_host(target, ports=ports)


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    ports = sys.argv[2] if len(sys.argv) > 2 else "top100"
    result = asyncio.run(run_scan(target, ports))
    print(result.summary())
