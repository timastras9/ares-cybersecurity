"""ARES Red Team - Network Reconnaissance & Host Discovery
Real-world network scanning using raw sockets and system tools.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class HostInfo:
    ip: str
    hostname: str = ""
    mac: str = ""
    os_guess: str = ""
    ttl: int = 0
    response_time_ms: float = 0.0
    alive: bool = False
    discovery_method: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return asdict(self)


@dataclass
class ReconResult:
    target: str
    hosts_found: list[HostInfo] = field(default_factory=list)
    scan_start: float = field(default_factory=time.time)
    scan_end: float = 0.0
    scan_type: str = ""
    total_hosts_scanned: int = 0

    def to_dict(self):
        return {
            "target": self.target,
            "hosts_found": [h.to_dict() for h in self.hosts_found],
            "scan_duration": round(self.scan_end - self.scan_start, 2),
            "scan_type": self.scan_type,
            "total_hosts_scanned": self.total_hosts_scanned,
            "alive_count": len(self.hosts_found),
        }

    def summary(self) -> str:
        lines = [
            f"\n{'='*60}",
            f"  ARES RECON - {self.scan_type.upper()}",
            f"{'='*60}",
            f"  Target:     {self.target}",
            f"  Duration:   {self.scan_end - self.scan_start:.2f}s",
            f"  Scanned:    {self.total_hosts_scanned} hosts",
            f"  Alive:      {len(self.hosts_found)} hosts",
            f"{'='*60}",
        ]
        for h in self.hosts_found:
            os_str = f" [{h.os_guess}]" if h.os_guess else ""
            mac_str = f" ({h.mac})" if h.mac else ""
            host_str = f" - {h.hostname}" if h.hostname else ""
            lines.append(f"  {h.ip:16s}{host_str}{mac_str}{os_str}  {h.response_time_ms:.1f}ms")
        lines.append(f"{'='*60}\n")
        return "\n".join(lines)


def guess_os_from_ttl(ttl: int) -> str:
    """Guess OS from TTL value."""
    if ttl <= 0:
        return ""
    if ttl <= 64:
        return "Linux/Unix"
    if ttl <= 128:
        return "Windows"
    if ttl <= 255:
        return "Network Device/BSD"
    return ""


async def ping_host(ip: str, timeout: float = 1.0) -> Optional[HostInfo]:
    """Ping a single host using system ping command."""
    try:
        flag = "-n" if platform.system().lower() == "windows" else "-c"
        timeout_flag = "-w" if platform.system().lower() == "windows" else "-W"
        timeout_val = str(int(timeout * 1000)) if platform.system().lower() == "windows" else str(int(timeout))

        start = time.time()
        proc = await asyncio.create_subprocess_exec(
            "ping", flag, "1", timeout_flag, timeout_val, str(ip),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout + 2)
        elapsed = (time.time() - start) * 1000
        output = stdout.decode("utf-8", errors="ignore")

        if proc.returncode == 0:
            # Extract TTL
            ttl_match = re.search(r"ttl[=:](\d+)", output, re.IGNORECASE)
            ttl = int(ttl_match.group(1)) if ttl_match else 0

            # Extract time
            time_match = re.search(r"time[=<](\d+\.?\d*)", output, re.IGNORECASE)
            rtt = float(time_match.group(1)) if time_match else elapsed

            # Hostname lookup
            hostname = ""
            try:
                hostname = socket.getfqdn(str(ip))
                if hostname == str(ip):
                    hostname = ""
            except Exception:
                pass

            return HostInfo(
                ip=str(ip), hostname=hostname, alive=True,
                ttl=ttl, os_guess=guess_os_from_ttl(ttl),
                response_time_ms=rtt, discovery_method="icmp_ping",
            )
    except (asyncio.TimeoutError, Exception):
        pass
    return None


async def tcp_ping(ip: str, port: int = 80, timeout: float = 1.0) -> Optional[HostInfo]:
    """TCP connect scan to check if host is alive."""
    try:
        start = time.time()
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(str(ip), port),
            timeout=timeout,
        )
        elapsed = (time.time() - start) * 1000
        writer.close()
        await writer.wait_closed()

        hostname = ""
        try:
            hostname = socket.getfqdn(str(ip))
            if hostname == str(ip):
                hostname = ""
        except Exception:
            pass

        return HostInfo(
            ip=str(ip), hostname=hostname, alive=True,
            response_time_ms=elapsed, discovery_method=f"tcp_ping:{port}",
        )
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        pass
    return None


def get_arp_table() -> dict[str, str]:
    """Read the system ARP table to get MAC addresses."""
    macs = {}
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            # macOS/Linux: host (ip) at mac on iface
            match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)", line)
            if match:
                macs[match.group(1)] = match.group(2)
    except Exception:
        pass
    return macs


async def sweep_network(
    target: str,
    scan_type: str = "ping",
    concurrency: int = 50,
    timeout: float = 1.0,
    ports: list[int] | None = None,
) -> ReconResult:
    """Sweep a network range for live hosts.

    Args:
        target: CIDR notation (e.g., "192.168.1.0/24") or single IP
        scan_type: "ping" (ICMP), "tcp" (TCP connect), "combined"
        concurrency: max concurrent probes
        timeout: timeout per probe in seconds
        ports: ports to check for TCP scan (default: [22, 80, 443])
    """
    result = ReconResult(target=target, scan_type=scan_type)

    # Parse target
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            hosts = list(network.hosts())
        else:
            hosts = [ipaddress.ip_address(target)]
    except ValueError as e:
        result.scan_end = time.time()
        return result

    result.total_hosts_scanned = len(hosts)
    found = {}
    sem = asyncio.Semaphore(concurrency)

    async def scan_host(ip):
        async with sem:
            ip_str = str(ip)
            if scan_type in ("ping", "combined"):
                info = await ping_host(ip_str, timeout)
                if info:
                    found[ip_str] = info
                    return

            if scan_type in ("tcp", "combined"):
                check_ports = ports or [22, 80, 443, 445, 3389, 8080]
                for port in check_ports:
                    info = await tcp_ping(ip_str, port, timeout)
                    if info:
                        found[ip_str] = info
                        return

    # Run all scans concurrently
    tasks = [scan_host(ip) for ip in hosts]
    await asyncio.gather(*tasks)

    # Enrich with ARP data
    arp_table = get_arp_table()
    for ip_str, host in found.items():
        if ip_str in arp_table:
            host.mac = arp_table[ip_str]

    result.hosts_found = sorted(found.values(), key=lambda h: ipaddress.ip_address(h.ip))
    result.scan_end = time.time()
    return result


async def dns_recon(domain: str) -> dict:
    """DNS reconnaissance - enumerate subdomains and records."""
    results = {
        "domain": domain,
        "records": {},
        "timestamp": time.time(),
    }

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "SRV"]

    for rtype in record_types:
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", rtype, domain,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            output = stdout.decode("utf-8", errors="ignore").strip()
            if output:
                results["records"][rtype] = output.splitlines()
        except (asyncio.TimeoutError, FileNotFoundError):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "nslookup", "-type=" + rtype, domain,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                output = stdout.decode("utf-8", errors="ignore").strip()
                if output:
                    results["records"][rtype] = [output]
            except Exception:
                pass

    # Reverse DNS on A records
    if "A" in results["records"]:
        results["reverse_dns"] = {}
        for ip in results["records"]["A"]:
            try:
                hostname = socket.getfqdn(ip)
                if hostname != ip:
                    results["reverse_dns"][ip] = hostname
            except Exception:
                pass

    return results


async def traceroute(target: str, max_hops: int = 30) -> list[dict]:
    """Run traceroute to map network path."""
    hops = []
    try:
        cmd = "traceroute"
        if platform.system().lower() == "windows":
            cmd = "tracert"

        proc = await asyncio.create_subprocess_exec(
            cmd, "-m", str(max_hops), "-w", "2", str(target),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=max_hops * 3)
        output = stdout.decode("utf-8", errors="ignore")

        for line in output.splitlines():
            # Parse hop: "1  gateway (192.168.1.1)  1.234 ms"
            hop_match = re.match(r"\s*(\d+)\s+(.+)", line)
            if hop_match:
                hop_num = int(hop_match.group(1))
                rest = hop_match.group(2)
                ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", rest)
                time_match = re.search(r"(\d+\.?\d*)\s*ms", rest)
                hops.append({
                    "hop": hop_num,
                    "ip": ip_match.group(1) if ip_match else "*",
                    "rtt_ms": float(time_match.group(1)) if time_match else None,
                    "raw": rest.strip(),
                })
    except (asyncio.TimeoutError, FileNotFoundError, Exception) as e:
        hops.append({"error": str(e)})
    return hops


def get_local_interfaces() -> list[dict]:
    """Get local network interfaces and their IPs."""
    interfaces = []
    try:
        result = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
        current_iface = None
        for line in result.stdout.splitlines():
            iface_match = re.match(r"^(\w+[\d]*):?\s", line)
            if iface_match:
                current_iface = {"name": iface_match.group(1), "ips": [], "mac": ""}
                interfaces.append(current_iface)
            if current_iface:
                ip_match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", line)
                if ip_match:
                    current_iface["ips"].append(ip_match.group(1))
                mac_match = re.search(r"ether\s+([0-9a-fA-F:]+)", line)
                if mac_match:
                    current_iface["mac"] = mac_match.group(1)
                mask_match = re.search(r"netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)", line)
                if mask_match:
                    current_iface["netmask"] = mask_match.group(1)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        # Fallback: use socket
        hostname = socket.gethostname()
        try:
            ip = socket.gethostbyname(hostname)
            interfaces.append({"name": "default", "ips": [ip], "mac": ""})
        except Exception:
            pass
    return [i for i in interfaces if i.get("ips")]


# === CLI Entry Point ===

async def run_recon(target: str, scan_type: str = "combined", concurrency: int = 100) -> ReconResult:
    """Main recon entry point for CLI and API."""
    result = await sweep_network(target, scan_type=scan_type, concurrency=concurrency)
    return result


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.1.0/24"
    scan_type = sys.argv[2] if len(sys.argv) > 2 else "combined"
    result = asyncio.run(run_recon(target, scan_type))
    print(result.summary())
