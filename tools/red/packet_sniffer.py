"""ARES Red Team - Network Packet Capture & Analysis
Real-time packet capture and traffic analysis for authorized exercises.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import json
import os
import re
import subprocess
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from typing import Optional, Callable


@dataclass
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int = 0
    dst_port: int = 0
    length: int = 0
    info: str = ""
    flags: str = ""
    raw: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class CaptureStats:
    total_packets: int = 0
    protocols: dict = field(default_factory=lambda: Counter())
    src_ips: dict = field(default_factory=lambda: Counter())
    dst_ips: dict = field(default_factory=lambda: Counter())
    conversations: dict = field(default_factory=lambda: Counter())
    ports: dict = field(default_factory=lambda: Counter())
    bytes_total: int = 0
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
    suspicious: list = field(default_factory=list)

    def to_dict(self):
        return {
            "total_packets": self.total_packets,
            "protocols": dict(self.protocols.most_common(20)),
            "top_src_ips": dict(self.src_ips.most_common(15)),
            "top_dst_ips": dict(self.dst_ips.most_common(15)),
            "top_conversations": dict(self.conversations.most_common(15)),
            "top_ports": dict(self.ports.most_common(20)),
            "bytes_total": self.bytes_total,
            "duration": round(self.end_time - self.start_time, 2) if self.end_time else 0,
            "suspicious_activity": self.suspicious,
        }


class PacketCapture:
    """Real-time packet capture using tcpdump."""

    def __init__(self, interface: str = "any", capture_filter: str = ""):
        self.interface = interface
        self.capture_filter = capture_filter
        self.packets: list[PacketInfo] = []
        self.stats = CaptureStats()
        self.running = False
        self.process: Optional[asyncio.subprocess.Process] = None
        self.on_packet: Optional[Callable] = None
        self.max_packets = 10000

    async def start(self, duration: int = 30, packet_count: int = 0, output_file: str = ""):
        """Start packet capture.

        Args:
            duration: Capture duration in seconds (0 = indefinite)
            packet_count: Stop after N packets (0 = no limit)
            output_file: Optional pcap file to save to
        """
        cmd = ["tcpdump", "-i", self.interface, "-n", "-l", "-tt", "-v"]

        if packet_count > 0:
            cmd.extend(["-c", str(packet_count)])

        if output_file:
            cmd.extend(["-w", output_file])

        if self.capture_filter:
            cmd.append(self.capture_filter)

        self.running = True
        self.stats = CaptureStats()
        self.packets.clear()

        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            # Set timeout
            if duration > 0:
                asyncio.get_event_loop().call_later(duration, self._stop_capture)

            # Read packets
            while self.running and self.process.returncode is None:
                try:
                    line = await asyncio.wait_for(
                        self.process.stdout.readline(), timeout=1.0
                    )
                    if not line:
                        break
                    self._parse_tcpdump_line(line.decode("utf-8", errors="replace"))
                except asyncio.TimeoutError:
                    continue

        except FileNotFoundError:
            # tcpdump not available, try tshark
            await self._fallback_tshark(duration, packet_count)
        except PermissionError:
            self.stats.suspicious.append("Permission denied - packet capture requires root/sudo")
        finally:
            self.running = False
            self.stats.end_time = time.time()

    def _stop_capture(self):
        self.running = False
        if self.process:
            try:
                self.process.terminate()
            except Exception:
                pass

    def _parse_tcpdump_line(self, line: str):
        """Parse a tcpdump output line into a PacketInfo."""
        line = line.strip()
        if not line:
            return

        pkt = PacketInfo(timestamp=time.time(), src_ip="", dst_ip="", protocol="", raw=line)

        # Parse timestamp
        ts_match = re.match(r"(\d+\.\d+)\s+(.+)", line)
        if ts_match:
            try:
                pkt.timestamp = float(ts_match.group(1))
            except ValueError:
                pass
            line = ts_match.group(2)

        # Parse IP header
        ip_match = re.search(r"IP\s+(\S+?)\.(\d+)\s+>\s+(\S+?)\.(\d+):\s*(.*)", line)
        if ip_match:
            pkt.src_ip = ip_match.group(1)
            pkt.src_port = int(ip_match.group(2))
            pkt.dst_ip = ip_match.group(3)
            pkt.dst_port = int(ip_match.group(4))
            rest = ip_match.group(5)

            # Determine protocol
            if "Flags [S]" in rest or "Flags [S.]" in rest:
                pkt.protocol = "TCP"
                pkt.flags = "SYN"
            elif "Flags [R]" in rest:
                pkt.protocol = "TCP"
                pkt.flags = "RST"
            elif "Flags [F]" in rest:
                pkt.protocol = "TCP"
                pkt.flags = "FIN"
            elif "Flags [P.]" in rest:
                pkt.protocol = "TCP"
                pkt.flags = "PSH"
            elif "UDP" in line:
                pkt.protocol = "UDP"
            else:
                pkt.protocol = "TCP"

            pkt.info = rest[:80]

        # ARP
        elif "ARP" in line:
            pkt.protocol = "ARP"
            arp_match = re.search(r"(\S+)\s+>\s+(\S+)", line)
            if arp_match:
                pkt.src_ip = arp_match.group(1)
                pkt.dst_ip = arp_match.group(2)

        # ICMP
        elif "ICMP" in line:
            pkt.protocol = "ICMP"
            icmp_match = re.search(r"(\S+)\s+>\s+(\S+)", line)
            if icmp_match:
                pkt.src_ip = icmp_match.group(1)
                pkt.dst_ip = icmp_match.group(2)

        # Length
        len_match = re.search(r"length\s+(\d+)", line)
        if len_match:
            pkt.length = int(len_match.group(1))

        # Store packet
        if len(self.packets) < self.max_packets:
            self.packets.append(pkt)

        # Update stats
        self._update_stats(pkt)

        # Callback
        if self.on_packet:
            self.on_packet(pkt)

    async def _fallback_tshark(self, duration: int, packet_count: int):
        """Fallback to tshark if tcpdump unavailable."""
        cmd = ["tshark", "-i", self.interface, "-T", "fields",
               "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst",
               "-e", "tcp.srcport", "-e", "tcp.dstport",
               "-e", "_ws.col.Protocol", "-e", "frame.len",
               "-E", "separator=|"]

        if packet_count > 0:
            cmd.extend(["-c", str(packet_count)])
        if duration > 0:
            cmd.extend(["-a", f"duration:{duration}"])
        if self.capture_filter:
            cmd.extend(["-f", self.capture_filter])

        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            while self.running:
                try:
                    line = await asyncio.wait_for(
                        self.process.stdout.readline(), timeout=1.0
                    )
                    if not line:
                        break
                    parts = line.decode("utf-8", errors="replace").strip().split("|")
                    if len(parts) >= 6:
                        pkt = PacketInfo(
                            timestamp=float(parts[0]) if parts[0] else time.time(),
                            src_ip=parts[1], dst_ip=parts[2],
                            src_port=int(parts[3]) if parts[3] else 0,
                            dst_port=int(parts[4]) if parts[4] else 0,
                            protocol=parts[5],
                            length=int(parts[6]) if len(parts) > 6 and parts[6] else 0,
                        )
                        if len(self.packets) < self.max_packets:
                            self.packets.append(pkt)
                        self._update_stats(pkt)
                except asyncio.TimeoutError:
                    continue
        except FileNotFoundError:
            self.stats.suspicious.append(
                "Neither tcpdump nor tshark available. Install with: brew install wireshark (or apt install tcpdump)")

    def _update_stats(self, pkt: PacketInfo):
        """Update capture statistics."""
        self.stats.total_packets += 1
        self.stats.bytes_total += pkt.length
        if pkt.protocol:
            self.stats.protocols[pkt.protocol] += 1
        if pkt.src_ip:
            self.stats.src_ips[pkt.src_ip] += 1
        if pkt.dst_ip:
            self.stats.dst_ips[pkt.dst_ip] += 1
        if pkt.src_ip and pkt.dst_ip:
            conv = f"{pkt.src_ip} -> {pkt.dst_ip}"
            self.stats.conversations[conv] += 1
        if pkt.dst_port:
            self.stats.ports[pkt.dst_port] += 1

        # Anomaly detection
        self._detect_anomalies(pkt)

    def _detect_anomalies(self, pkt: PacketInfo):
        """Real-time anomaly detection on captured traffic."""
        # Port scan detection: many SYN to different ports from same source
        if pkt.flags == "SYN" and pkt.src_ip:
            syn_count = sum(1 for p in self.packets[-100:]
                          if p.src_ip == pkt.src_ip and p.flags == "SYN"
                          and p.dst_port != pkt.dst_port)
            if syn_count > 15:
                alert = f"PORT SCAN detected from {pkt.src_ip} ({syn_count}+ unique ports)"
                if alert not in self.stats.suspicious:
                    self.stats.suspicious.append(alert)

        # ARP spoofing detection
        if pkt.protocol == "ARP":
            arp_count = sum(1 for p in self.packets[-50:] if p.protocol == "ARP")
            if arp_count > 30:
                alert = "ARP FLOOD detected - possible ARP spoofing"
                if alert not in self.stats.suspicious:
                    self.stats.suspicious.append(alert)

        # Large data transfer
        if pkt.length > 10000:
            alert = f"Large packet ({pkt.length}B) {pkt.src_ip} -> {pkt.dst_ip}:{pkt.dst_port}"
            if len(self.stats.suspicious) < 50:
                self.stats.suspicious.append(alert)

    def stop(self):
        """Stop the capture."""
        self.running = False
        if self.process:
            try:
                self.process.terminate()
            except Exception:
                pass


async def analyze_pcap(pcap_file: str) -> CaptureStats:
    """Analyze an existing pcap file using tshark."""
    stats = CaptureStats()

    try:
        proc = await asyncio.create_subprocess_exec(
            "tshark", "-r", pcap_file, "-T", "fields",
            "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport",
            "-e", "_ws.col.Protocol", "-e", "frame.len",
            "-E", "separator=|",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await proc.communicate()

        for line in stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.strip().split("|")
            if len(parts) >= 4:
                src_ip, dst_ip = parts[0], parts[1]
                dst_port = int(parts[2]) if parts[2] else 0
                protocol = parts[3]
                length = int(parts[4]) if len(parts) > 4 and parts[4] else 0

                stats.total_packets += 1
                stats.bytes_total += length
                if protocol:
                    stats.protocols[protocol] += 1
                if src_ip:
                    stats.src_ips[src_ip] += 1
                if dst_ip:
                    stats.dst_ips[dst_ip] += 1
                if dst_port:
                    stats.ports[dst_port] += 1
                if src_ip and dst_ip:
                    stats.conversations[f"{src_ip} -> {dst_ip}"] += 1

    except FileNotFoundError:
        stats.suspicious.append("tshark not available for pcap analysis")

    stats.end_time = time.time()
    return stats


def summary_report(stats: CaptureStats) -> str:
    """Generate a human-readable traffic analysis report."""
    d = stats.to_dict()
    lines = [
        f"\n{'='*60}",
        f"  ARES TRAFFIC ANALYSIS REPORT",
        f"{'='*60}",
        f"  Total Packets:  {d['total_packets']}",
        f"  Total Bytes:    {d['bytes_total']:,}",
        f"  Duration:       {d['duration']}s",
        f"{'='*60}",
        f"\n  PROTOCOL BREAKDOWN:",
    ]
    for proto, count in d["protocols"].items():
        pct = count / max(d["total_packets"], 1) * 100
        bar = "#" * int(pct / 2)
        lines.append(f"    {proto:12s} {count:>6}  {pct:5.1f}%  {bar}")

    lines.append(f"\n  TOP SOURCE IPs:")
    for ip, count in list(d["top_src_ips"].items())[:10]:
        lines.append(f"    {ip:20s} {count:>6} packets")

    lines.append(f"\n  TOP DESTINATION IPs:")
    for ip, count in list(d["top_dst_ips"].items())[:10]:
        lines.append(f"    {ip:20s} {count:>6} packets")

    lines.append(f"\n  TOP PORTS:")
    for port, count in list(d["top_ports"].items())[:10]:
        lines.append(f"    {port:>6}  {count:>6} packets")

    if d["suspicious_activity"]:
        lines.append(f"\n  SUSPICIOUS ACTIVITY:")
        for alert in d["suspicious_activity"]:
            lines.append(f"    [!] {alert}")

    lines.append(f"{'='*60}\n")
    return "\n".join(lines)


async def quick_capture(interface: str = "any", duration: int = 10,
                       capture_filter: str = "") -> CaptureStats:
    """Quick capture and analysis."""
    cap = PacketCapture(interface, capture_filter)
    await cap.start(duration=duration)
    return cap.stats


if __name__ == "__main__":
    import sys
    iface = sys.argv[1] if len(sys.argv) > 1 else "any"
    duration = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    stats = asyncio.run(quick_capture(iface, duration))
    print(summary_report(stats))
