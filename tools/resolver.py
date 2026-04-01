"""ARES - Universal Target Resolver with Geolocation
Resolves IPv4, IPv6, domain names, and geolocates IP addresses.
"""

from __future__ import annotations
import asyncio
import json
import re
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class GeoLocation:
    ip: str = ""
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    isp: str = ""
    org: str = ""
    asn: str = ""
    timezone: str = ""

    def to_dict(self):
        return {k: v for k, v in asdict(self).items() if v}

    def __str__(self):
        parts = []
        if self.city:
            parts.append(self.city)
        if self.region:
            parts.append(self.region)
        if self.country:
            parts.append(self.country)
        loc = ", ".join(parts) if parts else "Unknown"
        extra = f" | {self.isp}" if self.isp else ""
        extra += f" | AS{self.asn}" if self.asn else ""
        return f"{loc}{extra}"


@dataclass
class ResolvedTarget:
    original: str
    target_type: str = ""  # ipv4, ipv6, domain, cidr
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    hostname: str = ""
    domain: str = ""
    cname: str = ""
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    geo: Optional[GeoLocation] = None
    whois_org: str = ""
    reverse_dns: str = ""
    resolve_time_ms: float = 0.0

    def to_dict(self):
        d = asdict(self)
        if self.geo:
            d["geo"] = self.geo.to_dict()
        return {k: v for k, v in d.items() if v}

    def summary(self) -> str:
        lines = [
            f"\n{'='*60}",
            f"  ARES TARGET RESOLUTION",
            f"{'='*60}",
            f"  Input:      {self.original}",
            f"  Type:       {self.target_type}",
        ]
        if self.hostname:
            lines.append(f"  Hostname:   {self.hostname}")
        if self.domain:
            lines.append(f"  Domain:     {self.domain}")
        if self.ipv4_addresses:
            lines.append(f"  IPv4:       {', '.join(self.ipv4_addresses)}")
        if self.ipv6_addresses:
            lines.append(f"  IPv6:       {', '.join(self.ipv6_addresses)}")
        if self.reverse_dns:
            lines.append(f"  Reverse:    {self.reverse_dns}")
        if self.cname:
            lines.append(f"  CNAME:      {self.cname}")
        if self.mx_records:
            lines.append(f"  MX:         {', '.join(self.mx_records[:5])}")
        if self.ns_records:
            lines.append(f"  NS:         {', '.join(self.ns_records[:5])}")
        if self.txt_records:
            for txt in self.txt_records[:3]:
                lines.append(f"  TXT:        {txt[:80]}")
        if self.geo:
            lines.append(f"  Location:   {self.geo}")
            if self.geo.latitude:
                lines.append(f"  Coords:     {self.geo.latitude}, {self.geo.longitude}")
        if self.whois_org:
            lines.append(f"  WHOIS Org:  {self.whois_org}")
        lines.append(f"  Resolved:   {self.resolve_time_ms:.1f}ms")
        lines.append(f"{'='*60}\n")
        return "\n".join(lines)


def _is_ipv4(s: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, s)
        return True
    except (socket.error, OSError):
        return False


def _is_ipv6(s: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, s)
        return True
    except (socket.error, OSError):
        return False


def _is_cidr(s: str) -> bool:
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", s) or
                re.match(r"^[0-9a-fA-F:]+/\d+$", s))


def _is_domain(s: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$", s))


async def geolocate_ip(ip: str) -> GeoLocation:
    """Geolocate an IP address using free APIs."""
    geo = GeoLocation(ip=ip)

    # Skip private IPs
    if any(ip.startswith(p) for p in ["10.", "192.168.", "172.16.", "172.17.", "172.18.",
                                       "172.19.", "172.2", "172.30.", "172.31.",
                                       "127.", "169.254.", "::1", "fe80:", "fc", "fd"]):
        geo.country = "Private Network"
        geo.city = "Local"
        return geo

    # Try ip-api.com (free, no key needed, 45 req/min)
    try:
        proc = await asyncio.create_subprocess_exec(
            "curl", "-s", "-m", "5",
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
        data = json.loads(stdout.decode("utf-8", errors="replace"))

        if data.get("status") == "success":
            geo.country = data.get("country", "")
            geo.country_code = data.get("countryCode", "")
            geo.region = data.get("regionName", "")
            geo.city = data.get("city", "")
            geo.latitude = data.get("lat", 0.0)
            geo.longitude = data.get("lon", 0.0)
            geo.isp = data.get("isp", "")
            geo.org = data.get("org", "")
            geo.timezone = data.get("timezone", "")
            asn = data.get("as", "")
            if asn:
                asn_match = re.match(r"AS(\d+)", asn)
                geo.asn = asn_match.group(1) if asn_match else asn
            return geo
    except (json.JSONDecodeError, asyncio.TimeoutError, Exception):
        pass

    # Fallback: ipinfo.io
    try:
        proc = await asyncio.create_subprocess_exec(
            "curl", "-s", "-m", "5", f"https://ipinfo.io/{ip}/json",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
        data = json.loads(stdout.decode("utf-8", errors="replace"))

        geo.country = data.get("country", "")
        geo.region = data.get("region", "")
        geo.city = data.get("city", "")
        geo.org = data.get("org", "")
        geo.timezone = data.get("timezone", "")
        loc = data.get("loc", "")
        if loc and "," in loc:
            lat, lon = loc.split(",", 1)
            geo.latitude = float(lat)
            geo.longitude = float(lon)
    except (json.JSONDecodeError, asyncio.TimeoutError, Exception):
        pass

    return geo


async def resolve_dns(domain: str) -> dict:
    """Full DNS resolution for a domain."""
    records = {}

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV"]

    async def query_record(rtype: str):
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", "+time=3", "+tries=1", rtype, domain,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            output = stdout.decode("utf-8", errors="replace").strip()
            if output and ";" not in output:
                records[rtype] = [line.strip() for line in output.splitlines() if line.strip()]
        except (asyncio.TimeoutError, FileNotFoundError):
            # Fallback to socket for A records
            if rtype == "A":
                try:
                    ips = socket.getaddrinfo(domain, None, socket.AF_INET)
                    records["A"] = list(set(addr[4][0] for addr in ips))
                except socket.gaierror:
                    pass
            elif rtype == "AAAA":
                try:
                    ips = socket.getaddrinfo(domain, None, socket.AF_INET6)
                    records["AAAA"] = list(set(addr[4][0] for addr in ips))
                except socket.gaierror:
                    pass

    await asyncio.gather(*[query_record(rt) for rt in record_types])
    return records


async def reverse_lookup(ip: str) -> str:
    """Reverse DNS lookup."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        pass

    # Try dig -x
    try:
        proc = await asyncio.create_subprocess_exec(
            "dig", "+short", "-x", ip,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
        output = stdout.decode("utf-8", errors="replace").strip()
        if output and ";" not in output:
            return output.rstrip(".")
    except (asyncio.TimeoutError, FileNotFoundError):
        pass

    return ""


async def whois_lookup(target: str) -> str:
    """Get WHOIS organization info."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "whois", target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        output = stdout.decode("utf-8", errors="replace")

        # Extract organization
        for pattern in [r"OrgName:\s*(.+)", r"org-name:\s*(.+)",
                       r"Organization:\s*(.+)", r"Registrant Organization:\s*(.+)"]:
            match = re.search(pattern, output, re.IGNORECASE)
            if match:
                return match.group(1).strip()
    except (asyncio.TimeoutError, FileNotFoundError):
        pass
    return ""


async def resolve_target(target: str, do_geo: bool = True, do_whois: bool = False) -> ResolvedTarget:
    """Resolve any target (IPv4, IPv6, domain, CIDR) with optional geolocation.

    Args:
        target: IP address, hostname, or CIDR range
        do_geo: Perform geolocation lookup
        do_whois: Perform WHOIS lookup
    """
    start = time.time()
    result = ResolvedTarget(original=target)

    # Strip protocol prefixes
    target = re.sub(r"^https?://", "", target).rstrip("/").split("/")[0]
    # Strip port
    if ":" in target and not _is_ipv6(target):
        target = target.rsplit(":", 1)[0]

    # Classify target type
    if _is_cidr(target):
        result.target_type = "cidr"
        base_ip = target.split("/")[0]
        if _is_ipv4(base_ip):
            result.ipv4_addresses = [base_ip]
        elif _is_ipv6(base_ip):
            result.ipv6_addresses = [base_ip]

    elif _is_ipv4(target):
        result.target_type = "ipv4"
        result.ipv4_addresses = [target]
        # Reverse lookup
        result.reverse_dns = await reverse_lookup(target)
        if result.reverse_dns:
            result.hostname = result.reverse_dns

    elif _is_ipv6(target):
        result.target_type = "ipv6"
        result.ipv6_addresses = [target]
        result.reverse_dns = await reverse_lookup(target)
        if result.reverse_dns:
            result.hostname = result.reverse_dns

    else:
        # Treat as domain
        result.target_type = "domain"
        result.domain = target

        # Full DNS resolution
        dns_records = await resolve_dns(target)

        if "A" in dns_records:
            result.ipv4_addresses = dns_records["A"]
        if "AAAA" in dns_records:
            result.ipv6_addresses = dns_records["AAAA"]
        if "CNAME" in dns_records:
            result.cname = dns_records["CNAME"][0]
        if "MX" in dns_records:
            result.mx_records = dns_records["MX"]
        if "NS" in dns_records:
            result.ns_records = dns_records["NS"]
        if "TXT" in dns_records:
            result.txt_records = dns_records["TXT"]

        # Also try socket resolution as fallback
        if not result.ipv4_addresses:
            try:
                addrs = socket.getaddrinfo(target, None, socket.AF_INET)
                result.ipv4_addresses = list(set(a[4][0] for a in addrs))
            except socket.gaierror:
                pass

        if not result.ipv6_addresses:
            try:
                addrs = socket.getaddrinfo(target, None, socket.AF_INET6)
                result.ipv6_addresses = list(set(a[4][0] for a in addrs))
            except socket.gaierror:
                pass

        # Hostname
        try:
            result.hostname = socket.getfqdn(target)
        except Exception:
            result.hostname = target

    # Geolocation
    if do_geo:
        primary_ip = (result.ipv4_addresses[0] if result.ipv4_addresses
                     else result.ipv6_addresses[0] if result.ipv6_addresses
                     else "")
        if primary_ip:
            result.geo = await geolocate_ip(primary_ip)

    # WHOIS
    if do_whois:
        whois_target = (result.ipv4_addresses[0] if result.ipv4_addresses
                       else result.domain or target)
        result.whois_org = await whois_lookup(whois_target)

    result.resolve_time_ms = (time.time() - start) * 1000
    return result


async def batch_resolve(targets: list[str], do_geo: bool = True) -> list[ResolvedTarget]:
    """Resolve multiple targets concurrently."""
    tasks = [resolve_target(t, do_geo=do_geo) for t in targets]
    return await asyncio.gather(*tasks)


if __name__ == "__main__":
    import sys
    targets = sys.argv[1:] if len(sys.argv) > 1 else ["google.com", "8.8.8.8", "2001:4860:4860::8888"]
    results = asyncio.run(batch_resolve(targets))
    for r in results:
        print(r.summary())
