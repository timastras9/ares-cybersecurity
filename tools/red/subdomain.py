"""ARES Red Team - Subdomain Enumeration
Discovers subdomains via DNS brute force, certificate transparency, and DNS records.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import json
import re
import socket
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Subdomain:
    name: str
    ip: str = ""
    alive: bool = False
    http_status: int = 0
    title: str = ""

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items() if v}


COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "beta", "app", "portal", "blog", "shop", "store", "cms", "cdn",
    "static", "assets", "img", "images", "media", "files", "docs",
    "wiki", "help", "support", "status", "monitor", "dashboard",
    "login", "auth", "sso", "oauth", "vpn", "remote", "gateway",
    "proxy", "ns1", "ns2", "dns", "mx", "smtp", "pop", "imap",
    "webmail", "exchange", "owa", "autodiscover", "cpanel", "whm",
    "plesk", "panel", "manage", "manager", "control",
    "db", "database", "mysql", "postgres", "redis", "mongo", "elastic",
    "git", "gitlab", "github", "bitbucket", "svn", "repo",
    "jenkins", "ci", "cd", "build", "deploy", "release",
    "grafana", "kibana", "prometheus", "nagios", "zabbix",
    "vault", "consul", "docker", "k8s", "kubernetes", "rancher",
    "jira", "confluence", "slack", "teams", "zoom",
    "s3", "storage", "backup", "archive",
    "internal", "intranet", "private", "corp", "office",
    "staging", "stage", "uat", "qa", "preprod", "pre",
    "demo", "sandbox", "lab", "testing",
    "m", "mobile", "wap",
    "old", "new", "v2", "v3", "legacy",
    "secure", "ssl", "https",
    "web", "web1", "web2", "srv", "server",
    "node1", "node2", "worker", "master",
]


async def dns_resolve(subdomain: str) -> Optional[str]:
    """Resolve a subdomain to IP."""
    try:
        loop = asyncio.get_event_loop()
        result = await loop.getaddrinfo(subdomain, None, socket.AF_INET)
        if result:
            return result[0][4][0]
    except (socket.gaierror, OSError):
        pass
    return None


async def check_http(subdomain: str, ip: str) -> tuple[int, str]:
    """Quick HTTP check for status and title."""
    try:
        from tools.red.web_exploit import _http_request
        status, body, _ = await _http_request(ip, 80, "/",
                                               headers={"Host": subdomain},
                                               timeout=3)
        title = ""
        match = re.search(r'<title>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
        if match:
            title = match.group(1).strip()[:60]
        return status, title
    except Exception:
        return 0, ""


async def enumerate_subdomains(domain: str, concurrency: int = 50,
                                check_alive: bool = True) -> list[Subdomain]:
    """Enumerate subdomains via DNS brute force."""
    found = []
    sem = asyncio.Semaphore(concurrency)

    async def check(prefix: str):
        async with sem:
            subdomain = f"{prefix}.{domain}"
            ip = await dns_resolve(subdomain)
            if ip:
                sd = Subdomain(name=subdomain, ip=ip, alive=True)
                if check_alive:
                    sd.http_status, sd.title = await check_http(subdomain, ip)
                found.append(sd)

    tasks = [check(prefix) for prefix in COMMON_SUBDOMAINS]
    await asyncio.gather(*tasks)

    # Also check certificate transparency logs
    ct_subs = await crt_sh_lookup(domain)
    existing = {s.name for s in found}
    for sub in ct_subs:
        if sub not in existing:
            ip = await dns_resolve(sub)
            if ip:
                sd = Subdomain(name=sub, ip=ip, alive=True)
                if check_alive:
                    sd.http_status, sd.title = await check_http(sub, ip)
                found.append(sd)

    return sorted(found, key=lambda s: s.name)


async def crt_sh_lookup(domain: str) -> list[str]:
    """Query crt.sh certificate transparency logs."""
    subdomains = set()
    try:
        proc = await asyncio.create_subprocess_exec(
            "curl", "-s", f"https://crt.sh/?q=%25.{domain}&output=json",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        data = json.loads(stdout.decode())
        for entry in data:
            name = entry.get("name_value", "")
            for line in name.split("\n"):
                line = line.strip().lower()
                if line.endswith(f".{domain}") or line == domain:
                    if "*" not in line:
                        subdomains.add(line)
    except (json.JSONDecodeError, asyncio.TimeoutError, Exception):
        pass
    return list(subdomains)


def subdomain_summary(subs: list[Subdomain], domain: str) -> str:
    """Generate summary."""
    lines = [
        f"\n{'='*60}",
        f"  ARES SUBDOMAIN ENUMERATION - {domain}",
        f"{'='*60}",
        f"  Found: {len(subs)} subdomains",
        f"{'='*60}",
    ]
    for s in subs:
        status = f"[{s.http_status}]" if s.http_status else "[---]"
        title = f" | {s.title}" if s.title else ""
        lines.append(f"  {s.name:40s} {s.ip:16s} {status}{title}")
    lines.append(f"{'='*60}\n")
    return "\n".join(lines)
