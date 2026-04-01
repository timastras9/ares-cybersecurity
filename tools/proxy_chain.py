"""ARES - Proxy Chain Manager
Finds, validates, and chains SOCKS5/HTTP proxies for stealth operations.
All ARES tools can route through the proxy chain to hide operator IP.
"""

from __future__ import annotations
import asyncio
import json
import os
import random
import re
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Proxy:
    host: str
    port: int
    proxy_type: str = "socks5"  # socks5, socks4, http
    country: str = ""
    latency_ms: float = 0.0
    alive: bool = False
    anonymous: bool = False
    last_checked: float = 0.0

    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def url(self) -> str:
        return f"{self.proxy_type}://{self.host}:{self.port}"

    def to_dict(self):
        return {
            "host": self.host, "port": self.port, "type": self.proxy_type,
            "country": self.country, "latency_ms": round(self.latency_ms, 1),
            "alive": self.alive, "anonymous": self.anonymous,
        }


class ProxyChain:
    """Manages proxy chains for stealth operations."""

    def __init__(self):
        self.proxies: list[Proxy] = []
        self.active_chain: list[Proxy] = []
        self.proxy_file = Path("data/proxies.json")
        self.local_proxy_port = 1080  # local SOCKS5 proxy port
        self.local_proxy_proc = None
        self._load_proxies()

    def _load_proxies(self):
        if self.proxy_file.exists():
            try:
                with open(self.proxy_file) as f:
                    data = json.load(f)
                for p in data.get("proxies", []):
                    # Handle field name mismatch (type -> proxy_type)
                    if "type" in p and "proxy_type" not in p:
                        p["proxy_type"] = p.pop("type")
                    # Only pass known fields
                    known = {"host", "port", "proxy_type", "country", "latency_ms", "alive", "anonymous", "last_checked"}
                    clean = {k: v for k, v in p.items() if k in known}
                    self.proxies.append(Proxy(**clean))
            except (json.JSONDecodeError, KeyError, TypeError):
                pass

    def _save_proxies(self):
        self.proxy_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.proxy_file, "w") as f:
            json.dump({"proxies": [p.to_dict() for p in self.proxies],
                       "updated": time.time()}, f, indent=2)

    async def fetch_free_proxies(self) -> list[Proxy]:
        """Fetch free SOCKS5 proxies from public sources."""
        new_proxies = []

        # Source 1: Free proxy list APIs
        sources = [
            ("https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all", "socks5"),
            ("https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/socks5.txt", "socks5"),
            ("https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.list", "socks5"),
        ]

        for url, ptype in sources:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "curl", "-s", "-m", "10", url,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
                text = stdout.decode("utf-8", errors="replace")

                for line in text.strip().splitlines():
                    line = line.strip()
                    match = re.match(r"(\d+\.\d+\.\d+\.\d+):(\d+)", line)
                    if match:
                        proxy = Proxy(
                            host=match.group(1),
                            port=int(match.group(2)),
                            proxy_type=ptype,
                        )
                        if proxy.address() not in {p.address() for p in new_proxies}:
                            new_proxies.append(proxy)
            except (asyncio.TimeoutError, Exception):
                continue

        # Merge with existing
        existing_addrs = {p.address() for p in self.proxies}
        for p in new_proxies:
            if p.address() not in existing_addrs:
                self.proxies.append(p)

        self._save_proxies()
        return new_proxies

    async def validate_proxy(self, proxy: Proxy, timeout: float = 5.0) -> bool:
        """Test if a proxy is alive and working."""
        try:
            start = time.time()

            if proxy.proxy_type == "socks5":
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(proxy.host, proxy.port),
                    timeout=timeout,
                )

                # SOCKS5 handshake
                writer.write(b"\x05\x01\x00")  # version 5, 1 method, no auth
                await writer.drain()
                response = await asyncio.wait_for(reader.read(2), timeout=timeout)

                if len(response) >= 2 and response[0] == 0x05 and response[1] == 0x00:
                    proxy.alive = True
                    proxy.latency_ms = (time.time() - start) * 1000

                    # Test connectivity through proxy - try connecting to a known host
                    # CONNECT to 1.1.1.1:80
                    connect_req = b"\x05\x01\x00\x01"  # ver, connect, reserved, ipv4
                    connect_req += socket.inet_aton("1.1.1.1")  # target IP
                    connect_req += struct.pack(">H", 80)  # target port
                    writer.write(connect_req)
                    await writer.drain()

                    resp = await asyncio.wait_for(reader.read(10), timeout=timeout)
                    if len(resp) >= 2 and resp[1] == 0x00:
                        proxy.anonymous = True  # Successfully tunneled

                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

            proxy.last_checked = time.time()
            return proxy.alive

        except (asyncio.TimeoutError, ConnectionRefusedError, OSError, Exception):
            proxy.alive = False
            proxy.last_checked = time.time()
            return False

    async def validate_all(self, concurrency: int = 50) -> list[Proxy]:
        """Validate all proxies concurrently."""
        sem = asyncio.Semaphore(concurrency)

        async def check(proxy):
            async with sem:
                await self.validate_proxy(proxy)

        await asyncio.gather(*[check(p) for p in self.proxies])
        self._save_proxies()
        return [p for p in self.proxies if p.alive]

    def get_alive(self) -> list[Proxy]:
        """Get all alive proxies sorted by latency."""
        alive = [p for p in self.proxies if p.alive]
        alive.sort(key=lambda p: p.latency_ms)
        return alive

    def get_random_alive(self) -> Optional[Proxy]:
        """Get a random alive proxy."""
        alive = self.get_alive()
        return random.choice(alive) if alive else None

    def build_chain(self, count: int = 1) -> list[Proxy]:
        """Build a proxy chain from alive proxies."""
        alive = self.get_alive()
        if not alive:
            return []
        count = min(count, len(alive))
        self.active_chain = random.sample(alive, count)
        return self.active_chain

    async def start_local_proxy(self, upstream: str = "") -> bool:
        """Start the local Go SOCKS5 proxy for routing ARES traffic."""
        proxy_bin = Path(__file__).parent / "go" / "proxy_bin"
        if not proxy_bin.exists():
            return False

        cmd = [str(proxy_bin), "-port", str(self.local_proxy_port)]
        if upstream:
            cmd.extend(["-upstream", upstream])

        try:
            self.local_proxy_proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.sleep(0.5)
            return self.local_proxy_proc.returncode is None
        except Exception:
            return False

    def stop_local_proxy(self):
        if self.local_proxy_proc:
            self.local_proxy_proc.terminate()
            self.local_proxy_proc = None

    def get_go_scanner_proxy_arg(self) -> list[str]:
        """Get proxy argument for Go port scanner."""
        if self.active_chain:
            proxy = self.active_chain[0]
            return ["--proxy", proxy.url()]
        return []

    def get_status(self) -> dict:
        alive = self.get_alive()
        return {
            "total_proxies": len(self.proxies),
            "alive_proxies": len(alive),
            "active_chain": [p.to_dict() for p in self.active_chain],
            "local_proxy_running": self.local_proxy_proc is not None and self.local_proxy_proc.returncode is None,
            "local_proxy_port": self.local_proxy_port,
            "fastest": alive[0].to_dict() if alive else None,
        }

    def summary(self) -> str:
        alive = self.get_alive()
        lines = [
            f"\n{'='*60}",
            f"  ARES PROXY CHAIN STATUS",
            f"{'='*60}",
            f"  Total Proxies:  {len(self.proxies)}",
            f"  Alive:          {len(alive)}",
            f"  Active Chain:   {len(self.active_chain)}",
        ]
        if self.active_chain:
            lines.append(f"\n  ACTIVE CHAIN:")
            for i, p in enumerate(self.active_chain):
                lines.append(f"    [{i+1}] {p.url()} ({p.latency_ms:.0f}ms) {p.country}")
        if alive:
            lines.append(f"\n  TOP 10 FASTEST:")
            for p in alive[:10]:
                lines.append(f"    {p.url():35s} {p.latency_ms:6.0f}ms  {p.country}")
        lines.append(f"{'='*60}\n")
        return "\n".join(lines)


async def setup_stealth(chain_count: int = 1) -> ProxyChain:
    """Full stealth setup: fetch proxies, validate, build chain."""
    chain = ProxyChain()

    print("  [*] Fetching free SOCKS5 proxies...")
    new = await chain.fetch_free_proxies()
    print(f"  [*] Found {len(new)} new proxies ({len(chain.proxies)} total)")

    print("  [*] Validating proxies...")
    alive = await chain.validate_all(concurrency=100)
    print(f"  [*] {len(alive)} alive proxies")

    if alive:
        selected = chain.build_chain(chain_count)
        print(f"  [*] Chain built: {' -> '.join(p.url() for p in selected)}")
    else:
        print("  [!] No alive proxies found — operating without proxy")

    return chain
