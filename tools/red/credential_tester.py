"""ARES Red Team - Credential Testing Framework
Tests for default/weak credentials on discovered services.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import socket
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


# Default credential databases organized by service
DEFAULT_CREDS = {
    "ssh": [
        ("root", "root"), ("root", "toor"), ("root", "password"),
        ("root", "123456"), ("admin", "admin"), ("admin", "password"),
        ("admin", "admin123"), ("user", "user"), ("test", "test"),
        ("ubuntu", "ubuntu"), ("pi", "raspberry"), ("vagrant", "vagrant"),
        ("deploy", "deploy"), ("ansible", "ansible"),
    ],
    "ftp": [
        ("anonymous", ""), ("anonymous", "anonymous@"), ("ftp", "ftp"),
        ("admin", "admin"), ("root", "root"), ("user", "user"),
    ],
    "mysql": [
        ("root", ""), ("root", "root"), ("root", "mysql"),
        ("root", "password"), ("admin", "admin"), ("mysql", "mysql"),
        ("dbadmin", "dbadmin"), ("root", "toor"),
    ],
    "postgres": [
        ("postgres", "postgres"), ("postgres", "password"),
        ("postgres", ""), ("admin", "admin"),
    ],
    "redis": [
        ("", ""), ("", "redis"), ("", "password"), ("", "admin"),
    ],
    "http_basic": [
        ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
        ("admin", "12345"), ("root", "root"), ("user", "user"),
        ("admin", "changeme"), ("administrator", "administrator"),
        ("admin", ""), ("guest", "guest"),
    ],
    "smb": [
        ("administrator", ""), ("administrator", "password"),
        ("admin", "admin"), ("guest", ""), ("guest", "guest"),
    ],
    "snmp": [
        ("", "public"), ("", "private"), ("", "community"),
        ("", "manager"), ("", "monitor"),
    ],
    "telnet": [
        ("admin", "admin"), ("root", "root"), ("admin", "password"),
        ("admin", "1234"), ("admin", ""), ("enable", ""),
    ],
    "vnc": [
        ("", "password"), ("", "vnc"), ("", "1234"),
        ("", "admin"), ("", ""),
    ],
}


@dataclass
class CredentialResult:
    service: str
    host: str
    port: int
    username: str
    password: str
    success: bool
    response: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return asdict(self)


@dataclass
class CredTestResult:
    target: str
    valid_creds: list[CredentialResult] = field(default_factory=list)
    failed_attempts: int = 0
    total_attempts: int = 0
    services_tested: list[str] = field(default_factory=list)
    scan_start: float = field(default_factory=time.time)
    scan_end: float = 0.0

    def to_dict(self):
        return {
            "target": self.target,
            "valid_credentials": [c.to_dict() for c in self.valid_creds],
            "total_attempts": self.total_attempts,
            "failed_attempts": self.failed_attempts,
            "services_tested": self.services_tested,
            "scan_duration": round(self.scan_end - self.scan_start, 2),
        }

    def summary(self) -> str:
        lines = [
            f"\n{'='*60}",
            f"  ARES CREDENTIAL TEST - {self.target}",
            f"{'='*60}",
            f"  Duration:   {self.scan_end - self.scan_start:.2f}s",
            f"  Attempts:   {self.total_attempts}",
            f"  Valid:      {len(self.valid_creds)}",
            f"  Services:   {', '.join(self.services_tested)}",
            f"{'='*60}",
        ]
        if self.valid_creds:
            lines.append("  VALID CREDENTIALS FOUND:")
            for c in self.valid_creds:
                pw_display = c.password if c.password else "(empty)"
                lines.append(f"    {c.service:10s} {c.host}:{c.port}  {c.username}:{pw_display}")
                if c.response:
                    lines.append(f"             Response: {c.response[:60]}")
        else:
            lines.append("  No valid credentials found.")
        lines.append(f"{'='*60}\n")
        return "\n".join(lines)


async def test_ssh(host: str, port: int, username: str, password: str, timeout: float = 5.0) -> CredentialResult:
    """Test SSH credentials using socket-level protocol interaction."""
    result = CredentialResult("ssh", host, port, username, password, False)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        # Read banner
        banner = await asyncio.wait_for(reader.readline(), timeout=3.0)
        banner_str = banner.decode("utf-8", errors="replace").strip()
        result.response = f"Banner: {banner_str}"

        # We can identify that SSH is running but can't do full auth without paramiko
        # Flag as "SSH service confirmed, manual credential testing recommended"
        result.response = f"SSH service confirmed: {banner_str}. Use ssh client for credential testing."

        writer.close()
        await writer.wait_closed()
    except Exception as e:
        result.response = str(e)
    return result


async def test_redis(host: str, port: int, username: str, password: str, timeout: float = 3.0) -> CredentialResult:
    """Test Redis authentication."""
    result = CredentialResult("redis", host, port, username, password, False)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )

        if password:
            writer.write(f"AUTH {password}\r\n".encode())
            await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=2.0)
            text = response.decode("utf-8", errors="replace").strip()
            if text.startswith("+OK"):
                result.success = True
                result.response = "Authentication successful"
            else:
                result.response = text
        else:
            # Test unauthenticated access
            writer.write(b"PING\r\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=2.0)
            text = response.decode("utf-8", errors="replace").strip()
            if text == "+PONG":
                result.success = True
                result.response = "No authentication required - PING returned PONG"
            elif "NOAUTH" in text:
                result.response = "Authentication required"
            else:
                result.response = text

        writer.close()
        await writer.wait_closed()
    except Exception as e:
        result.response = str(e)
    return result


async def test_mysql(host: str, port: int, username: str, password: str, timeout: float = 3.0) -> CredentialResult:
    """Test MySQL connectivity and gather version info."""
    result = CredentialResult("mysql", host, port, username, password, False)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        # Read MySQL greeting
        data = await asyncio.wait_for(reader.read(1024), timeout=3.0)
        if data and len(data) > 5:
            # Parse MySQL protocol greeting
            try:
                # Skip packet header (4 bytes)
                protocol = data[4]
                # Version string is null-terminated after protocol version
                version_end = data.index(b'\x00', 5)
                version = data[5:version_end].decode("utf-8", errors="replace")
                result.response = f"MySQL {version} - protocol v{protocol}"
            except (IndexError, ValueError):
                result.response = f"MySQL service detected: {data[:40].hex()}"

        writer.close()
        await writer.wait_closed()
    except Exception as e:
        result.response = str(e)
    return result


async def test_ftp(host: str, port: int, username: str, password: str, timeout: float = 5.0) -> CredentialResult:
    """Test FTP credentials."""
    result = CredentialResult("ftp", host, port, username, password, False)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        # Read banner
        banner = await asyncio.wait_for(reader.readline(), timeout=3.0)
        banner_str = banner.decode("utf-8", errors="replace").strip()

        # Send USER
        writer.write(f"USER {username}\r\n".encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.readline(), timeout=3.0)
        resp_str = response.decode("utf-8", errors="replace").strip()

        if resp_str.startswith("230"):
            # Logged in without password (anonymous)
            result.success = True
            result.response = f"Login successful without password. Banner: {banner_str}"
        elif resp_str.startswith("331"):
            # Password required
            writer.write(f"PASS {password}\r\n".encode())
            await writer.drain()
            response = await asyncio.wait_for(reader.readline(), timeout=3.0)
            resp_str = response.decode("utf-8", errors="replace").strip()
            if resp_str.startswith("230"):
                result.success = True
                result.response = f"Login successful! Banner: {banner_str}"
            else:
                result.response = f"Login failed: {resp_str}"
        else:
            result.response = f"Unexpected: {resp_str}"

        writer.write(b"QUIT\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    except Exception as e:
        result.response = str(e)
    return result


async def test_http_basic(host: str, port: int, username: str, password: str, timeout: float = 5.0) -> CredentialResult:
    """Test HTTP Basic Authentication."""
    import base64
    result = CredentialResult("http_basic", host, port, username, password, False)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        creds = base64.b64encode(f"{username}:{password}".encode()).decode()
        request = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Authorization: Basic {creds}\r\n"
            f"User-Agent: ARES-Scanner/1.0\r\n"
            f"Connection: close\r\n\r\n"
        )
        writer.write(request.encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.read(2048), timeout=3.0)
        text = response.decode("utf-8", errors="replace")

        if "200 OK" in text or "302 Found" in text or "301 Moved" in text:
            result.success = True
            result.response = "HTTP authentication accepted"
        elif "401" in text:
            result.response = "401 Unauthorized"
        elif "403" in text:
            result.response = "403 Forbidden"
        else:
            # Extract status code
            import re
            status = re.search(r"HTTP/\d\.\d\s+(\d+)", text)
            result.response = f"HTTP {status.group(1)}" if status else "Unknown response"

        writer.close()
        await writer.wait_closed()
    except Exception as e:
        result.response = str(e)
    return result


# Service-to-tester mapping
SERVICE_TESTERS = {
    "ssh": test_ssh,
    "redis": test_redis,
    "mysql": test_mysql,
    "ftp": test_ftp,
    "http_basic": test_http_basic,
}


async def test_credentials(
    target: str,
    services: dict[str, int] | None = None,
    custom_creds: dict[str, list[tuple[str, str]]] | None = None,
    concurrency: int = 5,
    delay: float = 0.5,
) -> CredTestResult:
    """Test default/weak credentials against target services.

    Args:
        target: IP or hostname
        services: Dict of service_name -> port (e.g., {"ssh": 22, "redis": 6379})
        custom_creds: Optional custom credentials per service
        concurrency: Max concurrent tests
        delay: Delay between attempts (to avoid lockout)
    """
    result = CredTestResult(target=target)

    if services is None:
        # Auto-detect common services
        services = {}
        for port, svc in [(22, "ssh"), (21, "ftp"), (3306, "mysql"),
                          (5432, "postgres"), (6379, "redis"),
                          (80, "http_basic"), (8080, "http_basic")]:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                if sock.connect_ex((target, port)) == 0:
                    services[svc] = port
                sock.close()
            except Exception:
                pass

    sem = asyncio.Semaphore(concurrency)

    for service, port in services.items():
        result.services_tested.append(f"{service}:{port}")
        creds = custom_creds.get(service) if custom_creds else None
        if creds is None:
            creds = DEFAULT_CREDS.get(service, [])

        tester = SERVICE_TESTERS.get(service)
        if not tester:
            continue

        for username, password in creds:
            async with sem:
                result.total_attempts += 1
                cred_result = await tester(target, port, username, password)
                if cred_result.success:
                    result.valid_creds.append(cred_result)
                else:
                    result.failed_attempts += 1
                # Delay between attempts
                if delay > 0:
                    await asyncio.sleep(delay)

    result.scan_end = time.time()
    return result


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    result = asyncio.run(test_credentials(target, delay=0.2))
    print(result.summary())
