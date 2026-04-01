"""ARES Red Team - Backup & Config File Scanner
Discovers exposed backup files, config files, source code, database dumps,
and other sensitive files that leak credentials or enable further exploitation.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import re
from dataclasses import dataclass, field
from typing import Optional

from tools.red.web_exploit import _http_request, WebFinding


# Files that indicate credentials, secrets, or exploitable info
SENSITIVE_FILES = [
    # Environment & config
    "/.env", "/.env.bak", "/.env.old", "/.env.production", "/.env.local",
    "/.env.staging", "/.env.dev", "/.env.backup",
    "/config.php", "/config.php.bak", "/config.php.old", "/config.php~",
    "/config.yml", "/config.yaml", "/config.json", "/config.xml",
    "/config.inc.php", "/configuration.php", "/configuration.php.bak",
    "/settings.py", "/settings.py.bak", "/local_settings.py",
    "/application.properties", "/application.yml",
    "/database.yml", "/database.yml.bak",
    "/wp-config.php", "/wp-config.php.bak", "/wp-config.php.old",
    "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.swp",
    "/web.config", "/web.config.bak",
    "/appsettings.json", "/appsettings.Development.json",

    # Git
    "/.git/HEAD", "/.git/config", "/.git/index",
    "/.gitignore", "/.git/logs/HEAD",

    # SVN
    "/.svn/entries", "/.svn/wc.db",

    # IDE/editor files
    "/.vscode/settings.json", "/.idea/workspace.xml",
    "/.DS_Store",

    # Backup directories and files
    "/.backup/", "/.backup/config.php", "/.backup/config.php.bak",
    "/.backup/database.yml", "/.backup/config.yml", "/.backup/.env",
    "/.bak/", "/.old/", "/.save/",
    "/backup.sql", "/backup.sql.gz", "/backup.tar.gz", "/backup.zip",
    "/db.sql", "/db.sql.gz", "/dump.sql", "/database.sql",
    "/backup/", "/backups/", "/bak/", "/old/",
    "/site.tar.gz", "/www.tar.gz", "/html.tar.gz",
    "/public.tar.gz", "/app.tar.gz",

    # Log files
    "/debug.log", "/error.log", "/access.log",
    "/log.txt", "/logs/", "/var/log/",
    "/storage/logs/laravel.log",

    # PHP info/debug
    "/phpinfo.php", "/info.php", "/test.php", "/debug.php",
    "/php_info.php", "/i.php", "/pi.php",

    # Common CMS files
    "/readme.html", "/readme.txt", "/README.md",
    "/license.txt", "/CHANGELOG.md", "/CHANGELOG.txt",
    "/composer.json", "/composer.lock",
    "/package.json", "/package-lock.json", "/yarn.lock",
    "/Gemfile", "/Gemfile.lock",
    "/requirements.txt", "/Pipfile", "/Pipfile.lock",

    # Admin/management
    "/admin/", "/administrator/", "/admin.php",
    "/phpmyadmin/", "/pma/", "/adminer.php",
    "/manager/", "/console/", "/debug/",
    "/_profiler/", "/_debug/",

    # AWS/Cloud
    "/.aws/credentials", "/aws.yml",
    "/firebase.json", "/.firebase/",
    "/terraform.tfstate",

    # Docker
    "/Dockerfile", "/docker-compose.yml", "/docker-compose.yaml",
    "/.dockerenv",

    # CI/CD
    "/.github/workflows/", "/.gitlab-ci.yml",
    "/Jenkinsfile", "/.circleci/config.yml",
    "/.travis.yml",

    # Certificates/Keys
    "/server.key", "/server.pem", "/server.crt",
    "/private.key", "/id_rsa", "/id_ed25519",
    "/.ssh/authorized_keys",

    # Swagger/API docs
    "/swagger.json", "/swagger.yaml", "/openapi.json",
    "/swagger-ui.html", "/api-docs", "/api/docs",
    "/v1/api-docs", "/v2/api-docs",

    # Error pages that leak info
    "/404", "/500", "/trace", "/error",

    # Misc
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/sitemap.xml", "/robots.txt",
    "/humans.txt", "/security.txt", "/.well-known/security.txt",
    "/server-status", "/server-info",
    "/.htaccess", "/.htpasswd",
]

# Patterns in file content that indicate sensitive data
SENSITIVE_PATTERNS = [
    (r"(?:password|passwd|pass|db_pass|db_password|mysql_password)\s*[:=]\s*['\"]?([^'\";,\s]+)", "Password found"),
    (r"(?:api[_-]?key|apikey)\s*[:=]\s*['\"]?(\S+)", "API key found"),
    (r"(?:secret|secret_key|token|auth_token)\s*[:=]\s*['\"]?([^'\";,\s]+)", "Secret/token found"),
    (r"(?:database_url|db_url|dsn)\s*[:=]\s*['\"]?(\S+)", "Database URL found"),
    (r"(?:mysql|postgres|mongodb)://(\S+)", "Database connection string"),
    (r"(?:AWS_ACCESS_KEY_ID|aws_access_key)\s*[:=]\s*['\"]?([A-Z0-9]{20})", "AWS access key"),
    (r"(?:AWS_SECRET_ACCESS_KEY|aws_secret)\s*[:=]\s*['\"]?(\S{40})", "AWS secret key"),
    (r"(?:PRIVATE KEY-----)", "Private key found"),
    (r"(?:ssh-rsa|ssh-ed25519)\s+(\S+)", "SSH public key"),
    (r"(?:Bearer\s+)([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)", "JWT token"),
    (r"(?:admin|root|administrator)\s*[:@/]\s*(\S+)", "Admin credential"),
    (r"ref:\s*refs/heads/(\S+)", "Git branch reference"),
    (r"\[core\]", "Git config"),
    (r"(DB_PASSWORD|DB_PASS|MYSQL_PASSWORD|MONGO_PASSWORD)\s*=\s*(\S+)", "Database password"),
    (r"(SMTP_PASSWORD|MAIL_PASSWORD|EMAIL_PASSWORD)\s*=\s*(\S+)", "Email password"),
    (r"(REDIS_PASSWORD|REDIS_AUTH)\s*=\s*(\S+)", "Redis password"),
]


@dataclass
class SensitiveFile:
    path: str
    status_code: int
    content_length: int
    secrets_found: list[dict] = field(default_factory=list)
    content_preview: str = ""
    severity: str = "info"

    def to_dict(self):
        return {
            "path": self.path, "status": self.status_code,
            "size": self.content_length, "severity": self.severity,
            "secrets": self.secrets_found, "preview": self.content_preview,
        }


async def scan_sensitive_files(target: str, port: int = 80,
                                use_tls: bool = False,
                                concurrency: int = 30) -> list[SensitiveFile]:
    """Scan for exposed sensitive files and extract secrets."""
    found = []
    sem = asyncio.Semaphore(concurrency)

    async def check_file(path: str):
        async with sem:
            status, body, headers = await _http_request(target, port, path, use_tls=use_tls, timeout=3)
            if status not in (200, 301):
                return

            # Skip generic error pages
            if len(body) < 10:
                return
            if any(err in body.lower() for err in ["404 not found", "page not found", "access denied"]):
                return

            sf = SensitiveFile(
                path=path,
                status_code=status,
                content_length=len(body),
                content_preview=body[:300],
            )

            # Scan content for secrets
            for pattern, desc in SENSITIVE_PATTERNS:
                matches = re.findall(pattern, body, re.IGNORECASE)
                for match in matches:
                    value = match if isinstance(match, str) else match[-1]
                    # Filter out obviously fake/placeholder values
                    if len(value) > 3 and value.lower() not in (
                        "xxx", "changeme", "example", "placeholder", "your_",
                        "password", "secret", "change_me", "undefined",
                    ):
                        sf.secrets_found.append({
                            "type": desc,
                            "value": value[:100],
                            "pattern": pattern[:40],
                        })

            # Determine severity
            if sf.secrets_found:
                has_password = any("password" in s["type"].lower() or "key" in s["type"].lower()
                                  for s in sf.secrets_found)
                sf.severity = "critical" if has_password else "high"
            elif any(ext in path for ext in [".sql", ".bak", ".key", ".pem", "id_rsa"]):
                sf.severity = "high"
            elif any(ext in path for ext in [".env", "config", ".git"]):
                sf.severity = "high"
            elif path.endswith((".log", ".txt")):
                sf.severity = "medium"
            else:
                sf.severity = "low"

            found.append(sf)

    tasks = [check_file(p) for p in SENSITIVE_FILES]
    await asyncio.gather(*tasks)

    return sorted(found, key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4))


def backup_scan_summary(files: list[SensitiveFile]) -> str:
    """Generate human-readable scan summary."""
    lines = [
        f"\n{'='*60}",
        f"  ARES SENSITIVE FILE SCAN",
        f"{'='*60}",
        f"  Files found: {len(files)}",
        f"  With secrets: {len([f for f in files if f.secrets_found])}",
        f"{'='*60}",
    ]
    for f in files:
        icon = {"critical": "!!!", "high": "!! ", "medium": "!  ", "low": ".  "}.get(f.severity, "   ")
        lines.append(f"  [{icon}] [{f.status_code}] {f.path} ({f.content_length}B)")
        for s in f.secrets_found:
            lines.append(f"        SECRET: {s['type']}: {s['value'][:60]}")
    lines.append(f"{'='*60}\n")
    return "\n".join(lines)
