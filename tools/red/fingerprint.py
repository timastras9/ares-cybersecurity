"""ARES Red Team - Web Application Fingerprinting
Identifies CMS, frameworks, server software, and technology stack from
HTTP responses, headers, cookies, HTML content, and known paths.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import re
from dataclasses import dataclass, field
from typing import Optional

from tools.red.web_exploit import _http_request


@dataclass
class Fingerprint:
    technology: str       # e.g. "WordPress", "Apache", "PHP"
    category: str         # server, cms, framework, language, waf, cdn, os
    version: str = ""
    confidence: float = 0.0  # 0.0-1.0
    evidence: str = ""
    exploit_service: str = ""  # maps to exploit_db service field

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items() if v}


@dataclass
class FingerprintResult:
    target: str
    technologies: list[Fingerprint] = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    status_code: int = 0
    title: str = ""

    def to_dict(self):
        return {
            "target": self.target,
            "technologies": [t.to_dict() for t in self.technologies],
            "title": self.title,
            "status_code": self.status_code,
        }

    def get_services(self) -> list[str]:
        """Get exploit_db service names for matched technologies."""
        return [t.exploit_service for t in self.technologies if t.exploit_service]

    def summary(self) -> str:
        lines = [
            f"\n{'='*60}",
            f"  ARES FINGERPRINT - {self.target}",
            f"{'='*60}",
        ]
        cats = {}
        for t in sorted(self.technologies, key=lambda x: -x.confidence):
            cats.setdefault(t.category, []).append(t)
        for cat in ["server", "cdn", "waf", "cms", "framework", "language", "os", "other"]:
            if cat not in cats:
                continue
            lines.append(f"\n  [{cat.upper()}]")
            for t in cats[cat]:
                ver = f" {t.version}" if t.version else ""
                conf = f" ({t.confidence*100:.0f}%)"
                lines.append(f"    {t.technology}{ver}{conf}")
                if t.evidence:
                    lines.append(f"      Evidence: {t.evidence[:80]}")
        lines.append(f"\n{'='*60}\n")
        return "\n".join(lines)


# === Header-based fingerprints ===

HEADER_FINGERPRINTS = {
    "server": [
        (r"Apache/?([\d.]*)", "Apache", "server", "apache"),
        (r"nginx/?([\d.]*)", "Nginx", "server", "nginx"),
        (r"Microsoft-IIS/?([\d.]*)", "IIS", "server", "iis"),
        (r"LiteSpeed", "LiteSpeed", "server", "litespeed"),
        (r"openresty/?([\d.]*)", "OpenResty", "server", "nginx"),
        (r"Caddy", "Caddy", "server", ""),
        (r"gunicorn", "Gunicorn", "server", ""),
        (r"Werkzeug/?([\d.]*)", "Werkzeug", "server", "python"),
        (r"Tomcat/?([\d.]*)", "Tomcat", "server", "tomcat"),
        (r"Jetty\(?([\d.]*)", "Jetty", "server", "jetty"),
        (r"Express", "Express.js", "server", "nodejs"),
    ],
    "x-powered-by": [
        (r"PHP/?([\d.]*)", "PHP", "language", "php"),
        (r"ASP\.NET", "ASP.NET", "framework", "aspnet"),
        (r"Express", "Express.js", "framework", "nodejs"),
        (r"Servlet/?([\d.]*)", "Java Servlet", "framework", "tomcat"),
        (r"JSP", "JSP", "framework", "tomcat"),
        (r"Next\.?js", "Next.js", "framework", "nodejs"),
        (r"Phusion Passenger", "Passenger", "server", ""),
        (r"Undertow", "Undertow", "server", "jboss"),
        (r"Kestrel", "Kestrel", "server", "aspnet"),
    ],
    "x-aspnet-version": [
        (r"([\d.]+)", "ASP.NET", "framework", "aspnet"),
    ],
    "x-generator": [
        (r"WordPress\s*([\d.]*)", "WordPress", "cms", "wordpress"),
        (r"Drupal\s*([\d.]*)", "Drupal", "cms", "drupal"),
        (r"Joomla", "Joomla", "cms", "joomla"),
    ],
    "set-cookie": [
        (r"PHPSESSID", "PHP", "language", "php"),
        (r"JSESSIONID", "Java", "language", "tomcat"),
        (r"ASP\.NET_SessionId", "ASP.NET", "framework", "aspnet"),
        (r"ci_session", "CodeIgniter", "framework", "php"),
        (r"laravel_session", "Laravel", "framework", "php"),
        (r"rack\.session", "Ruby/Rack", "framework", "ruby"),
        (r"connect\.sid", "Express.js", "framework", "nodejs"),
        (r"csrftoken", "Django", "framework", "python"),
        (r"_rails_session", "Rails", "framework", "ruby"),
        (r"wordpress_", "WordPress", "cms", "wordpress"),
        (r"wp-settings", "WordPress", "cms", "wordpress"),
        (r"joomla_", "Joomla", "cms", "joomla"),
    ],
    "x-drupal-cache": [
        (r".", "Drupal", "cms", "drupal"),
    ],
    "x-varnish": [
        (r".", "Varnish Cache", "cdn", ""),
    ],
    "x-cache": [
        (r"CloudFront", "CloudFront", "cdn", ""),
        (r"HIT|MISS", "Cache Layer", "cdn", ""),
    ],
    "cf-ray": [
        (r".", "Cloudflare", "cdn", "cloudflare"),
    ],
    "x-sucuri": [
        (r".", "Sucuri WAF", "waf", ""),
    ],
    "x-cdn": [
        (r"Incapsula", "Imperva/Incapsula", "waf", ""),
    ],
}

# === Path-based fingerprints ===

PATH_FINGERPRINTS = [
    # WordPress
    ("/wp-login.php", "WordPress", "cms", "wordpress"),
    ("/wp-content/", "WordPress", "cms", "wordpress"),
    ("/wp-includes/", "WordPress", "cms", "wordpress"),
    ("/wp-json/wp/v2/", "WordPress REST API", "cms", "wordpress"),
    ("/xmlrpc.php", "WordPress XML-RPC", "cms", "wordpress"),
    # Joomla
    ("/administrator/", "Joomla", "cms", "joomla"),
    ("/components/com_content/", "Joomla", "cms", "joomla"),
    ("/media/jui/", "Joomla", "cms", "joomla"),
    # Drupal
    ("/core/misc/drupal.js", "Drupal", "cms", "drupal"),
    ("/sites/default/", "Drupal", "cms", "drupal"),
    ("/user/login", "Drupal", "cms", "drupal"),
    # Django
    ("/admin/login/", "Django Admin", "framework", "python"),
    ("/static/admin/", "Django", "framework", "python"),
    # Rails
    ("/rails/info/", "Rails", "framework", "ruby"),
    # Spring
    ("/actuator/health", "Spring Boot Actuator", "framework", "spring"),
    ("/actuator/info", "Spring Boot Actuator", "framework", "spring"),
    ("/actuator/env", "Spring Boot Actuator", "framework", "spring"),
    # Jenkins
    ("/login", "Jenkins", "cms", "jenkins"),
    ("/jnlpJars/jenkins-cli.jar", "Jenkins", "cms", "jenkins"),
    # GitLab
    ("/users/sign_in", "GitLab", "cms", "gitlab"),
    ("/-/health", "GitLab", "cms", "gitlab"),
    # Confluence
    ("/login.action", "Confluence", "cms", "confluence"),
    ("/rest/api/content", "Confluence API", "cms", "confluence"),
    # Grafana
    ("/api/health", "Grafana", "cms", "grafana"),
    ("/login", "Login Page", "other", ""),
    # Tomcat
    ("/manager/html", "Tomcat Manager", "server", "tomcat"),
    ("/host-manager/html", "Tomcat Host Manager", "server", "tomcat"),
    # phpMyAdmin
    ("/phpmyadmin/", "phpMyAdmin", "other", "php"),
    ("/pma/", "phpMyAdmin", "other", "php"),
    # Elasticsearch
    ("/_cat/health", "Elasticsearch", "other", "elasticsearch"),
    ("/_cluster/health", "Elasticsearch", "other", "elasticsearch"),
    # Kubernetes
    ("/api/v1/namespaces", "Kubernetes API", "other", "kubernetes"),
    ("/healthz", "Kubernetes Health", "other", "kubernetes"),
]

# === HTML content fingerprints ===

HTML_FINGERPRINTS = [
    (r'<meta\s+name="generator"\s+content="WordPress\s*([\d.]*)"', "WordPress", "cms", "wordpress"),
    (r'<meta\s+name="generator"\s+content="Joomla', "Joomla", "cms", "joomla"),
    (r'<meta\s+name="generator"\s+content="Drupal\s*([\d.]*)"', "Drupal", "cms", "drupal"),
    (r'wp-content/themes/', "WordPress", "cms", "wordpress"),
    (r'wp-content/plugins/', "WordPress", "cms", "wordpress"),
    (r'/sites/all/themes/', "Drupal", "cms", "drupal"),
    (r'Powered by.*?WordPress', "WordPress", "cms", "wordpress"),
    (r'Powered by.*?Joomla', "Joomla", "cms", "joomla"),
    (r'csrfmiddlewaretoken', "Django", "framework", "python"),
    (r'__VIEWSTATE', "ASP.NET WebForms", "framework", "aspnet"),
    (r'_token.*?laravel', "Laravel", "framework", "php"),
    (r'data-drupal-', "Drupal", "cms", "drupal"),
    (r'X-Jenkins|Hudson-', "Jenkins", "cms", "jenkins"),
    (r'confluence', "Confluence", "cms", "confluence"),
    (r'grafana', "Grafana", "cms", "grafana"),
    (r'react|React\.createElement|__NEXT_DATA__', "React", "framework", "nodejs"),
    (r'ng-app|angular', "Angular", "framework", "nodejs"),
    (r'vue\.js|v-bind|v-model', "Vue.js", "framework", "nodejs"),
    (r'data-turbo|turbo-frame', "Hotwire/Turbo", "framework", "ruby"),
    (r'phpmyadmin', "phpMyAdmin", "other", "php"),
]


async def fingerprint_target(target: str, port: int = 80,
                              use_tls: bool = False) -> FingerprintResult:
    """Full technology fingerprint of a web target."""
    result = FingerprintResult(target=target)
    seen = set()  # Avoid duplicate detections

    # Phase 1: Fetch homepage and analyze headers + content
    status, body, headers = await _http_request(target, port, "/", use_tls=use_tls, timeout=5)
    result.status_code = status
    result.headers = headers

    # Extract title
    title_match = re.search(r'<title>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
    if title_match:
        result.title = title_match.group(1).strip()[:100]

    # Phase 2: Header analysis
    for header_name, patterns in HEADER_FINGERPRINTS.items():
        header_val = headers.get(header_name, "")
        if not header_val:
            continue
        for pattern, tech, category, exploit_svc in patterns:
            match = re.search(pattern, header_val, re.IGNORECASE)
            if match:
                key = f"{tech}:{category}"
                if key not in seen:
                    seen.add(key)
                    version = match.group(1) if match.lastindex and match.lastindex >= 1 else ""
                    result.technologies.append(Fingerprint(
                        technology=tech, category=category, version=version,
                        confidence=0.9, evidence=f"Header {header_name}: {header_val[:80]}",
                        exploit_service=exploit_svc,
                    ))

    # Phase 3: HTML content analysis
    for pattern, tech, category, exploit_svc in HTML_FINGERPRINTS:
        match = re.search(pattern, body, re.IGNORECASE)
        if match:
            key = f"{tech}:{category}"
            if key not in seen:
                seen.add(key)
                version = match.group(1) if match.lastindex and match.lastindex >= 1 else ""
                result.technologies.append(Fingerprint(
                    technology=tech, category=category, version=version,
                    confidence=0.7, evidence=f"HTML match: {match.group(0)[:60]}",
                    exploit_service=exploit_svc,
                ))

    # Phase 4: Path probing (concurrent)
    sem = asyncio.Semaphore(20)

    async def probe_path(path, tech, category, exploit_svc):
        async with sem:
            s, b, h = await _http_request(target, port, path, use_tls=use_tls, timeout=3)
            if s in (200, 301, 302, 401, 403):
                key = f"{tech}:{category}"
                if key not in seen:
                    seen.add(key)
                    result.technologies.append(Fingerprint(
                        technology=tech, category=category,
                        confidence=0.85 if s == 200 else 0.5,
                        evidence=f"[{s}] {path}",
                        exploit_service=exploit_svc,
                    ))

    await asyncio.gather(*[probe_path(p, t, c, e) for p, t, c, e in PATH_FINGERPRINTS])

    # Phase 5: OS detection from headers
    server_header = headers.get("server", "").lower()
    if "ubuntu" in server_header or "debian" in server_header:
        result.technologies.append(Fingerprint("Ubuntu/Debian", "os", confidence=0.8, evidence=server_header[:60]))
    elif "centos" in server_header or "red hat" in server_header:
        result.technologies.append(Fingerprint("CentOS/RHEL", "os", confidence=0.8, evidence=server_header[:60]))
    elif "win" in server_header.lower() or "iis" in server_header.lower():
        result.technologies.append(Fingerprint("Windows", "os", confidence=0.8, evidence=server_header[:60]))
    elif "amazon" in server_header:
        result.technologies.append(Fingerprint("Amazon Linux", "os", confidence=0.7, evidence=server_header[:60]))

    # Sort by confidence
    result.technologies.sort(key=lambda t: -t.confidence)
    return result
