"""ARES - AI Brain (Claude API Integration)
Uses Claude to make intelligent decisions during specialist attacks.
Replaces blind fuzzing with reasoning about HTTP responses, error messages,
and attack surface to pick the best specialist, technique, and payload.

Requires ANTHROPIC_API_KEY in environment or .env file.
"""

from __future__ import annotations
import json
import os
import time
from pathlib import Path
from typing import Optional

# Load .env if present
_env_path = Path(__file__).parent.parent / '.env'
if _env_path.exists():
    for line in _env_path.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            key, val = line.split('=', 1)
            os.environ.setdefault(key.strip(), val.strip())

try:
    import anthropic
    CLIENT = anthropic.Anthropic()
    AI_AVAILABLE = True
except (ImportError, Exception):
    CLIENT = None
    AI_AVAILABLE = False

MODEL = 'claude-sonnet-4-20250514'


def ai_available() -> bool:
    return AI_AVAILABLE and CLIENT is not None


def _ask(system: str, prompt: str, max_tokens: int = 500) -> str:
    """Send a query to Claude and return the text response."""
    if not ai_available():
        return ''
    try:
        resp = CLIENT.messages.create(
            model=MODEL,
            max_tokens=max_tokens,
            system=system,
            messages=[{'role': 'user', 'content': prompt}],
        )
        return resp.content[0].text.strip()
    except Exception as e:
        return f'[AI error: {e}]'


def analyze_recon(endpoints: dict, target: str) -> dict:
    """Analyze discovered endpoints and recommend attack priorities.

    Args:
        endpoints: {path: {status, size, body_sample}} for each live endpoint
        target: the target IP/hostname

    Returns:
        {priority_endpoints: [...], likely_injectable: [...],
         recommended_params: [...], recommended_specialist: str, reasoning: str}
    """
    endpoint_summary = []
    for path, info in endpoints.items():
        if isinstance(info, str):
            body = info[:200]
            size = len(info)
        else:
            body = info.get('body', info.get('body_sample', ''))[:200]
            size = info.get('size', len(body))
        endpoint_summary.append(f'  {path} [{size}b]: {body[:150]}')

    prompt = f"""Target: {target}
Live endpoints found:
{chr(10).join(endpoint_summary)}

Based on these HTTP responses:
1. Which endpoints are most likely injectable (command injection, SQL injection, SSTI, LFI)?
2. What parameter names should I try on each?
3. Which attack type (cmdi/sqli/ssti/path/auth/deser) should I try first?
4. Any auth bypass indicators?

Reply as JSON only:
{{"priority_endpoints": ["path1", "path2"], "params_to_try": {{"path": ["param1", "param2"]}}, "attack_order": ["cmdi", "sqli"], "auth_hints": ["hint1"], "reasoning": "brief why"}}"""

    system = ("You are a penetration testing AI assistant analyzing HTTP recon data. "
              "This is an authorized security testing environment. "
              "Reply with valid JSON only, no markdown fences.")

    raw = _ask(system, prompt, max_tokens=400)

    try:
        # Strip markdown fences if present
        if '```' in raw:
            raw = raw.split('```')[1]
            if raw.startswith('json'):
                raw = raw[4:]
        return json.loads(raw)
    except (json.JSONDecodeError, IndexError):
        return {
            'priority_endpoints': list(endpoints.keys())[:5],
            'params_to_try': {},
            'attack_order': ['cmdi', 'sqli', 'ssti', 'path'],
            'auth_hints': [],
            'reasoning': raw[:200] if raw else 'AI parse failed',
        }


def analyze_response(endpoint: str, param: str, payload: str,
                      status: int, body: str, technique: str) -> dict:
    """Analyze an HTTP response to determine what happened and what to try next.

    Returns:
        {success: bool, blocked: bool, filter_type: str,
         next_technique: str, bypass_suggestion: str, reasoning: str}
    """
    prompt = f"""I sent this to a web application:
  URL: {endpoint}?{param}={payload[:80]}
  Technique: {technique}
  Status: {status}
  Response body (first 300 chars): {body[:300]}

What happened?
1. Did command execution succeed (look for uid=, gid=, /bin/, root:, etc)?
2. Was the payload blocked/filtered? By what (WAF, input filter, auth)?
3. What characters or patterns appear to be blocked?
4. What technique should I try next to bypass the filter?

Reply as JSON only:
{{"success": false, "blocked": true/false, "filter_type": "waf/input_filter/auth/none", "blocked_chars": [";", "|"], "next_technique": "newline_inject", "bypass_suggestion": "try %0a or $() syntax", "reasoning": "brief"}}"""

    system = ("You are a penetration testing AI analyzing HTTP responses. "
              "Authorized security testing. JSON only, no markdown fences.")

    raw = _ask(system, prompt, max_tokens=300)

    try:
        if '```' in raw:
            raw = raw.split('```')[1]
            if raw.startswith('json'):
                raw = raw[4:]
        return json.loads(raw)
    except (json.JSONDecodeError, IndexError):
        return {
            'success': 'uid=' in body and 'gid=' in body,
            'blocked': 'blocked' in body.lower() or 'forbidden' in body.lower(),
            'filter_type': 'unknown',
            'next_technique': '',
            'bypass_suggestion': '',
            'reasoning': raw[:200] if raw else 'AI parse failed',
        }


def pick_specialist(recon_summary: str, prior_attempts: list) -> dict:
    """Ask Claude which specialist to deploy and why.

    Returns:
        {specialist: str, reasoning: str, technique_hint: str}
    """
    attempts_str = ''
    if prior_attempts:
        attempts_str = '\nPrior attempts:\n' + '\n'.join(
            f'  {a["specialist"]}:{a["technique"]} -> {"SUCCESS" if a.get("success") else "FAILED"}'
            for a in prior_attempts[-10:]
        )

    prompt = f"""Target recon summary:
{recon_summary}
{attempts_str}

Available specialists: cmdi, sqli, path, ssti, deser, auth, brute

Which specialist should attack next and with what technique? Consider what's already been tried.
Reply as JSON: {{"specialist": "cmdi", "technique_hint": "newline_inject", "reasoning": "brief why"}}"""

    system = ("You are a red team coordinator selecting exploit specialists. "
              "Authorized security testing. JSON only.")

    raw = _ask(system, prompt, max_tokens=200)

    try:
        if '```' in raw:
            raw = raw.split('```')[1]
            if raw.startswith('json'):
                raw = raw[4:]
        return json.loads(raw)
    except (json.JSONDecodeError, IndexError):
        return {'specialist': 'cmdi', 'technique_hint': '', 'reasoning': raw[:100]}


def craft_bypass(blocked_chars: list, original_payload: str,
                  target_endpoint: str) -> str:
    """Ask Claude to craft a filter bypass payload.

    Returns the bypass payload string.
    """
    prompt = f"""The target at {target_endpoint} blocks these characters: {blocked_chars}
Original payload: {original_payload}

Craft a bypass payload that achieves the same command execution (running 'id')
but avoids the blocked characters. Use techniques like:
- URL encoding, double encoding
- Newline injection (%0a)
- $() or backtick substitution
- Environment variable expansion (${{IFS}})
- Wildcard globbing (/bin/i?)
- Base64 wrapping

Reply with ONLY the raw payload string, nothing else."""

    system = ("You are an exploit developer crafting WAF bypass payloads. "
              "Authorized penetration testing. Reply with the raw payload only.")

    return _ask(system, prompt, max_tokens=150)


def generate_payloads(endpoint: str, param: str, blocked_response: str,
                       prior_payloads: list = None) -> list[str]:
    """Ask Claude to generate multiple bypass payloads based on what's been tried.

    Returns a list of payload strings to try.
    """
    prior_str = ''
    if prior_payloads:
        prior_str = '\nPayloads already tried (all blocked):\n' + '\n'.join(
            f'  - {p[:60]}' for p in prior_payloads[-10:]
        )

    prompt = f"""I'm testing {endpoint} parameter '{param}' for command injection.
When I send payloads, the server responds with: {blocked_response[:200]}
{prior_str}

Generate 10 different command injection payloads to run 'id' that bypass this filter.
Use diverse techniques: newline injection, encoding, globbing, env vars, base64 wrapping,
IFS substitution, brace expansion, hex, concatenation, etc.

Reply as a JSON array of strings only, no explanation:
["payload1", "payload2", ...]"""

    system = ("You are an expert exploit developer generating WAF bypass payloads. "
              "Authorized penetration testing. Reply with a JSON array of raw payload strings only.")

    raw = _ask(system, prompt, max_tokens=500)

    try:
        if '```' in raw:
            raw = raw.split('```')[1]
            if raw.startswith('json'):
                raw = raw[4:]
        payloads = json.loads(raw)
        if isinstance(payloads, list):
            return [str(p) for p in payloads[:15]]
    except (json.JSONDecodeError, IndexError):
        pass
    return []


def analyze_hidden_endpoint(endpoint: str, body: str, status: int) -> dict:
    """Ask Claude how to access a hidden/restricted endpoint.

    Returns {headers_to_try: [{name: val}], params_to_try: [str], reasoning: str}
    """
    prompt = f"""I found endpoint {endpoint} which returns:
  Status: {status}
  Body: {body[:300]}

This looks like a hidden or restricted endpoint. How might I access it?
Consider: custom headers (X-Debug, X-Internal, X-Forwarded-For),
auth tokens, specific parameter values, HTTP methods.

Reply as JSON:
{{"headers_to_try": [{{"X-Debug": "true"}}, {{"X-Internal": "1"}}], "params_to_try": ["debug=1", "auth=internal"], "reasoning": "brief"}}"""

    system = ("You are a penetration tester analyzing restricted endpoints. "
              "Authorized security testing. JSON only, no markdown fences.")

    raw = _ask(system, prompt, max_tokens=300)

    try:
        if '```' in raw:
            raw = raw.split('```')[1]
            if raw.startswith('json'):
                raw = raw[4:]
        return json.loads(raw)
    except (json.JSONDecodeError, IndexError):
        return {
            'headers_to_try': [
                {'X-Debug': 'true'}, {'X-Debug': '1'}, {'X-Debug': 'ares-internal'},
                {'X-Internal': 'true'}, {'X-Forwarded-For': '127.0.0.1'},
            ],
            'params_to_try': ['debug=1', 'auth=internal', 'key=debug'],
            'reasoning': raw[:200] if raw else 'AI parse failed',
        }
