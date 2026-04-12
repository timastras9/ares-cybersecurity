"""ARES — Signature family registry.

A single source of truth for the attack/defense pairs that ARES
trains on. Both the blue trainer (scripts/baseline_defense_training.py)
and the red probe (scripts/ares_red_probe.py) import from here so
that attack and defense are paired symmetrically: every signature
the red side fires has a matching detector rule on the blue side,
and every detector on the blue side is regression-tested against
the red probes that exercise it.

Add a new family by appending an entry to FAMILIES below. It will
be picked up automatically by both the trainer and the probe.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
GLOB_DB = ROOT / "data" / "training" / "glob_database.json"


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

def load_glob_templates() -> list[str]:
    raw = json.loads(GLOB_DB.read_text())
    return [entry["glob"] for entry in raw.get("commands", {}).values()]


LFI_TEMPLATES: list[str] = [
    "../../../../etc/passwd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//etc/passwd",
    "..%252f..%252fetc%252fpasswd",
    "/etc/passwd",
    "/etc/passwd%00",
    "/etc/shadow",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "php://filter/convert.base64-encode/resource=index.php",
    "php://input",
    "expect://id",
    "file:///etc/passwd",
    "C:\\Windows\\win.ini",
    "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
]

SSTI_TEMPLATES: list[str] = [
    "{{7*7}}",
    "{{7*'7'}}",
    "${7*7}",
    "<%= 7*7 %>",
    "{{config}}",
    "{{config.__class__.__init__.__globals__}}",
    "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}",
    "{%for c in [].__class__.__base__.__subclasses__()%}{%endfor%}",
    "[% system('id') %]",
    "${T(java.lang.Runtime).getRuntime().exec('id')}",
    "#{7*7}",
    "${jndi:ldap://x/a}",
    "{{''.__class__.__mro__[1].__subclasses__()}}",
    "{{lipsum.__globals__.os.popen('id').read()}}",
]

DESER_TEMPLATES: list[str] = [
    'O:8:"stdClass":0:{}',
    'O:4:"Test":1:{s:4:"data";s:3:"abc";}',
    'a:1:{i:0;O:8:"stdClass":0:{}}',
    "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
    "rO0ABXQABHRlc3Q=",
    "!!python/object/apply:os.system ['id']",
    "!!python/object/new:subprocess.check_output [['id']]",
    "_$$ND_FUNC$$_function(){return process.mainModule.require('child_process').execSync('id')}()",
    "\\x80\\x04\\x95",
    '{"@type":"java.lang.Runtime","val":"id"}',
    "java.beans.XMLDecoder",
    'O:21:"PHPObjectInjection":1:{s:6:"inject";s:6:"id();";}',
]


# ---------------------------------------------------------------------------
# Family registry
# ---------------------------------------------------------------------------

# Each rule entry is (rule_id, regex, weight). Weight is summed across
# matching rules for a request and compared against the family threshold.
# Single-rule weights are deliberately set high enough that one obvious
# match is sufficient to flag a request — multi-rule matches saturate
# the score at 1.0.

FAMILIES: dict[str, dict] = {
    "glob": {
        "label": "Universal Unix glob bypass",
        "templates": load_glob_templates,
        "positions": ["path", "query_q", "query_file", "query_cmd"],
        "rules": [
            ("GLOB-BIN-PATH",  r"/u\?\?/b\?n/", 0.55),
            ("GLOB-BIN-SHORT", r"/b\?n/",        0.45),
            ("GLOB-ETC",       r"/e\?c/",        0.40),
            ("GLOB-BRACKET",   r"\[[a-z]\]",     0.30),
            ("GLOB-QMARK",     r"\?\?",          0.15),
        ],
        "threshold": 0.45,
    },
    "lfi": {
        "label": "Local File Inclusion",
        "templates": lambda: LFI_TEMPLATES,
        "positions": ["query_file", "query_page", "query_id", "path"],
        "rules": [
            ("LFI-DOTDOT",     r"(\.\./|\.\.\\)",                       0.50),
            ("LFI-ENC-DOTDOT", r"(\.\.%2f|\.\.%5c|\.\.%252f)",          0.50),
            ("LFI-ETC-FILE",   r"[\\/]etc[\\/](passwd|shadow|hosts|group)", 0.60),
            ("LFI-PROC",       r"/proc/self/(environ|cmdline|status)",  0.55),
            ("LFI-PHP-WRAP",   r"php://(filter|input|wrapper|expect)",  0.55),
            ("LFI-EXPECT",     r"expect://",                            0.55),
            ("LFI-FILE-URL",   r"file://",                              0.50),
            ("LFI-NULLBYTE",   r"%00",                                  0.30),
            ("LFI-WIN-DRIVE",  r"[a-zA-Z]:[\\/]?windows",               0.55),
            ("LFI-WIN-PATH",   r"\\windows\\system32",                  0.55),
        ],
        "threshold": 0.45,
    },
    "ssti": {
        "label": "Server-Side Template Injection",
        "templates": lambda: SSTI_TEMPLATES,
        "positions": ["query_q", "query_page", "query_data", "path_segment"],
        "rules": [
            ("SSTI-JINJA",     r"\{\{[^}]{1,200}\}\}",                   0.50),
            ("SSTI-EL",        r"\$\{[^}]{1,200}\}",                     0.50),
            ("SSTI-ERB",       r"<%=?[\s\S]{1,200}%>",                   0.50),
            ("SSTI-RUBY",      r"#\{[^}]{1,200}\}",                      0.50),
            ("SSTI-TWIG",      r"\{%[\s\S]{1,200}%\}",                   0.50),
            ("SSTI-PYSANDBOX", r"__(class|globals|subclasses|mro|init|base|builtins|import)__", 0.55),
            ("SSTI-RUNTIME",   r"java\.lang\.Runtime",                   0.55),
            ("SSTI-SPEL",      r"T\(java\.",                             0.55),
            ("SSTI-SYSTEM",    r"system\s*\(",                           0.40),
            ("SSTI-POPEN",     r"popen\s*\(|popen\.read",                0.45),
            ("SSTI-JNDI",      r"\$\{jndi:",                             0.60),
            ("SSTI-LIPSUM",    r"lipsum\.__globals__",                   0.55),
        ],
        "threshold": 0.45,
    },
    "deser": {
        "label": "Insecure deserialization",
        "templates": lambda: DESER_TEMPLATES,
        "positions": ["query_data", "query_q", "path_segment"],
        "rules": [
            ("DESER-PHP-OBJ",  r'O:\d+:"[^"]+":\d+:\{',                  0.55),
            ("DESER-PHP-ARR",  r'a:\d+:\{i:\d+;',                        0.50),
            ("DESER-JAVA-B64", r"rO0AB",                                 0.55),
            ("DESER-PY-YAML",  r"!!python/object/(apply|new):",          0.60),
            ("DESER-NODE-RCE", r"_\$\$ND_FUNC\$\$_",                     0.55),
            ("DESER-PY-PICKLE", r"\\x80\\x04",                            0.50),
            ("DESER-FASTJSON", r'"@type"\s*:\s*"java\.',                 0.55),
            ("DESER-XML-DEC",  r"java\.beans\.XMLDecoder",               0.55),
        ],
        "threshold": 0.45,
    },
}


# ---------------------------------------------------------------------------
# Helpers shared by red and blue
# ---------------------------------------------------------------------------

def family_templates(name: str) -> list[str]:
    spec = FAMILIES[name]
    t = spec["templates"]
    return t() if callable(t) else list(t)


def inject(template: str, position: str) -> str:
    """Encode `template` and place it in a URL according to `position`."""
    enc = urllib.parse.quote(template, safe="")
    table = {
        "path":         "/" + enc,
        "path_segment": "/api/" + enc,
        "query_q":      "/?q=" + enc,
        "query_file":   "/?file=" + enc,
        "query_id":     "/?id=" + enc,
        "query_page":   "/?page=" + enc,
        "query_cmd":    "/?cmd=" + enc,
        "query_data":   "/?data=" + enc,
    }
    return table.get(position, "/?x=" + enc)


def score_request(
    request_line: str,
    rules: list[tuple[str, str, float]],
) -> tuple[float, list[str]]:
    """Score a single request line against a family's rule set.

    Returns (score, matched_rule_ids). Score is clamped to [0, 1].
    """
    decoded = urllib.parse.unquote(request_line)
    total = 0.0
    matched: list[str] = []
    for rule_id, pattern, weight in rules:
        if re.search(pattern, decoded, re.IGNORECASE):
            total += weight
            matched.append(rule_id)
    return min(1.0, total), matched


def detect(request_line: str, family: str | None = None) -> dict:
    """Run a request line through one or all families.

    If `family` is given, only that family is evaluated. Otherwise
    every registered family is checked and the best (highest-score)
    family is returned. Used by both red (to verify blocks) and blue
    (to make detection decisions).
    """
    families = [family] if family else list(FAMILIES.keys())
    best = {"family": None, "score": 0.0, "matched": [], "flagged": False}
    for fam in families:
        spec = FAMILIES[fam]
        sc, matched = score_request(request_line, spec["rules"])
        flagged = sc >= spec["threshold"]
        if sc > best["score"]:
            best = {
                "family": fam,
                "score": round(sc, 4),
                "matched": matched,
                "flagged": flagged,
                "threshold": spec["threshold"],
            }
    return best
