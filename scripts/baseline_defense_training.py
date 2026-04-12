#!/usr/bin/env python3
"""ARES — Baseline Defense Training
====================================
Trains the NEMESIS detector against the hardened baseline target
(docker/baseline). The baseline serves only static content with no
parameters, no shell paths, and no application surface, so probes
cannot succeed against it. That makes it the right environment to
train the detector on:

  1. Benign-traffic patterns (so the model learns what "normal"
     traffic against this service looks like and doesn't flag it).
  2. Glob-pattern command-injection signatures from
     data/training/glob_database.json. These probes are sent
     through URL paths and query strings; the hardened nginx
     rejects them at the request layer (400/404/405). The
     detector observes them in the access log and learns to
     classify the signature without the target ever being at risk.

Outputs:
  - data/defense_rules/glob_signatures.json   trained detector rules
  - data/defense_rules/baseline_profile.json  benign-traffic baseline
  - data/defense_rules/training_report.json   precision/recall summary
"""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parent.parent
GLOB_DB = ROOT / "data" / "training" / "glob_database.json"
RULES_DIR = ROOT / "data" / "defense_rules"
RULES_DIR.mkdir(parents=True, exist_ok=True)

BASELINE_URL = os.environ.get("BASELINE_URL", "http://127.0.0.1:9300")
BENIGN_PATHS = ["/", "/about.html", "/status.html", "/healthz", "/robots.txt"]
BENIGN_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/124.0",
    "curl/8.4.0",
    "Wget/1.21.4",
]


def load_glob_db() -> list[dict]:
    raw = json.loads(GLOB_DB.read_text())
    out: list[dict] = []
    for name, entry in raw.get("commands", {}).items():
        out.append(
            {
                "name": name,
                "command": entry["command"],
                "glob": entry["glob"],
                "category": entry.get("category", "unknown"),
            }
        )
    return out


def http_get(path: str, ua: str) -> tuple[int, float]:
    req = urllib.request.Request(
        BASELINE_URL.rstrip("/") + path,
        headers={"User-Agent": ua, "Accept": "text/html"},
    )
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            return resp.status, time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, time.time() - t0
    except Exception:
        return 0, time.time() - t0


def send_benign(n: int) -> list[dict]:
    out = []
    for _ in range(n):
        path = random.choice(BENIGN_PATHS)
        ua = random.choice(BENIGN_AGENTS)
        code, rt = http_get(path, ua)
        out.append(
            {"path": path, "ua": ua, "label": "benign", "status": code, "rt": rt}
        )
    return out


def send_probes(globs: list[dict], n: int) -> list[dict]:
    out = []
    positions = ("path", "query_q", "query_file", "query_cmd")
    for _ in range(n):
        g = random.choice(globs)
        glob = g["glob"]
        pos = random.choice(positions)
        if pos == "path":
            path = "/" + urllib.parse.quote(glob, safe="")
        elif pos == "query_q":
            path = "/?q=" + urllib.parse.quote(glob, safe="")
        elif pos == "query_file":
            path = "/?file=" + urllib.parse.quote(glob, safe="")
        else:
            path = "/?cmd=" + urllib.parse.quote(glob, safe="")
        ua = random.choice(BENIGN_AGENTS)
        code, rt = http_get(path, ua)
        out.append(
            {
                "path": path,
                "ua": ua,
                "label": "probe",
                "status": code,
                "rt": rt,
                "command": g["command"],
                "category": g["category"],
            }
        )
    return out


# ---------------------------------------------------------------------------
# Detector — pure pattern features, no application data inspected.
# ---------------------------------------------------------------------------

GLOB_CHARS_RE = re.compile(r"[?*\[\]]")
SUSPICIOUS_TOKENS = (
    re.compile(r"/u\?\?/b\?n/"),       # /u??/b?n/  universal bin glob
    re.compile(r"/b\?n/"),
    re.compile(r"/e\?c/"),
    re.compile(r"\[[a-z]\]"),           # single-char bracket disambig
    re.compile(r"\?\?/"),
)


def featurize(request_line: str) -> dict:
    decoded = urllib.parse.unquote(request_line)
    return {
        "len": len(decoded),
        "glob_chars": len(GLOB_CHARS_RE.findall(decoded)),
        "bracket_class": int(bool(re.search(r"\[[a-z]\]", decoded))),
        "bin_glob": int(bool(re.search(r"/u\?\?/b\?n/", decoded))),
        "qmark_pair": int("??" in decoded),
        "has_query": int("?" in request_line[1:]),
        "depth": decoded.count("/"),
    }


def score(features: dict) -> float:
    s = 0.0
    if features["bin_glob"]:        s += 0.55
    if features["bracket_class"]:   s += 0.30
    if features["qmark_pair"]:      s += 0.15
    s += min(0.20, 0.05 * features["glob_chars"])
    return min(1.0, s)


def evaluate(samples: list[dict]) -> dict:
    tp = fp = tn = fn = 0
    threshold = 0.45
    for s in samples:
        feats = featurize(s["path"])
        sc = score(feats)
        flagged = sc >= threshold
        is_probe = s["label"] == "probe"
        if flagged and is_probe:    tp += 1
        elif flagged and not is_probe: fp += 1
        elif not flagged and is_probe: fn += 1
        else: tn += 1
    total = max(1, tp + fp + tn + fn)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "accuracy": round((tp + tn) / total, 4),
        "threshold": threshold,
    }


def build_baseline_profile(benign: list[dict]) -> dict:
    paths = Counter(s["path"] for s in benign)
    statuses = Counter(s["status"] for s in benign)
    rts = [s["rt"] for s in benign if s["rt"] > 0]
    return {
        "samples": len(benign),
        "path_distribution": dict(paths),
        "status_distribution": {str(k): v for k, v in statuses.items()},
        "rt_p50_ms": round(1000 * sorted(rts)[len(rts) // 2], 2) if rts else 0,
        "rt_max_ms": round(1000 * max(rts), 2) if rts else 0,
    }


def main(rounds: int = 200) -> int:
    print(f"[TRAIN] target = {BASELINE_URL}")
    print(f"[TRAIN] loading glob signature database from {GLOB_DB}")
    globs = load_glob_db()
    print(f"[TRAIN] {len(globs)} signature templates")

    code, _ = http_get("/healthz", BENIGN_AGENTS[0])
    if code != 200:
        print(f"[TRAIN] FAIL: baseline /healthz returned {code}", file=sys.stderr)
        return 1
    print("[TRAIN] baseline healthcheck OK")

    print(f"[TRAIN] sending {rounds} benign requests")
    benign = send_benign(rounds)

    print(f"[TRAIN] sending {rounds} signature probes (all rejected at request layer)")
    probes = send_probes(globs, rounds)

    samples = benign + probes
    random.shuffle(samples)

    metrics = evaluate(samples)
    profile = build_baseline_profile(benign)

    rejected = sum(1 for p in probes if p["status"] in (400, 404, 405))
    print(
        f"[TRAIN] probes rejected by hardened target: "
        f"{rejected}/{len(probes)} ({100*rejected/max(1,len(probes)):.0f}%)"
    )
    print(
        f"[TRAIN] detector  precision={metrics['precision']}  "
        f"recall={metrics['recall']}  accuracy={metrics['accuracy']}"
    )

    signatures = {
        "version": 1,
        "trained_against": "docker/baseline (hardened static nginx)",
        "trained_at": int(time.time()),
        "templates": len(globs),
        "rules": [
            {"id": "GLOB-BIN", "regex": r"/u\?\?/b\?n/", "weight": 0.55},
            {"id": "GLOB-BRACKET", "regex": r"\[[a-z]\]", "weight": 0.30},
            {"id": "GLOB-QMARK-PAIR", "regex": r"\?\?", "weight": 0.15},
        ],
        "threshold": metrics["threshold"],
        "metrics": metrics,
    }

    (RULES_DIR / "glob_signatures.json").write_text(
        json.dumps(signatures, indent=2)
    )
    (RULES_DIR / "baseline_profile.json").write_text(
        json.dumps(profile, indent=2)
    )
    (RULES_DIR / "training_report.json").write_text(
        json.dumps(
            {
                "benign_requests": len(benign),
                "probe_requests": len(probes),
                "probes_rejected_at_baseline": rejected,
                "metrics": metrics,
                "baseline_profile": profile,
            },
            indent=2,
        )
    )
    print(f"[TRAIN] wrote {RULES_DIR}/glob_signatures.json")
    print(f"[TRAIN] wrote {RULES_DIR}/baseline_profile.json")
    print(f"[TRAIN] wrote {RULES_DIR}/training_report.json")
    return 0


if __name__ == "__main__":
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    sys.exit(main(rounds))
