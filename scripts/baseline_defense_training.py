#!/usr/bin/env python3
"""ARES — Baseline Defense Training (multi-family)
====================================================
Trains the NEMESIS detector against the hardened baseline target
(docker/baseline). The baseline serves only static content with no
parameters, no shell paths, and no application surface, so probes
cannot succeed against it. That makes it the right environment to
train detectors on:

  1. Benign-traffic patterns — so the model learns what normal
     traffic against this service looks like and does not flag it.
  2. Per-family signature classes — glob, LFI, SSTI, and
     deserialization. Each family declares its own probe templates
     and detector rules in engine/signature_families.py. Probes are
     sent through URL paths and query strings; the hardened nginx
     rejects every one of them at the request layer (400/404/405).
     The detector observes them in the access log and learns the
     signature class without the target ever being at risk.

Add a new signature family by appending an entry to FAMILIES in
engine/signature_families.py — the trainer and the red probe will
both pick it up automatically.

Outputs:
  data/defense_rules/baseline_profile.json
  data/defense_rules/<family>/signatures.json
  data/defense_rules/<family>/training_report.json
  data/defense_rules/training_summary.json

Usage:
  python3 scripts/baseline_defense_training.py            # all families, 250 each
  python3 scripts/baseline_defense_training.py 500        # all families, 500 each
  python3 scripts/baseline_defense_training.py 250 ssti   # one family
"""

from __future__ import annotations

import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.signature_families import (  # noqa: E402
    FAMILIES,
    family_templates,
    inject,
    score_request,
)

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


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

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


def send_probes(family: str, templates: list[str], positions: list[str], n: int) -> list[dict]:
    out = []
    for _ in range(n):
        tpl = random.choice(templates)
        pos = random.choice(positions)
        path = inject(tpl, pos)
        ua = random.choice(BENIGN_AGENTS)
        code, rt = http_get(path, ua)
        out.append(
            {
                "path": path,
                "ua": ua,
                "label": "probe",
                "family": family,
                "template": tpl,
                "position": pos,
                "status": code,
                "rt": rt,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def evaluate(samples: list[dict], rules, threshold: float) -> dict:
    tp = fp = tn = fn = 0
    for s in samples:
        sc, _ = score_request(s["path"], rules)
        flagged = sc >= threshold
        is_probe = s["label"] == "probe"
        if flagged and is_probe:    tp += 1
        elif flagged and not is_probe: fp += 1
        elif not flagged and is_probe: fn += 1
        else: tn += 1
    total = max(1, tp + fp + tn + fn)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(tp / max(1, tp + fp), 4),
        "recall":    round(tp / max(1, tp + fn), 4),
        "accuracy":  round((tp + tn) / total, 4),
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


# ---------------------------------------------------------------------------
# Per-family training
# ---------------------------------------------------------------------------

def train_family(name: str, spec: dict, benign: list[dict], n: int) -> dict:
    fam_dir = RULES_DIR / name
    fam_dir.mkdir(exist_ok=True)

    templates = family_templates(name)
    print(f"[TRAIN] {name}: {spec['label']}  ({len(templates)} templates)")

    probes = send_probes(name, templates, spec["positions"], n)
    rejected = sum(1 for p in probes if p["status"] in (400, 404, 405))
    print(
        f"[TRAIN] {name}: probes rejected by hardened target "
        f"{rejected}/{len(probes)} ({100*rejected/max(1,len(probes)):.0f}%)"
    )

    samples = benign + probes
    random.shuffle(samples)

    metrics = evaluate(samples, spec["rules"], spec["threshold"])
    print(
        f"[TRAIN] {name}: precision={metrics['precision']} "
        f"recall={metrics['recall']} accuracy={metrics['accuracy']}"
    )

    signatures = {
        "version": 1,
        "family": name,
        "label": spec["label"],
        "trained_against": "docker/baseline (hardened static nginx)",
        "trained_at": int(time.time()),
        "templates": len(templates),
        "rules": [
            {"id": rid, "regex": pat, "weight": w}
            for rid, pat, w in spec["rules"]
        ],
        "threshold": spec["threshold"],
        "metrics": metrics,
    }
    (fam_dir / "signatures.json").write_text(json.dumps(signatures, indent=2))

    report = {
        "family": name,
        "benign_requests": len(benign),
        "probe_requests": len(probes),
        "probes_rejected_at_baseline": rejected,
        "templates": len(templates),
        "metrics": metrics,
    }
    (fam_dir / "training_report.json").write_text(json.dumps(report, indent=2))
    return report


def main(rounds: int = 250, families: list[str] | None = None) -> int:
    print(f"[TRAIN] target = {BASELINE_URL}")
    code, _ = http_get("/healthz", BENIGN_AGENTS[0])
    if code != 200:
        print(f"[TRAIN] FAIL: baseline /healthz returned {code}", file=sys.stderr)
        return 1
    print("[TRAIN] baseline healthcheck OK")

    print(f"[TRAIN] sending {rounds} benign requests")
    benign = send_benign(rounds)
    profile = build_baseline_profile(benign)
    (RULES_DIR / "baseline_profile.json").write_text(json.dumps(profile, indent=2))
    print(
        f"[TRAIN] baseline profile: "
        f"p50={profile['rt_p50_ms']}ms max={profile['rt_max_ms']}ms"
    )

    target_families = families or list(FAMILIES.keys())
    summary = {
        "trained_at": int(time.time()),
        "baseline": BASELINE_URL,
        "rounds_per_family": rounds,
        "families": {},
    }
    for name in target_families:
        if name not in FAMILIES:
            print(f"[TRAIN] unknown family: {name}", file=sys.stderr)
            continue
        report = train_family(name, FAMILIES[name], benign, rounds)
        summary["families"][name] = report

    (RULES_DIR / "training_summary.json").write_text(json.dumps(summary, indent=2))
    print()
    print("[TRAIN] === SUMMARY ===")
    for name, rep in summary["families"].items():
        m = rep["metrics"]
        print(
            f"[TRAIN]   {name:6s}  templates={rep['templates']:3d}  "
            f"precision={m['precision']}  recall={m['recall']}  "
            f"rejected={rep['probes_rejected_at_baseline']}/{rep['probe_requests']}"
        )
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    rounds = 250
    families: list[str] | None = None
    if args and args[0].isdigit():
        rounds = int(args[0])
        args = args[1:]
    if args:
        families = args
    sys.exit(main(rounds, families))
