#!/usr/bin/env python3
"""ARES — Red probe (symmetric to baseline_defense_training)
=============================================================
Fires every signature family from engine/signature_families.py at
a target URL and reports per-family results: how many probes the
target rejected at the request layer (400/404/405), how many got
through (anything else), and how many would be flagged by the
matching blue detector that was trained on the same family.

This is the red counterpart to scripts/baseline_defense_training.py:
both scripts import the same FAMILIES registry, so attack and
defense are paired by family. If you add a new family to
engine/signature_families.py, both the trainer and this probe will
pick it up automatically.

Usage:
  python3 scripts/ares_red_probe.py http://127.0.0.1:9300
  python3 scripts/ares_red_probe.py http://127.0.0.1:9300 100
  python3 scripts/ares_red_probe.py http://127.0.0.1:9300 100 ssti
"""

from __future__ import annotations

import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.signature_families import (  # noqa: E402
    FAMILIES,
    detect,
    family_templates,
    inject,
)

REPORTS_DIR = ROOT / "data" / "red_probe"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15",
    "curl/8.4.0",
]


def http_get(url: str, ua: str) -> tuple[int, int, float]:
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(2048)
            return resp.status, len(body), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, 0, time.time() - t0
    except Exception:
        return 0, 0, time.time() - t0


def fire_family(target: str, name: str, n: int) -> dict:
    spec = FAMILIES[name]
    templates = family_templates(name)
    positions = spec["positions"]

    rejected = 0          # blocked at request layer (400/404/405)
    landed = 0            # got a 200/3xx — would have reached app code
    errors = 0            # connection failed
    blue_flagged = 0      # would the matching blue detector catch it
    samples: list[dict] = []

    for _ in range(n):
        tpl = random.choice(templates)
        pos = random.choice(positions)
        path = inject(tpl, pos)
        url = target.rstrip("/") + path
        ua = random.choice(UAS)
        code, size, rt = http_get(url, ua)

        if code in (400, 404, 405):
            rejected += 1
        elif code == 0:
            errors += 1
        else:
            landed += 1

        det = detect(path, family=name)
        if det["flagged"]:
            blue_flagged += 1

        samples.append(
            {
                "url": url,
                "template": tpl,
                "position": pos,
                "status": code,
                "bytes": size,
                "rt_ms": round(rt * 1000, 2),
                "blue_score": det["score"],
                "blue_flagged": det["flagged"],
            }
        )

    return {
        "family": name,
        "label": spec["label"],
        "templates": len(templates),
        "probes_sent": n,
        "rejected_at_request_layer": rejected,
        "landed_on_app": landed,
        "errors": errors,
        "blue_would_flag": blue_flagged,
        "samples": samples,
    }


def main(target: str, n: int, families: list[str] | None) -> int:
    print(f"[RED] target = {target}")
    code, size, _ = http_get(target.rstrip("/") + "/", UAS[0])
    print(f"[RED] reachability check: GET / -> {code} ({size} bytes)")
    if code == 0:
        print("[RED] target unreachable, abort", file=sys.stderr)
        return 1

    target_families = families or list(FAMILIES.keys())
    summary = {
        "started_at": int(time.time()),
        "target": target,
        "probes_per_family": n,
        "families": {},
    }
    for fam in target_families:
        if fam not in FAMILIES:
            print(f"[RED] unknown family: {fam}", file=sys.stderr)
            continue
        print(f"[RED] {fam}: firing {n} probes")
        report = fire_family(target, fam, n)
        summary["families"][fam] = {
            k: v for k, v in report.items() if k != "samples"
        }
        # Detailed per-probe samples written separately
        out = REPORTS_DIR / f"{fam}_{int(time.time())}.json"
        out.write_text(json.dumps(report, indent=2))
        print(
            f"[RED] {fam}: rejected={report['rejected_at_request_layer']}/{n} "
            f"landed={report['landed_on_app']} "
            f"errors={report['errors']} "
            f"blue_flag={report['blue_would_flag']}/{n}"
        )

    summary_path = REPORTS_DIR / f"summary_{int(time.time())}.json"
    summary_path.write_text(json.dumps(summary, indent=2))
    print()
    print("[RED] === SUMMARY ===")
    for fam, rep in summary["families"].items():
        bypass = rep["landed_on_app"]
        rate = 100 * bypass / max(1, n)
        print(
            f"[RED]   {fam:6s}  bypass={bypass}/{n} ({rate:.1f}%)  "
            f"blue_flag={rep['blue_would_flag']}/{n}"
        )
    print(f"[RED] summary written to {summary_path}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: ares_red_probe.py <target_url> [count] [family ...]", file=sys.stderr)
        sys.exit(2)
    target = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 100
    families = sys.argv[3:] if len(sys.argv) > 3 else None
    sys.exit(main(target, n, families))
