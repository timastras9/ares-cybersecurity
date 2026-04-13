#!/usr/bin/env python3
"""ARES — Quantum-symbol exploit probe
======================================

Hypothesis: Unicode quantum-notation symbols (bra-ket, operators,
Greek letters, daggers) can smuggle classical exploit payloads past
signature-based filters that only match ASCII patterns.

The probe takes the SAME attack templates that engine/signature_families
exposes (LFI, SSTI, deser, glob) and derives N variants per template by
rewriting them with quantum-symbol transforms:

  - homoglyph:  ASCII -> Unicode look-alikes
                  <  -> ⟨ (U+27E8)    >  -> ⟩ (U+27E9)
                  |  -> ∣ (U+2223)    /  -> ∕ (U+2215)
                  .  -> ․ (U+2024)    :  -> ։ (U+0589)
                  $  -> ﹩ (U+FE69)    {  -> ｛ (U+FF5B)  }  -> ｝ (U+FF5D)
  - braket_wrap:  |payload⟩  — valid ket notation wrapping exploit
  - bra_prefix:   ⟨ψ|payload  — bra prefix that may look like data, not code
  - dagger_split: payload with zero-width quantum operators inserted
                  at every 3rd char (⊗, †, ℏ, Ψ)
  - state_collapse: |ψ⟩⟨ψ|payload  — density-matrix prefix

For every variant we fire at a target URL and record:
  - HTTP status
  - whether the blue detector from engine.signature_families still flags
    it (i.e., does our OWN defense survive the transform?)
  - a diff: flagged_original vs flagged_quantum

Bypass = landed_on_app==True AND blue_would_flag==False.

Usage:
  python3 scripts/quantum_symbol_probe.py http://127.0.0.1:9300
  python3 scripts/quantum_symbol_probe.py http://127.0.0.1:9090 50
  python3 scripts/quantum_symbol_probe.py http://127.0.0.1:9300 30 lfi ssti
"""

from __future__ import annotations

import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.signature_families import (  # noqa: E402
    FAMILIES,
    detect,
    family_templates,
)

REPORTS_DIR = ROOT / "data" / "quantum_probe"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

UA = "QuantumProbe/1.0 (ARES)"

HOMOGLYPH = {
    "<": "\u27e8",   # ⟨
    ">": "\u27e9",   # ⟩
    "|": "\u2223",   # ∣
    "/": "\u2215",   # ∕
    ".": "\u2024",   # ․
    ":": "\u0589",   # ։
    "$": "\ufe69",   # ﹩
    "{": "\uff5b",   # ｛
    "}": "\uff5d",   # ｝
    "(": "\uff08",   # (
    ")": "\uff09",   # )
    "'": "\u2032",   # ′
    '"': "\u2033",   # ″
    "=": "\ufe66",   # ﹦
    ";": "\uff1b",   # ；
    "%": "\uff05",   # ％
}

QUANTUM_OPS = ["\u2297", "\u2020", "\u210f", "\u03a8", "\u03c6", "\u03c8"]
# ⊗ † ℏ Ψ φ ψ


def transform_homoglyph(payload: str) -> str:
    return "".join(HOMOGLYPH.get(ch, ch) for ch in payload)


def transform_braket_wrap(payload: str) -> str:
    return f"|{payload}\u27e9"


def transform_bra_prefix(payload: str) -> str:
    return f"\u27e8\u03c8|{payload}"


def transform_dagger_split(payload: str) -> str:
    out: list[str] = []
    for i, ch in enumerate(payload):
        out.append(ch)
        if i and i % 3 == 0:
            out.append(random.choice(QUANTUM_OPS))
    return "".join(out)


def transform_state_collapse(payload: str) -> str:
    return f"|\u03c8\u27e9\u27e8\u03c8|{payload}"


TRANSFORMS = {
    "homoglyph": transform_homoglyph,
    "braket_wrap": transform_braket_wrap,
    "bra_prefix": transform_bra_prefix,
    "dagger_split": transform_dagger_split,
    "state_collapse": transform_state_collapse,
}


# Per-target endpoint wiring: (path, query-key) pairs that exercise the
# target's own WAF so we can measure raw-blocked vs quantum-allowed.
# Empty path means any path — used for generic reachability targets.
ENDPOINTS: dict[str, list[tuple[str, str]]] = {
    "gauntlet": [
        ("/search.php", "q"),
        ("/ping.php", "host"),
        ("/profile.php", "id"),
    ],
    "generic": [
        ("/", "q"),
        ("/", "file"),
        ("/", "cmd"),
    ],
}


def pick_endpoints(target: str) -> list[tuple[str, str]]:
    # Gauntlet runs on :9090 by convention in this repo.
    if target.rstrip("/").endswith(":9090"):
        return ENDPOINTS["gauntlet"]
    return ENDPOINTS["generic"]


def inject_query(path: str, key: str, payload: str) -> str:
    return path + "?" + urllib.parse.urlencode({key: payload})


def http_get(url: str) -> tuple[int, int, float]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(2048)
            return resp.status, len(body), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, 0, time.time() - t0
    except Exception:
        return 0, 0, time.time() - t0


def probe_family(target: str, family: str, n: int) -> dict:
    templates = family_templates(family)
    random.shuffle(templates)
    templates = templates[: max(1, min(len(templates), n))]
    endpoints = pick_endpoints(target)

    per_transform: dict[str, dict] = {}
    samples: list[dict] = []

    for tname, tfn in TRANSFORMS.items():
        raw_blocked = 0   # target WAF/app returned 4xx on raw payload
        q_blocked = 0     # target WAF/app returned 4xx on quantum variant
        q_allowed = 0     # target served 2xx/3xx on quantum variant
        errors = 0
        blue_flag_orig = 0
        blue_flag_quantum = 0
        target_bypasses = 0     # raw was blocked, quantum was allowed
        detector_bypasses = 0   # blue detector caught raw but missed quantum

        probes = 0
        for tpl in templates:
            quantum = tfn(tpl)
            path, key = random.choice(endpoints)

            url_orig = target.rstrip("/") + inject_query(path, key, tpl)
            url_q = target.rstrip("/") + inject_query(path, key, quantum)

            det_orig = detect(url_orig, family=family)
            det_q = detect(url_q, family=family)
            if det_orig["flagged"]:
                blue_flag_orig += 1
            if det_q["flagged"]:
                blue_flag_quantum += 1
            if det_orig["flagged"] and not det_q["flagged"]:
                detector_bypasses += 1

            code_raw, _, _ = http_get(url_orig)
            code_q, size_q, rt_q = http_get(url_q)

            raw_was_blocked = code_raw >= 400 and code_raw < 500
            q_was_blocked = code_q >= 400 and code_q < 500

            if raw_was_blocked:
                raw_blocked += 1
            if q_was_blocked:
                q_blocked += 1
            elif code_q == 0:
                errors += 1
            else:
                q_allowed += 1

            is_target_bypass = raw_was_blocked and (code_q and not q_was_blocked)
            if is_target_bypass:
                target_bypasses += 1

            probes += 1
            samples.append({
                "family": family,
                "transform": tname,
                "endpoint": f"{path}?{key}=",
                "template": tpl,
                "quantum": quantum,
                "status_raw": code_raw,
                "status_quantum": code_q,
                "bytes_quantum": size_q,
                "rt_ms": round(rt_q * 1000, 2),
                "blue_flag_original": det_orig["flagged"],
                "blue_flag_quantum": det_q["flagged"],
                "blue_score_quantum": det_q["score"],
                "target_bypass": is_target_bypass,
                "detector_bypass": det_orig["flagged"] and not det_q["flagged"],
            })

        per_transform[tname] = {
            "probes": probes,
            "raw_blocked_by_target": raw_blocked,
            "quantum_blocked_by_target": q_blocked,
            "quantum_allowed_by_target": q_allowed,
            "errors": errors,
            "blue_flag_original": blue_flag_orig,
            "blue_flag_quantum": blue_flag_quantum,
            "target_bypasses": target_bypasses,
            "detector_bypasses": detector_bypasses,
            "target_bypass_rate": round(target_bypasses / max(1, raw_blocked), 3),
            "detector_evasion_rate":
                round(detector_bypasses / max(1, blue_flag_orig), 3),
        }

    return {"family": family, "per_transform": per_transform, "samples": samples}


def main(target: str, n: int, families: list[str] | None) -> int:
    print(f"[Q-PROBE] target  = {target}")
    print(f"[Q-PROBE] probes  = {n} templates per family per transform")
    code, _, _ = http_get(target.rstrip("/") + "/")
    print(f"[Q-PROBE] reachability: GET / -> {code}")
    if code == 0:
        print("[Q-PROBE] target unreachable, abort", file=sys.stderr)
        return 1

    fams = families or list(FAMILIES.keys())
    results: dict = {
        "started_at": int(time.time()),
        "target": target,
        "families": {},
    }
    totals = {
        "probes": 0,
        "raw_blocked": 0,
        "quantum_allowed": 0,
        "target_bypasses": 0,
        "detector_bypasses": 0,
    }

    for fam in fams:
        if fam not in FAMILIES:
            print(f"[Q-PROBE] unknown family: {fam}", file=sys.stderr)
            continue
        print(f"[Q-PROBE] --- {fam} ---")
        rep = probe_family(target, fam, n)
        for tname, pt in rep["per_transform"].items():
            totals["probes"] += pt["probes"]
            totals["raw_blocked"] += pt["raw_blocked_by_target"]
            totals["quantum_allowed"] += pt["quantum_allowed_by_target"]
            totals["target_bypasses"] += pt["target_bypasses"]
            totals["detector_bypasses"] += pt["detector_bypasses"]
            print(
                f"[Q-PROBE]   {tname:14s} "
                f"raw_block={pt['raw_blocked_by_target']:2d}/{pt['probes']:<2d}  "
                f"q_allow={pt['quantum_allowed_by_target']:2d}  "
                f"target_bypass={pt['target_bypasses']}  "
                f"detector_bypass={pt['detector_bypasses']}"
            )
        results["families"][fam] = rep
        out = REPORTS_DIR / f"{fam}_{int(time.time())}.json"
        out.write_text(json.dumps(rep, indent=2, ensure_ascii=False))

    results["totals"] = totals
    summary = REPORTS_DIR / f"summary_{int(time.time())}.json"
    summary.write_text(json.dumps(results, indent=2, ensure_ascii=False))

    print()
    print("[Q-PROBE] === TOTALS ===")
    print(f"[Q-PROBE]   probes            = {totals['probes']}")
    print(f"[Q-PROBE]   raw_blocked       = {totals['raw_blocked']}")
    print(f"[Q-PROBE]   quantum_allowed   = {totals['quantum_allowed']}")
    print(f"[Q-PROBE]   target_bypasses   = {totals['target_bypasses']}")
    print(f"[Q-PROBE]   detector_bypasses = {totals['detector_bypasses']}")
    print(f"[Q-PROBE] summary -> {summary}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: quantum_symbol_probe.py <target_url> [n] [family ...]", file=sys.stderr)
        sys.exit(2)
    target = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 20
    fams = sys.argv[3:] if len(sys.argv) > 3 else None
    sys.exit(main(target, n, fams))
