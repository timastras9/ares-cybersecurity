# ARES / NEMESIS

**Adversarial Red-Blue Evolution System**
*National Security Intelligence (NSI)*

ARES is the offensive engine. NEMESIS is the autonomous defender. Together they form a
closed-loop force-on-force cyber range where red and blue agents co-evolve through
adversarial reinforcement learning.

> **101st Airborne Division — *Currahee*. We stand alone together.**

---

## What it does

- **Autonomous offense (ARES)** — recon, exploitation, payload delivery, post-exploit, PQC lockout
- **Autonomous defense (NEMESIS)** — anomaly detection, countermeasures, two-plane cloud sovereignty (app-plane + cloud API)
- **Force-on-force arena** — red vs. blue agents trade rounds, each side updates its policy from the loss
- **Shield WAF** — 240+ detection rules, regex + behavioral, gauntlet-tested
- **Honeypot fabric** — SSH credential capture, exploit pattern feeds
- **AWS live range** — EC2-to-EC2 lockout demonstrated end-to-end (sub-100 ms engage-to-lockout)
- **Quantum-symbol probe** — Unicode/homoglyph bypass research

Documentation lives in [`docs/`](docs/). Start with `DARPA_DEMO_RUNBOOK.md`,
`AWS_LOCKOUT_MILESTONE.md`, and `CLOUD_SOVEREIGNTY.md`.

---

## Repo layout

| Path | Purpose |
|------|---------|
| `ares.py` | Main offensive CLI (strike / scan / lockout / defend / breed / status) |
| `server.py` | FastAPI + WebSocket dashboard server |
| `purple_vs_red.py` | Purple-team training harness |
| `engine/` | Core engines: anomaly detector, battle engine, NEMESIS core, simulation, continuous learning |
| `agents/` | Red-team and blue-team specialist agents (auth, recon, exploitation, defense) |
| `c2/` | Command-and-control modules: exfiltration, post-exploit, PQC lockout, SSH honeypot |
| `shield/` | Shield WAF — detection rules, exploit engine, deploy configs |
| `scripts/` | Battle drivers, autotune loops, training harnesses, deploy scripts |
| `tools/go/` | Native Go tooling: portscan, proxy, sshbrute, webfuzz, exploit_runner |
| `tools/blue/`, `tools/red/` | Python tooling for each side |
| `dashboard/` | Web dashboard (HTML/JS) |
| `cloudflare/` | Edge sensors and quantum-probe Worker |
| `docker/` | Compose stack: baseline / red / purple containers |
| `infra/` | Infrastructure-as-code |
| `data/` | Generated artifacts (most subpaths gitignored — see below) |
| `docs/` | Architecture, runbooks, walkthroughs, executive docs |
| `tests/` | Pytest suite |

---

## Install

### Prerequisites

- Python 3.10+
- Docker + Docker Compose (for force-on-force and target containers)
- Go 1.21+ (only if rebuilding the native tools in `tools/go/`)
- AWS CLI v2 + valid credentials (for the live-range demos)

### Setup

```bash
git clone https://github.com/timastras9/ares-cybersecurity.git
cd ares-cybersecurity

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` pulls in `fastapi`, `uvicorn`, `websockets`, `numpy`, `pydantic`,
`rich`, `networkx`, `aiofiles`.

### Build the Go tools

The Go binaries are gitignored. Rebuild from source:

```bash
cd tools/go/portscan       && go build -o portscan       && cd -
cd tools/go/proxy          && go build -o proxy          && cd -
cd tools/go/sshbrute       && go build -o sshbrute       && cd -
cd tools/go/webfuzz        && go build -o webfuzz        && cd -
cd tools/go/exploit_runner && go build -o exploit_runner && cd -
cd tools/go/service_exploit && go build -o service_exploit && cd -
```

### Bring up the Docker range

```bash
cd docker
docker compose up -d         # baseline + red + purple containers
```

---

## Run

```bash
# Offense — full strike (recon → exploit → payload → capture)
python3 ares.py strike http://TARGET

# Recon-only
python3 ares.py scan http://TARGET

# Post-RCE post-quantum lockout
python3 ares.py lockout http://TARGET

# Bring up NEMESIS active defense
python3 ares.py defend

# Generate N exploit patterns into the corpus
python3 ares.py breed --count 100

# Show zero-day DB stats
python3 ares.py status

# Force-on-force battle
python3 scripts/battle.py

# Autotune NEMESIS against a red corpus
python3 scripts/autotune_nemesis.py

# Dashboard server (http://localhost:8000)
python3 server.py
```

---

## What's gitignored (and how to regenerate)

The repo ships code, not state. Most `data/` subpaths are excluded because they're
generated artifacts — running the system rebuilds them. Likewise for caches and secrets.

| Path | What it is | How to regenerate |
|------|------------|--------------------|
| `data/models/*.json`, `data/models/adversarial/`, `data/models/neural/*.pt` | Trained Q-tables and neural weights | `python3 scripts/baseline_defense_training.py` then run battles via `scripts/battle.py` |
| `data/exploit_patterns/patterns.json` | Bred exploit corpus (~450 MB) | `python3 ares.py breed --count 5000` |
| `data/exploit_results/` | Per-run exploit output dumps | Auto-written by `ares.py strike` and `scripts/auto_pwn.py` |
| `data/purple_team/training_data.json` | Purple-team training set | `python3 purple_vs_red.py` |
| `data/zero_days/`, `data/zero_day_db/`, `data/*.db` | Zero-day SQLite DBs | Populated by ARES recon + breed cycles |
| `data/beacons/`, `data/c2_logs/` | C2 telemetry | Auto-written when C2 modules run |
| `data/lockouts/`, `data/lockout_keys/` | PQC lockout artifacts | Generated by `ares.py lockout` |
| `data/red_probe/`, `data/quantum_probe/` | Probe campaign output | `python3 scripts/quantum_symbol_probe.py` |
| `data/force_on_force/live.json`, `state.json`, `battle_live.json`, `nemesis_battle_*.json`, `arena_cycle_*.json` | Live battle state | Auto-written by `scripts/continuous_fof.py` |
| `data/force_on_force/nginx_waf.conf`, `snort_rules.txt`, `waf_rules.conf` | Generated defensive configs | Auto-written by autotune loop |
| `tools/go/*/portscan`, `proxy`, `sshbrute`, `webfuzz`, etc. | Compiled Go binaries | `go build` (see Build the Go tools above) |
| `c2/honeypot_rsa.key` | Honeypot host key | `ssh-keygen -t rsa -b 2048 -f c2/honeypot_rsa.key -N ""` |
| `.env`, `.venv/`, `__pycache__/`, `*.pyc`, `.DS_Store`, `dist/`, `build/`, `*.egg-info/` | Local-only / cache | n/a |
| `*.docx` (root), `visuals/` | Generated docs and renders | n/a |

> **First-run note:** the system gracefully handles missing model/data files by
> falling back to seeded defaults. Models improve as battles run.

---

## Tests

```bash
python3 -m pytest tests/
```

---

## Responsible use

ARES has autonomous offensive capability. Use it only against:

1. Targets you own
2. Targets you have **explicit written authorization** to test
3. Isolated lab/CTF environments (the bundled Docker range is the intended use)

Never deploy against production systems without authorization. NEMESIS governance
enforces a 4-gate multi-party control model (Shamir secret sharing + HSM +
two-person rule) — no single operator, including the developer, can unilaterally
trigger offensive countermeasures. See [`docs/GOVERNANCE.md`](docs/GOVERNANCE.md).

---

## Project status

DARPA submission in progress. Pursuing UAT Student Innovation Project (SIP)
collaboration for team expansion. Built by Tim Astras (CTO, NSI) — ex-101st
Airborne, currently at the University of Advancing Technology.

For collaboration inquiries: timastras9@gmail.com
