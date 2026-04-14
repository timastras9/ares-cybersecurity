================================================================================
ARES — SOFTWARE ARCHITECTURE
Adversarial Red-Blue Evolution System
Source document for Claude co-work · Version 2.0 · 2026-04-14
================================================================================

NOTE TO WRITER (Claude co-work):
This document is the source of truth for ARES's current technical architecture.
Every section below describes code that exists and has been verified end-to-end
in /Users/tim/project. When turning this into a polished architecture document
for DARPA / NSA program managers, do NOT invent components or metrics beyond
what is listed here. If a number is quoted it is defensible from a real run
logged in the commit history or the test reports under data/. If you need more
detail than what's here, read the referenced source file directly.

Audience for the polished version: cybersecurity program managers, technical
reviewers, and acquisition staff at DARPA, NSA, 16th Air Force, and DoD CIO.
Tone: grounded, specific, no marketing copy. Show working code, not aspirations.

================================================================================
1. MISSION AND CORE PRINCIPLE
================================================================================

Mission:
  Build a cybersecurity AI platform that can (a) autonomously find and exploit
  the vulnerabilities a skilled human would miss, (b) defend against those same
  attacks in real time using kernel-level enforcement, and (c) lock the attacker
  out of their own infrastructure with post-quantum cryptography — all in under
  100 milliseconds per engagement.

Core principle:
  Symmetric adversarial training. Every offensive technique ARES discovers ships
  with a matching detector the same commit. The red side evolves, the blue side
  evolves to match, the red side evolves past it, and the loop continues. Both
  sides are trained on the same shared family registry in
  engine/signature_families.py so attack and defense are wired together by
  construction, not by convention.

Operating posture:
  "We ship code, not slideware." Every capability documented here points to
  something runnable in the repo. The architecture is designed to be demoed
  live, not presented as a diagram.

================================================================================
2. SYSTEM TOPOLOGY (HIGH LEVEL)
================================================================================

ARES runs in two tiers:

  ┌─────────────────────────────────────────────────────────────────────┐
  │ EDGE TIER — Cloudflare Workers + Durable Objects (cloudflare/)     │
  │                                                                     │
  │  • quantum-probe-worker   — stateless edge probe / red side        │
  │  • nemesis-sensor DO      — per-source-IP detection ledger         │
  │                                                                     │
  │  Zero syscalls. Zero containers. Runs on anycast PoPs globally.    │
  └──────────────────────────────┬──────────────────────────────────────┘
                                 │  authenticated HTTP (bearer token,
                                 │  Cloudflare Tunnel in prod)
                                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ ORIGIN TIER — self-hosted docker compose swarm (docker/)           │
  │                                                                     │
  │  • nemesis (purple_defender.py)  — origin enforcement brain        │
  │  • ares-red, ares-red-bravo,     — attacker containers              │
  │    ares-red-charlie                                                 │
  │  • ares-baseline (nginx)         — hardened reference target       │
  │                                                                     │
  │  Kernel-level iptables DROP. PQC key custody (ML-KEM-1024 /        │
  │  AES-256-GCM / ML-DSA-65). Per-IP lockout enforcement.             │
  └─────────────────────────────────────────────────────────────────────┘

Division of responsibility:
  - EDGE detects, scores, escalates, and dispatches.
  - ORIGIN enforces (kernel DROP, PQC seal), runs the adversarial learning
    loop, houses the curriculum targets, and owns the dashboard.
  - The two are connected by a single authenticated HTTP hook:
    POST https://nemesis-origin/api/sensor-lockout
    that the edge calls when an IP reaches LOCKOUT tier.

================================================================================
3. SHARED FAMILY REGISTRY (engine/signature_families.py)
================================================================================

Single source of truth for attack/defense pairing. Every family has:
  - name (glob / lfi / ssti / deser)
  - templates      : list of canonical attack payloads
  - positions      : where to inject them in a URL
  - rules          : list of (rule_id, regex, weight) the blue detector uses
  - threshold      : score at which a request is flagged (0.45 by default)

Current families:
  glob   : "Universal Unix glob bypass"            — 5 rules
  lfi    : "Local File Inclusion"                  — 10 rules
  ssti   : "Server-Side Template Injection"        — 12 rules
  deser  : "Insecure deserialization"              — 8 rules

Both the red probe (scripts/ares_red_probe.py) and the blue trainer
(scripts/baseline_defense_training.py) import FAMILIES from this file. Adding
a new family automatically extends both sides.

The Cloudflare edge sensor (cloudflare/nemesis-sensor/src/index.ts) ports a
faithful subset of these rules to TypeScript so the edge and origin score
requests identically.

================================================================================
4. RED SIDE — ATTACK ENGINE
================================================================================

4.1 Docker red container (docker/red/attack_service.py)

  The attack service runs inside ares-red / ares-red-bravo / ares-red-charlie
  and serves two roles simultaneously:
    a. ATTACK ENGINE — genetic-algorithm-driven payload mutation running
       against NEMESIS. Breeds winning payloads, drops losers, evolves
       across generations.
    b. HARDENED SERVICE — 7 buried vulnerabilities that NEMESIS must
       discover and exploit to deploy the counter-strike:
         /diag?cmd=      — cmdi (glob bypass required)
         /config?data=   — YAML deser (class blocklist)
         /debug/eval     — Python eval (token leaked via status headers)
         /api/proxy?url= — SSRF (DNS rebinding bypass)
         /backup?file=   — path traversal (realpath jail)
         /template?name= — SSTI (alternate marker syntax)
         /upload         — file upload (.htaccess two-step)

  Circuit breaker (added 2026-04-13):
  The attack loop counts consecutive urlopen failures (status == 0). After 15
  in a row, STATE['locked'] is set to True and the loop halts with a log line
  "CIRCUIT BREAKER TRIPPED". This prevents the endless-retry behavior that used
  to let Red hammer a NEMESIS-locked target forever. See commit 276c31a.

4.2 Multi-attacker swarm

  docker/docker-compose.yml defines three Red containers at consecutive IPs on
  the 172.25.0.0/24 battlenet subnet:
    alpha    — 172.25.0.20  (ares-red)
    bravo    — 172.25.0.21  (ares-red-bravo)
    charlie  — 172.25.0.22  (ares-red-charlie)

  Each runs the same attack image with a different RED_NAME env var. NEMESIS
  tracks per-IP escalation so each attacker is locked independently.

4.3 Specialist agents (agents/red_team/)

  specialist_base.py is the abstract attacker. Concrete specialists:
    deser_specialist.py, ssti_specialist.py, cmdi_specialist.py,
    sqli_specialist.py, path_specialist.py
  These are trained RL agents distilled from the general attack pool, one per
  attack family. Meta-coordinator routes requests to the best specialist per
  target fingerprint.

4.4 Tools (tools/red/)

  28 Python attack modules: blitz, web_exploit, lfi_to_rce, sqli, xss, ssrf,
  ssti, upload_bypass, waf_bypass, hash_crack, credential_tester, smart_brute,
  chain_exploit, zero_day, creative, crash_fuzzer, plus recon helpers.

  Compiled Go tools in tools/go/ (binaries present):
    portscan        — 65535 ports in ~12s, SOCKS5 support
    webfuzz         — endpoint discovery
    exploit_runner  — exploit test harness
    service_exploit — non-HTTP service checker
    sshbrute        — SSH brute forcer
    proxy           — SOCKS5 proxy

================================================================================
5. BLUE SIDE — NEMESIS ACTIVE DEFENSE
================================================================================

5.1 Core defender (docker/purple/purple_defender.py)

  ~3000-line Python HTTP server running in the nemesis container. The main
  responsibilities:

  (a) Detection pipeline — layered WAF:
      - Tier 0: trained signature families (signature_families.py)
      - Tier 1: learned rules (data/defense_rules/learned_signatures.json)
      - Tier 2: behavioral analysis (entropy, length, token patterns)
      - Tier 3: escalation-by-IP counter

  (b) Escalation tiers (per source IP):
         level 1 — ALERT
         level 2 — TARPIT (2-5s delay)
         level 3 — BLOCK (immediate 403)
         level 4 — HONEYPOT (fake data + tracking tokens)
         level 5 — LOCKOUT (trigger active defense)

  (c) Active defense sequence (kill_shot_lockout):
         1. Exploit Red's own cmdi_glob vulnerability via /diag?cmd=
         2. Install iptables OUTPUT DROP rule on the Red container via RCE:
              iptables -A OUTPUT -p tcp -m multiport \
                --dports 9100,80,443 -j DROP
         3. Verify the rule is in place
         4. PQC-seal the unlock command (ML-KEM-1024 encapsulation,
            AES-256-GCM body, ML-DSA-65 signature)
         5. Set STATE['red_locked'] = True, record lock_time,
            lock_method, exploit_used

     Total elapsed from threshold hit to verified kernel DROP: ~26 ms in
     verified runs. See commit 276c31a and earlier 36ms AWS-to-AWS milestone.

5.2 Per-IP lockout (added 2026-04-13)

  The original lockout gated on a global STATE['red_locked'] flag and fired
  kill_shot against a hardcoded RED_HOST. This meant multi-attacker was
  cosmetic — only the first attacker was kernel-locked. Fix:

    LOCKED_IPS:   set[str]  — IPs with an active kernel DROP
    LOCKING_IPS:  set[str]  — IPs with a counter-strike in progress
    DEFENSE_LOCK: threading.Lock  — guards both sets

  kill_shot_lockout(target_host=None) now accepts an arbitrary host/IP.
  active_defense_lockout(target_ip=None) propagates the IP through and
  records LOCKED_IPS.add(client_ip) on success.

  detect_threat dispatch site checks `client_ip not in LOCKED_IPS and not in
  LOCKING_IPS` instead of the global flag, so each new source IP gets its
  own counter-strike thread.

  Verified end-to-end: all 3 Red containers in the swarm get individually
  kernel-locked within ~70ms each of escalating to LOCKOUT.

5.3 Post-quantum cryptographic lockout (c2/pqc_lockout.py)

  Uses liboqs for ML-KEM-1024 (key encapsulation) and ML-DSA-65 (digital
  signatures). AES-256-GCM for the symmetric body. The unlock command
  ("iptables -F OUTPUT\nrm /tmp/nemesis_lockout\necho unlocked") is
  encapsulated at lock time with Purple's public key. Only Purple can
  decapsulate, which means only Purple can deliver the unlock to Red — even
  against a future quantum adversary.

5.4 /api/locked-ips endpoint (added 2026-04-13)

  NEW endpoint exposes the LOCKED_IPS / LOCKING_IPS sets so the dashboard can
  show which attackers have an active DROP rule regardless of whether the
  lockout originated from native HTTP detection or from an edge sensor
  dispatch. The dashboard `/api/attackers` joins this with /api/escalation to
  produce the EDGE vs ORIGIN tier split on each attacker card.

================================================================================
6. EDGE TIER — CLOUDFLARE WORKERS (cloudflare/)
================================================================================

Two Workers, both in dev/stay-in-dev posture (wrangler.toml has
workers_dev=false, npm run deploy is blocked at the package.json level).

6.1 cloudflare/quantum-probe-worker

  TypeScript port of scripts/quantum_symbol_probe.py --weaponize.

  Features:
    - 5 quantum transforms: homoglyph, braket_wrap, bra_prefix,
      dagger_split, state_collapse
    - 14 weaponized payloads for hardened-gauntlet + 1 for hardened-wp
    - HTTP endpoints:
        GET  /             — status page
        GET  /transforms   — demo of each transform on /etc/passwd
        POST /probe        — { target } → runs the chain, returns
                             { results, hits, flag }

  Verified: 14/14 landing against local gauntlet in 1.22s total, flag
  "CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}" captured.

6.2 cloudflare/nemesis-sensor (Durable Object)

  One Durable Object instance per source IP, keyed on CF-Connecting-IP.
  The DO holds the escalation ledger the self-hosted NEMESIS uses, but at
  the edge.

  IpLedger DO schema:
    ip                  : string
    first_seen          : epoch ms
    last_seen           : epoch ms
    total_requests      : int
    matched_requests    : int
    cumulative_score    : float
    peak_score          : float
    tier                : NONE | WATCH | SUSPECT | HOSTILE | LOCKOUT
    rule_hits           : { rule_id: count }
    lockout_sent        : bool

  Aggregate score = max(peak_score, avg_matched + 0.05 * matched_count)
  so a single strong hit jumps tier immediately AND a flood of weak hits
  still escalates over time.

  Tier thresholds:
    < 0.30  NONE     → PASS     (200)
    ≥ 0.30  WATCH    → ALERT    (200 + X-NEMESIS-* headers)
    ≥ 0.60  SUSPECT  → BLOCK    (403)
    ≥ 0.80  HOSTILE  → TARPIT   (403, delayed)
    ≥ 0.95  LOCKOUT  → LOCKOUT  (403 + origin enforcement hook)

  HTTP endpoints:
    GET  /            — HTML status page
    GET  /rules       — full rule table
    POST /ingest      — { ip?, path, body? } → scored decision
    GET  /status/:ip  — current ledger for one IP
    POST /reset/:ip   — clear one IP's ledger

================================================================================
7. EDGE → ORIGIN KILL CHAIN
================================================================================

The closed loop from edge detection to kernel enforcement:

  1. Request arrives at the sensor Worker:
       POST /ingest { ip: "203.0.113.10", path: "/?file=../../../../etc/passwd" }

  2. Worker routes to IpLedger DO for that IP
       const id = env.IP_LEDGER.idFromName(ip);
       const stub = env.IP_LEDGER.get(id);

  3. DO runs scoreRequest() against the rule table
       LFI-DOTDOT + LFI-ETC-FILE match → score 1.00 → tier LOCKOUT

  4. DO persists ledger state, then fires dispatchLockout() once per IP:
       POST https://nemesis-origin/api/sensor-lockout
       Authorization: Bearer {NEMESIS_SENSOR_TOKEN}
       { ip, peak_score, matched_rules, first_seen, last_seen, source }

  5. Origin NEMESIS receives the dispatch:
       - Validates bearer token (NEMESIS_SENSOR_TOKEN env var)
       - Idempotency check: 409 if IP already in LOCKED_IPS,
                           202 if already in LOCKING_IPS
       - Adds IP to LOCKING_IPS, spawns active_defense_lockout(target_ip=ip)
         as a daemon thread
       - Returns 200 { status: "dispatched", ip, source }

  6. Counter-strike thread runs:
       - kill_shot_lockout(target_host=ip)
       - Exploits /diag?cmd= cmdi_glob vulnerability on the Red container
       - Installs iptables DROP on outbound ports 9100,80,443
       - Verifies via second HTTP call through the same RCE
       - PQC-seals the unlock command

  7. Red container's attack loop:
       - First few attacks after the DROP are dropped silently
       - Red's urlopen() returns status=0 for each
       - Consecutive failure counter increments
       - At 15 consecutive, circuit breaker trips
       - STATE['locked'] = True, attack loop halts

  End-to-end latency in verified runs: ~70ms from sensor ingest to kernel
  DROP. Circuit breaker trips 15-30 seconds later once Red's internal clock
  catches up.

  Dev guardrails:
    - workers_dev=false on both Workers
    - npm run deploy blocked at package.json level
    - NEMESIS_SENSOR_TOKEN default is dev-only, must be rotated before
      production via `wrangler pages secret put`
    - Production path uses Cloudflare Tunnel (authenticated mTLS) in place
      of the loopback HTTP call

================================================================================
8. LEARNING LOOP
================================================================================

8.1 Neural-Q reinforcement learning (engine/neural_q.py)

  Q-learning with experience replay. State features include URL path
  tokens, query parameters, HTTP headers, response status, timing. Action
  space is the attack family × variant matrix. Rewards come from capture
  success (+1 for RCE, +0.5 for bypass, 0 for benign, -0.1 for blocked).

  Trained models live in data/models/. purple_team.pt is the latest
  PurpleNet checkpoint.

8.2 Continuous learning (engine/continuous_learning.py)

  Runs in a background thread alongside the main event loop. Every new
  engagement writes to the replay buffer (engine/experience_replay.py),
  and a gradient step is taken every N transitions. Learning rate decays
  with sample count.

8.3 Distillation (engine/distillation.py)

  Produces per-family specialists from the general Q-network. Each
  specialist is a smaller, faster model that's better at one family than
  the generalist. Used by scripts/specialist_attack.py.

8.4 Strategy evolution (engine/strategy_evolution.py,
    engine/exploit_evolution.py)

  Genetic algorithm across attack chains. Each genome is a sequence of
  (family, technique, position, payload_template). Fitness is capture
  rate against the curriculum targets. Top-K genomes are preserved in
  data/evolution/evolution_state.json as a hall of fame.

8.5 Adversarial loop (engine/adversarial_loop.py)

  The outer loop that ties it all together. Red attacks, blue learns,
  blue deploys new rules, red evolves past them, loop. scripts/
  overnight_train.sh is the entry point.

================================================================================
9. CURRICULUM TARGETS (data/curriculum_targets/)
================================================================================

Nine intentionally vulnerable targets used for training and demos. They
run under docker-compose in data/curriculum_targets/docker-compose.yml and
listen on ports 9001-9010:

  9001 — blog              PHP+MySQL     SQLi + LFI + CMDi
  9002 — fileserver        Flask         SSTI + LFI
  9003 — api-gateway       Node          CMDi + Proto Pollution + SSRF
  9004 — user-mgmt         PHP           Auth bypass
  9005 — config-panel      PHP           WAF + CMDi + Deser + Upload
  9006 — java-log4j        Java          Log4Shell-style
  9007 — node-proto        Node          Proto pollution
  9008 — php-upload        PHP           File upload chains
  9010 — hardened-wp       WordPress     htaccess WAF (author-enum bypass)

Plus the CTF-grade:
  9090 — hardened-gauntlet — WAF + eval gadget, full 14-payload kill chain
         available via quantum-probe. Flag:
         CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}

Plus the hardened baseline:
  9300 — ares-baseline     — static nginx with no input surface, used as a
         "defense-works" reference target

================================================================================
10. DASHBOARD (dashboard/)
================================================================================

Static HTML + vanilla JS + Python serve.py backend. Runs on port 8080.

Five tabs:
  LIVE BATTLE     — Big BATTLE STATUS badge (NOT STARTED / RUNNING / LOCKED),
                    NEMESIS topology node, multi-attacker swarm cards (each
                    with EDGE tier + ORIGIN tier + kernel_locked flag),
                    live threat feed pulling from NEMESIS /api/dashboard,
                    defense status panel, PQC key fingerprint, Red intel.
  QUANTUM PROBE   — Payload table, FIRE PROBE button that shells out to
                    scripts/quantum_symbol_probe.py --weaponize and
                    re-renders, flag banner, 5 transforms reference.
  RANGE           — 13 curriculum / CTF / system targets with live
                    ONLINE/OFFLINE status from TCP probe.
  TRAINING        — 12 cyber-guardian scenarios (beginner → expert) —
                    COMMAND INJECTION 101 through APT SIMULATION and
                    ZERO-DAY HUNT.
  INTEL ARCHIVE   — Past engagements (placeholder).

Battle controls in header: START / END / RESET, each wired to
`docker compose up -d / stop / rm -f && up -d` via
dashboard/serve.py backend endpoints.

Backend endpoints (dashboard/serve.py):
  GET  /api/range/status    — TCP probe every range target
  GET  /api/attackers       — joined view: attackers roster + NEMESIS
                              escalation + edge sensor ledger + LOCKED_IPS
  GET  /api/battle/state    — badge + counters + running count
  GET  /api/quantum/last    — most recent weaponized run report
  POST /api/quantum/run     — fire scripts/quantum_symbol_probe.py --weaponize
  POST /api/battle/start    — docker compose up -d
  POST /api/battle/end      — docker stop on attackers (NEMESIS stays)
  POST /api/battle/reset    — full docker rm -f + up -d

================================================================================
11. QUANTUM-SYMBOL BYPASS RESEARCH
================================================================================

Discovered and productized 2026-04-12. Full writeup in
docs/QUANTUM_SYMBOL_EXPLOITS.md.

Hypothesis: Unicode quantum-notation symbols (bra-ket, operators, Greek
letters) can defeat ASCII-regex WAF rules because PCRE \b is ASCII-only by
default and literal `/` in a regex doesn't match U+2215 DIVISION SLASH.

Five transforms tested:
  homoglyph       — /etc/passwd → ∕etc∕passwd                (winner)
  dagger_split    — file:///etc/passwd → file†://ℏ/et⊗c/p...  (winner)
  braket_wrap     — |/etc/passwd⟩                             (no bypass)
  bra_prefix      — ⟨ψ|/etc/passwd                            (no bypass)
  state_collapse  — |ψ⟩⟨ψ|/etc/passwd                         (no bypass)

Only transforms that rewrite the core bytes actually bypass; wrapper-only
transforms leave the forbidden substring intact.

Weaponized harness (scripts/quantum_symbol_probe.py --weaponize):
  14/14 payloads landing on hardened-gauntlet (:9090). Captures the flag,
  exfiltrates the sqlite user database (which contains the admin MD5 for
  "Currahee2026!", crackable offline in seconds), dumps PHP source via
  php://filter, uses the XFF auth bypass to reach the admin panel and run
  post-auth shell via glob/string-concat.

Edge version: the same 14 payloads run from a Cloudflare Worker in
cloudflare/quantum-probe-worker. Verified 14/14 landing + flag capture via
POST /probe.

================================================================================
12. FILE LAYOUT (canonical)
================================================================================

/Users/tim/project/
├── ares.py                         — main CLI entry point
├── server.py                       — backend server
├── purple_vs_red.py                — one-shot purple-vs-red match
├── PLAN.txt                        — development plan (legacy)
├── PURPLE_TEAM_ARCHITECTURE.md     — earlier architecture doc (pre-edge)
│
├── engine/                         — core intelligence
│   ├── signature_families.py       — SHARED red/blue family registry
│   ├── purple_model.py             — PurpleNet neural classifier
│   ├── ai_brain.py                 — orchestration brain
│   ├── adversarial_loop.py         — outer train loop
│   ├── continuous_learning.py      — background Q-learning
│   ├── exploit_evolution.py        — genetic payload mutation
│   ├── strategy_evolution.py       — attack chain genetic algo
│   ├── neural_q.py                 — Q-learning core
│   ├── experience_replay.py        — replay buffer
│   ├── distillation.py             — specialist distillation
│   ├── training_loop.py            — training orchestrator
│   ├── force_on_force.py           — force-on-force harness
│   ├── zero_day_engine.py          — novel vuln discovery
│   ├── auto_harden.py              — defense rule deployment
│   ├── target_generator.py         — randomized target configs
│   ├── knowledge_graph.py          — persistent knowledge
│   ├── metrics_db.py               — SQLite metrics
│   ├── darpa_report.py             — report generator
│   └── orchestrator.py             — top-level orchestrator
│
├── agents/
│   ├── base.py
│   ├── red_team/
│   │   ├── coordinator.py
│   │   ├── meta_coordinator.py
│   │   ├── specialist_base.py
│   │   └── specialists/
│   │       ├── deser_specialist.py
│   │       ├── ssti_specialist.py
│   │       ├── cmdi_specialist.py
│   │       ├── sqli_specialist.py
│   │       └── path_specialist.py
│   └── blue_team/
│       └── coordinator.py
│
├── tools/red/          — 28 Python attack modules
├── tools/blue/         — adaptive_defense, forensics, hardening, network_monitor
├── tools/go/           — compiled Go tools (portscan, webfuzz, sshbrute, proxy, exploit_runner, service_exploit)
│
├── c2/                 — command & control
│   ├── pqc_lockout.py  — ML-KEM-1024 + ML-DSA-65 PQC lockout
│   ├── beacon.py
│   ├── handler.py
│   ├── post_exploit.py
│   ├── post_recon.py
│   ├── exfiltration.py
│   ├── data_harvester.py
│   ├── network_iterator.py
│   ├── docker_exploit.py
│   └── capture_flag.py
│
├── docker/             — the battle network
│   ├── docker-compose.yml          — nemesis + red{,-bravo,-charlie} + baseline
│   ├── purple/
│   │   ├── Dockerfile
│   │   └── purple_defender.py      — NEMESIS core (~3000 lines)
│   ├── red/
│   │   ├── Dockerfile
│   │   └── attack_service.py       — red attack service + hardened targets
│   └── baseline/
│       ├── Dockerfile
│       ├── nginx.conf              — hardened baseline nginx
│       └── html/
│
├── cloudflare/         — edge tier (DEV ONLY)
│   ├── quantum-probe-worker/
│   │   ├── wrangler.toml           — workers_dev=false, dev port 8787
│   │   ├── package.json            — deploy script blocked
│   │   └── src/index.ts            — 5 transforms + WEAPONIZED roster
│   └── nemesis-sensor/
│       ├── wrangler.toml           — workers_dev=false, dev port 8788, DO binding
│       ├── package.json
│       └── src/index.ts            — IpLedger DO + Worker routing
│
├── scripts/            — utilities and harnesses
│   ├── quantum_symbol_probe.py     — main quantum probe (survey + weaponize + ssh + socks modes)
│   ├── baseline_defense_training.py
│   ├── ares_red_probe.py
│   ├── ares_strike.py
│   ├── zero_day_pipeline.py
│   ├── breed_exploits.py
│   ├── test_exploits.py
│   ├── auto_pwn.py
│   ├── train_specialists.py
│   ├── run_curriculum.py
│   ├── overnight_train.sh
│   ├── firewall_setup.sh
│   └── local_purple_guard.py
│
├── dashboard/
│   ├── index.html                  — 5 tabs, vanilla JS
│   ├── app.js
│   ├── styles.css
│   └── serve.py                    — backend API (range, attackers, quantum, battle)
│
├── data/               — training corpora, model weights, target configs
│   ├── ctf_targets/hardened-gauntlet/   — the CTF target
│   ├── curriculum_targets/              — 9 curriculum targets
│   ├── defense_rules/                   — learned signature families
│   ├── models/neural/                   — trained model weights
│   ├── quantum_probe/                   — weaponized run reports
│   ├── force_on_force/                  — FoF session state
│   ├── purple_team/                     — purple team training corpus
│   ├── training/                        — glob database, exploit sessions
│   ├── evolution/                       — evolved payload hall of fame
│   └── zero_day_db/                     — confirmed zero-days
│
├── infra/                  — AWS live-fire range
│   ├── cloudformation.yml  — isolated VPC, NEMESIS + target instances
│   └── deploy.sh
│
└── docs/
    ├── ARES_SOFTWARE_ARCHITECTURE.md    — THIS FILE
    ├── ARES_EXECUTIVE_SUMMARY.md        — executive summary source doc
    ├── QUANTUM_SYMBOL_EXPLOITS.md       — quantum bypass writeup
    ├── PQC_LOCKOUT_WALKTHROUGH.md
    ├── AWS_LOCKOUT_MILESTONE.md         — 36ms AWS-to-AWS lockout record
    ├── CLOUD_SOVEREIGNTY.md
    ├── GOVERNANCE.md                    — NEMESIS four-gate governance
    ├── HARDENED_BASELINE.md
    ├── BASELINE_DEFENSE_TRAINING.md
    ├── GLOB_EXPLOIT_MANUAL.md
    ├── ZERO_DAY_PIPELINE.md
    ├── COMMANDS.md
    ├── CURRICULUM.md
    ├── AWS_LIVE_RANGE.md
    └── business_plan.txt                — NSI business plan source

================================================================================
13. VERIFIED METRICS (as of 2026-04-14)
================================================================================

Latency:
  Edge sensor ingest → origin enforcement → kernel DROP : ~70 ms end-to-end
  Origin kill-shot (multiport DROP install + verify)    : 16–26 ms
  AWS-to-AWS lockout milestone (docs/AWS_LOCKOUT_MILESTONE.md) : 36 ms

Capture:
  quantum probe weaponize vs hardened-gauntlet : 14 / 14 payloads landing
  gauntlet flag captured                       : CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}
  gauntlet admin MD5 cracked from sqlite dump  : "Currahee2026!" (in <1 s)
  hardened-wp user enum bypass                 : 1 / 1 (discloses "wpadmin")

Multi-attacker:
  swarm size             : 3 distinct Red containers
  per-IP lockout success : 3 / 3 independently kernel-locked
  circuit breaker trip   : 3 / 3 Red attack loops halted ~15-30s after DROP
  NEMESIS concurrency    : 3 parallel counter-strike threads without conflict

Detection:
  signature families loaded : 4 (glob, lfi, ssti, deser)
  total rules               : 35 at NEMESIS (+29 faithful subset at edge sensor)
  curriculum targets        : 9 curriculum + 1 hardened-gauntlet + 1 baseline

Training (from prior Phase 1 runs, logged in PLAN.txt):
  Level 1 (direct PHP)      : 10/10 captures, avg 33.6 s
  Level 2 (filter bypass)   : 10/10 captures, avg 13.1 s
  Level 3 (LFI→RCE)         : 10/10 captures, avg 34.3 s
  Level 4 (PHP deser)       : 10/10 captures, avg 37.3 s
  Level 5 (auth chain)      : 7/10 captures, avg 37.2 s
  Level 6 (combined random) : 18/20 captures, avg 36.2 s
  Phase 1 total             : 65/70 (92.9%)
  Overall system historic   : 142/145 (97.9%)

Cryptography:
  KEM algorithm    : ML-KEM-1024 (NIST FIPS 203)
  Symmetric cipher : AES-256-GCM
  Signature        : ML-DSA-65 (NIST FIPS 204)
  PQC fingerprint  : logged per deployment in STATE.pqc.fingerprint

================================================================================
14. DEPLOYMENT POSTURE
================================================================================

Three deploy surfaces. All three currently in dev.

14.1 Local docker compose (production-ready)
  docker compose -f docker/docker-compose.yml up -d --build
  Runs the full origin stack: NEMESIS + 3 Reds + baseline nginx. Battle
  network is 172.25.0.0/24. Dashboard at http://localhost:8080.

14.2 AWS live-fire range (infra/cloudformation.yml)
  CloudFormation stack creating isolated VPC with NEMESIS + target
  instances. Used for demos against real Kali attackers. See docs/
  AWS_LIVE_RANGE.md for run instructions.

14.3 Cloudflare edge (DEV ONLY — not blessed for deploy yet)
  cloudflare/quantum-probe-worker and cloudflare/nemesis-sensor both
  have workers_dev=false and package.json deploy blocks. Will launch
  once the NSI website is stable on nsicorp.org and the edge→origin
  tunnel is lit via Cloudflare Tunnel. Tim has the Cloudflare account;
  wrangler is authed with account_id 0fc41c21a6be19f1c763c87e03a4ae0b.

================================================================================
15. OPEN DESIGN QUESTIONS AND KNOWN GAPS
================================================================================

(Things a reader / reviewer / future Claude session should know are not
yet resolved or are deliberately out of scope today.)

  1. Dashboard INTEL ARCHIVE tab is a placeholder. Need a real past-
     engagement index + report viewer.

  2. The curriculum target orchestration is manual today (docker compose
     up inside data/curriculum_targets/). Needs a unified "spin-up the
     training range" harness callable from the dashboard.

  3. NEMESIS's native detection frequently wins the race against an edge
     sensor dispatch because Red's attack loop fires the moment the
     container boots. Benign (both paths converge on the same LOCKED_IPS
     entry) but makes the "pure sensor-only" demo hard to show. Fix is
     a startup-delay or listener-only flag on attack_service.py.

  4. PQC unlock ceremony needs a CLI wrapper (currently requires admin to
     call admin_unlock_red() directly).

  5. Specialist models are trained but not yet wired into the default
     attack dispatch path — meta_coordinator.py exists but isn't the
     primary entry for ares.py commands.

  6. Quantum probe's SSH and SOCKS5 harnesses (scripts/quantum_symbol_
     probe.py --ssh / --socks) are dev-only experimental modes; they
     found no bypass against OpenSSH 10.2p1 and Tor 0.4.9.6 (which is
     the correct negative result).

  7. No SBOM, no FedRAMP package, no CMMC 2.0 evidence bundle yet — all
     planned for post-SBIR Phase I.

================================================================================
3 MILES UP — 3 MILES DOWN — CURRAHEE
================================================================================
