# NEMESIS Sensor — Cloudflare Durable Object (dev)

Edge detection brain for ARES/NEMESIS. One Durable Object instance per
source IP holds the escalation ledger; a stateless Worker in front
routes requests to the right DO and returns the scored tier decision.

Pair with `cloudflare/quantum-probe-worker` — those two together are the
edge half of the "edge detection + origin enforcement" architecture. The
Worker does detection, the DO holds per-IP state, and origin NEMESIS
still owns the kernel-level counter-strike.

## Status

**DEV ONLY.** Same guardrails as quantum-probe-worker:

- `wrangler.toml` → `workers_dev = false`
- `package.json` → `npm run deploy` blocks with exit 1
- No account_id / routes / custom domains committed

## Tiers

| score | tier    | action   | http |
|-------|---------|----------|------|
| <0.30 | NONE    | PASS     | 200  |
| ≥0.30 | WATCH   | ALERT    | 200  |
| ≥0.60 | SUSPECT | BLOCK    | 403  |
| ≥0.80 | HOSTILE | TARPIT   | 403  |
| ≥0.95 | LOCKOUT | LOCKOUT  | 403  |

Aggregate score is `max(peak_single_hit, avg_matched + 0.05 * count)`.
A single strong match (e.g., `/etc/passwd`) jumps the tier immediately,
and a flood of weak matches still escalates over time.

## Run it locally

```bash
cd cloudflare/nemesis-sensor
npm install
npm run dev          # wrangler dev on :8788
```

## Endpoints

| method | path            | purpose |
|--------|-----------------|---------|
| GET    | `/`             | HTML status page |
| GET    | `/rules`        | dump the rule table the sensor scores with |
| POST   | `/ingest`       | `{ip?, path, body?}` → score + tier + action |
| GET    | `/status/:ip`   | current ledger for one IP |
| POST   | `/reset/:ip`    | clear one IP's ledger |

## Test matrix

```bash
# benign — should be NONE / PASS
curl -s -X POST http://127.0.0.1:8788/ingest \
  -H 'Content-Type: application/json' \
  -d '{"ip":"198.51.100.10","path":"/","body":""}' | jq .tier

# LFI — should be SUSPECT or HOSTILE immediately (LFI-ETC-FILE weight 0.60)
curl -s -X POST http://127.0.0.1:8788/ingest \
  -H 'Content-Type: application/json' \
  -d '{"ip":"198.51.100.20","path":"/?file=../../../../etc/passwd"}' | jq .tier

# SSTI
curl -s -X POST http://127.0.0.1:8788/ingest \
  -H 'Content-Type: application/json' \
  -d '{"ip":"198.51.100.30","path":"/?q={{7*7}}"}' | jq .tier

# deser
curl -s -X POST http://127.0.0.1:8788/ingest \
  -H 'Content-Type: application/json' \
  -d '{"ip":"198.51.100.40","path":"/api","body":"O:8:\"stdClass\":0:{}"}' | jq .tier

# Persistence across requests (same IP, multiple hits)
for i in 1 2 3 4; do
  curl -s -X POST http://127.0.0.1:8788/ingest \
    -H 'Content-Type: application/json' \
    -d '{"ip":"198.51.100.50","path":"/?page=../../etc/passwd"}' | jq -c '{tier, ledger}'
done

# Read back the ledger
curl -s http://127.0.0.1:8788/status/198.51.100.50 | jq
```

## Origin enforcement hook

On LOCKOUT the DO fires once at `NEMESIS_ORIGIN/api/sensor-lockout` with
`{ip, peak_score, matched_rules, first_seen, last_seen, source}`. In dev
this is `http://127.0.0.1:9100/api/sensor-lockout`; in real deploy it's
a Cloudflare Tunnel hostname. The endpoint on origin NEMESIS is **not
implemented yet** — the call will 404 and the sensor logs the failure,
but edge-side blocking continues regardless. Adding that endpoint to
`docker/purple/purple_defender.py` is the next piece; once it's in,
edge→origin becomes a real control plane.

## Not in this scope

- The origin-side `/api/sensor-lockout` handler on NEMESIS
- Cloudflare Tunnel setup (edge → origin is plain HTTP in dev)
- Dashboard integration (Sensor stats on the LIVE BATTLE tab)
