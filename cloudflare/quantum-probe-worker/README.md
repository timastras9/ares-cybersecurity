# NEMESIS Quantum Probe — Cloudflare Worker (dev)

Edge port of `scripts/quantum_symbol_probe.py --weaponize`. Same 14 weaponized
payloads (LFI, RCE, auth bypass, source disclosure, SQLi tautology, newline
cmdi), same 5 quantum transforms (homoglyph, braket_wrap, bra_prefix,
dagger_split, state_collapse), same hardened-gauntlet + hardened-wp targets.

## Status

**DEV ONLY.** Kept out of deploy until Cloudflare Agents Week blessing. The
guardrails are:

- `wrangler.toml` → `workers_dev = false` (no public subdomain even if deployed)
- `package.json` → `npm run deploy` prints a block message and exits 1
- No routes, no KV, no Durable Objects wired yet
- No account_id / zone_id committed

## Layout

```
cloudflare/quantum-probe-worker/
├── package.json       devDeps: wrangler, workers-types, typescript
├── wrangler.toml      worker config, dev only
├── tsconfig.json      strict TS
├── src/
│   └── index.ts       transforms + WEAPONIZED roster + probe runner + routing
└── README.md          this file
```

## Run it locally

```bash
cd cloudflare/quantum-probe-worker
npm install
npm run dev        # wrangler dev on :8787
```

Then exercise it:

```bash
# status page
curl http://127.0.0.1:8787/

# list the five transforms with example output
curl http://127.0.0.1:8787/transforms | jq

# fire the full weaponized chain against the local gauntlet
curl -X POST http://127.0.0.1:8787/probe \
  -H 'Content-Type: application/json' \
  -d '{"target":"http://127.0.0.1:9090"}' | jq

# fire the single hardened-wp user-enum bypass
curl -X POST http://127.0.0.1:8787/probe \
  -H 'Content-Type: application/json' \
  -d '{"target":"http://127.0.0.1:9010"}' | jq
```

Success condition against the gauntlet: `hits: 14, total: 14, flag:
"CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}"`.

## Endpoints

| method | path         | purpose                                        |
|--------|--------------|------------------------------------------------|
| GET    | `/`          | HTML status page                               |
| GET    | `/transforms`| JSON, the 5 quantum transforms applied to a demo string |
| POST   | `/probe`     | `{ target }` → runs the WEAPONIZED chain      |

## Why a Worker

The probe is pure outbound HTTP with small request bodies and snippet
matching — zero state, zero syscalls, no native deps. It's the part of
the ARES stack that maps cleanest to the Cloudflare edge: running it from
a Worker means the full chain can fire from hundreds of Cloudflare PoPs
against external targets in parallel, which is a real upgrade over the
single-host Python probe.

The kernel-level lockout half of NEMESIS stays self-hosted — iptables,
liboqs PQC, and the Red-container counter-RCE all need syscalls / C
extensions that don't fit in a V8 isolate. The split architecture is
deliberate: edge for detection + probing, origin for enforcement.

## Next pieces (not in this worker)

- **Detection Durable Object** — per-source-IP escalation ledger living
  at the edge, with an alarm-based tarpit and a service binding out to
  the self-hosted NEMESIS for kernel enforcement.
- **Dashboard on Pages** — port `dashboard/` to Cloudflare Pages with a
  Worker backing `/api/*` calls so the Quantum + Range tabs run from the
  edge while the Live Battle tab still talks to local docker over a
  tunnel.
