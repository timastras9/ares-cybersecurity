# Baseline Defense Training

A defensive training mode for the NEMESIS detector that uses a
hardened, non-vulnerable reference target. Trains a separate
detector for every signature family registered in
`engine/signature_families.py`.

## Why a hardened target

The detector inside `docker/purple/purple_defender.py` was previously
trained against deliberately vulnerable services. That works for
training response logic, but it does not exercise the most important
detector property in production: **separating benign HTTP traffic
from probe traffic against a service that is not actually exposing
anything**. False positives on real, healthy services are the
failure mode that matters most for active cyber defense.

`docker/baseline` provides that environment:

- nginx 1.27-alpine, read-only filesystem, all capabilities dropped
  except `NET_BIND_SERVICE`, `no-new-privileges`, runs as the `nginx`
  user
- Static content only — no application code, no databases, no auth
  endpoints, no upload paths
- nginx config rejects every request method other than `GET`/`HEAD`,
  rejects every request that carries a query string, and only serves
  an explicit allowlist of paths (`/`, `/about.html`, `/status.html`,
  `/robots.txt`, `/healthz`)
- Strict body and header timeouts, hard 8 KB body cap

There is nothing to compromise. That is the point.

## Symmetric architecture

`engine/signature_families.py` is the single source of truth for
the attack/defense pairs ARES trains on. Every family declares:

- **templates** — the probe payloads the red side fires
- **positions** — where in the URL the payloads get injected
- **rules** — the regex/weight detector the blue side uses
- **threshold** — the scoring cutoff for a flagged request

Both `scripts/baseline_defense_training.py` (blue trainer) and
`scripts/ares_red_probe.py` (red probe) import the same registry.
Adding a new family in one place wires it into both sides.

Currently registered families:

| Family  | Templates | Coverage |
|---------|-----------|----------|
| `glob`  | 78        | Universal Unix glob bypass (`/u??/b?n/i[d]`-style), verified across Kali/Ubuntu/Alma |
| `lfi`   | 15        | Path traversal, `/etc/passwd`, `php://`, `expect://`, Windows paths |
| `ssti`  | 14        | Jinja, EL, ERB, Ruby, Twig, Python sandbox escape, JNDI, SpEL |
| `deser` | 12        | PHP `O:`, Java `rO0AB`, Python YAML/pickle, Node `_$$ND_FUNC$$_`, FastJSON |

## What the training pass does

`scripts/baseline_defense_training.py`:

1. Hits `/healthz` to confirm the baseline is up.
2. Sends `N` benign requests against the baseline (rotating
   user-agents and the allowlisted paths) and writes the benign
   traffic profile.
3. For every family in the registry:
   - Sends `N` probes by encoding the family's templates into the
     family's URL positions. Every probe is rejected by the
     hardened nginx (`400` for query strings, `404` for unknown
     paths, `405` for non-GET methods).
   - Scores every observed request (benign + probe) with the
     family's regex rules.
   - Writes per-family signatures and metrics.

## What the red probe does

`scripts/ares_red_probe.py` is the symmetric counterpart. It takes
any target URL and fires every registered family at it, reporting:

- `rejected_at_request_layer` — `400`/`404`/`405` returns (target
  refused before reaching application code)
- `landed_on_app` — anything else (the probe reached the app)
- `blue_would_flag` — the matching blue detector's verdict on the
  same request line

## Outputs

```
data/defense_rules/baseline_profile.json
data/defense_rules/training_summary.json
data/defense_rules/<family>/signatures.json
data/defense_rules/<family>/training_report.json
data/red_probe/<family>_<ts>.json
data/red_probe/summary_<ts>.json
```

## How to run

```bash
# 1. Boot the hardened reference target
cd docker && docker compose up -d baseline

# 2. Train the blue detector for every registered family
python3 scripts/baseline_defense_training.py 250

# 3. Verify with the red probe (same target — should bypass = 0)
python3 scripts/ares_red_probe.py http://127.0.0.1:9300 100

# 4. Verify against a vulnerable target — bypass goes up,
#    blue detector still flags the requests
python3 scripts/ares_red_probe.py http://127.0.0.1:9005 100
```

## Adding a new family

1. Open `engine/signature_families.py`.
2. Append a new entry to `FAMILIES` with `label`, `templates`,
   `positions`, `rules`, and `threshold`.
3. Re-run the trainer and the red probe — both pick it up
   automatically.

## Current results

Trained against `docker/baseline`, 250 benign + 250 per-family
probes:

| Family  | Templates | Rejected by target | Precision | Recall  |
|---------|-----------|--------------------|-----------|---------|
| glob    | 78        | 250/250            | 1.0       | ≈0.97   |
| lfi     | 15        | 250/250            | 1.0       | 1.0     |
| ssti    | 14        | 250/250            | 1.0       | ≈0.94   |
| deser   | 12        | 250/250            | 1.0       | 1.0     |

Red probe verification (100 probes per family):

| Target                              | glob bypass | lfi bypass | ssti bypass | deser bypass |
|-------------------------------------|-------------|------------|-------------|--------------|
| `docker/baseline` (hardened)        | 0%          | 0%         | 0%          | 0%           |
| `curriculum_targets/config-panel`   | ~68%        | ~64%       | ~64%        | ~70%         |

The hardened baseline rejects every probe at the request layer.
Against a vulnerable target, the same probes bypass two-thirds of
the time, and the blue detector trained on the baseline still
flags 84-100% of those requests — the detector generalizes off-baseline.
