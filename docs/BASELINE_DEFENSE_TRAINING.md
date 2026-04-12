# Baseline Defense Training

A defensive training mode for the NEMESIS detector that uses a
hardened, non-vulnerable reference target.

## Why a hardened target

The detector inside `docker/purple/purple_defender.py` was previously
trained against deliberately vulnerable services. That works for
training response logic, but it does not exercise the most important
detector property in production: **separating benign HTTP traffic
from probe traffic against a service that is not actually exposing
anything**. False positives on real, healthy services are the failure
mode that matters most for active cyber defense.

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

## What the training pass does

`scripts/baseline_defense_training.py`:

1. Loads `data/training/glob_database.json` (78 universal Unix glob
   command patterns).
2. Sends a configurable number of benign requests against the
   baseline (`/`, `/about.html`, `/status.html`, `/healthz`,
   `/robots.txt`) using a rotating pool of normal user-agents.
3. Sends an equal number of glob-pattern probes through three URL
   positions (path, `?q=`, `?file=`, `?cmd=`). Every probe is
   rejected by the hardened nginx (`400` for query strings, `404`
   for unknown paths, `405` for non-GET methods).
4. Featurizes every observed request, scores it with a small set
   of glob-aware rules, and writes the resulting detector signature
   set, baseline traffic profile, and precision/recall report.

## Outputs

| File | Contents |
|---|---|
| `data/defense_rules/glob_signatures.json` | Trained detector rules + threshold + metrics |
| `data/defense_rules/baseline_profile.json` | Path / status / latency profile of benign traffic |
| `data/defense_rules/training_report.json` | Full run summary |

## How to run

```bash
cd docker && docker compose up -d baseline
python3 scripts/baseline_defense_training.py 250
```

The first command builds and starts the hardened reference target on
port `9300`. The second command runs 250 benign + 250 probe requests
and writes the detector outputs.

## Reading the report

A healthy run looks like this:

```
[TRAIN] 78 signature templates
[TRAIN] sending 250 benign requests
[TRAIN] sending 250 signature probes (all rejected at request layer)
[TRAIN] probes rejected by hardened target: 250/250 (100%)
[TRAIN] detector  precision=1.0  recall=1.0  accuracy=1.0
```

The 250/250 figure is the property that matters: it confirms the
reference target is genuinely non-vulnerable for this signature
class, so any detector lift comes from observing request patterns
in the access log rather than from the target reacting to them.
