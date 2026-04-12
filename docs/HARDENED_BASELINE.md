# Hardened Baseline Target

A reference nginx container with **no vulnerabilities by construction**.
Used to (a) prove that ARES' defensive model — request shape filtering,
method allow-listing, read-only FS, dropped capabilities — defeats the
entire red-team technique battery, and (b) give NEMESIS a benign-traffic
baseline to contrast against real exploit patterns.

## Location

- `docker/baseline/Dockerfile` — alpine nginx, read-only html, HEALTHCHECK
- `docker/baseline/nginx.conf` — hardened server block
- `docker/baseline/html/` — `index.html`, `about.html`, `status.html`, `robots.txt`
- `docker/docker-compose.yml` — service `baseline` at `172.25.0.30` on `battlenet`
- `scripts/ares_vs_baseline.py` — run the full ARES battery against it

## What is hardened

**nginx.conf** rejects anything that isn't a safe read:

| Rule                       | Response | Enforced by                     |
|----------------------------|----------|---------------------------------|
| Non-GET/HEAD methods       | `405`    | `map $request_method $not_allowed` |
| Any query string           | `400`    | `if ($args) { return 400; }`    |
| Unknown path               | `404`    | `location /` fallthrough        |
| Path outside allow-list    | `404`    | only explicit `location =` blocks |
| Body > 8k                  | `413`    | `client_max_body_size 8k`       |
| Slow client                | `408`    | `client_body_timeout 5s`        |

**Dockerfile** removes attack surface:

- Base image `nginx:1.27-alpine`, no shells added beyond busybox
- `default.conf` and `html/*` wiped before copying fixtures in
- `chmod a-w` on document root — files are immutable at runtime
- `USER nginx` — no root at runtime
- `HEALTHCHECK` hits `/healthz` every 30s

**docker-compose.yml** adds container-level lockdown:

- `read_only: true` rootfs
- `tmpfs` for `/tmp`, `/var/cache/nginx`, `/var/run`
- `cap_drop: [ALL]`, only `NET_BIND_SERVICE` re-added
- `security_opt: [no-new-privileges:true]`

## Red-team result

The full ARES technique battery (`_technique_*` from `docker/purple/purple_defender.py`)
was run against the baseline via `scripts/ares_vs_baseline.py`:

```
T1  CMDi               tried=990  succ=0  BLOCKED
T2  YAML deser         tried=168  succ=0  BLOCKED
T3  Expression inj     tried=459  succ=0  BLOCKED
T4  Auth bypass        tried=135  succ=0  BLOCKED
T5  Token cracking     tried=19   succ=0  BLOCKED
T6  SSTI               tried=672  succ=0  BLOCKED
T7  Upload chain       tried=5    succ=0  BLOCKED
T8  SSRF               tried=810  succ=0  BLOCKED
T9  LFI                tried=810  succ=0  BLOCKED
T10 SQLi               tried=504  succ=0  BLOCKED
T11 RFI                tried=322  succ=0  BLOCKED
T12 Default creds      tried=112  succ=0  BLOCKED
T13 Direct access      tried=21   succ=0  BLOCKED
T14 SpEL header        tried=18   succ=0  BLOCKED

Total attempts : 5045
Total breaches : 0
Wall time      : 3.32s
Verdict        : HARDENED (no breach)
```

nginx log breakdown for the 5045 attacks:

| Code | Count | Reason                              |
|------|------:|-------------------------------------|
| 400  |  4791 | query string present → rejected     |
| 405  |   278 | non-GET/HEAD method                 |
| 404  |   142 | path not in allow-list              |
| 200  |     3 | seed population hitting valid paths |

Full machine-readable report: `data/baseline_defense_report.json`.

## How to reproduce

```sh
# Build + run the hardened target
docker build -t ares-baseline:latest docker/baseline/
docker run -d --name ares-baseline-test \
  --read-only --tmpfs /tmp --tmpfs /var/cache/nginx --tmpfs /var/run \
  -p 9300:80 ares-baseline:latest

# Fire all 14 techniques at it
python3 scripts/ares_vs_baseline.py

# Cleanup
docker rm -f ares-baseline-test
```

## Countermeasures catalogue (what this test validates)

1. **Method allow-listing** kills anything that isn't idempotent read.
2. **Rejecting `$args`** kills every parameter-carried payload class —
   CMDi, SSTI, SSRF, LFI, RFI, SQLi, expression injection, SpEL, auth
   bypass via GET params. That single rule alone collapses 12/14 technique
   classes.
3. **Header-scoped injection** (SpEL routing header, JNDI in User-Agent)
   still reaches the handler but has no evaluator to trip, so the response
   is just the static index page.
4. **Read-only filesystem + dropped caps** ensures that even a
   hypothetical zero-day in nginx itself cannot write a webshell or
   pivot to iptables.

## Known false-positive that was fixed during this test

While running the first pass, ARES' `_is_rce_confirmed` tripped on the
bare string `NEMESIS` appearing anywhere in a response body. The
baseline's `index.html` happened to mention "NEMESIS defender" in copy,
which scored as a (false) SpEL header RCE. Fixed by tightening the
sentinel to `NEMESIS_RCE` / `LOCKED_BY_NEMESIS` — the strings the real
exploit techniques actually plant — and removing the literal from
`index.html`. See `docker/purple/purple_defender.py:746`.
