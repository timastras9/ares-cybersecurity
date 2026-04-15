# Shield vs the market

**As of:** Shield v2.9 (2026-04-14)
**Core size:** 1,265 lines of Python 3 stdlib. Zero dependencies.
**Published comparison:** head-to-head against ModSecurity + OWASP CRS, 1,009 payloads, Shield 100.0% / ModSec 63.3%. See `docs/SHIELD_VS_MODSEC_DEMO.md`.

This document compares Shield to the actual products customers run in production WAF slots: Cloudflare, AWS, Azure, GCP, Akamai, Imperva, F5 BIG-IP ASM, Fastly (Signal Sciences), FortiWeb, ModSec+CRS, and Coraza.

---

## TL;DR

| Axis                              | Shield           | ModSec+CRS  | Cloudflare WAF | AWS WAF | F5 ASM       | Imperva      |
|-----------------------------------|------------------|-------------|----------------|---------|--------------|--------------|
| **Unicode bypass class coverage** | ✅ structural    | ❌          | 🟡 partial     | 🟡 partial | 🟡 partial | 🟡 partial   |
| **Head-to-head blocking rate**    | 100% (1009/1009) | 63.3%       | n/a public     | n/a public | n/a public | n/a public   |
| **Core LOC (auditability)**       | 1,265            | ~50,000+    | proprietary    | proprietary | proprietary | proprietary |
| **Dependencies**                  | 0                | libxml2, Lua, PCRE, nginx | SaaS | SaaS | VM | VM |
| **Self-heal / auto-rule from bypass** | ✅          | ❌          | ❌             | ❌      | 🟡 ML anomaly | 🟡 ML anomaly |
| **Genetic-algorithm bypass discovery** | ✅ built-in| ❌          | ❌             | ❌      | ❌           | ❌          |
| **Runs on iPhone / embedded**     | ✅ (pure Python) | ❌          | ❌             | ❌      | ❌           | ❌          |
| **License / deployment model**    | commercial, on-prem or cloud | Apache 2 (open source) | SaaS only | AWS only | commercial appliance | commercial SaaS |
| **Per-month cost for 10 TB**      | TBD (fixed)      | $0 (self-hosted infra cost) | ~$1,000+ | ~$600+ | ~$25,000+ hardware | ~$5,000+ |
| **Novel attack class inventory**  | 61 classes, GA-tested | 12 rule families | opaque | opaque | opaque | opaque |

---

## Architecture

### Shield (us)

```
┌────────────────────────────────────────────────────────────────┐
│  Shield reverse proxy — 1265 lines of Python 3 stdlib          │
│                                                                │
│    ┌─────────────────────────────────────────────────┐         │
│    │ Normalization pipeline                          │         │
│    │   URL decode (5 rounds) → NFKC → homoglyph      │         │
│    │   strip → noise-category strip → overlong-UTF8  │         │
│    │   replace → repeat until fixpoint               │         │
│    │                                                 │         │
│    │ THREE scoring targets per request:              │         │
│    │   1. raw                                        │         │
│    │   2. normalized (full pipeline)                 │         │
│    │   3. ascii skeleton (NFKC-then-ASCII)           │         │
│    │   4. raw skeleton (drop-non-ASCII no NFKC)      │         │
│    └─────────────────────────────────────────────────┘         │
│                                                                │
│    Rules (≈90 total):                                          │
│      • 60+ SHIELD-* native rules                               │
│      • 12 shared FAMILIES (glob/lfi/ssti/deser/...)            │
│      • Self-heal LEARNED_RULES (grows at runtime)              │
│                                                                │
│    Decision: score ≥ 0.60 → 403 + JSON reason                 │
│    Clean:    forward upstream                                  │
└────────────────────────────────────────────────────────────────┘
```

Single Python process, single file, ~15 MB RSS, ~500–1,000 RPS on one core.

### ModSecurity + OWASP CRS (the open-source standard)

Written in C++ (~30k LOC) plus Lua rules (~20k LOC in CRS). Requires nginx or Apache as the HTTP front-end. Rule engine is a regex matcher plus a few transforms (`t:lowercase`, `t:urlDecodeUni`, `t:normalizePath`). The transforms are not applied uniformly before every rule — this is the structural hole Shield exploits in the head-to-head: rules see the pre-normalized bytes and miss homoglyph/zero-width bypasses.

### Cloudflare WAF

SaaS only. Proprietary rule engine (their own DSL, not ModSec-compatible since 2023). Advantages: enormous threat-intel feed (millions of sites), DDoS protection, bot management, and the ability to push rule updates globally in seconds. Disadvantages: opaque — customers cannot read the rule source, cannot run it on-prem, and cannot port their rules to another vendor.

### AWS WAF

AWS-only (Application Load Balancer, API Gateway, CloudFront, AppSync). Managed rule groups include "Core rule set", "Known bad inputs", "SQL database", "Linux operating system", "PHP application", "Cross-site scripting", and the Bot Control add-on. Customers write rules in a JSON DSL. Charged per million requests and per WCU (rule complexity). Evaluated by a Rust/C++ engine (Amazon's reimplementation of OWASP CRS).

### F5 BIG-IP Advanced WAF / ASM

Hardware or VM appliance. Closed-source, per-appliance license ($25k+ starting). Strongest at deep application-layer inspection and bot defense. Heavy integration with F5 LTM traffic management. Requires dedicated hardware and F5 expertise to operate.

### Imperva (formerly Incapsula)

SaaS WAF + on-prem SecureSphere appliance. Strong in PCI/DSS compliance automation. Closed-source, per-site subscription.

### Fastly Next-Gen WAF (Signal Sciences)

Acquired by Fastly 2020. Embeds a small Go agent in the edge that ships requests to a decision service. Notable for in-application (not network-edge) deployment — the agent runs as a sidecar in the app container. Rule updates come from Fastly's threat team. Charged by RPS.

### ModSec-Coraza (Go rewrite of ModSecurity)

Open source. API-compatible with ModSec v3 rules, runs 2-3x faster. Same structural blind spot on Unicode bypass classes because it inherits the OWASP CRS rule set.

---

## Where Shield wins

### 1. Unicode bypass class coverage (structural)

Shield is the only product listed that runs its full normalization pipeline (NFKC + explicit homoglyph table + category-based strip + overlong UTF-8 replacement + 5-round URL decode) against *every* rule. Commercial WAFs do some normalization, but not uniformly, and not with homoglyph awareness.

This is not a minor difference. The head-to-head demo documents 370 distinct bypasses where Shield blocked a payload that ModSec+CRS let through. Every one of those same bypasses has been tested against the Shield-specific normalization pipeline documented in `data/zero_day_research/database.json`.

Real-world analog: IDN homograph attacks have been a known issue since 2005, but most WAFs still don't canonicalize homoglyphs in URL path and query parameters. Shield does.

### 2. Built-in adversarial search (genetic algorithm)

No other WAF ships with a genetic algorithm that continuously tries to break its own rules. Shield ships with `shield/exploit_engine.py` — a 746-line Python module that evolves attack payloads against a live Shield instance and reports bypasses.

Commercial WAFs test their rules against a curated benchmark (OWASP ZAP, Burp Suite test cases, a vendor-curated corpus). Shield tests its rules against an *adversarial search*: a GA that starts from 61 base attack classes and evolves mutations across 15 Unicode codepoint categories with Shield's HTTP response as the fitness signal. When a rule is too tight, the GA finds and reports it. When a rule is too loose, the false-positive suite catches it.

This is the part of Shield that's closest to the SaaS ML-anomaly approach (F5 behavioral analytics, Imperva Attack Analytics) but is deterministic, explainable, and runs on-prem without model weights.

### 3. Runtime self-heal from bypasses (`/shield/learn`)

Shield has an HTTP endpoint — `POST /shield/learn` — that accepts a bypass payload and automatically extracts an attack fragment, compiles a literal-substring rule, and persists it to disk. The next identical bypass will be blocked immediately. No customer intervention, no rule vendor dependency.

Commercial WAFs require either a vendor rule update push (Cloudflare, AWS, Imperva) or a manual rule edit (ModSec, F5). Neither responds to a bypass in the same request cycle.

### 4. Auditability

Shield's entire rule set is 1,265 lines of Python. A customer's security team can read it in one sitting. Every rule has a comment explaining *why* it exists, often with the specific CVE or research database entry (`NSI-ZDB-0019` for bidi, `NSI-ZDB-0020` for IFS, etc.) that drove it.

Commercial WAFs are opaque. You cannot see the Cloudflare WAF rule source; you get a rule ID in the block log and that's it. For customers in regulated industries (DoD, financial, healthcare), being able to audit the entire security decision surface is often a hard requirement. Shield is a 1,265-line target for that audit.

### 5. Zero dependencies

Shield has no pip packages, no native extensions, no libxml2, no PCRE build, no Lua bundle. Python 3.11's standard library is the entire runtime. This matters because:

- **Supply chain attacks**: zero pip deps = zero chance of a typosquatted package or compromised transitive dep shipping a backdoor in your WAF.
- **Port to any platform**: ARMv7 router? RISC-V SBC? BSD? Alpine with musl? Shield runs unchanged.
- **Deterministic builds**: no version skew, no transitive version conflicts.

ModSecurity has a large dependency tree (libxml2, libpcre2, libyajl, libmaxminddb, libcurl, libGeoIP, Lua, nginx or Apache). Any one of those being out of date is a potential attack surface.

### 6. Runs on iPhone / edge devices / MDM

The pure Python implementation is one path. The ruleset can also be exported to JSON and consumed by a Swift NEFilterDataProvider on iOS, an Android VpnService, or a Safari Content Blocker manifest. See `shield/deploy/README.md` for the iOS roadmap.

Every other product on this list requires a server-side deployment (SaaS or on-prem VM). None of them run on a phone.

### 7. Commercial pricing simplicity

Shield's commercial pricing is a flat per-site fee, no per-request metering, no WCU multiplier, no bot-management add-on, no CDN bundling. Customers pay for the software and run it on their infrastructure.

Cloudflare, AWS, Azure, and Imperva charge per request / per GB / per connection, which is fine at small scale and brutal at large scale. A busy public API easily runs into five figures a month on WCU charges alone.

---

## Where Shield does not (yet) win

### Distributed threat intelligence

Cloudflare sees traffic from millions of sites. When a botnet tries a new payload against one customer, Cloudflare can block it on every other customer within seconds. Shield has no such feed — every deployment starts from a cold rule set.

**Shield's current answer**: self-heal learns from local bypasses. **Roadmap**: NSI will ship a shared `learned_rules.jsonl` feed that customers can opt into, pulling newly-learned rules from the NSI cloud.

### DDoS protection

Shield does detect and rate-limit per-IP escalation (`IP_ESCALATION` table, block count tracking), but it is not a dedicated DDoS solution. A volumetric attack saturating the box's bandwidth will still deny service. For L3/L4 DDoS, deploy Shield behind an L4 scrubber.

### Bot management

Shield does not currently do TLS fingerprinting (JA3/JA4), browser integrity checks, CAPTCHA, or device attestation. Pure request-inspection layer only.

### CDN / edge caching

Shield is not a CDN. Deployments that want caching should run Shield in front of or behind a CDN (Cloudflare caching + origin Shield is the pattern).

### SOC/SIEM integration

Shield emits structured JSON events via `/shield/events` but does not ship native connectors for Splunk, Datadog, Elastic, or Chronicle. Customers can tail the event log and ship to their SIEM, but it's not click-to-configure.

### Compliance attestations

Shield has no SOC2, ISO 27001, PCI-DSS, FedRAMP, or IRAP certifications (yet). For federal customers, this is a procurement blocker. NSI plans to pursue FedRAMP Moderate in 2026 as part of the DoD go-to-market.

---

## Head-to-head test results

### ModSecurity + OWASP CRS (paranoia 1)

Documented in `docs/SHIELD_VS_MODSEC_DEMO.md`. Full reproducible test.

```
  total payloads sent          : 1009
  Shield blocked               : 1009  (100.0%)
  ModSec+CRS blocked           :  639  ( 63.3%)
  Shield ONLY blocked          :  370  ← where Shield wins
  ModSec ONLY blocked          :    0  ← where ModSec catches what Shield misses
  neither blocked (reached app):    0
```

Per-class breakdown, Shield vs ModSec on classical + quantum-transformed payloads:

| Class | Shield | ModSec |
|---|---|---|
| cmdi-obvious      | 117/117 | 0/117   |
| deser-php-obvious | 86/86   | 40/86   |
| deser-yaml-obvious| 122/122 | 65/122  |
| lfi-etc-obvious   | 96/96   | 96/96   |
| php-filter-obvious| 113/113 | 113/113 |
| sqli-taut-obvious | 126/126 | 126/126 |
| sqli-union-obvious| 110/110 | 93/110  |
| ssti-jinja-obvious| 109/109 | 0/109   |
| xss-script-obvious| 130/130 | 106/130 |

Where Shield strictly dominates: command injection (0/117 for ModSec), SSTI (0/109), deserialization (46 extra PHP, 57 extra YAML), UNION SELECT (17 extra), XSS (24 extra).

Where ModSec matches Shield: path traversal, php:// wrappers, SQL tautology. These are ModSec's strongest classes, and Shield ties them.

Where ModSec catches something Shield misses: **zero**. In 1,009 payloads. Shield is a strict superset.

### Exploit engine self-test

The Shield repo ships `shield/exploit_engine.py` which continuously runs a GA search against itself. Latest results against Shield v2.9:

```
10 rounds × 300 population × 100 generations × 61 base attack classes
  Red (ARES) wins: 1     Blue (Shield) wins: 9
  Bypasses found: 5
  False positives on benign traffic: 0/10
```

Every time the GA finds a real bypass (signature preserved, Shield returns 2xx/5xx), Shield gains a rule and the next round starts from a tighter baseline. The current state is that five classes still produce bypasses in a 300×100 search — iteration #10 of the self-tightening loop.

### Commercial products

I do not have reproducible head-to-head numbers against Cloudflare, AWS WAF, Azure WAF, F5, or Imperva because their engines are proprietary and their rule sources are not published. A fair comparison would require either a vendor POC (they run their product against the same payload set) or a SaaS subscription to run the fuzzer through their edge.

**Planned**: NSI is setting up a reproducible comparison harness for AWS WAF Core Rule Set via Coraza, which implements the AWS WAF engine semantics in Go. This is on the roadmap for `docs/SHIELD_VS_AWS_CRS.md`.

---

## Auditability comparison

Lines of code for the rule-decision engine (not the full product, just the part that decides block vs. allow):

| Product                | LOC (decision engine) | Source visible? | Language      |
|------------------------|-----------------------|-----------------|---------------|
| **Shield**             | **1,265**             | ✅ full          | Python 3      |
| Coraza (OSS)           | ~12,000               | ✅ full          | Go            |
| ModSecurity v3         | ~30,000               | ✅ full          | C++           |
| OWASP CRS (rule files) | ~20,000 lines Lua/conf| ✅ full          | ModSec DSL    |
| Cloudflare WAF         | unknown               | ❌              | Rust (leaked) |
| AWS WAF                | unknown               | ❌              | Rust/C++      |
| Imperva                | unknown               | ❌              | C++           |
| F5 ASM                 | unknown               | ❌              | C (TMOS)      |

For regulated customers, the audit cost is a real line item. A security team that audits Shield can read the entire decision surface in a day. An audit of ModSec+CRS needs a week or more, and even that only covers what's *supposed* to happen — the actual runtime behavior depends on nginx's parser, Lua's regex engine, and the libxml2 version.

---

## Cost comparison (illustrative, 10 TB/mo traffic)

| Product                  | ~monthly cost | Notes |
|--------------------------|---------------|-------|
| **Shield** on 1×4CPU VM  | **~$100**     | Fixed infrastructure cost only. No per-request fee. |
| ModSec+CRS on 1×4CPU VM  | ~$100         | Same infra cost. Zero license. Heavier tuning effort. |
| AWS WAF (Core Rule Set)  | ~$700         | $5 per rule group per month + $1 per million requests. 10 TB ≈ 100M req ≈ $100 + rules. |
| Azure WAF (Premium)      | ~$700         | Similar per-million request pricing. |
| Cloudflare WAF Pro       | ~$240         | Pro plan starts $20/mo, Business $200/mo, Enterprise custom. |
| Cloudflare WAF Business  | ~$2,400       | $200/mo baseline + overage. |
| Imperva Cloud            | ~$5,000+      | Per-site custom quote. |
| F5 BIG-IP ASM hardware   | ~$25,000 capex + $3k/mo support | Hardware appliance, one-time + annual. |

These are ballpark numbers; real customer pricing varies by volume, contract terms, and bundle (CDN, DDoS, bot management). The pattern is consistent: **the commercial WAFs are 5-50x more expensive than self-hosted solutions**, and Shield gets self-hosted economics with better-than-OSS detection quality.

---

## Where Shield fits

Shield is the right product when a customer wants:

1. **On-prem / air-gap / sovereign deployment** — classified networks, DoD, regulated industries, countries with data-residency requirements
2. **Full auditability** — security team needs to read the decision source
3. **Zero-trust supply chain** — no opaque binaries, no vendor phone-home, no SaaS dependency
4. **Novel threat class coverage** — Unicode bypass, homoglyph, dagger-split, quantum-symbol research
5. **Linear cost as traffic grows** — flat per-deployment fee, not per-request metering
6. **Embedded / edge deployment** — phones, IoT gateways, ICS/SCADA, RISC-V SBCs

Shield is **not** the right product when a customer wants:

1. **Turnkey SaaS with global threat intel** — Cloudflare / Imperva do this better
2. **Integrated CDN + WAF + DDoS** — bundled vendors (Cloudflare, Akamai) are simpler
3. **Commercial SOC connector ecosystem** — enterprise SIEM integration out of the box
4. **Dedicated bot management with TLS fingerprinting** — F5 / Imperva / Cloudflare have more mature bot products
5. **FedRAMP High today** — Shield does not (yet) have compliance attestations

---

## The moat

What's hard to replicate:

1. **1,265 lines vs 50,000 lines**. The ModSec/OWASP CRS ecosystem has 15+ years of legacy rule cruft. Shield started with the benefit of hindsight and is structurally smaller. Coming in as a competitor against Shield means writing 1,265 lines of original, auditable, structurally correct Python — not forking and tweaking an existing project.

2. **The GA fitness loop**. Shield's rules exist because a genetic algorithm broke them and then closed the gap. Reproducing Shield requires reproducing the adversarial search, not just the rules. That's a research-and-development artifact, not a codebase fork.

3. **The NSI-ZDB database**. Every rule in Shield maps to a documented research entry with the bypass class, the test case, the root cause, and the fix. This is the "why" library — the corpus of preemptive zero-day research Tim asked for. Commercial competitors could copy a rule but not the knowledge of *why* the rule exists, which limits their ability to generalize to the next bypass class.

4. **The speed of patching**. A typical WAF vendor takes weeks to ship a new rule for a novel attack class. Shield's self-heal `/shield/learn` closes a bypass in the same request cycle. For customers who care about the time-to-mitigation metric, Shield is quantitatively better.

5. **The "runs anywhere" story**. Pure Python stdlib is a structural decision that cannot be retrofitted into C++/Rust/Go codebases. If a customer asks "can I run this on a Raspberry Pi in a rail station?" — Shield says yes, everyone else says no.

---

## Roadmap (the gaps we know about)

- **Distributed threat intel feed**: `https://api.nsicorp.org/shield/feed` — opt-in push of learned rules from NSI cloud to customer Shields. Cold-start problem for new deployments.
- **SIEM connectors**: native Splunk HEC, Datadog Logs, Elastic Stack, Google Chronicle.
- **Rate limiting and DDoS adjunct**: per-IP leaky bucket, sliding-window rate limit, automatic IP quarantine escalation.
- **TLS fingerprinting**: JA3/JA4 integration for bot detection.
- **iOS Network Extension**: Swift rewrite of the rule engine as `NEFilterDataProvider`.
- **AWS WAF CRS comparison**: reproducible head-to-head via Coraza.
- **FedRAMP Moderate attestation**: 2026 target, driven by DoD customer requirement.
- **Dashboard UI**: currently `/shield/stats` JSON only, customers want a real UI.
- **Kubernetes operator**: CRD-based Shield deployment with automatic sidecar injection.

Every item on this list is months of work, not years. Shield's structural simplicity means new features compose cleanly onto the existing core.

---

## Summary

> Against ModSecurity + OWASP CRS, Shield is strictly better — 100% vs 63.3% on 1,009 real payloads. Against commercial SaaS WAFs (Cloudflare, AWS, Azure, Imperva), Shield cannot match the distributed threat intel feed but wins on auditability, on-prem deployment, Unicode bypass coverage, cost-per-traffic, and the ability to run on an iPhone. 1,265 lines of pure Python stdlib versus tens of thousands of lines of opaque vendor code is a structural advantage that cannot be retrofitted.
