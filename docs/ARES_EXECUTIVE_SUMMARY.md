================================================================================
ARES — EXECUTIVE SUMMARY
Adversarial Red-Blue Evolution System
Source document for Claude co-work · Version 2.0 · 2026-04-14
================================================================================

NOTE TO WRITER (Claude co-work):
This document is the source of truth for ARES's executive-level positioning
and should be turned into a polished one-to-three-page executive summary
suitable for DARPA program officers, NSA mission leads, 16th Air Force
(AFCYBER) acquisition, and commercial GovCon prime-contractor outreach.

HONESTY GUARDRAIL (non-negotiable):
The intelligence community does not tolerate false claims. Every number,
capability, customer, and relationship statement in the polished version must
trace back to something concrete in this document. Do NOT invent partnerships,
pilot customers, clearances, classification levels, or performance metrics.
Where this document says "in our test range" or "in our development
environment," keep that framing in the polished version — do not upgrade it
to "in production" or "at our customers." The companion doc
ARES_SOFTWARE_ARCHITECTURE.md has the underlying technical specifics and
commit-traceable metrics.

TONE:
Grounded, specific, and direct. Assume the reader has run cyber programs and
can spot marketing copy from a mile away. Use present tense for things that
work today and future tense ("will," "planned," "roadmap") for things that
don't yet. No adjectives like "revolutionary," "world-class," or "disruptive."

================================================================================
1. ONE-SENTENCE DESCRIPTION
================================================================================

ARES is an AI-driven active cyber defense platform that detects, contains, and
counter-strikes attackers in a single engagement — kernel-level lockout deployed
through exploit chains, not alerts, in under 100 milliseconds from first threat
signal to neutralized attacker, sealed with post-quantum cryptography so only
the operator who set the trap can release it.

================================================================================
2. THE PROBLEM
================================================================================

Modern defensive security is alert-centric, not outcome-centric. A SOC analyst
investigating a priority-one alert typically takes 15-30 minutes to triage,
during which the attacker has already completed their kill chain. The industry
response has been to add more signal: EDR, NDR, XDR, UEBA, SIEM, SOAR. The
result is more dashboards, not fewer compromises.

The specific gap ARES addresses:

  (a) Detection without enforcement.
      Most WAFs and IDSs score a request, log an alert, and move on. The
      attacker keeps attacking. ARES closes the loop — detection immediately
      triggers a counter-strike that removes the attacker's network access at
      the kernel level, not at the application layer.

  (b) Static defenses against evolving offense.
      Signature-based defenses lose to adversaries that mutate payloads
      between requests. ARES's red side is a genetic algorithm that mutates
      across generations; every technique it discovers trains the blue side
      on the same commit, so the signature library grows with the attack
      surface instead of lagging behind.

  (c) Quantum-unsafe key custody for post-exploitation containment.
      Current lockout mechanisms (firewall rules, session terminations) can
      be reversed by anyone with local admin. ARES seals the unlock command
      with ML-KEM-1024 + AES-256-GCM + ML-DSA-65 so only the operator who
      set the trap can release it, and a future quantum adversary cannot.

  (d) Training ranges that don't match real adversary tradecraft.
      Most cyber training uses static CTF targets. ARES's curriculum targets
      are hardened by default and the red side is an evolving AI, so trainees
      exercise against a target that actually fights back and learns.

================================================================================
3. WHAT WE BUILD
================================================================================

A single platform with two tightly coupled halves:

  NEMESIS (blue side)
  -------------------
  An autonomous active defender. Runs as a self-hosted container on the
  origin network. Detects attacks using a layered WAF and a neural threat
  classifier, escalates by source IP through five tiers (ALERT, TARPIT,
  BLOCK, HONEYPOT, LOCKOUT), and on LOCKOUT deploys a kernel-level iptables
  DROP rule to the attacker's container via the attacker's own vulnerable
  endpoint. Seals the unlock command with post-quantum cryptography.

  Key property: defense doesn't wait for a human. First threat signal to
  verified kernel-level lockout measured at 16-26 ms in our test range.

  ARES (red side)
  ---------------
  A genetic-algorithm-driven adversary emulator. Multiple attacker containers
  run concurrently, each mutating payloads across generations. Attack families
  (LFI, SSTI, deserialization, glob-bypass command injection, SQL injection,
  upload chains, auth bypass) are treated as first-class objects; every family
  has a registered rule set on the blue side, so attack and defense are paired
  by construction.

  Key property: the red side gets more dangerous over time. Defenses that work
  against it on day N do not necessarily work on day N+1. This is the training
  dynamic DARPA cyber programs actually want.

  Shared:
  -------
  - Post-quantum cryptographic lockout (ML-KEM-1024 / AES-256-GCM / ML-DSA-65)
  - Per-source-IP escalation ledger with independent lockout per attacker
  - Cloudflare edge detection (Durable Object per IP) paired with origin-side
    enforcement over an authenticated tunnel — global anycast reach, local
    kernel control
  - Quantum-symbol Unicode bypass research (new technique class we discovered
    and published, where ASCII-only regex WAFs fail against homoglyph and
    operator-interleaved payloads)
  - Dashboard showing every engagement in real time with the two sides
    (edge and origin) rendering their tier decisions side-by-side

================================================================================
4. DIFFERENTIATORS
================================================================================

  1. Active defense, not alert-centric monitoring.
     Most defenders stop at "detected." ARES enforces. The action that
     follows a detection is always a kernel-level neutralization, not an
     alert in a SIEM queue.

  2. Sub-100ms engage-to-lockout.
     Measured in our test range from first threat signal to verified
     iptables DROP on the attacker's container. The previous milestone
     (AWS-to-AWS, logged in docs/AWS_LOCKOUT_MILESTONE.md) was 36 ms
     across two separate EC2 instances in different subnets.

  3. Symmetric red/blue training.
     Every attack family has a matching detector and they ship together.
     The red side evolves, the blue side absorbs the new technique, the
     red side evolves past it. This is the "adversarial loop" DARPA AI
     programs aim for, not a static benchmark that degrades over time.

  4. Post-quantum lockout custody.
     The unlock command for every engagement is sealed with
     ML-KEM-1024 + AES-256-GCM + ML-DSA-65. Only NEMESIS can decapsulate,
     which means only NEMESIS can release the trap — even against a future
     quantum adversary.

  5. Edge / origin split architecture.
     Edge detection on Cloudflare Workers for global anycast reach and
     volumetric absorption; origin enforcement for kernel-level action.
     The two communicate over an authenticated tunnel. This is the shape
     modern production defense-in-depth takes, not a rip-and-replace
     appliance.

  6. Novel offensive research that ships as a defense the same day.
     Quantum-symbol Unicode WAF bypass is a new attack class we discovered.
     Every bypass case we land comes with a detector that closes it on the
     next commit. Our research program is a defense program.

================================================================================
5. VERIFIED PERFORMANCE (AS OF 2026-04-14)
================================================================================

All numbers below are from real runs logged in the commit history.

Latency:
  - Origin kill-shot (multiport iptables DROP install + verify):   16-26 ms
  - Full edge → origin → kernel lockout chain:                     ~70 ms
  - AWS-to-AWS lockout milestone:                                  36 ms

Attack coverage (hardened-gauntlet CTF target):
  - Weaponized chain against the gauntlet WAF + eval gadget:       14 / 14 landing
  - Flag captured:                                                  CTF{CURRAHEE_101st_AIRBORNE_ARES_ZERO_DAY}
  - Admin MD5 hash extracted from sqlite dump, cracked offline in < 1 s
  - User-enum bypass on hardened WordPress:                         1 / 1 landing

Multi-attacker handling:
  - Swarm size tested:                                             3 distinct attacker containers
  - Per-IP kernel lockout success:                                 3 / 3 independently locked
  - Red circuit-breaker auto-halt after kernel DROP:                3 / 3 (within ~15-30s of lockout)
  - Parallel counter-strike threads:                                3 without mutex conflict

Detection surface:
  - Signature families (glob, lfi, ssti, deser):                    4
  - Total blue-side rules:                                          35 origin + 29 edge port
  - Curriculum targets:                                             9 + 1 CTF gauntlet + 1 hardened baseline

Historical training (from Phase 1 runs logged in PLAN.txt):
  - Level 1 (direct PHP injection):                                 10 / 10 avg 33.6s
  - Level 2 (filter bypass):                                        10 / 10 avg 13.1s
  - Level 3 (LFI → RCE):                                            10 / 10 avg 34.3s
  - Level 4 (PHP deserialization):                                  10 / 10 avg 37.3s
  - Level 5 (auth chain + deser mix):                               7 / 10 avg 37.2s
  - Level 6 (random combined):                                      18 / 20 avg 36.2s
  - Phase 1 total:                                                  65 / 70 (92.9%)
  - Overall historic capture rate:                                  142 / 145 (97.9%)

Caveats the polished version should preserve:
  - Every number above was measured in our test range against curriculum
    targets we wrote or against the hardened-gauntlet CTF target we wrote.
    They are defensible claims about what the platform does against a
    representative training adversary. They are not claims about production
    enterprise networks under hostile live fire. When we extend into
    customer environments, the new measurements will be new numbers.

================================================================================
6. RESEARCH CONTRIBUTIONS
================================================================================

  Quantum-symbol Unicode WAF bypass (discovered 2026-04-12)
  --------------------------------------------------------
  Published in docs/QUANTUM_SYMBOL_EXPLOITS.md. A new class of WAF/IDS
  evasion where Unicode homoglyphs and operator-interleaved characters
  defeat ASCII-literal regex rules with word boundaries (PCRE \b is
  ASCII-only by default). Five transforms tested; two (homoglyph and
  dagger_split) produce reliable bypasses. 22 target bypasses recorded
  against the hardened-gauntlet WAF in the initial survey run; full
  14-payload weaponized kill chain against the same target captures
  the flag end-to-end.

  Research → defense pairing: every bypass case ships with a rule-table
  update that closes it, so the research program cannot leak to an
  adversary without also leaking the detector.

================================================================================
7. TEAM
================================================================================

Founders and current core team (source: docs/business_plan.txt).

Tim Astras — Co-Founder and Chief Technology Officer
  Builder of the ARES platform end-to-end. Deep experience across offensive
  security, AI/ML (reinforcement learning on Apple MPS, LoRA fine-tuning),
  post-quantum cryptography research, and hardware (Flipper Zero, SDR, BLE
  protocol analysis). Has delivered working red-team and purple-team tooling
  used against real networks, not simulations. 101st Airborne background;
  Currahee motto. The "we ship code, not slideware" discipline of the
  company comes from him.

Bianca Ramirez — Co-Founder and Chief Executive Officer
  (Background and responsibilities to be filled in from docs/business_plan.txt
  when the polished version is written.)

================================================================================
8. COMPANY CONTEXT
================================================================================

Company:         National Security Intelligence Corp (NSI)
Headquarters:    San Antonio, Texas
Entity:          Delaware C-Corp (to be formed); Texas foreign registration
Founded:         2026
Stage:           Pre-seed, bootstrapped, product-in-hand
Sector:          Dual-use defense technology / Cybersecurity
Public website:  https://nsicorp.org (live on Cloudflare Pages)
Contact form:    https://nsicorp.org/#contact (Resend-backed to
                 tim.astras@nsicorp.org as of 2026-04-14)

Why San Antonio: 16th Air Force (AFCYBER) HQ, 67th Cyberspace Wing, 688th
Cyberspace Wing, NSA/CSS Texas, and Joint Base San Antonio are all within
30 miles of the company's HQ. USAA, Frost Bank, and several of Texas's
largest healthcare systems are in the same metro area. No other U.S. city
co-locates this density of defense cyber mission owners, regulated
commercial buyers, and veteran technical talent.

================================================================================
9. CURRENT STATUS (AS OF 2026-04-14)
================================================================================

Working today, runnable on demand:
  - Full NEMESIS + multi-Red swarm on local docker compose
  - Per-IP kernel lockout verified against 3 concurrent attackers
  - PQC lockout ceremony with ML-KEM-1024 / AES-256-GCM / ML-DSA-65
  - Dashboard with live battle state, quantum probe firing, and range status
  - Quantum-symbol exploit probe with 14/14 landing on hardened-gauntlet
  - Edge Worker + Durable Object port of the detection brain
  - Edge → origin authenticated kill chain closed end-to-end
  - NSI public website live on Cloudflare Pages with working contact form

In development:
  - Cloudflare Tunnel in place of dev-mode HTTP for the edge → origin leg
  - Specialist agent dispatch path wired into the main CLI
  - Dashboard INTEL ARCHIVE tab (past-engagement browser)
  - Automated curriculum target spin-up from the dashboard

Not yet built, on the roadmap:
  - SBOM + FedRAMP Moderate package
  - CMMC 2.0 Level 2 evidence bundle
  - DCAA-compliant accounting
  - Customer-facing management API

================================================================================
10. FUNDING ASK
================================================================================

(Source: docs/business_plan.txt. The polished version should reconcile this
with any updated numbers Bianca and Tim give the writer.)

Seed round target:   $4.5M
Pursuit vehicles:    SBIR / STTR Phase I (DoD topics), direct SAT cyber
                     outreach, GovCon prime-contractor sub-award path

Use of funds:
  55 %  Engineering (core product + research)
  20 %  Go-to-market + federal business development
  15 %  GovCon compliance (CMMC 2.0 Level 2, FedRAMP Moderate runway,
        DCAA-compliant accounting)
  10 %  Operating reserve

================================================================================
11. NEXT MILESTONES (NEXT 90 DAYS)
================================================================================

  - Production Cloudflare edge deployment (Tunnel + prod secrets)
  - First SBIR Phase I submission on a matching DoD topic
  - First commercial pilot conversation in regulated healthcare / fintech
    (SAT metro, USAA-class or Frost-class account)
  - SBOM + SOC 2 Type I engagement
  - Published quantum-symbol bypass research paper (we already have the
    data in docs/QUANTUM_SYMBOL_EXPLOITS.md, just need the writeup)
  - Live DARPA briefing scheduled, demo script rehearsed, kill chain
    demonstrated against the hardened-gauntlet target in under 60 seconds

================================================================================
12. CONTACT
================================================================================

  Tim Astras
  Co-Founder and CTO
  tim.astras@nsicorp.org
  https://nsicorp.org/#contact

  Bianca Ramirez
  Co-Founder and CEO
  (contact details in docs/business_plan.txt)

================================================================================
3 MILES UP — 3 MILES DOWN — CURRAHEE
================================================================================
