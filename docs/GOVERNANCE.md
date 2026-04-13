# NEMESIS Governance Architecture

## The principle

**No single individual — including the system's creator — should be
able to unilaterally authorize, deploy, or unlock a NEMESIS counter-strike.**

Autonomous active cyber defense is a weapon. Weapons that lack
operator accountability, multi-party authorization, and reversibility
become tools of abuse. Every governance mechanism in this document
exists to make it *structurally impossible* for one person to run
this system against the intent of the group that owns it — not to
make it merely unlikely.

## Threat model for the governance layer

What we are defending against, in rough order of severity:

1. **Theft of the signing material.** If an attacker extracts the
   ML-DSA-65 private key or the unlock-command symmetric key, they
   can issue unlocks and re-lock targets at will, or impersonate
   NEMESIS for false-flag counter-strikes.
2. **Coercion of the operator.** A single person holding the unlock
   credential can be compelled — legally, physically, or socially —
   to issue unlocks they wouldn't otherwise authorize.
3. **Insider misuse.** A legitimate operator goes rogue, deploys
   against unauthorized targets, covers their tracks in the audit
   log.
4. **Compromise of the host.** Someone who roots the NEMESIS host
   reads the keys from memory and exfiltrates them.
5. **Legal seizure.** A court order compels the operator to hand
   over keys. Governance must make "I don't have sole control" a
   true statement.

## The four gates

Every sensitive operation passes through four gates. Each gate is
enforced by a different mechanism, held by a different group, and
can be revoked independently.

### Gate 1 — Target authorization (pre-deployment)

Before NEMESIS is deployed against any specific target environment,
a signed authorization package must exist:

- A manifest listing the target IP ranges, ports, and protocols
- Expiration timestamp (< 30 days)
- Stated purpose
- Signed by **M-of-N trustees** using detached Ed25519 signatures
- NEMESIS verifies the manifest signature at startup and refuses
  to arm the counter-strike path if verification fails

**Enforcement:** `docker/purple/purple_defender.py` at startup reads
`/app/authorization/manifest.sig` and `/app/authorization/trustees.pub`.
If fewer than M valid signatures are present, it starts in
**observer-only mode** — tier-0 detection and logging still run,
but `kill_shot_lockout` and `active_defense_lockout` are no-ops
and the health endpoint reports `phase=OBSERVING`.

**Recommended M-of-N:** **3 of 5** for an NSI-scale deployment.
5 trustees, any 3 can authorize, so nobody holds unilateral power
and two keys can be unavailable (travel, illness, death) without
bricking the system. For DARPA-level engagements, **4 of 7**.

### Gate 2 — Unlock credential (Shamir split)

The `UNLOCK_KEY` environment variable that currently reads
`CURRAHEE-DARPA-2026` is a single point of failure. Replace it with
a **Shamir Secret Sharing split** across the same trustee group:

- Generate a 256-bit random master key at NEMESIS provisioning time
- Split it with Shamir's algorithm into N shares, threshold M
- Distribute one share to each trustee, printed on paper, sealed,
  physically escrowed in **different locations**
- The master key is destroyed after the split — no complete copy
  exists anywhere
- To unlock a locked target, M trustees must convene, present their
  shares, and reconstruct the master key in a fresh offline
  environment (air-gapped Tails USB is the reference procedure)
- After the unlock is issued, the reconstructed key is destroyed
  again — it exists only during the reconstruction ceremony

**Reference implementation:** `ssss-split` (Linux) or the `secretsharing`
Python package. Reconstruction procedure lives in
`docs/procedures/UNLOCK_CEREMONY.md` — to be written once trustees
are selected.

**What this buys you:** if one trustee is coerced, compromised, or
subpoenaed, they cannot produce the unlock credential. They can
only produce their share, which is mathematically useless below
the threshold.

### Gate 3 — ML-DSA-65 signing key on HSM

The post-quantum signature key that NEMESIS uses to sign lockout
proofs must not live on a general-purpose Linux filesystem. Move
it behind a hardware security module:

- **YubiKey 5 with PIV/OpenPGP** is sufficient for small-scale
  deployments. PIN-gated, pull-one-signature-at-a-time, impossible
  to extract without destroying the token.
- For rack-scale deployments: **Nitrokey HSM 2** or **AWS CloudHSM**
  (if you're willing to trust AWS with the signing oracle, which
  on reflection you are not — stick to Nitrokey or YubiKey).
- NEMESIS invokes the HSM via **PKCS#11** for every signature
  operation. The key never leaves the token.
- Two HSMs per trustee — primary and cold spare, in separate
  physical locations. If the primary is destroyed, the spare is
  the only path to issuing new lockout proofs.

**What this buys you:** even if NEMESIS's host is fully compromised,
the attacker cannot steal the signing key. They can only request
signatures while they hold the PIN and physical token.

### Gate 4 — Counter-strike authorization (live, two-person rule)

This is the strictest gate. Detection, scanning, and alerting run
fully autonomously — the tier-0 instant-detection path does not
require a human in the loop. But `active_defense_lockout` — the
function that actually exploits the attacker and deploys iptables
on their host — is wrapped in a **two-person rule**:

- When a tier-0 signature fires, NEMESIS prepares a counter-strike
  payload but does **not** send it yet.
- It pushes an authorization request over an internal websocket to
  all currently-online operators. The request includes the detected
  signature, the attacker IP, and a hash of the full payload.
- **Two operators must approve** within a short window (e.g., 30
  seconds) — each with an independent YubiKey touch-gesture.
- If both approve, the counter-strike fires within the same 30-second
  window and the 36 ms kill-shot still lands. If either declines
  or the window expires, NEMESIS downgrades to passive defense
  (block the source IP at its own firewall, notify operators, log).

**Exception:** a preconfigured list of "self-defense only" targets
— specifically, the NEMESIS host itself and its own subnet — may
bypass Gate 4 for purely defensive actions (blocking inbound traffic
from the attacker's IP). No offensive action against the attacker's
host is allowed without two-party approval.

**What this buys you:** even a compromised NEMESIS cannot launch
counter-strikes against unapproved targets. The attacker who owns
NEMESIS still cannot weaponize it — they would also need two
trustee keys *and* their own continued cooperation.

## Audit log (cross-signed, immutable)

Every decision at every gate writes a record to an append-only log:

- Gate 1: authorization loads, trustee identity, manifest hash
- Gate 2: unlock ceremonies, which trustees participated, targets
- Gate 3: every HSM signature operation, payload hash, timestamp
- Gate 4: counter-strike authorizations, both approving operators,
  full decision context, whether the action was taken or declined

Each log entry is hash-chained to the previous entry (Merkle-style)
and signed by the current HSM, so a single entry cannot be tampered
with without breaking the chain. Periodic snapshots of the log root
hash are committed to an external notarization service — initially
a public git repository under multi-party control, ultimately an
append-only blockchain transaction (e.g., OpenTimestamps).

An operator cannot retroactively alter the log. They can append
"I was wrong" entries, but the original decision remains. Dissent
is a first-class record, not a deletion.

## Trustee selection

Five people for the 3-of-5 configuration. Recommended composition:

- **1 legal counsel** — ensures actions comply with the authorized
  scope of engagement. Holds a share but does not review live
  counter-strikes in the critical path.
- **1 independent security researcher** — not employed by NSI,
  reviews signatures and rule updates before they ship.
- **2 operational trustees** — Tim and one other NSI staff, handle
  routine authorization of targets and unlock ceremonies.
- **1 DARPA representative (or equivalent government sponsor)** —
  exists so no deployment can proceed without the sponsor's
  knowledge and approval.

Trustees rotate every 12 months, with staggered terms so no cohort
ever turns over all at once. Departing trustees participate in a
formal share-handoff ceremony with their successor.

## What this governance does NOT do

Being honest about the limits:

- **It does not prevent operators from being wrong.** Two trustees
  approving a counter-strike against a misidentified target still
  results in a counter-strike against a misidentified target. The
  governance layer is about accountability and non-unilateralism,
  not about eliminating operator error.
- **It does not prevent lawful compulsion if the government has
  subpoena power over multiple trustees.** A coordinated legal
  order against 3 of 5 trustees will succeed. The only defense
  against that is jurisdiction diversification — trustees in
  different legal jurisdictions.
- **It does not make the detection layer infallible.** Tier-0
  signatures can still produce false positives at real-world base
  rates. Every governance gate is downstream of detection — if
  detection is wrong, governance only ensures the wrong action
  was authorized by the right people.

## Implementation roadmap

Day 0 (now): **observer-only mode.** NEMESIS runs locally on Tim's
Mac with full detection + kill-shot path, but `active_defense_lockout`
is gated on a boolean `COUNTERSTRIKE_ENABLED` env var. Default false.
Tim sets it to true only when running the test stack against the
docker-compose Red in his own battlenet subnet.

Week 1: **Shamir split on the UNLOCK_KEY.** Generate a new key,
split 3-of-5, distribute to trustees (even before they're formally
selected — use close colleagues temporarily). Document the ceremony.

Week 2: **HSM integration.** Move ML-DSA-65 signing onto a YubiKey.
Test signature performance (should add < 200 ms to the kill-shot
path; if so, signing happens async and lockout is confirmed
post-hoc).

Month 1: **Two-person authorization for live counter-strikes.**
Implement the websocket approval flow. Test against the docker
stack. Verify the 30-second window with two operators on two laptops.

Month 2: **Immutable audit log with OpenTimestamps notarization.**

Month 3: **Formal trustee selection** — legal counsel retained,
external researcher contracted, DARPA representative identified.
First real deployment authorization package signed.

## Current state

As of 2026-04-12:

- NEMESIS runs locally on Tim's Mac inside docker-compose. No
  AWS exposure.
- Trained signatures are mounted from `data/defense_rules/` read-only.
- `UNLOCK_KEY` is still the placeholder `CURRAHEE-DARPA-2026`. This
  must be replaced before the first real authorization.
- Counter-strike (`active_defense_lockout` + `kill_shot_lockout`) is
  still unconditionally enabled. Next step: add the
  `COUNTERSTRIKE_ENABLED` env flag so deployment can start in
  observer-only mode by default.

## Code additions needed

- `docker/purple/purple_defender.py`:
  - `COUNTERSTRIKE_ENABLED` env check at startup
  - `verify_authorization_manifest()` before arming counter-strike
  - `require_two_operator_approval()` decorator on
    `active_defense_lockout` and `kill_shot_lockout`
  - `hsm_sign()` replacing direct `pqc.sign()` calls
  - Audit log writer with hash-chain and external notarization
- `engine/governance/`:
  - `shamir.py` — split and reconstruct
  - `hsm.py` — PKCS#11 wrapper
  - `authorization.py` — manifest format and verification
  - `audit.py` — append-only log with merkle chain
- `docs/procedures/`:
  - `UNLOCK_CEREMONY.md` — step-by-step for reconstruction
  - `HSM_PROVISIONING.md` — YubiKey setup
  - `TRUSTEE_ONBOARDING.md` — share handoff procedure

None of this is exotic. All of it is implementable with existing
libraries (`pyshamir`, `python-pkcs11`, `ed25519`, `opentimestamps`)
and commodity hardware ($50 YubiKeys). The design above is sized
for a group of five, but it scales to any M-of-N configuration.

## The meta-point

> "This needs to be governed by a group of people. No one person
> should hold this power."
>
> — Tim Astras, 2026-04-12

That sentence is the most important thing anyone has said about
NEMESIS. The 36-millisecond lockout number will get NSI in the
DARPA meeting. The governance architecture is what will let them
keep the contract.
