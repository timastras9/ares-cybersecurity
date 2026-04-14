# NSI Zero-Day Research Database

This is NSI's preemptive threat-intelligence catalog. Every entry is
a bypass, evasion, or parser-desync technique that we have discovered
(or independently reproduced) in our research lab. For every entry
there is a corresponding **Shield rule** that closes it, so our
commercial customers are protected from the moment the technique is
cataloged — not months or years after someone weaponizes it in the
wild.

**"If we can think of it, so can someone else. Publish the defense
first, then the offense."**

## Files

- [`schema.md`](schema.md) — the database schema (fields, categories, lifecycle)
- [`database.json`](database.json) — the catalog itself (array of entries)

## Why this exists

Traditional threat intel flows like this:

```
someone attacks in the wild
  → incident response team sees it
  → reverse-engineers the bypass
  → posts to a blog / files a CVE
  → vendor ships a patch
  → customers patch (weeks / months later)
  → WAF vendors add a rule (weeks / months after that)
```

NSI's research-first pipeline works the other way around:

```
NSI research team discovers the bypass class in the lab
  → catalog entry written (this database)
  → Shield rule shipped in the same commit
  → customers already protected on next Shield update
  → we publish the research later, after defense is in place
  → if a CVE is warranted, we file coordinated disclosure
```

The customer value proposition: **Shield's rule table always leads
the public threat feeds, not lags them.** A Shield customer is
protected against techniques that haven't been publicly described yet.

## How to consume this database

### From Shield
`shield/shield.py` loads `database.json` at startup and materializes a
rule from every entry that has `status == "productized"` and a
non-null `shield_rule_id`. Rules are added to the active ruleset
alongside the hand-authored Shield rules in `SHIELD_RULES`.

### From engine/signature_families.py
If an entry has `signature_family` set, that family/rule in
`engine/signature_families.py` must exist and match. Both files are
updated in the same commit.

### From the quantum probe
`scripts/quantum_symbol_probe.py` reads the database to know which
bypass classes it should exercise. When a new entry is added, the
probe automatically picks up a new test case.

### From human researchers
Open `database.json` in any JSON-aware editor. Entries are sorted
by `id`. Each entry is self-contained — no cross-references are
required to understand what it does or how to reproduce it.

## How to add a new entry

See `schema.md` section "How to add a new entry". Short version:

1. Pick the next `NSI-ZDB-NNNN` id
2. Write the canonical payload
3. Test it against Shield in the lab
4. Author a Shield rule that closes it
5. Add the DB entry with `shield_rule_id` pointing at the new rule
6. Commit the DB entry + the Shield rule in the same commit

## Current status

This database was initialized on 2026-04-14 as part of the Shield v0
launch. The initial seed covers the bypass classes we used to build
and test the quantum probe harness (`scripts/quantum_symbol_probe.py`)
and the hardened-gauntlet CTF target. Every seed entry has a matching
Shield rule in `shield/shield.py` v0.1+.

Entries added over time will be dated and credited. The goal is
~100 entries by end of 2026, covering every novel bypass class we
discover or independently reproduce.

## Legal / disclosure posture

- Entries with `status == "research"` are **not published**. They
  stay internal.
- Entries with `status == "productized"` are still internal but
  shipped as Shield rules — customer protection is live.
- Entries with `status == "published"` have a public writeup in
  `docs/research/`. They remain Shield-protected.
- Entries with `status == "cve_filed"` are in coordinated disclosure
  with affected vendors. Only the ID + high-level class is revealed
  until the disclosure window closes.
