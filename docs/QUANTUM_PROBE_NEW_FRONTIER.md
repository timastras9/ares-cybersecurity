# The Quantum Probe — Why It's a New Frontier in WAF / IDS Research

**National Security Intelligence · 2026-04-14**

This document exists to answer one question precisely: what is actually
novel about the quantum-symbol probe research program and the
preemptive zero-day database (`data/zero_day_research/`) it feeds?
The answer matters for three audiences — the Anthropic trust & safety
team we're asking to authorize our work, the DARPA program officers
we're briefing, and the researchers who will eventually review this in
a public venue.

We are not going to claim the field of "Unicode bypass" was invented
by NSI. It wasn't. Prior art exists and is cited. What we ARE going
to claim is that four things, taken together, constitute a new frontier
that nobody has systematically occupied until now.

---

## 1. Prior art — and what is missing from it

The pieces of the puzzle exist:

- **IDN homograph attacks** (Gabrilovich & Gontmakher, 2002) — documented
  that Cyrillic look-alikes could be used to spoof domain names. The
  fix in browsers was punycode display.
- **WAF evasion via encoding** (multiple: Ristic, Stuttard,
  OWASP "Bypassing Web Application Firewalls") — catalogs percent-
  encoding, double-encoding, case variation, inline SQL comments.
- **Trojan Source** (Boucher & Anderson, CVE-2021-42574) — documented
  that Unicode bidirectional control characters (U+202E RLO) could
  hide malicious code in source review. Fix was compiler warnings
  and strip-bidi-from-source tools.
- **Zero-width injection in SQL and JS** (scattered research blogs,
  no systematic catalog) — Unicode whitespace characters breaking
  tokenization.
- **Overlong UTF-8 in IIS** (CVE-2001-0333) — overlong encoding of `/`
  for path traversal. Fixed in IIS 6. Forgotten in every subsequent
  web stack.

**Nobody has systematically published**: a taxonomy of how Unicode's
**mathematical and physical notation characters** — specifically the
bra-ket `⟨ ⟩`, tensor product `⊗`, dagger `†`, Planck constant `ℏ`,
Greek letter set `Ψ φ ψ Ω`, and division slash `∕` — function as
**WAF evasion carriers**. These characters occupy a semantic dead
zone:

1. A human security reviewer reading a log line with quantum symbols
   usually thinks "this is noise, probably a messed-up encoding"
   and moves on.
2. A regex WAF rule written with literal ASCII `/` or `\b` word
   boundaries simply does not see them as equivalent to their ASCII
   counterparts.
3. But the downstream application layer — PHP's `mb_string`,
   Python's `unicodedata.normalize`, Java's `Normalizer`,
   MySQL's `utf8mb4_unicode_ci` collation — frequently normalizes
   them back to ASCII at execution time.

The attack that falls out of this gap is: **use characters from a
domain a human won't question (mathematical notation) as payload
carriers, so the filter reads one thing while the executor reads
another**. That's the quantum-symbol bypass class. We named it
"quantum" because the literal carrier characters are from the
notation of quantum mechanics, not because we're claiming anything
about actual quantum computation.

The research program that productized this is documented in
[`QUANTUM_SYMBOL_EXPLOITS.md`](QUANTUM_SYMBOL_EXPLOITS.md), and the
full bypass catalog is in
[`data/zero_day_research/database.json`](../data/zero_day_research/database.json).

---

## 2. What's actually new (four things)

### 2a. Systematic taxonomy of mathematical-notation bypass carriers

The 9 transforms in `scripts/quantum_symbol_probe.py::TRANSFORMS` are
a taxonomy, not a list. They map one-to-one to families of codepoints:

- `homoglyph`     — look-alikes that NFKC does NOT decompose
                    (U+2215 division slash, U+2024 dot leader,
                    U+0589 Armenian full stop)
- `braket_wrap`   — wrapping characters from the math angle-bracket
                    block (U+27E8, U+27E9)
- `bra_prefix`    — asymmetric bra notation `⟨ψ|`
- `dagger_split`  — operator interleaving using the physics notation
                    set (U+2297 ⊗, U+2020 †, U+210F ℏ, U+03A8 Ψ,
                    U+03C6 φ, U+03C8 ψ)
- `state_collapse`— density-matrix notation wrapper `|ψ⟩⟨ψ|`
- `zero_width`    — invisible tokenization breakers (U+200B/C/D,
                    U+FEFF, U+2060)
- `bidi_override` — directional control characters (U+202A through
                    U+202E, U+2066 through U+2069)
- `ifs_sub`       — bash `${IFS}` substitution at the shell layer
- `overlong_utf8` — 0xC0 0xAF two-byte encoding of ASCII slash

Each transform corresponds to a concrete class of parser-desync
vulnerability. The transforms can be composed (homoglyph + zero-width
+ overlong UTF-8 applied in sequence), and the composition produces
compound bypasses that are harder to catch than any single transform
alone. That composition property is what makes the taxonomy searchable:
you can enumerate `3^9 = 19,683` non-trivial compositions and test
every one of them.

The taxonomy matters because until now, WAF research has been written
as individual technique disclosures ("here's one bypass I found").
Nobody has published a combinatorial catalog. We're the first.

### 2b. The Unicode parser-desync insight across web stack layers

Every layer in a modern web stack treats Unicode **slightly**
differently. This is the deep structural bet:

| layer                    | default Unicode handling                              |
|--------------------------|-------------------------------------------------------|
| nginx location match     | byte-literal                                          |
| Apache mod_rewrite regex | PCRE, ASCII `\b` unless explicitly `(*UTF8)`          |
| mod_security CRS         | ASCII-only by default in most deployments            |
| Cloudflare WAF           | normalizes some but not all homoglyph classes         |
| PHP preg_match           | PCRE ASCII mode unless `/u` flag                      |
| Python re                | Unicode-aware by default (3.x), but many rule sets still treat it as ASCII |
| Java regex               | Unicode-aware only if `UNICODE_CHARACTER_CLASS` is set|
| Go regexp                | UTF-8 aware, still byte-literal for `[]` classes      |
| MySQL utf8mb4_unicode_ci | normalizes for collation comparisons                 |
| PostgreSQL               | strict byte identity unless ICU extension            |
| browser HTML parsers     | NFC-aware, stripping some but not all zero-width     |

**Every transition between layers is a parser-desync opportunity.**
The filter at layer N sees one form of the payload; the executor at
layer N+1 sees another. Our taxonomy systematically exercises those
transitions.

The insight that matters for defenders: **you cannot protect against
this class by auditing a single component.** You have to normalize at
the entry point of your trust boundary and then ensure every
downstream layer matches the normalized form. Shield does this: one
normalization function (`normalize_request_line`) runs before every
rule match, implements NFKC + explicit homoglyph map + zero-width
strip + bidi strip + overlong UTF-8 replacement + multi-pass URL
decode. That one function is what closes the entire class.

### 2c. Symmetric construction: offense and defense ship together

Traditional security research disclosure works like this:

```
researcher finds bypass
  → responsible disclosure (30-90 day window)
  → CVE filed
  → vendor patches
  → customers patch (weeks/months after that)
```

The window of exposure is typically **months**. Public WAF vendors
lag the threat feed by weeks. Customers lag the vendor by more weeks.
An attacker who reads security Twitter has a real head start.

NSI's research pipeline works the other way around:

```
NSI research finds bypass
  → database entry written (internal)
  → Shield rule shipped in SAME commit
  → customer has protection within 1 Shield update cycle
  → we publish the research LATER, after Shield already blocks it
```

The **window of exposure for a Shield customer is zero**. By the
time we publish, the defense is already live. This isn't marketing
spin — it's enforced by a structural rule in our codebase: every
database entry with `status == "productized"` MUST have a
corresponding Shield rule ID filled in, and the commit that adds
the entry must also add the rule. You can grep the commit history
and verify it.

This matters beyond our customer base, too. When we eventually
publish a novel bypass class in a paper or a CVE, the disclosure
is immediately coupled to a reference mitigation (the Shield rule).
The reviewer can verify the fix the same day they read the
technique.

### 2d. LLM-assisted combinatorial search as a research primitive

The quantum-probe search space is enormous. Unicode 16 has
~150,000 codepoints. NFKC has compat-decomposition rules for
~3,000 of them, leaving 147,000+ characters in a defense gap if you
rely on NFKC alone. Each of those characters might break a different
regex rule in a different way, and they compose.

**Exhaustive search by a human is not feasible. LLM-assisted search
is.** Our iteration loop looks like this:

1. Human researcher defines the taxonomy (the 9 transform families)
2. LLM-assisted pair-programming (Claude Code) proposes specific
   codepoints for each family, reasoning from Unicode property tables
3. Each codepoint is tested against Shield + the baseline WAF in an
   automated harness
4. Bypasses are cataloged in the database with a canonical payload
5. Shield rules are generated (hand-authored today, auto-synthesized
   tomorrow) to close each bypass
6. Re-test until the combinatorial search converges

This is a new research primitive. It's the reason we're able to
enumerate classes that no single human researcher has had the
bandwidth to enumerate. It's also the reason we need elevated
Claude Code access — the iteration loop breaks if the research
tooling refuses to help us model offensive payloads.

---

## 3. Why it's a frontier, not a finishing move

Three properties make this a research frontier, meaning it will yield
more novel findings over time rather than plateauing:

### 3a. The attack surface is combinatorial, the defense surface is additive

An attacker can compose transforms (`homoglyph + zero_width +
overlong_utf8` stacked). That's `9 choose 3 = 84` 3-transform
compositions, and higher-order compositions multiply. New Unicode
versions add new characters to test. New web frameworks introduce new
normalization behaviors to desync against.

Meanwhile the defense surface is **one normalization function**.
Every new transform we discover becomes a line in `EXPLICIT_HOMOGLYPHS`
or `OVERLONG_UTF8_MAP`. One fix closes the class. The ratio of
attacker work to defender work is O(n²) attacker / O(n) defender,
which is the WRONG way around for most security domains but the
RIGHT way around here — defense wins asymptotically.

### 3b. The gap between "cataloged" and "patched in production" is the product

Every major WAF vendor has known about homoglyph attacks for years.
Most production deployments do NOT normalize before matching. The
gap between what's known and what's shipped is the actual value we
sell. Shield is the normalization layer that every web stack should
have had since 2015 but doesn't.

This is a defensible commercial position because the gap is
structural, not a knowledge gap. You can't fix it by telling people
about the attack. You have to ship a component that does the right
thing by default. We ship that component.

### 3c. The dual-use research posture unlocks defensive work

Most offensive security research is treated as a risk to be managed.
Publishing is delayed, weaponization is discouraged, and the research
lags the threat. Our posture is the opposite: offensive research is
the thing that makes defensive research possible. You cannot write
`SHIELD-ZWSP-STRIP` as a defense until you know zero-width injection
is a bypass class. You cannot prioritize one class over another
without measuring which one breaks more WAFs. You cannot close the
combinatorial search space without an automated red side fuzzing
the defender.

**The intelligence community does not tolerate false claims, and it
does not tolerate offense-only research either.** The work is
valuable precisely because it is symmetric — we generate the
technique and the mitigation in the same breath. Every line of
offensive tooling in our repo has a matching line of defensive
tooling. That's the posture DARPA and NSA-adjacent programs are
looking for when they fund cyber research today.

---

## 4. What we have running today (verifiable)

- `scripts/quantum_symbol_probe.py` — 9 transform families, 14
  weaponized payloads against the hardened-gauntlet CTF target,
  14/14 end-to-end kill-chain verified (flag captured)
- `shield/shield.py` — commercial defense-only reverse proxy, 38
  Shield rules + 35 shared family rules, v0.2 blocks 34/34 attacks
  in the current adversarial battery with 0 false positives on 15
  benign test cases
- `data/zero_day_research/database.json` — 21 cataloged bypass
  classes, every one productized (has a matching Shield rule
  confirmed to block it)
- `cloudflare/quantum-probe-worker/` — edge-deployed TypeScript port
  of the probe that runs in a V8 isolate on Cloudflare's anycast
  network, dev-only pending Anthropic/Cloudflare authorization
- `cloudflare/nemesis-sensor/` — Durable Object per source IP that
  scores requests at the edge and dispatches enforcement to
  self-hosted NEMESIS origin, closed end-to-end in ~70ms
- Public research writeup: [`docs/QUANTUM_SYMBOL_EXPLOITS.md`](QUANTUM_SYMBOL_EXPLOITS.md)

Every claim above can be reproduced from the commit history. We ship
code, not slideware.

---

## 5. The elevator version

> We discovered that Unicode characters from mathematical and physics
> notation — bra-ket brackets, tensor products, Planck constants, Greek
> letters — can be used as payload carriers that bypass ASCII-regex
> WAFs because they live in a gap NFKC normalization doesn't cover.
> We published a systematic taxonomy of this bypass class (9 transform
> families), a cataloged zero-day database of 21 productized entries,
> and a commercial defense-only reverse proxy that closes every entry
> in the database with a single normalization pipeline. Every
> offensive technique ships with a defensive rule in the same commit,
> so our customers are protected before the technique is publicly
> disclosed — which flips the usual attacker/defender lead time on
> its head.

That's the new frontier. The work continues until the combinatorial
search space is exhausted, and given Unicode 16 has 150,000 codepoints,
that's a decade-long research program, not a finishing move.

---

## References

- [`QUANTUM_SYMBOL_EXPLOITS.md`](QUANTUM_SYMBOL_EXPLOITS.md) — original research writeup
- [`ARES_SOFTWARE_ARCHITECTURE.md`](ARES_SOFTWARE_ARCHITECTURE.md) — full platform architecture
- [`ARES_EXECUTIVE_SUMMARY.md`](ARES_EXECUTIVE_SUMMARY.md) — program-officer summary
- [`data/zero_day_research/README.md`](../data/zero_day_research/README.md) — database consumer guide
- [`data/zero_day_research/schema.md`](../data/zero_day_research/schema.md) — database schema
- [`data/zero_day_research/database.json`](../data/zero_day_research/database.json) — the 21-entry seed
- CVE-2021-42574 (Trojan Source, bidi override)
- CVE-2001-0333 (IIS overlong UTF-8 traversal, the forgotten ancestor)
- Unicode Technical Standard #39 (Unicode Security Mechanisms)
- RFC 3629 (UTF-8, overlong encoding prohibition)
