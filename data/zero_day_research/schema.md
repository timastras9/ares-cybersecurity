# Zero-Day Research Database — Schema

This directory holds NSI's preemptive threat-intelligence database.
Every entry describes a bypass technique, parser desync, filter
evasion, or novel attack class that we catalog **before** it enters
mainstream cybersecurity awareness. For every entry there is (or
should be) a corresponding **Shield rule** that closes it, so our
commercial customers are protected from the moment the technique is
discovered — not months later when someone files a CVE.

Operating principle: **"If we can think of it, so can someone else.
Publish the defense first, then the offense."**

## File layout

```
data/zero_day_research/
├── schema.md       ← this file
├── README.md       ← consumer guide
└── database.json   ← the catalog (one array of entries)
```

## Entry schema (JSON)

Every entry in `database.json` is an object with these fields:

| field                    | type    | required | description                                         |
|--------------------------|---------|----------|-----------------------------------------------------|
| `id`                     | string  | yes      | stable identifier `NSI-ZDB-NNNN`                    |
| `title`                  | string  | yes      | one-line human name                                 |
| `discovered_at`          | date    | yes      | YYYY-MM-DD                                          |
| `discovered_by`          | string  | yes      | free text, e.g. "NSI research" or a credited name   |
| `class`                  | string  | yes      | category tag (see categories below)                 |
| `subclass`               | string  | no       | narrower category if applicable                     |
| `payload_canonical`      | string  | yes      | minimal reproducer                                  |
| `payload_variants`       | list    | no       | additional forms of the same technique              |
| `bypass_mechanism`       | string  | yes      | one-paragraph explanation of why it works           |
| `affected_defenses`      | list    | yes      | "ASCII-only regex", "\b word-boundary", "PCRE default", etc. |
| `target_parsers`         | list    | yes      | "PHP", "nginx", "Apache mod_security", "Python urllib", ... |
| `example_targets`        | list    | no       | concrete WAFs / products where the bypass lands     |
| `example_exploit`        | string  | no       | end-to-end weaponization if we have one             |
| `severity_estimate`      | string  | yes      | `info` / `low` / `medium` / `high` / `critical`    |
| `cvss_estimate`          | number  | no       | 0.0–10.0                                            |
| `shield_rule_id`         | string  | no       | the Shield rule ID that closes this (null if none)  |
| `shield_version_closed`  | string  | no       | Shield version that first blocks it                 |
| `signature_family`       | string  | no       | engine/signature_families entry if applicable       |
| `mitigation`             | string  | yes      | one-paragraph: how to defend                        |
| `status`                 | string  | yes      | `research` / `productized` / `published` / `cve_filed` |
| `cve`                    | string  | no       | CVE identifier if one exists                        |
| `references`             | list    | no       | URLs, paper titles, other catalog IDs               |
| `notes`                  | string  | no       | free-form research notes                            |

## Categories (class field)

- `unicode-bypass`      — homoglyph, normalization, NFKC, bidi override
- `encoding-bypass`     — URL encoding layers, overlong UTF-8, punycode
- `parser-desync`       — filter sees different bytes than executor
- `filter-evasion`      — WAF rule evasion via obfuscation
- `shell-obfuscation`   — argv-level tricks against shell metachar filters
- `sql-obfuscation`     — SQL-level comment splitters, case, inline `/*!*/`
- `header-smuggling`    — HTTP header trust / XFF spoof / CL-TE / TE-TE
- `template-injection`  — SSTI marker alternates, engine-specific escape
- `deserialization`     — serialization format gadgets
- `path-traversal`      — LFI variants not caught by literal `../`
- `xss-evasion`         — HTML/JS/attribute-context escapes
- `auth-bypass`         — trusted-header / token / cookie forgery
- `protocol-abuse`      — HTTP smuggling, HTTP/2, gRPC-over-HTTP

## Status lifecycle

```
  research  →  productized  →  published  →  cve_filed
     ↓            ↓               ↓              ↓
  internal    Shield rule    blog post /    coordinated
  only        shipped        whitepaper     disclosure
```

An entry can stay at `research` indefinitely if we find it but haven't
shipped the mitigation yet. An entry must reach `productized` (Shield
rule exists and blocks the bypass) before we move to `published`.

## Pairing with Shield

Every productized entry **must** have:
- `shield_rule_id` set
- `shield_version_closed` set
- A regression test that re-runs the `payload_canonical` against the
  named Shield version and verifies the block

The Shield rule ID and the database entry should reference each other
bidirectionally so a future reader can trace either direction.

## Pairing with engine/signature_families.py

The shared family registry in `engine/signature_families.py` is where
production rules live. When a database entry has `signature_family`
set, the corresponding family/rule in the registry MUST match — both
are updated in the same commit.

## How to add a new entry

1. Pick the next sequential ID (`NSI-ZDB-NNNN`).
2. Write the canonical payload and 1–3 variants.
3. Test against Shield (or NEMESIS) to confirm the bypass class.
4. If the bypass works: write the Shield rule that closes it, add the
   rule to `shield/shield.py`, test again, confirm the close.
5. Fill in `shield_rule_id`, `shield_version_closed`, `status`.
6. Add the entry to `database.json` (sorted by ID).
7. Commit with the research entry + the Shield rule in the same
   commit.

## Research → publication pipeline

When we have enough to publish (usually a class of entries, not a
single one), the writeup goes in `docs/research/NSI-ZDB-<topic>.md`
and we flip the `status` to `published`. If we're filing a CVE, the
writeup also gets a CVE reference and the status becomes `cve_filed`.
