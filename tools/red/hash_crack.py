"""ARES Red Team - Password Hash Identification & Cracking
Identifies hash types and cracks them via wordlist, rules, and rainbow tables.
For authorized penetration testing exercises only.
"""

from __future__ import annotations
import asyncio
import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class HashResult:
    original: str
    hash_type: str = ""
    cracked: bool = False
    plaintext: str = ""
    method: str = ""

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items() if v}


# Hash type identification patterns
HASH_PATTERNS = [
    (r"^[a-f0-9]{32}$", "md5", 32),
    (r"^[a-f0-9]{40}$", "sha1", 40),
    (r"^[a-f0-9]{64}$", "sha256", 64),
    (r"^[a-f0-9]{128}$", "sha512", 128),
    (r"^\$1\$", "md5crypt", 0),
    (r"^\$2[aby]\$", "bcrypt", 0),
    (r"^\$5\$", "sha256crypt", 0),
    (r"^\$6\$", "sha512crypt", 0),
    (r"^\$apr1\$", "apache_apr1", 0),
    (r"^\$P\$", "phpass", 0),
    (r"^\$H\$", "phpass", 0),
    (r"^[a-f0-9]{32}:[a-f0-9]+$", "md5_salt", 0),
    (r"^[a-f0-9]{40}:[a-f0-9]+$", "sha1_salt", 0),
    (r"^\{SHA\}", "ldap_sha1", 0),
    (r"^\{SSHA\}", "ldap_ssha", 0),
    (r"^[A-Za-z0-9+/]{27}=$", "des_crypt", 0),
    (r"^0x[0-9A-F]{40}$", "mssql_2005", 0),
    (r"^\*[A-F0-9]{40}$", "mysql_native", 0),
    (r"^[a-f0-9]{16}$", "mysql_old", 16),
]

# Common passwords wordlist (embedded for speed - no file I/O needed)
COMMON_PASSWORDS = [
    "password", "123456", "12345678", "qwerty", "abc123", "monkey",
    "1234567", "letmein", "trustno1", "dragon", "baseball", "iloveyou",
    "master", "sunshine", "ashley", "bailey", "shadow", "123123",
    "654321", "superman", "qazwsx", "michael", "football", "password1",
    "password123", "batman", "login", "hello", "charlie", "donald",
    "admin", "admin123", "root", "toor", "changeme", "secret",
    "pass", "test", "guest", "master", "welcome", "1q2w3e4r",
    "passw0rd", "p@ssw0rd", "P@ssword1", "Password1", "Password123",
    "hunter2", "fuckyou", "jordan", "thomas", "ranger", "buster",
    "soccer", "hockey", "george", "andrew", "harley", "ginger",
    "matrix", "silver", "access", "coffee", "flower", "pepper",
    "summer", "winter", "spring", "autumn", "freedom", "thunder",
    "chicken", "robert", "junior", "merlin", "phoenix", "corvette",
    "diamond", "sparky", "jackson", "dallas", "austin", "wilson",
    "computer", "princess", "jessica", "mercedes", "midnight",
    "12345", "1234", "111111", "000000", "qwerty123", "abc",
    "Cur@hee!Ins4ne", "Cur@hee!2026", "currahee", "ares",
    "admin1", "admin@123", "root123", "test123", "user123",
    "letmein1", "welcome1", "monkey123", "dragon1", "master1",
    "Pa$$w0rd", "P@$$w0rd", "S3cur3P@ss", "Str0ngP@ss!",
]

# Rule-based mutations
MUTATIONS = [
    lambda w: w,                    # original
    lambda w: w.capitalize(),       # Capitalize
    lambda w: w.upper(),           # UPPER
    lambda w: w + "1",             # append 1
    lambda w: w + "123",           # append 123
    lambda w: w + "!",             # append !
    lambda w: w + "2026",          # append year
    lambda w: w[::-1],             # reverse
    lambda w: w.replace("a", "@"), # leet a->@
    lambda w: w.replace("e", "3"), # leet e->3
    lambda w: w.replace("i", "1"), # leet i->1
    lambda w: w.replace("o", "0"), # leet o->0
    lambda w: w.replace("s", "$"), # leet s->$
    lambda w: w.replace("a", "@").replace("e", "3"),  # double leet
    lambda w: w.capitalize() + "1",
    lambda w: w.capitalize() + "!",
    lambda w: w.capitalize() + "123",
]


def identify_hash(hash_str: str) -> str:
    """Identify hash type from the hash string."""
    hash_str = hash_str.strip()
    for pattern, hash_type, expected_len in HASH_PATTERNS:
        if re.match(pattern, hash_str, re.IGNORECASE):
            if expected_len == 0 or len(hash_str) == expected_len:
                return hash_type
    return "unknown"


def compute_hash(plaintext: str, hash_type: str, salt: str = "") -> str:
    """Compute a hash for comparison."""
    if hash_type == "md5":
        return hashlib.md5(plaintext.encode()).hexdigest()
    elif hash_type == "sha1":
        return hashlib.sha1(plaintext.encode()).hexdigest()
    elif hash_type == "sha256":
        return hashlib.sha256(plaintext.encode()).hexdigest()
    elif hash_type == "sha512":
        return hashlib.sha512(plaintext.encode()).hexdigest()
    elif hash_type == "md5_salt":
        return hashlib.md5((plaintext + salt).encode()).hexdigest()
    elif hash_type == "sha1_salt":
        return hashlib.sha1((plaintext + salt).encode()).hexdigest()
    elif hash_type == "mysql_old":
        # MySQL old password hash (very weak)
        nr = 1345345333
        add = 7
        nr2 = 0x12345671
        for c in plaintext:
            if c in (' ', '\t'):
                continue
            tmp = ord(c)
            nr ^= (((nr & 63) + add) * tmp) + (nr << 8)
            nr2 += (nr2 << 8) ^ nr
            add += tmp
        return format(nr & ((1 << 31) - 1), '08x') + format(nr2 & ((1 << 31) - 1), '08x')
    elif hash_type == "mysql_native":
        # MySQL 4.1+ native hash: SHA1(SHA1(password))
        h1 = hashlib.sha1(plaintext.encode()).digest()
        h2 = hashlib.sha1(h1).hexdigest()
        return "*" + h2.upper()
    return ""


def crack_hash(hash_str: str, hash_type: str = "",
               wordlist: list[str] = None, use_rules: bool = True) -> HashResult:
    """Crack a single hash."""
    result = HashResult(original=hash_str)

    if not hash_type:
        hash_type = identify_hash(hash_str)
    result.hash_type = hash_type

    if hash_type == "unknown":
        return result

    # Handle salted hashes
    salt = ""
    target_hash = hash_str
    if hash_type in ("md5_salt", "sha1_salt") and ":" in hash_str:
        target_hash, salt = hash_str.split(":", 1)

    # Wordlist
    words = wordlist or COMMON_PASSWORDS

    # Try each word with mutations
    for word in words:
        mutations = MUTATIONS if use_rules else [lambda w: w]
        for mutate in mutations:
            try:
                candidate = mutate(word)
            except Exception:
                continue
            computed = compute_hash(candidate, hash_type, salt)
            if computed and computed.lower() == target_hash.lower():
                result.cracked = True
                result.plaintext = candidate
                result.method = "wordlist" + ("+rules" if use_rules else "")
                return result

    return result


def crack_multiple(hashes: list[str], wordlist: list[str] = None) -> list[HashResult]:
    """Crack multiple hashes."""
    results = []
    for h in hashes:
        h = h.strip()
        if not h:
            continue
        r = crack_hash(h, wordlist=wordlist)
        results.append(r)
    return results


def crack_summary(results: list[HashResult]) -> str:
    cracked = [r for r in results if r.cracked]
    lines = [
        f"\n{'='*60}",
        f"  ARES HASH CRACKER",
        f"{'='*60}",
        f"  Total: {len(results)} | Cracked: {len(cracked)}",
        f"{'='*60}",
    ]
    for r in results:
        status = f"\033[92mCRACKED\033[0m {r.plaintext}" if r.cracked else "\033[91mNOT CRACKED\033[0m"
        lines.append(f"  [{r.hash_type:12s}] {r.original[:32]}... -> {status}")
    lines.append(f"{'='*60}\n")
    return "\n".join(lines)
