#!/usr/bin/env bash
# scripts/confirm_lockout.sh — demo proof script.
#
# Run this AFTER all three red attackers have escalated to LOCKOUT in
# the dashboard. It calls the API server's /api/range/confirm-lockout
# endpoint and prints structured proof to the terminal that the system
# is down: NEMESIS verdict, kernel iptables rules, live connectivity
# probes from inside each attacker container.
#
# Usage:
#   ./scripts/confirm_lockout.sh          # against localhost:8000
#   API=http://host:8000 ./scripts/confirm_lockout.sh
#
# Exit code: 0 if every attacker is fully locked, 1 otherwise.

set -euo pipefail
API="${API:-http://localhost:8000}"

BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'
CYAN=$'\033[36m'; AMBER=$'\033[33m'; RESET=$'\033[0m'

JSON=$(curl -fsS "$API/api/range/confirm-lockout")

printf '\n'
printf '%s╔══════════════════════════════════════════════════════════════╗%s\n' "$CYAN$BOLD" "$RESET"
printf '%s║   NEMESIS LOCKOUT CONFIRMATION — END OF ENGAGEMENT           ║%s\n' "$CYAN$BOLD" "$RESET"
printf '%s╚══════════════════════════════════════════════════════════════╝%s\n' "$CYAN$BOLD" "$RESET"
printf '\n'

# Pretty-print the JSON without depending on jq.
python3 - "$JSON" <<'PY'
import json, sys

BOLD = "\033[1m"; DIM = "\033[2m"
RED  = "\033[31m"; GREEN = "\033[32m"; CYAN = "\033[36m"
AMBER = "\033[33m"; RESET = "\033[0m"

d = json.loads(sys.argv[1])
verdict = d.get("verdict", "?")
down    = d.get("system_down", False)
color   = GREEN if down else AMBER

print(f"  {BOLD}VERDICT{RESET}                  {color}{verdict}{RESET}")
print()
print(f"  {BOLD}PER-ATTACKER STATUS{RESET}")
print(f"  {DIM}{'name':<10}{'ip':<16}{'nemesis_tier':<14}{'iptables':<10}{'probe':<32}{'locked':<8}{RESET}")

for a in d.get("attackers", []):
    name = a["name"]
    ip   = a["ip"]
    tier = a["nemesis_tier"]
    drop = "DROP" if a["iptables_dropped"] else "(none)"
    probe = a["connectivity_probe"][:30]
    locked = "✓ LOCKED" if a["fully_locked"] else "✗ partial"
    locked_color = GREEN if a["fully_locked"] else AMBER
    tier_color = RED if tier == "LOCKOUT" else AMBER
    print(f"  {name:<10}{ip:<16}{tier_color}{tier:<14}{RESET}{drop:<10}{probe:<32}{locked_color}{locked}{RESET}")

pqc = d.get("pqc", {})
if pqc:
    print()
    print(f"  {BOLD}POST-QUANTUM CRYPTO STACK{RESET}")
    print(f"  KEM         {CYAN}{pqc.get('kem', '?'):<22}{RESET}  NIST level 5 key exchange")
    print(f"  Signature   {CYAN}{pqc.get('sig', '?'):<22}{RESET}  NIST level 3 digital signature")
    print(f"  Symmetric   {CYAN}{pqc.get('symmetric', '?'):<22}{RESET}  authenticated encryption")
    print(f"  Public-key  {CYAN}{pqc.get('fingerprint', '?'):<22}{RESET}  this engagement's instance")

dump = d.get("iptables_input_chain", "")
if dump:
    print()
    print(f"  {BOLD}KERNEL FIREWALL — INPUT CHAIN (from inside nemesis){RESET}")
    for line in dump.splitlines():
        if "DROP" in line:
            print(f"  {RED}{line}{RESET}")
        else:
            print(f"  {DIM}{line}{RESET}")

print()
print(f"  {BOLD}{('SYSTEM DOWN' if down else 'system not fully down')}{RESET}")
print()
sys.exit(0 if down else 1)
PY
