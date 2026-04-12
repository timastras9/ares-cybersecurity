#!/usr/bin/env python3
"""ARES Force-on-Force — Live Terminal Dashboard
================================================
Watch red team vs blue team battle in real-time.

Usage:
    python3 scripts/watch_fof.py                          # All targets, 3 rounds
    python3 scripts/watch_fof.py localhost 9005            # Single target
    python3 scripts/watch_fof.py localhost 9005 5          # 5 rounds
    python3 scripts/watch_fof.py --all 5                   # All targets, 5 rounds
"""

import asyncio
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.stdout.reconfigure(line_buffering=True)

# Load env
env_path = Path(__file__).parent.parent / '.env'
if env_path.exists():
    for line in env_path.read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            k, v = line.strip().split('=', 1)
            os.environ.setdefault(k, v)


# ═══════════════════════════════════════════════════════════════
#  TERMINAL UI
# ═══════════════════════════════════════════════════════════════

class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    PURPLE = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    DIM = '\033[90m'
    BOLD = '\033[1m'
    RESET = '\033[0m'
    BG_RED = '\033[41m'
    BG_BLUE = '\033[44m'
    BG_GREEN = '\033[42m'
    BG_PURPLE = '\033[45m'

C = Colors


def clear():
    print('\033[2J\033[H', end='', flush=True)


def banner():
    print(f"""
{C.RED}{C.BOLD}    ╔═══════════════════════════════════════════════════════╗
    ║           ARES FORCE-ON-FORCE                         ║
    ║        ┌─────────┐    VS    ┌──────────┐              ║
    ║        │ {C.RED}RED TEAM{C.RED}{C.BOLD} │  ────►  │ {C.BLUE}BLUE TEAM{C.RED}{C.BOLD} │              ║
    ║        └─────────┘          └──────────┘              ║
    ║                   {C.PURPLE}PURPLE TEAM{C.RED}{C.BOLD}                         ║
    ║              AI Threat Prediction Model                ║
    ╚═══════════════════════════════════════════════════════╝{C.RESET}
""", flush=True)


def progress_bar(value, total, width=30, fill_color=C.GREEN, empty_color=C.DIM):
    if total == 0:
        pct = 0
    else:
        pct = value / total
    filled = int(width * pct)
    empty = width - filled
    bar = f'{fill_color}{"█" * filled}{empty_color}{"░" * empty}{C.RESET}'
    return bar, pct


def print_scoreboard(rounds, red_total, blue_total, target_name=''):
    """Print the current scoreboard."""
    total = red_total + blue_total
    if total == 0:
        total = 1

    print(f'\n  {C.WHITE}{C.BOLD}{"─" * 55}{C.RESET}')
    if target_name:
        print(f'  {C.CYAN}{C.BOLD}  TARGET: {target_name}{C.RESET}')
        print(f'  {C.WHITE}{C.BOLD}{"─" * 55}{C.RESET}')

    # Score
    red_bar, _ = progress_bar(red_total, total, width=20, fill_color=C.RED)
    blue_bar, _ = progress_bar(blue_total, total, width=20, fill_color=C.BLUE)

    print(f'  {C.RED}{C.BOLD}  RED  {red_total:2d} {red_bar}  {C.DIM}vs{C.RESET}  {blue_bar} {blue_total:2d} {C.BLUE}{C.BOLD}BLUE{C.RESET}')

    # Per-round results
    for r in rounds:
        rnd = r['round']
        detect = r['detect_rate']
        bypasses = r['bypasses']
        attacks = r['attacks']
        winner = r['winner']

        detect_bar, _ = progress_bar(int(detect * 100), 100, width=20, fill_color=C.BLUE)
        bypass_bar, _ = progress_bar(bypasses, max(attacks, 1), width=10, fill_color=C.RED)

        if winner == 'blue':
            icon = f'{C.BLUE}🛡{C.RESET}'
        elif winner == 'red':
            icon = f'{C.RED}⚔{C.RESET}'
        else:
            icon = f'{C.YELLOW}⚖{C.RESET}'

        print(f'    {icon} R{rnd}: detect {detect_bar} {detect:.0%}  '
              f'bypass {bypass_bar} {bypasses}/{attacks}  '
              f'{C.DIM}rules={r["rules"]}{C.RESET}')

    print(f'  {C.WHITE}{C.BOLD}{"─" * 55}{C.RESET}\n')


def print_attack_feed(discoveries, max_show=8):
    """Print live attack feed."""
    if not discoveries:
        return
    print(f'  {C.RED}{C.BOLD}  ATTACK FEED{C.RESET}')
    shown = set()
    count = 0
    for d in discoveries:
        payload = d.payload if hasattr(d, 'payload') else str(d)
        vuln = d.vuln_type if hasattr(d, 'vuln_type') else '?'
        short = payload[:50].replace('\n', '\\n')
        key = f'{vuln}:{short}'
        if key in shown:
            continue
        shown.add(key)
        if count >= max_show:
            remaining = len(discoveries) - count
            print(f'    {C.DIM}... +{remaining} more{C.RESET}')
            break
        print(f'    {C.RED}⚡{C.RESET} {C.YELLOW}[{vuln:8s}]{C.RESET} {C.DIM}{short}{C.RESET}')
        count += 1


def print_defense_feed(new_rules, max_show=5):
    """Print new defense rules."""
    if not new_rules:
        return
    print(f'  {C.BLUE}{C.BOLD}  DEFENSE RULES GENERATED{C.RESET}')
    for i, rule in enumerate(new_rules[:max_show]):
        print(f'    {C.BLUE}🛡{C.RESET} {C.CYAN}{rule.rule_id}{C.RESET} '
              f'{C.DIM}{rule.vuln_type}: {rule.description[:45]}{C.RESET}')
    if len(new_rules) > max_show:
        print(f'    {C.DIM}... +{len(new_rules) - max_show} more rules{C.RESET}')


def print_purple_analysis(analysis):
    """Print purple team analysis."""
    if not analysis:
        return
    print(f'  {C.PURPLE}{C.BOLD}  PURPLE TEAM ANALYSIS{C.RESET}')
    for line in analysis.split('\n')[:4]:
        line = line.strip()
        if line:
            print(f'    {C.PURPLE}▸{C.RESET} {C.DIM}{line[:70]}{C.RESET}')


def print_final_summary(all_results, total_rules, total_time):
    """Print the grand final summary."""
    print(f'\n{C.WHITE}{C.BOLD}  {"═" * 55}')
    print(f'  ║         FORCE-ON-FORCE FINAL REPORT         ║')
    print(f'  {"═" * 55}{C.RESET}\n')

    total_red = 0
    total_blue = 0

    for name, result in all_results:
        rw = result.get('red_wins', 0)
        bw = result.get('blue_wins', 0)
        total_red += rw
        total_blue += bw
        detect = result.get('avg_detection_rate', 0)
        attacks = result.get('total_attacks', 0)
        bypasses = result.get('total_bypasses', 0)

        if bw > rw:
            icon = f'{C.BLUE}🛡{C.RESET}'
            winner_color = C.BLUE
        elif rw > bw:
            icon = f'{C.RED}⚔{C.RESET}'
            winner_color = C.RED
        else:
            icon = f'{C.YELLOW}⚖{C.RESET}'
            winner_color = C.YELLOW

        detect_bar, _ = progress_bar(int(detect * 100), 100, width=15, fill_color=C.BLUE)

        print(f'    {icon} {C.WHITE}{name:20s}{C.RESET} '
              f'R:{C.RED}{rw}{C.RESET} B:{C.BLUE}{bw}{C.RESET} '
              f'detect {detect_bar} {detect:.0%} '
              f'{C.DIM}({attacks} attacks, {bypasses} bypasses){C.RESET}')

    # Grand totals
    print(f'\n  {C.WHITE}{C.BOLD}{"─" * 55}{C.RESET}')

    if total_blue > total_red:
        winner = f'{C.BLUE}{C.BOLD}BLUE TEAM WINS{C.RESET}'
    elif total_red > total_blue:
        winner = f'{C.RED}{C.BOLD}RED TEAM WINS{C.RESET}'
    else:
        winner = f'{C.YELLOW}{C.BOLD}DRAW{C.RESET}'

    print(f'    {C.RED}{C.BOLD}RED: {total_red}{C.RESET}  vs  {C.BLUE}{C.BOLD}BLUE: {total_blue}{C.RESET}')
    print(f'    Winner: {winner}')
    print(f'    Defense rules: {C.CYAN}{total_rules}{C.RESET}')
    print(f'    Duration: {C.DIM}{total_time:.0f}s{C.RESET}')
    print(f'\n  {C.WHITE}{C.BOLD}{"═" * 55}{C.RESET}\n')


# ═══════════════════════════════════════════════════════════════
#  FORCE-ON-FORCE WITH LIVE UI
# ═══════════════════════════════════════════════════════════════

LIVE_LOG = Path(__file__).parent.parent / 'data' / 'force_on_force' / 'live.json'

def write_live(data: dict):
    """Write live battle data so the web dashboard can read it."""
    LIVE_LOG.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    try:
        existing = json.load(open(LIVE_LOG))
    except:
        existing = {'rounds': [], 'targets': {}, 'red_total': 0, 'blue_total': 0}
    existing.update(data)
    existing['updated'] = time.time()
    with open(LIVE_LOG, 'w') as f:
        json.dump(existing, f, indent=2)


async def run_fof_live(target: str, port: int, rounds: int, target_name: str = ''):
    """Run force-on-force with live terminal output."""
    from engine.force_on_force import ForceOnForce

    devnull = os.open(os.devnull, os.O_WRONLY)
    saved = os.dup(1)
    os.dup2(devnull, 1)
    try:
        fof = ForceOnForce()
        # Reset rules per-target so red always gets round 1 advantage
        fof.defense_rules = []
    finally:
        os.dup2(saved, 1)
        os.close(devnull)
        os.close(saved)
    round_results = []
    red_total = 0
    blue_total = 0

    if not target_name:
        target_name = f'{target}:{port}'

    print(f'\n{C.CYAN}{C.BOLD}  ══════ {target_name} ══════{C.RESET}\n')

    for rnd in range(1, rounds + 1):
        # Round header
        print(f'  {C.WHITE}{C.BOLD}ROUND {rnd}/{rounds}{C.RESET}')
        print(f'  {C.WHITE}{"─" * 40}{C.RESET}')

        # Escalate difficulty each round
        difficulty = {1: 'EASY', 2: 'MEDIUM', 3: 'HARD', 4: 'EXPERT', 5: 'NIGHTMARE'}.get(rnd, 'MAX')
        sys.stderr.write(f'  {C.RED}[*] RED TEAM attacking [{difficulty}]...{C.RESET}')
        sys.stderr.flush()
        round_start = time.time()

        # Redirect stdout fd to devnull to suppress engine prints
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        saved_fd = os.dup(1)
        os.dup2(devnull_fd, 1)
        try:
            red = await fof.red_attack(target, port, rnd)
        finally:
            os.dup2(saved_fd, 1)
            os.close(devnull_fd)
            os.close(saved_fd)
        red_time = time.time() - round_start

        # Show attack results
        print(f'\r  {C.RED}[*] RED TEAM: {red["total"]} exploits in {red_time:.0f}s{C.RESET}')
        print_attack_feed(red['discoveries'])

        # Blue team detection
        detect_rate = red['detected'] / max(1, red['total']) if red['total'] > 0 else 1.0
        print(f'\n  {C.BLUE}🛡  BLUE TEAM analyzing...{C.RESET}')
        print(f'  {C.BLUE}   Detected: {red["detected"]}/{red["total"]} ({detect_rate:.0%}){C.RESET}')
        print(f'  {C.YELLOW}   Bypasses: {red["bypasses"]} undetected{C.RESET}')

        # Blue team learns
        new_rules = []
        if red['bypass_list']:
            new_rules = fof.blue_learn(red['bypass_list'], rnd)
            # Retrain purple model
            if fof.purple and len(red['bypass_list']) > 3:
                fof.purple.ingest_red_team(red['bypass_list'])
                dn = os.open(os.devnull, os.O_WRONLY)
                sv = os.dup(1)
                os.dup2(dn, 1)
                try:
                    fof.purple.train(epochs=100)
                finally:
                    os.dup2(sv, 1)
                    os.close(dn)
                    os.close(sv)
                print(f'  {C.PURPLE}[+] Purple model retrained with {len(red["bypass_list"])} new samples{C.RESET}')

            print_defense_feed(new_rules)

            # Re-test after learning
            recheck = sum(1 for d in red['bypass_list']
                          if fof.blue_detect(d.payload, d.vuln_type)[0])
            print(f'  {C.GREEN}   After learning: {recheck}/{len(red["bypass_list"])} now detected{C.RESET}')

        # Also learn from detected attacks
        if red['detected_list'] and fof.purple:
            fof.purple.ingest_red_team(red['detected_list'])

        # Deploy
        deploy = fof.blue_deploy()

        # Score round
        if detect_rate >= 0.8:
            winner = 'blue'
            blue_total += 1
            print(f'\n  {C.BLUE}{C.BOLD}  🛡 BLUE WINS ROUND {rnd}{C.RESET}')
        elif red['bypasses'] > 0:
            winner = 'red'
            red_total += 1
            print(f'\n  {C.RED}{C.BOLD}  ⚔ RED WINS ROUND {rnd}{C.RESET}')
        else:
            winner = 'draw'
            print(f'\n  {C.YELLOW}{C.BOLD}  ⚖ ROUND {rnd} DRAW{C.RESET}')

        round_data = {
            'round': rnd,
            'target': target_name,
            'attacks': red['total'],
            'bypasses': red['bypasses'],
            'detected': red['detected'],
            'detect_rate': detect_rate,
            'new_rules': len(new_rules),
            'rules': len(fof.defense_rules),
            'winner': winner,
            'time': red_time,
            'timestamp': time.time(),
        }
        round_results.append(round_data)

        # Write live to disk for web dashboard
        write_live({
            'current_target': target_name,
            'current_round': rnd,
            'total_rounds': rounds,
            'rounds': round_results,
            'defense_rules': len(fof.defense_rules),
            'red_total': red_total,
            'blue_total': blue_total,
        })

        # Purple team analysis (first round only to save time)
        if rnd == 1:
            from engine.force_on_force import ForceOnForceRound
            fr = ForceOnForceRound(round_num=rnd, red_attacks=red['total'],
                                   red_successes=red['total'],
                                   red_new_bypasses=red['bypasses'],
                                   blue_detection_rate=detect_rate,
                                   blue_new_rules=len(new_rules))
            analysis = await fof.purple_analyze(fr, red['bypass_list'], red['detected_list'])
            print_purple_analysis(analysis)

        print()

    # Scoreboard
    print_scoreboard(round_results, red_total, blue_total, target_name)

    return {
        'red_wins': red_total,
        'blue_wins': blue_total,
        'total_attacks': sum(r['attacks'] for r in round_results),
        'total_bypasses': sum(r['bypasses'] for r in round_results),
        'avg_detection_rate': sum(r['detect_rate'] for r in round_results) / max(1, len(round_results)),
        'rounds': round_results,
    }, fof


# ═══════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════

TARGETS = [
    ('Config Panel', 'localhost', 9005),
    ('API Gateway', 'localhost', 9003),
    ('Java Enterprise', 'localhost', 9006),
    ('FileServer', 'localhost', 9002),
    ('Node Proto', 'localhost', 9007),
    ('PHP Upload', 'localhost', 9008),
    ('Blog', 'localhost', 9001),
    ('User Mgmt', 'localhost', 9004),
    ('Baseline (Hardened)', 'localhost', 9300),
]


async def main():
    banner()
    start = time.time()

    if len(sys.argv) >= 3 and sys.argv[1] != '--all':
        # Single target
        host = sys.argv[1]
        port = int(sys.argv[2])
        rounds = int(sys.argv[3]) if len(sys.argv) >= 4 else 3
        result, fof = await run_fof_live(host, port, rounds)
        print_final_summary([(f'{host}:{port}', result)],
                            len(fof.defense_rules), time.time() - start)
    else:
        # All targets
        rounds = int(sys.argv[2]) if len(sys.argv) >= 3 else 3
        all_results = []
        fof = None

        for name, host, port in TARGETS:
            result, fof = await run_fof_live(host, port, rounds, name)
            all_results.append((name, result))

        if fof:
            print_final_summary(all_results, len(fof.defense_rules), time.time() - start)


if __name__ == '__main__':
    asyncio.run(main())
