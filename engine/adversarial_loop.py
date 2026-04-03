"""ARES - Adversarial Red-Blue Hardening Loop (Phase 4)
=============================================
The central research contribution for DARPA: an infinite improvement
loop where red team and blue team make each other stronger.

THE LOOP:
  1. Red team (specialist agents) attacks a target
  2. Blue team analyzes the attack and generates defense signatures
  3. Blue team deploys defenses (WAF rules, IDS signatures, patches)
  4. Red team must now BYPASS the new defenses
  5. Red team evolves payloads via genetic mutation
  6. If red succeeds → blue evolves stronger defenses
  7. If red fails → red evolves better bypasses
  8. REPEAT — both sides get stronger every cycle

WHY THIS MATTERS:
  After N cycles, the red team has seen every defense and evolved
  bypasses for all of them. The blue team has signatures for every
  known attack. Both are battle-hardened. This is how you build
  defenses that can stop anything — by training against an attacker
  that never stops improving.

METRICS TRACKED:
  - Red success rate per cycle (should oscillate, not flatline)
  - Blue detection rate per cycle (should increase over time)
  - Novel payloads evolved per cycle
  - Defense rules generated per cycle
  - Time to capture (should increase as defenses harden)
"""

from __future__ import annotations
import asyncio
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class HardeningCycle:
    """Results from one red-vs-blue cycle."""
    cycle: int = 0
    red_success: bool = False
    red_technique: str = ""
    red_time: float = 0.0
    red_payloads_tried: int = 0
    blue_signatures_before: int = 0
    blue_signatures_after: int = 0
    blue_new_rules: int = 0
    evolved_payloads: int = 0
    timestamp: float = field(default_factory=time.time)


class AdversarialLoop:
    """Runs the infinite red-blue improvement loop.

    Each cycle:
    1. Red attacks with current specialist models
    2. Blue learns from the attack
    3. Blue deploys new defenses
    4. Red evolves to bypass
    5. Repeat
    """

    def __init__(self):
        self.cycles: list[HardeningCycle] = []
        self.data_dir = Path('data/adversarial')
        self.data_dir.mkdir(parents=True, exist_ok=True)

    async def run_loop(self, target: str, port: int = 80,
                        max_cycles: int = 20,
                        on_cycle: callable = None) -> dict:
        """Run the adversarial hardening loop.

        Args:
            target: Target IP/hostname
            port: Target port
            max_cycles: Number of red-blue cycles to run
            on_cycle: Callback after each cycle

        Returns:
            Summary dict with all cycle results
        """
        from tools.blue.adaptive_defense import AdaptiveDefense
        from engine.exploit_evolution import ExploitEvolution

        defense = AdaptiveDefense()
        evolution = ExploitEvolution()

        print(f'\n\033[91m{"="*60}\033[0m', flush=True)
        print(f'\033[91m  ADVERSARIAL RED-BLUE HARDENING LOOP\033[0m', flush=True)
        print(f'\033[91m  Target: {target}:{port} | Cycles: {max_cycles}\033[0m', flush=True)
        print(f'\033[91m{"="*60}\033[0m\n', flush=True)

        for cycle_num in range(1, max_cycles + 1):
            cycle = HardeningCycle(cycle=cycle_num)
            cycle.blue_signatures_before = len(defense.signatures)

            print(f'  \033[96m── Cycle {cycle_num}/{max_cycles} ──\033[0m', flush=True)

            # ── RED TEAM ATTACKS ──
            print(f'  \033[91m  Red team attacking...\033[0m', flush=True)
            start = time.time()
            try:
                from scripts.autonomous_attack import autonomous_attack
                red_result = await autonomous_attack(target, port)
                cycle.red_success = red_result.get('success', False)
                cycle.red_technique = red_result.get('chain', '')
                cycle.red_time = red_result.get('duration', 0)
            except Exception as e:
                cycle.red_success = False
                cycle.red_time = time.time() - start

            status = '\033[92m✓ CAPTURED\033[0m' if cycle.red_success else '\033[91m✗ DEFENDED\033[0m'
            print(f'  {status} ({cycle.red_time:.1f}s)', flush=True)
            if cycle.red_technique:
                print(f'    Chain: {cycle.red_technique[:60]}', flush=True)

            # ── BLUE TEAM LEARNS ──
            print(f'  \033[94m  Blue team learning...\033[0m', flush=True)
            if cycle.red_success:
                # Blue learns from the successful attack
                # Generate defense signatures for the technique used
                new_sigs = defense.learn_from_capture({
                    'exploit_used': cycle.red_technique,
                    'findings': [{'title': cycle.red_technique, 'severity': 'critical'}],
                    'captured': True,
                })
                cycle.blue_new_rules = len(new_sigs) if new_sigs else 0
                print(f'    Generated {cycle.blue_new_rules} new defense signatures', flush=True)

            cycle.blue_signatures_after = len(defense.signatures)

            # ── RED TEAM EVOLVES ──
            if not cycle.red_success:
                # Red failed — evolve payloads to bypass defenses
                print(f'  \033[91m  Red team evolving payloads...\033[0m', flush=True)
                for spec_id in ['cmdi', 'sqli', 'ssti', 'path']:
                    try:
                        await evolution.evolve_specialist(
                            spec_id, context={'cycle': cycle_num}, generations=10)
                        cycle.evolved_payloads += 10
                    except:
                        pass
                print(f'    Evolved {cycle.evolved_payloads} new payloads', flush=True)

            self.cycles.append(cycle)
            self._save()

            if on_cycle:
                on_cycle(cycle)

            # Brief pause between cycles
            await asyncio.sleep(1)

        # ── SUMMARY ──
        red_wins = sum(1 for c in self.cycles if c.red_success)
        total = len(self.cycles)
        summary = {
            'total_cycles': total,
            'red_wins': red_wins,
            'blue_wins': total - red_wins,
            'red_win_rate': red_wins / max(1, total),
            'avg_capture_time': sum(c.red_time for c in self.cycles if c.red_success) / max(1, red_wins),
            'total_defense_sigs': len(defense.signatures),
            'total_evolved_payloads': sum(c.evolved_payloads for c in self.cycles),
            'cycles': [c.__dict__ for c in self.cycles],
        }

        print(f'\n\033[91m{"="*60}\033[0m', flush=True)
        print(f'  HARDENING COMPLETE', flush=True)
        print(f'  Red wins: {red_wins}/{total} ({red_wins/max(1,total)*100:.0f}%)', flush=True)
        print(f'  Blue wins: {total-red_wins}/{total}', flush=True)
        print(f'  Defense signatures: {len(defense.signatures)}', flush=True)
        print(f'\033[91m{"="*60}\033[0m\n', flush=True)

        return summary

    def _save(self):
        with open(self.data_dir / 'hardening_results.json', 'w') as f:
            json.dump({
                'cycles': [c.__dict__ for c in self.cycles],
                'updated': time.time(),
            }, f, indent=2)
