"""ARES - Automated Training Loop
Runs continuous capture->learn->harden->evolve cycles.
Each cycle makes both red and blue teams stronger.
"""

import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from tools.red.blitz import blitz_attack
from tools.blue.adaptive_defense import AdaptiveDefense
from engine.target_generator import TargetConfig, deploy_random_target
from engine.strategy_evolution import StrategyEvolution
from engine.exploit_evolution import ExploitEvolution
from engine.auto_harden import AutoHardener
from engine.seed_controller import SeedController


class TrainingLoop:
    """Automated red vs blue training loop with specialist architecture."""

    def __init__(self, master_seed: int = 42):
        self.seed_ctrl = SeedController(master_seed)
        self.strategy = StrategyEvolution()
        self.evolution = ExploitEvolution()
        self.defense = AdaptiveDefense()
        self.hardener = AutoHardener()
        self.cycles: list[dict] = []
        self.log_file = Path("data/training_log.json")

    async def run_cycle(self, target: str, port: int = 80,
                         reset_fn=None, randomize: bool = True) -> dict:
        """Run one capture->learn->harden cycle with randomized target config."""
        cycle = {
            "cycle": len(self.cycles) + 1,
            "target": target,
            "timestamp": time.time(),
            "capture_success": False,
            "capture_time": 0,
            "new_signatures": 0,
            "evolved_payloads": 0,
            "specialist_used": "",
            "config": None,
        }

        # Apply deterministic seed for this cycle
        self.seed_ctrl.apply_seed(self.seed_ctrl.target_seed(cycle["cycle"]))

        print(f"\n  === TRAINING CYCLE {cycle['cycle']} ===")

        # Deploy randomized target configuration
        if randomize:
            try:
                config = TargetConfig()
                cycle["config"] = config.to_dict()
                print(f"  Config: seed={config.seed} difficulty={config.difficulty}/10")
                print(f"  Endpoint: /cgi-bin/{config.endpoint_name} | {config.action_param}={config.exec_action}")
                await deploy_random_target(target, config)
                await asyncio.sleep(2)
                print(f"  Target randomized and deployed")
            except Exception as e:
                print(f"  Could not randomize: {e}")
                if reset_fn:
                    await reset_fn()
                    await asyncio.sleep(1)
        elif reset_fn:
            await reset_fn()
            await asyncio.sleep(1)

        # Capture
        start = time.time()
        try:
            result = await asyncio.wait_for(
                blitz_attack(target, port), timeout=90)
            cycle["capture_time"] = time.time() - start
            cycle["capture_success"] = result.get("captured", False)

            if result.get("captured"):
                # Record strategy
                self.strategy.record_capture(result)

                # Blue team learns
                new_sigs = self.defense.learn_from_capture(result)
                cycle["new_signatures"] = len(new_sigs)

                print(f"  Captured in {cycle['capture_time']:.1f}s")
                print(f"  Blue team learned {len(new_sigs)} new signatures")
                print(f"  Total defense signatures: {len(self.defense.signatures)}")
            else:
                print(f"  Capture FAILED after {cycle['capture_time']:.1f}s")

        except asyncio.TimeoutError:
            cycle["capture_time"] = 90
            print(f"  Capture TIMED OUT")

        self.cycles.append(cycle)
        self._save_log()
        return cycle

    async def run_training(self, target: str, cycles: int = 5,
                            reset_fn=None) -> dict:
        """Run multiple training cycles."""
        results = {
            "cycles_run": 0,
            "captures": 0,
            "failures": 0,
            "avg_time": 0,
            "total_signatures": 0,
        }

        for i in range(cycles):
            cycle = await self.run_cycle(target, reset_fn=reset_fn)
            results["cycles_run"] += 1
            if cycle["capture_success"]:
                results["captures"] += 1
            else:
                results["failures"] += 1

        times = [c["capture_time"] for c in self.cycles if c["capture_success"]]
        results["avg_time"] = sum(times) / len(times) if times else 0
        results["total_signatures"] = len(self.defense.signatures)

        print(f"\n  === TRAINING COMPLETE ===")
        print(f"  Cycles: {results['cycles_run']}")
        print(f"  Captures: {results['captures']}/{results['cycles_run']}")
        print(f"  Avg time: {results['avg_time']:.1f}s")
        print(f"  Defense signatures: {results['total_signatures']}")

        return results

    def _save_log(self):
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_file, "w") as f:
            json.dump({
                "cycles": self.cycles,
                "updated": time.time(),
            }, f, indent=2)

    def summary(self) -> str:
        captures = [c for c in self.cycles if c["capture_success"]]
        return (
            f"Training: {len(self.cycles)} cycles, "
            f"{len(captures)} captures, "
            f"avg {sum(c['capture_time'] for c in captures)/max(1,len(captures)):.1f}s"
        )
