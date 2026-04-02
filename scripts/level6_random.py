#!/usr/bin/env python3
"""Level 6: Random PHP config training — 20 captures across all PHP difficulties."""
import asyncio
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.red.blitz import blitz_attack
from engine.metrics_db import record_capture, record_training_session, print_report

TARGET = "44.222.186.39"
CYCLES = 20
LEVELS = ["php_medium", "php_hard", "php_insane"]


def deploy_level(level):
    """Deploy a difficulty level via SSH."""
    proc = subprocess.run(
        [sys.executable, "data/target_levels.py", level],
        capture_output=True, text=True, timeout=60,
    )
    return proc.returncode == 0


async def main():
    print(f"\033[91m  === LEVEL 6: RANDOM PHP CONFIG — {CYCLES} CAPTURES ===\033[0m")
    print(f"  Cycling through: {', '.join(LEVELS)}")
    print()

    results = []
    for i in range(CYCLES):
        level = random.choice(LEVELS)
        print(f"\033[96m  [{i+1}/{CYCLES}] Deploying {level}...\033[0m", end=" ", flush=True)
        deploy_level(level)
        await asyncio.sleep(3)  # Let Apache settle

        start = time.time()
        try:
            result = await asyncio.wait_for(blitz_attack(TARGET, 80), timeout=120)
            result["_difficulty"] = f"random_{level}"
            duration = time.time() - start
            captured = result.get("captured", False)
            record_capture(TARGET, f"random_{level}", result)

            status = "\033[92mCAPTURED\033[0m" if captured else "\033[91mFAILED\033[0m"
            print(f"{status} in {duration:.1f}s | {level} | {result.get('exploit_used', 'none')[:40]}")
            results.append({"cycle": i + 1, "capture_success": captured,
                           "capture_time": duration, "level": level,
                           "exploit": result.get("exploit_used", "")})
        except asyncio.TimeoutError:
            print(f"\033[91mTIMEOUT\033[0m (120s) | {level}")
            results.append({"cycle": i + 1, "capture_success": False,
                           "capture_time": 120, "level": level})

    record_training_session(TARGET, "level6_random", results)

    # Summary
    successes = [r for r in results if r["capture_success"]]
    times = [r["capture_time"] for r in successes]
    print(f"\n\033[96m  === LEVEL 6 SUMMARY ===\033[0m")
    print(f"  Total:    {CYCLES}")
    print(f"  Captured: {len(successes)}/{CYCLES} ({len(successes)/CYCLES*100:.0f}%)")
    if times:
        print(f"  Avg time: {sum(times)/len(times):.1f}s")
        print(f"  Fastest:  {min(times):.1f}s")

    # By level
    for level in LEVELS:
        level_results = [r for r in results if r["level"] == level]
        level_wins = [r for r in level_results if r["capture_success"]]
        if level_results:
            print(f"  {level:15s}: {len(level_wins)}/{len(level_results)}")

    print()
    print_report()


if __name__ == "__main__":
    asyncio.run(main())
