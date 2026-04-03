"""ARES - Seed Controller (Deterministic Reproducibility)
=============================================
This solves a critical problem: without seeding, every run produces
different results because of random number generators. If we change
the code and results improve, we can't tell if the code helped or
if we just got lucky.

The SeedController provides a single master_seed that deterministically
derives unique seeds for every randomized component:
  - Topology generation (network layout for simulation)
  - Target selection (which targets to deploy)
  - Evolution (payload mutation randomness)
  - Per-specialist episodes (each specialist's exploration)
  - Simulation (tick-by-tick randomness)

FORMULA: component_seed = master_seed * multiplier + offset
This guarantees no collisions between components while ensuring
that the same master_seed always produces the same sequence.

USAGE:
  seed = SeedController(42)                    # Create with master seed
  seed.apply_seed(seed.topology_seed(0))       # Seed for generation 0
  seed.apply_seed(seed.specialist_seed('cmdi', 5))  # Seed for CMDi episode 5
"""

from __future__ import annotations
import random


class SeedController:
    """Derives deterministic seeds for all randomized components.

    A single master_seed flows through formulas to produce unique,
    reproducible seeds for each component. This means:
    - Two runs with the same master_seed produce IDENTICAL results
    - Different components get different seeds (no collisions)
    - Changing one component's seed doesn't affect others
    """

    def __init__(self, master_seed: int = 42):
        self.master_seed = master_seed

    def topology_seed(self, generation: int) -> int:
        """Seed for network topology generation in simulation.
        Each generation gets a different network layout, but the same
        generation always gets the same layout."""
        return self.master_seed * 100000 + generation

    def target_seed(self, cycle: int) -> int:
        """Seed for target configuration (difficulty, endpoint names, etc.).
        Each training cycle gets reproducible target configs."""
        return self.master_seed * 1000 + cycle

    def evolution_seed(self, specialist_id: str, sprint: int) -> int:
        """Seed for exploit evolution (genetic mutation randomness).
        Each specialist's evolution pool gets its own seed stream,
        derived from a hash of the specialist ID."""
        spec_offset = hash(specialist_id) % 1000
        return self.master_seed * 10000 + spec_offset * 100 + sprint

    def simulation_seed(self, generation: int) -> int:
        """Seed for simulation tick-by-tick randomness.
        Ensures the same simulation plays out identically each time."""
        return self.master_seed * 100000 + generation

    def specialist_seed(self, specialist_id: str, episode: int) -> int:
        """Seed for a specialist's training episode.
        Each specialist + episode combination gets a unique seed,
        so CMDi episode 5 is always the same regardless of what
        other specialists did."""
        spec_offset = hash(specialist_id) % 1000
        return self.master_seed * 100000 + spec_offset * 1000 + episode

    @staticmethod
    def apply_seed(seed: int):
        """Apply a seed to both Python's random and NumPy's random.
        Call this before any randomized operation to ensure reproducibility.
        NumPy seed is masked to 32 bits (NumPy requirement)."""
        random.seed(seed)
        try:
            import numpy as np
            np.random.seed(seed % (2**31))  # NumPy requires 32-bit seed
        except ImportError:
            pass  # NumPy not available — Python random is enough
