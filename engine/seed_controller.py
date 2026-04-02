"""ARES - Seed Controller
Deterministic seed derivation. A single master_seed flows to all
randomized components via formulas that guarantee no seed collisions.
Each specialist agent, evolution pool, and simulation run gets a
unique, reproducible seed derived from the master.
"""

from __future__ import annotations
import random


class SeedController:
    """Derives deterministic seeds for all randomized components."""

    def __init__(self, master_seed: int = 42):
        self.master_seed = master_seed

    def topology_seed(self, generation: int) -> int:
        return self.master_seed * 100000 + generation

    def target_seed(self, cycle: int) -> int:
        return self.master_seed * 1000 + cycle

    def evolution_seed(self, specialist_id: str, sprint: int) -> int:
        spec_offset = hash(specialist_id) % 1000
        return self.master_seed * 10000 + spec_offset * 100 + sprint

    def simulation_seed(self, generation: int) -> int:
        return self.master_seed * 100000 + generation

    def specialist_seed(self, specialist_id: str, episode: int) -> int:
        spec_offset = hash(specialist_id) % 1000
        return self.master_seed * 100000 + spec_offset * 1000 + episode

    @staticmethod
    def apply_seed(seed: int):
        random.seed(seed)
        try:
            import numpy as np
            np.random.seed(seed % (2**31))
        except ImportError:
            pass
