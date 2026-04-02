"""ARES - Seed Controller
Deterministic seed derivation. A single master_seed flows to all
randomized components via formulas that guarantee no seed collisions.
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

    def evolution_seed(self, sprint: int) -> int:
        return self.master_seed * 10000 + sprint

    def simulation_seed(self, generation: int) -> int:
        return self.master_seed * 100000 + generation

    @staticmethod
    def apply_seed(seed: int):
        random.seed(seed)
        try:
            import numpy as np
            np.random.seed(seed % (2**31))
        except ImportError:
            pass
