"""ARES - Reward Shaper (Sim-to-Real Bridge)
=============================================
This solves the "sim-to-real gap" problem. The simulation engine gives
rewards based on simulated outcomes, but real-world attacks behave
differently. A technique might succeed 90% in simulation but only 30%
on real targets (or vice versa).

The RewardShaper compares real success rates (from the KnowledgeGraph)
with simulation success rates and adjusts rewards accordingly:
  - If a technique works better in reality than in sim: boost its reward
  - If a technique works worse in reality: reduce its reward

This prevents the DQN from over-valuing techniques that only work in
simulation and under-valuing techniques that work great in the real world.

FORMULA:
  adjusted_reward = base_reward + bonus * |base_reward| * 0.3
  where bonus = (real_success_rate - 0.5) * 2.0

EXAMPLE:
  Technique 'newline_inject' has 80% real success rate
  bonus = (0.8 - 0.5) * 2.0 = 0.6
  base_reward = 5.0 (info leak)
  adjusted = 5.0 + 0.6 * 5.0 * 0.3 = 5.9 (boosted!)
"""

from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from engine.knowledge_graph import KnowledgeGraph


class RewardShaper:
    """Adjusts specialist rewards based on real-world performance data.

    Bridges the gap between simulation rewards and real-world outcomes
    so the DQN learns techniques that actually work, not just techniques
    that work in the simulator.
    """

    def __init__(self, knowledge_graph: 'KnowledgeGraph'):
        # The KnowledgeGraph stores real capture results
        self.kg = knowledge_graph
        # Per-specialist, per-action reward adjustments
        # Format: {'cmdi': {'newline_inject': 0.6, 'semicolon_inject': -0.4}}
        self.adjustments: dict[str, dict[str, float]] = {}

    def compute_adjustments(self, specialist_id: str) -> None:
        """Compute reward adjustments for one specialist.

        Pulls real success rates from the KnowledgeGraph and converts
        them into bonus/penalty values for each technique.
        """
        real_rates = self.kg.get_reward_adjustments(specialist_id)
        for action, real_rate in real_rates.items():
            # Map 0-1 success rate to -1 to +1 adjustment
            # 0.5 = neutral (no adjustment)
            # 1.0 = max boost (+1.0)
            # 0.0 = max penalty (-1.0)
            self.adjustments.setdefault(specialist_id, {})[action] = (real_rate - 0.5) * 2.0

    def adjust(self, specialist_id: str, action: str, base_reward: float) -> float:
        """Apply reward adjustment to a base reward.

        Args:
            specialist_id: Which specialist ('cmdi', 'sqli', etc.)
            action: Which technique ('newline_inject', etc.)
            base_reward: The original reward from the environment

        Returns:
            Adjusted reward with real-world performance bonus/penalty
        """
        bonus = self.adjustments.get(specialist_id, {}).get(action, 0.0)
        # Scale bonus by 30% of the absolute base reward
        # This means adjustments are proportional to reward magnitude
        return base_reward + bonus * abs(base_reward) * 0.3

    def compute_all(self, specialist_ids: list[str]) -> None:
        """Compute adjustments for all specialists at once."""
        for sid in specialist_ids:
            self.compute_adjustments(sid)

    def get_summary(self) -> dict:
        """Get summary of all adjustments for dashboard display."""
        return {
            sid: {
                'actions_adjusted': len(actions),
                'avg_adjustment': sum(actions.values()) / max(1, len(actions)),
            }
            for sid, actions in self.adjustments.items()
        }
