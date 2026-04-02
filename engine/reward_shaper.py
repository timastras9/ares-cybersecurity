"""ARES - Reward Shaper
Per-specialist reward adjustments based on real-world capture data.
Bridges the sim-to-real gap by adjusting rewards when sim success rates
diverge from real capture rates.
"""

from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from engine.knowledge_graph import KnowledgeGraph


class RewardShaper:
    """Adjusts rewards per specialist based on real vs sim divergence."""

    def __init__(self, knowledge_graph: 'KnowledgeGraph'):
        self.kg = knowledge_graph
        self.adjustments: dict[str, dict[str, float]] = {}

    def compute_adjustments(self, specialist_id: str) -> None:
        """Compare real success rates vs sim success rates per specialist."""
        real_rates = self.kg.get_reward_adjustments(specialist_id)
        for action, real_rate in real_rates.items():
            self.adjustments.setdefault(specialist_id, {})[action] = (real_rate - 0.5) * 2.0

    def adjust(self, specialist_id: str, action: str, base_reward: float) -> float:
        """Apply per-specialist reward adjustment."""
        bonus = self.adjustments.get(specialist_id, {}).get(action, 0.0)
        return base_reward + bonus * abs(base_reward) * 0.3

    def compute_all(self, specialist_ids: list[str]) -> None:
        """Compute adjustments for all specialists."""
        for sid in specialist_ids:
            self.compute_adjustments(sid)

    def get_summary(self) -> dict:
        return {
            sid: {
                'actions_adjusted': len(actions),
                'avg_adjustment': sum(actions.values()) / max(1, len(actions)),
            }
            for sid, actions in self.adjustments.items()
        }
