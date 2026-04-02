"""ARES - Continuous Learning Engine
Agents constantly train in background, saving and loading learned strategies.
Q-tables persist to disk so agents get smarter across sessions.
"""

from __future__ import annotations
import asyncio
import json
import os
import time
from pathlib import Path
from typing import Optional, Callable

from engine.simulation import SimulationEngine


MODELS_DIR = Path(__file__).parent.parent / "data" / "models"


class ContinuousLearner:
    """Runs continuous background training of red/blue agents."""

    def __init__(self, models_dir: str = ""):
        self.models_dir = Path(models_dir) if models_dir else MODELS_DIR
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.engine = SimulationEngine("medium")
        self.running = False
        self.generation = 0
        self.total_ticks = 0
        self.best_red_score = float("-inf")
        self.best_blue_score = float("-inf")
        self.training_history: list[dict] = []
        self.on_generation: Optional[Callable] = None

        # Load existing models
        self._load_models()

    def _save_models(self):
        """Save Q-tables and agent state to disk."""
        red_path = self.models_dir / "red_qtable.json"
        blue_path = self.models_dir / "blue_qtable.json"
        meta_path = self.models_dir / "training_meta.json"

        red_data = {
            "q_table": self.engine.red_team.q_table,
            "generation": self.engine.red_team.generation,
            "epsilon": self.engine.red_team.epsilon,
            "learning_rate": self.engine.red_team.learning_rate,
            "total_reward": self.engine.red_team.total_reward,
            "successful_actions": self.engine.red_team.successful_actions,
            "failed_actions": self.engine.red_team.failed_actions,
            "architecture": "specialist",
        }

        # Save per-specialist Q-tables
        if hasattr(self.engine.red_team, 'specialists'):
            red_data["specialist_q_tables"] = {}
            for sid, spec in self.engine.red_team.specialists.items():
                red_data["specialist_q_tables"][sid] = {
                    "q_table": spec.q_table,
                    "epsilon": spec.epsilon,
                    "learning_rate": spec.learning_rate,
                    "total_reward": spec.total_reward,
                    "generation": spec.generation,
                }

        with open(red_path, "w") as f:
            json.dump(red_data, f, indent=2)

        with open(blue_path, "w") as f:
            json.dump({
                "q_table": self.engine.blue_team.q_table,
                "generation": self.engine.blue_team.generation,
                "epsilon": self.engine.blue_team.epsilon,
                "learning_rate": self.engine.blue_team.learning_rate,
                "detection_bonus": self.engine.blue_team.detection_bonus,
                "total_reward": self.engine.blue_team.total_reward,
                "successful_actions": self.engine.blue_team.successful_actions,
                "failed_actions": self.engine.blue_team.failed_actions,
            }, f, indent=2)

        with open(meta_path, "w") as f:
            json.dump({
                "generation": self.generation,
                "total_ticks": self.total_ticks,
                "best_red_score": self.best_red_score,
                "best_blue_score": self.best_blue_score,
                "last_saved": time.time(),
                "history_length": len(self.training_history),
            }, f, indent=2)

    def _load_models(self):
        """Load existing Q-tables from disk."""
        red_path = self.models_dir / "red_qtable.json"
        blue_path = self.models_dir / "blue_qtable.json"
        meta_path = self.models_dir / "training_meta.json"

        if red_path.exists():
            try:
                with open(red_path) as f:
                    data = json.load(f)
                self.engine.red_team.q_table = data.get("q_table", {})
                self.engine.red_team.generation = data.get("generation", 0)
                self.engine.red_team.epsilon = data.get("epsilon", 0.3)
                self.engine.red_team.learning_rate = data.get("learning_rate", 0.15)
                # Restore per-specialist Q-tables
                if hasattr(self.engine.red_team, 'specialists'):
                    for sid, spec_data in data.get("specialist_q_tables", {}).items():
                        if sid in self.engine.red_team.specialists:
                            spec = self.engine.red_team.specialists[sid]
                            spec.q_table = spec_data.get("q_table", {})
                            spec.epsilon = spec_data.get("epsilon", 0.3)
                            spec.learning_rate = spec_data.get("learning_rate", 0.2)
                            spec.generation = spec_data.get("generation", 0)
            except (json.JSONDecodeError, KeyError):
                pass

        if blue_path.exists():
            try:
                with open(blue_path) as f:
                    data = json.load(f)
                self.engine.blue_team.q_table = data.get("q_table", {})
                self.engine.blue_team.generation = data.get("generation", 0)
                self.engine.blue_team.epsilon = data.get("epsilon", 0.3)
                self.engine.blue_team.learning_rate = data.get("learning_rate", 0.15)
                self.engine.blue_team.detection_bonus = data.get("detection_bonus", 0.0)
            except (json.JSONDecodeError, KeyError):
                pass

        if meta_path.exists():
            try:
                with open(meta_path) as f:
                    data = json.load(f)
                self.generation = data.get("generation", 0)
                self.total_ticks = data.get("total_ticks", 0)
                self.best_red_score = data.get("best_red_score", float("-inf"))
                self.best_blue_score = data.get("best_blue_score", float("-inf"))
            except (json.JSONDecodeError, KeyError):
                pass

    async def train_continuous(self, ticks_per_gen: int = 100,
                               save_interval: int = 5,
                               max_generations: int = 0):
        """Run continuous training loop.

        Args:
            ticks_per_gen: Ticks per generation
            save_interval: Save models every N generations
            max_generations: Stop after N generations (0 = infinite)
        """
        self.running = True
        gen_count = 0

        while self.running:
            if max_generations > 0 and gen_count >= max_generations:
                break

            result = self.engine.run_generation(ticks_per_gen)
            self.generation += 1
            self.total_ticks += ticks_per_gen
            gen_count += 1

            red_score = result["red"]["score"]
            blue_score = result["blue"]["score"]

            if red_score > self.best_red_score:
                self.best_red_score = red_score
            if blue_score > self.best_blue_score:
                self.best_blue_score = blue_score

            entry = {
                "generation": self.generation,
                "red_score": red_score,
                "blue_score": blue_score,
                "red_q_size": result["red"]["q_table_size"],
                "blue_q_size": result["blue"]["q_table_size"],
                "compromise_rate": result["network"]["compromise_rate"],
                "red_epsilon": result["red"]["epsilon"],
                "timestamp": time.time(),
            }
            self.training_history.append(entry)

            # Callback
            if self.on_generation:
                self.on_generation(entry)

            # Save periodically
            if self.generation % save_interval == 0:
                self._save_models()

            # Yield control
            await asyncio.sleep(0)

        # Final save
        self._save_models()
        self.running = False

    def stop(self):
        self.running = False

    def get_status(self) -> dict:
        return {
            "running": self.running,
            "generation": self.generation,
            "total_ticks": self.total_ticks,
            "best_red_score": round(self.best_red_score, 2),
            "best_blue_score": round(self.best_blue_score, 2),
            "red_q_table_size": sum(len(v) for v in self.engine.red_team.q_table.values()),
            "blue_q_table_size": sum(len(v) for v in self.engine.blue_team.q_table.values()),
            "red_epsilon": round(self.engine.red_team.epsilon, 4),
            "blue_epsilon": round(self.engine.blue_team.epsilon, 4),
            "recent_history": self.training_history[-20:],
        }
