"""ARES - Experience Replay Buffer
Circular buffer storing (state, action, reward, next_state) transitions.
Enables agents to learn from rare but important events by replaying them.
"""

from __future__ import annotations
import json
import random
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Transition:
    state: str
    action: str
    reward: float
    next_state: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return {"s": self.state, "a": self.action, "r": self.reward,
                "ns": self.next_state, "t": self.timestamp}

    @staticmethod
    def from_dict(d: dict) -> "Transition":
        return Transition(d["s"], d["a"], d["r"], d["ns"], d.get("t", 0))


class ExperienceReplay:
    """Circular buffer for experience replay in Q-learning."""

    def __init__(self, capacity: int = 10000):
        self.buffer: deque[Transition] = deque(maxlen=capacity)
        self.capacity = capacity

    def store(self, state: str, action: str, reward: float, next_state: str):
        self.buffer.append(Transition(state, action, reward, next_state))

    def sample(self, batch_size: int = 32) -> list[Transition]:
        return random.sample(list(self.buffer), min(batch_size, len(self.buffer)))

    def replay_update(self, agent, batch_size: int = 32):
        """Sample random transitions and apply TD updates to agent's Q-table."""
        if len(self.buffer) < batch_size:
            return
        for t in self.sample(batch_size):
            agent.update_q_value(t.state, t.action, t.reward, t.next_state)

    def __len__(self) -> int:
        return len(self.buffer)

    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        # Save last 5000 transitions
        data = [t.to_dict() for t in list(self.buffer)[-5000:]]
        with open(path, "w") as f:
            json.dump({"transitions": data, "capacity": self.capacity}, f)

    def load(self, path: Path):
        if path.exists():
            try:
                with open(path) as f:
                    data = json.load(f)
                for t in data.get("transitions", []):
                    self.buffer.append(Transition.from_dict(t))
            except (json.JSONDecodeError, KeyError):
                pass
