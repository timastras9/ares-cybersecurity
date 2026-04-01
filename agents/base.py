"""Base agent framework with Q-learning evolution for adversarial simulation."""

from __future__ import annotations
import random
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional
import numpy as np


class ActionType(Enum):
    # Red team actions
    RECON_SCAN = "recon_scan"
    PORT_SCAN = "port_scan"
    VULN_SCAN = "vuln_scan"
    EXPLOIT = "exploit"
    BRUTE_FORCE = "brute_force"
    LATERAL_MOVE = "lateral_move"
    PRIVILEGE_ESCALATE = "privilege_escalate"
    CREDENTIAL_HARVEST = "credential_harvest"
    DATA_EXFILTRATE = "data_exfiltrate"
    INSTALL_BACKDOOR = "install_backdoor"
    C2_BEACON = "c2_beacon"
    PHISHING = "phishing"
    # Blue team actions
    MONITOR_TRAFFIC = "monitor_traffic"
    ANALYZE_LOGS = "analyze_logs"
    DEPLOY_IDS_RULE = "deploy_ids_rule"
    BLOCK_IP = "block_ip"
    ISOLATE_NODE = "isolate_node"
    PATCH_VULN = "patch_vuln"
    KILL_PROCESS = "kill_process"
    FORENSIC_CAPTURE = "forensic_capture"
    THREAT_HUNT = "threat_hunt"
    RESTORE_BACKUP = "restore_backup"
    UPDATE_FIREWALL = "update_firewall"
    DEPLOY_HONEYPOT = "deploy_honeypot"


@dataclass
class AgentAction:
    action_type: ActionType
    source_node: str = ""
    target_node: str = ""
    target_service: str = ""
    target_vuln: str = ""
    params: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "action": self.action_type.value,
            "source": self.source_node,
            "target": self.target_node,
            "service": self.target_service,
            "vuln": self.target_vuln,
            "params": self.params,
            "timestamp": self.timestamp,
        }


@dataclass
class ActionResult:
    success: bool
    action: AgentAction
    reward: float = 0.0
    data: dict = field(default_factory=dict)
    message: str = ""
    noise_level: float = 0.0  # 0.0-1.0 how detectable the action was
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "action": self.action.to_dict(),
            "reward": self.reward,
            "message": self.message,
            "noise_level": self.noise_level,
            "data": self.data,
            "timestamp": self.timestamp,
        }


class AgentBase(ABC):
    """Base class for all AI agents with Q-learning strategy evolution."""

    def __init__(self, name: str, team: str):
        self.name = name
        self.team = team  # "red" or "blue"
        self.score: float = 0.0
        self.actions_taken: list[ActionResult] = []
        self.knowledge: dict[str, Any] = {}  # what this agent knows
        self.q_table: dict[str, dict[str, float]] = {}
        self.learning_rate: float = 0.15
        self.discount_factor: float = 0.9
        self.epsilon: float = 0.3  # exploration rate
        self.epsilon_decay: float = 0.995
        self.epsilon_min: float = 0.05
        self.generation: int = 0
        self.total_reward: float = 0.0
        self.successful_actions: int = 0
        self.failed_actions: int = 0
        self.alive: bool = True

    def get_state_key(self) -> str:
        """Generate a state key from current knowledge for Q-table lookup."""
        # Subclasses should override for domain-specific state representation
        compromised = len(self.knowledge.get("compromised_nodes", []))
        discovered = len(self.knowledge.get("discovered_nodes", []))
        alerts = len(self.knowledge.get("active_alerts", []))
        return f"c{compromised}_d{discovered}_a{alerts}"

    def get_q_value(self, state: str, action: str) -> float:
        if state not in self.q_table:
            self.q_table[state] = {}
        return self.q_table[state].get(action, 0.0)

    def update_q_value(self, state: str, action: str, reward: float, next_state: str) -> None:
        if state not in self.q_table:
            self.q_table[state] = {}
        old_q = self.q_table[state].get(action, 0.0)
        # Get max Q for next state
        next_max = 0.0
        if next_state in self.q_table and self.q_table[next_state]:
            next_max = max(self.q_table[next_state].values())
        # Q-learning update
        new_q = old_q + self.learning_rate * (reward + self.discount_factor * next_max - old_q)
        self.q_table[state][action] = new_q

    def select_action_type(self, available_actions: list[ActionType]) -> ActionType:
        """Epsilon-greedy action selection using Q-table."""
        state = self.get_state_key()
        if random.random() < self.epsilon:
            return random.choice(available_actions)
        # Exploit: choose best known action
        q_values = {a.value: self.get_q_value(state, a.value) for a in available_actions}
        max_q = max(q_values.values()) if q_values else 0.0
        best_actions = [a for a in available_actions if q_values.get(a.value, 0) == max_q]
        return random.choice(best_actions)

    def record_result(self, result: ActionResult) -> None:
        """Record action result and update Q-table."""
        self.actions_taken.append(result)
        self.total_reward += result.reward
        self.score += result.reward
        if result.success:
            self.successful_actions += 1
        else:
            self.failed_actions += 1
        # Decay exploration
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)

    def evolve(self) -> None:
        """Called between generations to evolve strategy."""
        self.generation += 1
        # Boost exploration slightly on evolution
        self.epsilon = min(0.4, self.epsilon + 0.1)
        # Adjust learning rate
        self.learning_rate = max(0.05, self.learning_rate * 0.98)

    def get_stats(self) -> dict:
        total = self.successful_actions + self.failed_actions
        return {
            "name": self.name,
            "team": self.team,
            "score": round(self.score, 2),
            "total_reward": round(self.total_reward, 2),
            "actions_taken": total,
            "success_rate": round(self.successful_actions / max(1, total), 3),
            "generation": self.generation,
            "epsilon": round(self.epsilon, 3),
            "q_table_size": sum(len(v) for v in self.q_table.values()),
            "alive": self.alive,
        }

    @abstractmethod
    def decide(self, environment: Any) -> Optional[AgentAction]:
        """Decide next action based on current environment state."""
        ...

    @abstractmethod
    def observe(self, result: ActionResult, environment: Any) -> None:
        """Observe the result of an action and update internal state."""
        ...
