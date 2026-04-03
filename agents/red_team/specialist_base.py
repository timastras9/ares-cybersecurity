"""ARES - SpecialistAgent Base Class
Shared foundation for all seven exploit-type specialist agents.
Each specialist inherits from this and defines its own domain-specific
state representation, focused action set, and payload building logic.
"""

from __future__ import annotations
import time
from abc import abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from agents.base import AgentBase, AgentAction, ActionResult, ActionType


@dataclass
class AttackContext:
    """Everything a specialist needs to know about the current target."""
    target: str = ""
    port: int = 80
    recon: dict = field(default_factory=dict)
    prior_attempts: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)
    params: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    banners: dict = field(default_factory=dict)
    services: list = field(default_factory=list)
    use_tls: bool = False


@dataclass
class SpecialistResult:
    """Result from a specialist's attack attempt."""
    success: bool = False
    fitness_score: float = 0.0
    reward: float = 0.0
    learned_facts: dict = field(default_factory=dict)
    next_technique_hint: str = ""
    payload_used: str = ""
    technique_used: str = ""
    response_data: dict = field(default_factory=dict)
    duration: float = 0.0


@dataclass
class Payload:
    """A specialist's exploit payload."""
    type: str = ""
    technique: str = ""
    raw: str = ""
    target: str = ""
    param_name: str = ""
    delivery: str = "param"
    encoding: str = "none"
    fitness: float = 0.0


class SpecialistAgent(AgentBase):
    """Base class for all exploit-type specialists.

    Each specialist defines:
    - SPECIALIST_ID: short key (e.g. 'cmdi')
    - SPECIALIST_NAME: display name (e.g. 'Command Injection')
    - ATTACK_CLASS: maps to ExploitEvolution attack class
    - AVAILABLE_ACTIONS: domain-specific action set (10-20 actions)
    - SEED_PAYLOADS: starting payloads for this specialty
    """

    # Subclasses MUST override these
    SPECIALIST_ID: str = ''
    SPECIALIST_NAME: str = ''
    ATTACK_CLASS: str = ''
    AVAILABLE_ACTIONS: list[str] = []
    SEED_PAYLOADS: list[str] = []

    def __init__(self, name: str):
        super().__init__(name=name, team='red')
        # Lazy import to avoid circular dependency
        from engine.experience_replay import ExperienceReplay
        self.replay_buffer: ExperienceReplay = ExperienceReplay(capacity=5000)
        self._replay_buffer = self.replay_buffer
        self.payload_hall_of_fame: list[Payload] = []
        self.specialty_knowledge: dict = {}
        self.curriculum_level: int = 1
        self.success_history: list[bool] = []
        self.attack_history: list[SpecialistResult] = []

        # Neural Q-learner (replaces dict Q-table for action selection)
        from engine.neural_q import NeuralQLearner
        self.neural_q = NeuralQLearner(
            specialist_id=self.SPECIALIST_ID,
            action_list=self.AVAILABLE_ACTIONS,
        )
        # Try to load existing model
        from pathlib import Path
        model_path = Path(f'data/models/neural/{self.SPECIALIST_ID}_dqn.pt')
        self.neural_q.load(model_path)

    # --- Abstract methods each specialist must implement ---

    @abstractmethod
    def get_specialist_state_key(self, context: AttackContext) -> str:
        """Domain-specific state representation.
        Returns a string key for Q-table lookup with ~100-300 states."""
        ...

    @abstractmethod
    def select_technique(self, state_key: str) -> str:
        """Select the specific attack technique to try.
        Uses Q-table lookup within the specialist's focused action set."""
        ...

    @abstractmethod
    def build_payload(self, technique: str, context: AttackContext) -> Payload:
        """Construct the actual exploit payload using domain knowledge."""
        ...

    @abstractmethod
    def interpret_response(self, response: dict) -> SpecialistResult:
        """Domain-specific response analysis.
        Determines success, fitness, learned facts, and next technique hint."""
        ...

    # --- Shared attack flow ---

    def attack(self, context: AttackContext) -> SpecialistResult:
        """Main entry point. Called by MetaCoordinator."""
        start = time.time()
        state = self.get_specialist_state_key(context)

        # Build context features for neural Q-learner
        neural_context = {
            'endpoints': context.endpoints,
            'services': context.services,
            'specialty_knowledge': self.specialty_knowledge,
            'attempt_count': len(self.attack_history),
            'last_fitness': self.attack_history[-1].fitness_score if self.attack_history else 0,
            'last_success': 1.0 if (self.success_history and self.success_history[-1]) else 0,
            'tech_stack': str(context.headers),
        }

        # Use neural Q-network for action selection
        technique = self.neural_q.select_action(
            state, self.AVAILABLE_ACTIONS, context=neural_context
        )
        payload = self.build_payload(technique, context)

        # Execute payload (subclasses can override execute_payload)
        response = self.execute_payload(payload, context)
        result = self.interpret_response(response)
        result.technique_used = technique
        result.payload_used = payload.raw
        result.duration = time.time() - start

        # Neural Q-learning update
        next_state = self.get_specialist_state_key(context)
        self.neural_q.update(
            state, technique, result.reward, next_state,
            done=result.success,
            context=neural_context,
        )

        # Also update legacy Q-table (keeps both in sync)
        self.update_q_value(state, technique, result.reward, next_state)
        self.replay_buffer.store(state, technique, result.reward, next_state)

        # Update domain knowledge
        self.specialty_knowledge.update(result.learned_facts)
        self.success_history.append(result.success)
        self.attack_history.append(result)

        # Track hall of fame
        if result.fitness_score >= 0.7:
            self.payload_hall_of_fame.append(payload)
            self.payload_hall_of_fame.sort(key=lambda p: p.fitness, reverse=True)
            self.payload_hall_of_fame = self.payload_hall_of_fame[:20]

        return result

    def execute_payload(self, payload: Payload, context: AttackContext) -> dict:
        """Execute a payload against the target. Returns raw response dict.
        Default implementation returns empty — real execution happens
        when wired into blitz or direct HTTP in training."""
        return {
            'status': 0,
            'body': '',
            'headers': {},
            'payload': payload.raw,
            'technique': payload.technique,
        }

    # --- Simulation interface (for sim engine compatibility) ---

    def decide_sim_action(self, context: AttackContext) -> AgentAction:
        """Select a sim-compatible action using specialist logic."""
        state = self.get_specialist_state_key(context)
        technique = self.select_technique(state)
        return AgentAction(
            action_type=ActionType.EXPLOIT,
            params={
                'specialist': self.SPECIALIST_ID,
                'technique': technique,
                'state_key': state,
            }
        )

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """AgentBase interface — delegates to specialist logic."""
        ctx = AttackContext()
        if hasattr(environment, 'nodes'):
            ctx.recon = {'topology': True}
        return self.decide_sim_action(ctx)

    def observe(self, result: ActionResult, environment: Any) -> None:
        """AgentBase interface — record result and update Q-table."""
        state = self.get_state_key()
        technique = result.action.params.get('technique', '')
        self.update_q_value(state, technique, result.reward, state)
        self.record_result(result)

    # --- Convergence reporting ---

    def get_convergence_status(self) -> dict:
        """Report convergence metrics for this specialist."""
        recent = self.success_history[-50:]
        neural_stats = self.neural_q.get_stats()
        return {
            'specialist': self.SPECIALIST_ID,
            'specialist_name': self.SPECIALIST_NAME,
            'model_type': 'DQN',
            'model_parameters': neural_stats['parameters'],
            'training_steps': neural_stats['training_steps'],
            'avg_loss': round(neural_stats['avg_loss'], 4),
            'replay_buffer': neural_stats['replay_buffer_size'],
            'q_table_size': sum(len(v) for v in self.q_table.values()),
            'recent_success_rate': sum(recent) / max(1, len(recent)),
            'total_attacks': len(self.attack_history),
            'curriculum_level': self.curriculum_level,
            'epsilon': round(neural_stats['epsilon'], 4),
            'learning_rate': round(neural_stats['learning_rate'], 6),
            'hall_of_fame_size': len(self.payload_hall_of_fame),
            'knowledge_keys': list(self.specialty_knowledge.keys()),
        }

    def save_model(self):
        """Save neural model to .pt file."""
        from pathlib import Path
        self.neural_q.save(Path(f'data/models/neural/{self.SPECIALIST_ID}_dqn.pt'))

    def load_model(self) -> bool:
        """Load neural model from .pt file."""
        from pathlib import Path
        return self.neural_q.load(Path(f'data/models/neural/{self.SPECIALIST_ID}_dqn.pt'))

    def _get_evolved_variant(self, technique: str) -> Optional[Payload]:
        """Check hall of fame for a high-fitness evolved variant."""
        for p in self.payload_hall_of_fame:
            if p.technique == technique and p.fitness > 0.7:
                return p
        return None

    def get_stats(self) -> dict:
        base = super().get_stats()
        base['specialist_id'] = self.SPECIALIST_ID
        base['curriculum_level'] = self.curriculum_level
        base['hall_of_fame'] = len(self.payload_hall_of_fame)
        return base
