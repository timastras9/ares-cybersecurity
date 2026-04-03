"""ARES - SpecialistAgent Base Class
=============================================
This is the foundation for ALL seven exploit-type specialist agents.
Instead of one generalist agent that tries every attack type, ARES uses
seven focused specialists — each one masters a single exploit domain.

Think of it like a hospital: you want a heart surgeon for heart surgery,
not a general practitioner. Each specialist has:
  - Its own Q-table (small, ~3K entries — converges 33x faster than generalist)
  - Its own Neural DQN model (PyTorch, ~60K parameters, saves as .pt file)
  - Its own replay buffer (5,000 experiences for stable learning)
  - Its own payload hall of fame (top 20 best payloads ever found)
  - Its own domain knowledge dictionary (what it's learned about filters, etc.)

INHERITANCE CHAIN:
  AgentBase (Q-learning core) -> SpecialistAgent (this class) -> CMDiSpecialist, etc.

HOW IT WORKS:
  1. MetaCoordinator picks which specialist to send
  2. Specialist receives an AttackContext (target, endpoints, params, etc.)
  3. Neural DQN selects the best technique (e.g., 'newline_inject')
  4. Specialist builds a payload for that technique (e.g., '%0aid')
  5. Payload is executed against the target
  6. Response is interpreted (RCE? blocked? error?)
  7. Reward flows back to update the DQN
  8. Specialist gets smarter for next time
"""

from __future__ import annotations
import time
from abc import abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from agents.base import AgentBase, AgentAction, ActionResult, ActionType


# ═══════════════════════════════════════════════════════════════
#  DATA CLASSES — Structured data passed between components
# ═══════════════════════════════════════════════════════════════

@dataclass
class AttackContext:
    """Everything a specialist needs to know about the current target.

    This is populated by the MetaCoordinator from recon data and passed
    to whichever specialist is selected. Contains everything the specialist
    needs to make decisions — target info, discovered endpoints, parameters,
    HTTP headers, service banners, and what's been tried before.
    """
    target: str = ""            # IP address or hostname of the target
    port: int = 80              # Port to attack (80=HTTP, 443=HTTPS, etc.)
    recon: dict = field(default_factory=dict)          # Raw recon data from scanning
    prior_attempts: list = field(default_factory=list)  # Previous attack results on this target
    endpoints: list = field(default_factory=list)       # Discovered URL paths (e.g., ['/cgi-bin/health', '/api'])
    params: list = field(default_factory=list)          # Discovered parameter names (e.g., ['cmd', 'action'])
    headers: dict = field(default_factory=dict)         # HTTP response headers from target
    banners: dict = field(default_factory=dict)         # Service banners (SSH version, server header, etc.)
    services: list = field(default_factory=list)        # Running services (e.g., ['http', 'ssh', 'redis'])
    use_tls: bool = False       # Whether to use HTTPS


@dataclass
class SpecialistResult:
    """Result from a specialist's attack attempt.

    Returned by interpret_response() after each payload is sent.
    Contains everything needed for learning: whether it worked,
    how close it was (fitness), what reward to give the DQN,
    and any new facts learned about the target's defenses.
    """
    success: bool = False            # Did we achieve RCE?
    fitness_score: float = 0.0       # 0.0 = nothing, 0.5 = error leak, 1.0 = full RCE
    reward: float = 0.0              # Reinforcement learning reward (positive = good, negative = bad)
    learned_facts: dict = field(default_factory=dict)  # New knowledge about the target
    next_technique_hint: str = ""    # Suggestion for what to try next
    payload_used: str = ""           # The actual payload string that was sent
    technique_used: str = ""         # Which technique was selected (e.g., 'newline_inject')
    response_data: dict = field(default_factory=dict)  # Raw response for further analysis
    duration: float = 0.0            # How long the attack took in seconds


@dataclass
class Payload:
    """A specialist's exploit payload — the actual attack string.

    Built by the specialist's build_payload() method based on the
    selected technique and target context. Contains everything needed
    to send the attack: the raw payload string, which parameter to
    inject into, and how to deliver it (URL param, header, POST body).
    """
    type: str = ""          # Specialist type: 'cmdi', 'sqli', 'path', etc.
    technique: str = ""     # Which technique this implements: 'newline_inject', etc.
    raw: str = ""           # The actual payload string: '%0aid', "'; DROP TABLE--", etc.
    target: str = ""        # Target IP/hostname
    param_name: str = ""    # URL parameter to inject into: 'cmd', 'id', 'file', etc.
    delivery: str = "param" # How to deliver: 'param' (URL), 'header', 'body' (POST)
    encoding: str = "none"  # Encoding applied: 'url', 'base64', 'hex', etc.
    fitness: float = 0.0    # How well this payload scored (for hall of fame)


# ═══════════════════════════════════════════════════════════════
#  SPECIALIST AGENT BASE CLASS
# ═══════════════════════════════════════════════════════════════

class SpecialistAgent(AgentBase):
    """Base class for all exploit-type specialists.

    Each of the 7 specialists (CMDi, SQLi, Path, SSTI, Deser, Auth, Brute)
    inherits from this class and overrides four abstract methods:
      1. get_specialist_state_key() — how to represent the current situation
      2. select_technique() — which attack technique to try
      3. build_payload() — construct the actual exploit string
      4. interpret_response() — analyze what happened after sending it

    The base class handles everything else: the attack flow, Q-learning
    updates, neural network training, replay buffers, model saving, etc.

    CLASS VARIABLES (must be set by each subclass):
      SPECIALIST_ID:     Short key like 'cmdi', 'sqli', 'path'
      SPECIALIST_NAME:   Display name like 'Command Injection'
      ATTACK_CLASS:      Maps to ExploitEvolution pool name
      AVAILABLE_ACTIONS: List of technique names this specialist can use
      SEED_PAYLOADS:     Starting payloads for initial exploration
    """

    # ── These MUST be overridden by every subclass ──
    SPECIALIST_ID: str = ''
    SPECIALIST_NAME: str = ''
    ATTACK_CLASS: str = ''
    AVAILABLE_ACTIONS: list[str] = []
    SEED_PAYLOADS: list[str] = []

    def __init__(self, name: str):
        # Initialize the base AgentBase with Q-learning support
        super().__init__(name=name, team='red')

        # ── Experience Replay Buffer ──
        # Stores (state, action, reward, next_state) transitions.
        # When the specialist learns, it replays random batches from this
        # buffer instead of just learning from the most recent experience.
        # This prevents "catastrophic forgetting" of rare but important events.
        # Lazy import to avoid circular dependency with engine module.
        from engine.experience_replay import ExperienceReplay
        self.replay_buffer: ExperienceReplay = ExperienceReplay(capacity=5000)
        self._replay_buffer = self.replay_buffer  # Also set on AgentBase for compatibility

        # ── Payload Hall of Fame ──
        # The top 20 highest-fitness payloads this specialist has ever found.
        # Used to prioritize proven payloads when attacking similar targets.
        # Sorted by fitness score (1.0 = RCE, 0.5 = info leak, etc.)
        self.payload_hall_of_fame: list[Payload] = []

        # ── Domain Knowledge ──
        # A dictionary of facts this specialist has learned about the target.
        # Examples: {'blocked_chars': [';', '|'], 'dbms': 'mysql', 'php_wrappers': True}
        # Updated after each attack based on interpret_response().learned_facts.
        # Persists across attacks within a session, enabling the specialist to
        # adapt its strategy as it learns what's blocked and what works.
        self.specialty_knowledge: dict = {}

        # ── Curriculum Level ──
        # Tracks which difficulty level this specialist has passed (1-5).
        # The CurriculumManager advances this as the specialist proves mastery.
        self.curriculum_level: int = 1

        # ── History Tracking ──
        # success_history: list of True/False for each attack (for success rate calc)
        # attack_history: full SpecialistResult objects (for detailed analysis)
        self.success_history: list[bool] = []
        self.attack_history: list[SpecialistResult] = []

        # ── Neural Q-Network (DQN) ──
        # This is the BRAIN of the specialist. A PyTorch neural network that
        # maps state features (64-dim vector) to Q-values for each action.
        # Replaces the simple dictionary Q-table with a neural network that
        # can GENERALIZE — it can make good decisions for states it hasn't
        # seen before, because it learns patterns, not just memorizes.
        #
        # Architecture: Dueling Double DQN
        #   Input:  64 features (endpoints, services, tech stack, prior knowledge)
        #   Hidden: 256 -> 128 -> 64 neurons with ReLU + dropout
        #   Output: Q-value for each action in AVAILABLE_ACTIONS
        #
        # Saves as .pt file in data/models/neural/<specialist_id>_dqn.pt
        from engine.neural_q import NeuralQLearner
        self.neural_q = NeuralQLearner(
            specialist_id=self.SPECIALIST_ID,
            action_list=self.AVAILABLE_ACTIONS,
        )
        # Try to load a previously trained model from disk
        from pathlib import Path
        model_path = Path(f'data/models/neural/{self.SPECIALIST_ID}_dqn.pt')
        self.neural_q.load(model_path)

    # ═══════════════════════════════════════════════════════════
    #  ABSTRACT METHODS — Each specialist implements these
    # ═══════════════════════════════════════════════════════════

    @abstractmethod
    def get_specialist_state_key(self, context: AttackContext) -> str:
        """Convert the current situation into a state representation string.

        Each specialist defines its own state dimensions relevant to its
        domain. For example, CMDi uses: filter_level, encoding, os_family,
        param_type, last_response. This creates a compact state space
        (~100-300 unique states) that the Q-table/DQN can learn efficiently.

        The state key is used for both the dictionary Q-table lookup AND
        as input to the neural DQN's state encoder.

        Args:
            context: Everything known about the current target

        Returns:
            A string like 'fnone_eraw_onix_pgen_rnul' encoding the state
        """
        ...

    @abstractmethod
    def select_technique(self, state_key: str) -> str:
        """Select which attack technique to try next.

        Uses epsilon-greedy selection from the Q-table: with probability
        epsilon, pick a random technique (exploration); otherwise pick
        the technique with the highest Q-value (exploitation).

        Note: In the attack() method, the neural DQN is used instead of
        this method. This method is still used by the sim engine interface.

        Args:
            state_key: The current state representation string

        Returns:
            A technique name from AVAILABLE_ACTIONS (e.g., 'newline_inject')
        """
        ...

    @abstractmethod
    def build_payload(self, technique: str, context: AttackContext) -> Payload:
        """Construct the actual exploit payload for the selected technique.

        This is where domain expertise lives. The specialist knows that
        'newline_inject' means sending '%0aid', and that if the target
        blocks semicolons but not newlines, it should URL-encode differently.

        Uses:
        - TECHNIQUE_TO_PAYLOAD mapping for base payloads
        - specialty_knowledge for adaptive adjustments
        - payload_hall_of_fame for proven evolved variants
        - Evolution pool for genetically mutated variants

        Args:
            technique: The selected technique name
            context: Target information for building the right payload

        Returns:
            A Payload object ready to be sent to the target
        """
        ...

    @abstractmethod
    def interpret_response(self, response: dict) -> SpecialistResult:
        """Analyze the HTTP response to determine what happened.

        This is domain-specific response analysis. Each specialist knows
        what success looks like in its domain:
        - CMDi: 'uid=' and 'gid=' in body = command executed
        - SQLi: 'admin' or 'password' in body = data extracted
        - Path: 'root:' and '/bin/' in body = file read
        - SSTI: '49' in body (from {{7*7}}) = template evaluated

        Also detects:
        - WAF blocks (to learn which chars are filtered)
        - Error messages (to identify tech stack)
        - Partial successes (to guide next attempt)

        Args:
            response: Dict with 'status', 'body', 'headers' from HTTP request

        Returns:
            SpecialistResult with success, fitness, reward, and learned_facts
        """
        ...

    # ═══════════════════════════════════════════════════════════
    #  MAIN ATTACK FLOW — The core execution pipeline
    # ═══════════════════════════════════════════════════════════

    def attack(self, context: AttackContext) -> SpecialistResult:
        """Execute one attack attempt. This is the main entry point.

        Called by the MetaCoordinator when this specialist is selected.
        The flow is:
          1. Encode the current state into a feature vector
          2. Neural DQN picks the best technique (epsilon-greedy)
          3. Build the payload for that technique
          4. Execute the payload against the target
          5. Interpret the response (success? blocked? error?)
          6. Update the DQN with the reward (reinforcement learning)
          7. Store the experience in replay buffer
          8. Update domain knowledge with any new facts learned

        Args:
            context: AttackContext with target info, endpoints, params, etc.

        Returns:
            SpecialistResult with success/failure, fitness, and learned facts
        """
        start = time.time()

        # Step 1: Get the current state representation
        # This is a string like 'fnone_eraw_onix_pgen_rnul' that captures
        # what the specialist knows about the target's defenses
        state = self.get_specialist_state_key(context)

        # Step 2: Build context features for the neural Q-learner
        # The DQN needs a 64-dimensional feature vector, not just a string.
        # This dict provides the raw data that the StateEncoder will convert
        # into numerical features for the neural network.
        neural_context = {
            'endpoints': context.endpoints,       # What URLs exist on the target
            'services': context.services,         # What services are running (ssh, ftp, etc.)
            'specialty_knowledge': self.specialty_knowledge,  # What we've learned so far
            'attempt_count': len(self.attack_history),        # How many attacks we've tried
            'last_fitness': self.attack_history[-1].fitness_score if self.attack_history else 0,
            'last_success': 1.0 if (self.success_history and self.success_history[-1]) else 0,
            'tech_stack': str(context.headers),    # Technology hints from headers
        }

        # Step 3: Neural DQN selects the best technique
        # With probability epsilon: random exploration (try something new)
        # With probability 1-epsilon: pick the highest Q-value action (exploit knowledge)
        # Epsilon starts at 0.3 and decays toward 0.05 as the DQN trains
        technique = self.neural_q.select_action(
            state, self.AVAILABLE_ACTIONS, context=neural_context
        )

        # Step 4: Build the actual exploit payload
        # The specialist converts the technique name into a real payload string
        # e.g., 'newline_inject' -> '%0aid'
        payload = self.build_payload(technique, context)

        # Step 5: Execute the payload against the target
        # Default implementation returns empty (for simulation mode).
        # In real attacks, this is overridden or the payload is sent via HTTP
        # in the training script.
        response = self.execute_payload(payload, context)

        # Step 6: Interpret what happened
        # The specialist analyzes the response to determine:
        # - Did we get RCE? (fitness = 1.0, reward = +10)
        # - Was it blocked? (fitness = 0.2, reward = -0.5)
        # - Did we get an error with useful info? (fitness = 0.5, reward = +1)
        result = self.interpret_response(response)
        result.technique_used = technique
        result.payload_used = payload.raw
        result.duration = time.time() - start

        # Step 7: Update the Neural DQN (REINFORCEMENT LEARNING)
        # This is where the specialist LEARNS. The reward signal tells the DQN:
        # "This technique in this state produced this outcome."
        # Over time, the DQN learns which techniques work best for each situation.
        next_state = self.get_specialist_state_key(context)
        self.neural_q.update(
            state, technique, result.reward, next_state,
            done=result.success,       # Episode ends on successful RCE
            context=neural_context,
        )

        # Also update the legacy dictionary Q-table (keeps both in sync)
        # This provides a fallback and compatibility with the simulation engine
        self.update_q_value(state, technique, result.reward, next_state)
        self.replay_buffer.store(state, technique, result.reward, next_state)

        # Step 8: Update domain knowledge
        # If the specialist learned new facts (e.g., "semicolons are blocked"),
        # store them so future attacks can adapt
        self.specialty_knowledge.update(result.learned_facts)
        self.success_history.append(result.success)
        self.attack_history.append(result)

        # Step 9: Track hall of fame payloads
        # If this payload scored well (fitness >= 0.7), save it so we can
        # reuse it on similar targets in the future
        if result.fitness_score >= 0.7:
            self.payload_hall_of_fame.append(payload)
            self.payload_hall_of_fame.sort(key=lambda p: p.fitness, reverse=True)
            self.payload_hall_of_fame = self.payload_hall_of_fame[:20]  # Keep top 20

        return result

    def execute_payload(self, payload: Payload, context: AttackContext) -> dict:
        """Execute a payload against the target. Returns raw response dict.

        DEFAULT IMPLEMENTATION: Returns empty response (for simulation mode).
        In real attacks, the training script sends the payload via HTTP and
        passes the real response to interpret_response().

        Subclasses can override this to add payload-specific execution logic
        (e.g., the deser specialist might need to POST serialized data).

        Args:
            payload: The Payload object to execute
            context: Target info (IP, port, TLS, etc.)

        Returns:
            Dict with 'status' (HTTP code), 'body' (response text),
            'headers' (response headers), 'payload', 'technique'
        """
        return {
            'status': 0,
            'body': '',
            'headers': {},
            'payload': payload.raw,
            'technique': payload.technique,
        }

    # ═══════════════════════════════════════════════════════════
    #  SIMULATION ENGINE INTERFACE
    #  These methods make the specialist compatible with the
    #  simulation engine that runs red vs blue battles.
    # ═══════════════════════════════════════════════════════════

    def decide_sim_action(self, context: AttackContext) -> AgentAction:
        """Select a simulation-compatible action using specialist logic.

        The sim engine expects AgentAction objects with ActionType enums.
        This wraps the specialist's technique selection into that format.

        Args:
            context: AttackContext with target info

        Returns:
            AgentAction with the specialist's chosen technique in params
        """
        state = self.get_specialist_state_key(context)
        technique = self.select_technique(state)
        return AgentAction(
            action_type=ActionType.EXPLOIT,
            params={
                'specialist': self.SPECIALIST_ID,   # Which specialist acted
                'technique': technique,              # What technique was used
                'state_key': state,                  # State for Q-table lookup
            }
        )

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """AgentBase interface — called by the simulation engine each tick.

        Wraps the specialist logic into the standard decide() interface
        that the simulation engine expects from all agents.
        """
        ctx = AttackContext()
        if hasattr(environment, 'nodes'):
            ctx.recon = {'topology': True}
        return self.decide_sim_action(ctx)

    def observe(self, result: ActionResult, environment: Any) -> None:
        """AgentBase interface — process results from the simulation engine.

        Called after execute_red_action() in the sim engine. Updates the
        Q-table with the reward signal from the simulation.
        """
        state = self.get_state_key()
        technique = result.action.params.get('technique', '')
        self.update_q_value(state, technique, result.reward, state)
        self.record_result(result)

    # ═══════════════════════════════════════════════════════════
    #  MODEL MANAGEMENT — Save/load neural DQN models
    # ═══════════════════════════════════════════════════════════

    def get_convergence_status(self) -> dict:
        """Report how well this specialist is learning.

        Returns metrics for both the neural DQN and legacy Q-table.
        Used by the dashboard to show training progress.

        Metrics include:
        - model_parameters: Total neural network weights (e.g., 62,212)
        - training_steps: How many DQN gradient updates
        - avg_loss: Average Huber loss (lower = better convergence)
        - replay_buffer: How many experiences stored
        - recent_success_rate: Success rate over last 50 attacks
        - epsilon: Current exploration rate (lower = more exploitation)
        """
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
        """Save the neural DQN model to a .pt file on disk.

        Called after training cycles to persist what the specialist learned.
        The model file contains: network weights, optimizer state, epsilon,
        training step count, and loss history.

        File path: data/models/neural/<specialist_id>_dqn.pt
        Typical size: ~470 KB per specialist
        """
        from pathlib import Path
        self.neural_q.save(Path(f'data/models/neural/{self.SPECIALIST_ID}_dqn.pt'))

    def load_model(self) -> bool:
        """Load a previously saved neural DQN model from disk.

        Called on startup to restore learned knowledge from previous
        training sessions. Returns True if a saved model was found
        and loaded successfully, False otherwise.
        """
        from pathlib import Path
        return self.neural_q.load(Path(f'data/models/neural/{self.SPECIALIST_ID}_dqn.pt'))

    def _get_evolved_variant(self, technique: str) -> Optional[Payload]:
        """Check the hall of fame for an evolved payload variant.

        If the evolution engine has bred a better version of this technique's
        payload (through genetic mutation), return it so build_payload() can
        use it instead of the base payload.

        Args:
            technique: The technique name to look for evolved variants of

        Returns:
            The best evolved Payload for this technique, or None
        """
        for p in self.payload_hall_of_fame:
            if p.technique == technique and p.fitness > 0.7:
                return p
        return None

    def get_stats(self) -> dict:
        """Get combined stats from base agent + specialist-specific data."""
        base = super().get_stats()
        base['specialist_id'] = self.SPECIALIST_ID
        base['curriculum_level'] = self.curriculum_level
        base['hall_of_fame'] = len(self.payload_hall_of_fame)
        return base
