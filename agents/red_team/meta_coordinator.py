"""ARES - MetaCoordinator: The Routing Brain
=============================================
The MetaCoordinator is the "chief of medicine" — it doesn't perform
surgery itself, but it knows which surgeon to call for each patient.

When ARES encounters a target, the MetaCoordinator:
  1. FINGERPRINTS the target (what ports? what services? what tech stack?)
  2. SELECTS the best specialist based on Q-table + epsilon-greedy
  3. DISPATCHES the specialist to attack
  4. LEARNS from the outcome (did the specialist succeed? how close?)

The MetaCoordinator has its own Q-table that maps:
  target_fingerprint -> specialist_id -> expected_reward

Over time, it learns patterns like:
  - "PHP target with web ports -> send CMDi specialist first"
  - "Target with Redis on 6379 -> send Brute specialist"
  - "Target with .php endpoints -> send Path specialist (LFI wrappers)"

STATE SPACE: ~480 states from 6 dimensions:
  1. has_web:    yes/no (ports 80, 443, 8080, 8443 open?)
  2. services:   none/web/remote/db/other
  3. tech_stack: php/python/java/node/dotnet/unk
  4. inputs:     none/few/some/many (how many injectable endpoints?)
  5. defense:    none/basic/heavy (WAF? rate limiting? HTTPS-only?)
  6. tried:      0/1/2/3 (how many specialists have we already tried?)

ACTION SPACE: 7 specialist IDs
  cmdi, sqli, path, ssti, deser, auth, brute
"""

from __future__ import annotations
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from agents.base import AgentBase, AgentAction, ActionResult, ActionType
from agents.red_team.specialist_base import (
    SpecialistAgent, AttackContext, SpecialistResult
)


@dataclass
class RoutingDecision:
    """Records which specialist was sent to which target and what happened.

    Used for:
    - Training the MetaCoordinator's Q-table (learn which specialist works best)
    - Preventing re-trying failed specialists on the same target
    - Analytics and dashboard reporting
    """
    target: str              # IP/hostname that was attacked
    state: str               # Fingerprint state key when decision was made
    specialist: str           # Which specialist was dispatched (e.g., 'cmdi')
    success: bool             # Did the specialist achieve RCE?
    fitness: float            # How close did it get? (0.0 - 1.0)
    duration: float = 0.0     # How long the attack took (seconds)
    timestamp: float = field(default_factory=time.time)  # When it happened


class MetaCoordinator(AgentBase):
    """Routes attacks to the right specialist based on target fingerprint.

    Think of this as the team leader who looks at a target and decides:
    "This looks like a PHP server with CGI endpoints — send the CMDi specialist."
    "This has Redis on port 6379 — send the Brute specialist for service exploit."

    The MetaCoordinator learns these routing decisions through reinforcement
    learning: when it picks the right specialist, it gets a big reward (+10).
    When it picks wrong, it gets a small penalty (-1 + fitness_score).
    Over time, it converges on the optimal specialist for each target type.
    """

    # The 7 specialist IDs that the MetaCoordinator can route to
    SPECIALIST_IDS = ['cmdi', 'sqli', 'path', 'ssti', 'deser', 'auth', 'brute']

    def __init__(self):
        super().__init__(name='MetaCoordinator', team='red')

        # ── Create all 7 specialist agents ──
        from agents.red_team.specialists.cmdi_specialist import CMDiSpecialist
        from agents.red_team.specialists.sqli_specialist import SQLiSpecialist
        from agents.red_team.specialists.path_specialist import PathSpecialist
        from agents.red_team.specialists.ssti_specialist import SSTISpecialist
        from agents.red_team.specialists.deser_specialist import DeserSpecialist
        from agents.red_team.specialists.auth_specialist import AuthSpecialist
        from agents.red_team.specialists.brute_specialist import BruteSpecialist
        from engine.experience_replay import ExperienceReplay

        self.specialists: dict[str, SpecialistAgent] = {
            'cmdi': CMDiSpecialist('CMDi-Agent'),
            'sqli': SQLiSpecialist('SQLi-Agent'),
            'path': PathSpecialist('Path-Agent'),
            'ssti': SSTISpecialist('SSTI-Agent'),
            'deser': DeserSpecialist('Deser-Agent'),
            'auth': AuthSpecialist('Auth-Agent'),
            'brute': BruteSpecialist('Brute-Agent'),
        }

        self.replay_buffer = ExperienceReplay(capacity=3000)
        self._replay_buffer = self.replay_buffer

        # ── MetaCoordinator's OWN DQN for routing decisions ──
        # Maps target fingerprint → which specialist to deploy
        # This is the "chief of medicine" brain — learns which surgeon
        # to call for each type of patient
        from engine.neural_q import NeuralQLearner
        from pathlib import Path
        self.routing_dqn = NeuralQLearner(
            specialist_id='meta_router',
            action_list=self.SPECIALIST_IDS,
            state_dim=64,
        )
        self.routing_dqn.load(Path('data/models/neural/meta_router_dqn.pt'))

        # ── Routing history ──
        # Every routing decision (which specialist was sent where) is recorded.
        # Used for: Q-table updates, preventing re-tries, analytics.
        self.routing_history: list[RoutingDecision] = []

        # ── State tracking for observe() callback ──
        # The sim engine calls decide() then observe() separately,
        # so we need to remember what we picked between calls.
        self._last_specialist: str = ''
        self._last_state: str = ''

    # ═══════════════════════════════════════════════════════════
    #  TARGET FINGERPRINTING — Convert recon data to state key
    # ═══════════════════════════════════════════════════════════

    def fingerprint_target(self, recon_data: dict) -> str:
        """Convert raw recon data into a compact state key for Q-table lookup.

        Takes everything we know about a target (ports, services, headers,
        endpoints) and compresses it into a 6-dimension string like:
        'wyes_sweb_tphp_isome_dnone_tr0'

        This means: has web ports, web services, PHP tech stack, some input
        points, no defenses detected, first attempt.

        The state key is used by the Q-table to decide which specialist to send.

        Args:
            recon_data: Dict with open_ports, services, headers, banners,
                        endpoints, waf_detected, rate_limited, etc.

        Returns:
            State key string like 'wyes_sweb_tphp_isome_dnone_tr0'
        """
        # Dimension 1: Does the target have web ports?
        # Check for common HTTP/HTTPS ports
        has_web = 'yes' if any(
            p in [80, 443, 8080, 8443]
            for p in recon_data.get('open_ports', [])
        ) else 'no'

        # Dimension 2: What kind of services are running?
        # Categorize into: web, remote (SSH/FTP), db (MySQL/Redis), other
        services = self._classify_services(recon_data.get('services', []))

        # Dimension 3: What technology stack is the target running?
        # Detect from HTTP headers and service banners
        tech = self._detect_tech_stack(
            recon_data.get('headers', {}),
            recon_data.get('banners', {})
        )

        # Dimension 4: How many injectable input points exist?
        # More endpoints = more attack surface
        inputs = self._count_input_points(recon_data.get('endpoints', []))

        # Dimension 5: How well-defended is the target?
        # Check for WAF, rate limiting, HTTPS-only
        defense = self._assess_defenses(recon_data)

        # Dimension 6: How many specialists have we already tried?
        # Prevents sending the same specialist twice
        tried = min(3, len([
            r for r in self.routing_history
            if r.target == recon_data.get('target', '')
        ]))

        return f'w{has_web}_s{services}_t{tech}_i{inputs}_d{defense}_tr{tried}'

    def _classify_services(self, services: list) -> str:
        """Classify running services into a category.

        Returns: 'none', 'web', 'remote', 'db', or 'other'
        """
        if not services:
            return 'none'
        svc_names = [str(s).lower() for s in services]
        combined = ' '.join(svc_names)
        if 'http' in combined or 'apache' in combined or 'nginx' in combined:
            return 'web'      # Web server (likely has web vulnerabilities)
        if 'ssh' in combined or 'ftp' in combined:
            return 'remote'   # Remote access (brute force candidate)
        if 'mysql' in combined or 'postgres' in combined or 'redis' in combined:
            return 'db'       # Database service (SQLi or service exploit)
        return 'other'

    def _detect_tech_stack(self, headers: dict, banners: dict) -> str:
        """Detect the web framework / language from HTTP headers and banners.

        This matters because different tech stacks have different vulnerabilities:
        - PHP: LFI wrappers, deserialization, type juggling
        - Python/Flask: SSTI (Jinja2), pickle deserialization
        - Java: Log4Shell, ysoserial gadget chains, OGNL injection
        - Node: prototype pollution, template injection
        - .NET: ViewState deserialization, path traversal

        Returns: 'php', 'python', 'java', 'node', 'dotnet', or 'unk'
        """
        combined = str(headers).lower() + str(banners).lower()
        if 'php' in combined:
            return 'php'
        if 'python' in combined or 'flask' in combined or 'django' in combined:
            return 'python'
        if 'java' in combined or 'tomcat' in combined or 'spring' in combined:
            return 'java'
        if 'node' in combined or 'express' in combined:
            return 'node'
        if 'asp' in combined or 'iis' in combined:
            return 'dotnet'
        return 'unk'

    def _count_input_points(self, endpoints: list) -> str:
        """Categorize how many injectable endpoints were found.

        More endpoints = larger attack surface = higher chance of finding a vuln.

        Returns: 'none', 'few' (1-3), 'some' (4-10), or 'many' (10+)
        """
        n = len(endpoints)
        if n == 0: return 'none'
        if n <= 3: return 'few'
        if n <= 10: return 'some'
        return 'many'

    def _assess_defenses(self, recon_data: dict) -> str:
        """Assess how well-defended the target is.

        Checks for WAF (Web Application Firewall), rate limiting,
        and HTTPS-only enforcement. More defenses = harder target.

        Returns: 'none', 'basic' (1-2 indicators), or 'heavy' (3+)
        """
        indicators = 0
        if recon_data.get('waf_detected'):
            indicators += 2     # WAF is a big deal — counts double
        if recon_data.get('rate_limited'):
            indicators += 1     # Rate limiting slows brute force
        if recon_data.get('https_only'):
            indicators += 1     # HTTPS-only = slightly harder
        if indicators == 0: return 'none'
        if indicators <= 2: return 'basic'
        return 'heavy'

    def _get_prior_attempts(self, target: str) -> list[RoutingDecision]:
        """Get all previous routing decisions for this target.

        Used to:
        - Avoid re-sending a specialist that already failed
        - Build context for the specialist (what's been tried)
        """
        return [r for r in self.routing_history if r.target == target]

    # ═══════════════════════════════════════════════════════════
    #  MAIN ATTACK ENTRY POINT
    # ═══════════════════════════════════════════════════════════

    async def attack_target(self, target: str, recon_data: dict) -> dict:
        """Main entry: fingerprint target, pick specialist, execute, learn.

        This is the primary method called by the training pipeline.
        The full flow:
          1. Fingerprint the target into a state key
          2. Q-table selects the best specialist (epsilon-greedy)
          3. Build an AttackContext from recon data
          4. Specialist executes its domain-specific attack
          5. MetaCoordinator gets reward based on outcome
          6. Q-table updated (reinforcement learning)
          7. Routing decision recorded for history

        Args:
            target: IP address or hostname to attack
            recon_data: Dict with open_ports, services, endpoints, headers, etc.

        Returns:
            Dict with specialist used, success, fitness, technique, payload, etc.
        """
        start = time.time()

        # Step 1: Fingerprint the target into a state key
        state = self.fingerprint_target(recon_data)
        self._last_state = state

        # Step 2: Pick the best specialist using DQN neural network
        # The routing DQN maps target fingerprints → specialist selection
        # It learns from outcomes: +10 if the specialist gets RCE, -1 if not
        neural_ctx = {
            'endpoints': recon_data.get('endpoints', []),
            'services': recon_data.get('services', []),
        }
        specialist_id = self.routing_dqn.select_action(
            state, self.SPECIALIST_IDS, context=neural_ctx
        )
        self._last_specialist = specialist_id
        specialist = self.specialists[specialist_id]

        # Step 3: Build the attack context from recon data
        # This packages everything the specialist needs to make its attack
        context = AttackContext(
            target=target,
            port=recon_data.get('port', 80),
            recon=recon_data,
            prior_attempts=[r.__dict__ for r in self._get_prior_attempts(target)],
            endpoints=recon_data.get('endpoints', []),
            params=recon_data.get('params', []),
            headers=recon_data.get('headers', {}),
            banners=recon_data.get('banners', {}),
            services=recon_data.get('services', []),
            use_tls=recon_data.get('use_tls', False),
        )

        # Step 4: Specialist executes its focused attack
        # The specialist's DQN picks the technique, builds the payload,
        # sends it, and interprets the response
        result = specialist.attack(context)

        # Step 5: Calculate reward for the MetaCoordinator
        # +10 for successful RCE (we picked the right specialist!)
        # -1 + fitness for failure (partial credit for getting close)
        reward = 10.0 if result.success else -1.0 + result.fitness_score

        # Step 6: Update MetaCoordinator's routing DQN
        # This teaches which specialist works best for each target fingerprint
        next_state = self.fingerprint_target(recon_data)
        self.routing_dqn.update(state, specialist_id, reward, next_state,
                                 done=result.success, context=neural_ctx)
        # Also update legacy Q-table for compatibility
        self.update_q_value(state, specialist_id, reward, next_state)
        self.replay_buffer.store(state, specialist_id, reward, next_state)

        duration = time.time() - start

        # Step 7: Record the routing decision for history
        decision = RoutingDecision(
            target=target, state=state, specialist=specialist_id,
            success=result.success, fitness=result.fitness_score,
            duration=duration,
        )
        self.routing_history.append(decision)

        # Return everything the training pipeline needs
        return {
            'specialist': specialist_id,           # Which specialist was sent
            'specialist_name': specialist.SPECIALIST_NAME,  # Human-readable name
            'success': result.success,             # Did we get RCE?
            'fitness': result.fitness_score,        # How close (0.0 - 1.0)
            'reward': reward,                      # RL reward given
            'technique': result.technique_used,     # What technique was used
            'payload': result.payload_used,         # The actual payload string
            'duration': duration,                  # How long it took
            'state': state,                        # Target fingerprint state
            'result': result,                      # Full SpecialistResult object
        }

    # ═══════════════════════════════════════════════════════════
    #  SIMULATION ENGINE INTERFACE
    #  Makes the MetaCoordinator work as a drop-in replacement
    #  for the old RedTeamCoordinator in the simulation engine.
    # ═══════════════════════════════════════════════════════════

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """Decide which specialist to send — sim engine compatible.

        Called by the simulation engine each tick. Fingerprints the
        simulated network topology and picks a specialist to act.

        Args:
            environment: The NetworkTopology object from the simulation

        Returns:
            AgentAction with the specialist's chosen action
        """
        topology = environment
        # Convert sim topology to a recon profile we can fingerprint
        profile = self._sim_state_to_profile(topology)
        state = self.fingerprint_target(profile)
        self._last_state = state

        # Pick specialist using Q-table
        spec_id = self.select_action_type(self.SPECIALIST_IDS, state_key=state)
        self._last_specialist = spec_id
        specialist = self.specialists[spec_id]

        # Get the specialist's action for the simulation
        context = self._build_sim_context(topology)
        action = specialist.decide_sim_action(context)
        action.params['meta_specialist'] = spec_id  # Tag which specialist acted
        return action

    def observe(self, result: ActionResult, environment: Any) -> None:
        """Process the result of an action — sim engine compatible.

        Called by the simulation engine after executing the action.
        Routes the observation to the specialist that acted, and
        also updates the MetaCoordinator's own Q-table.

        Args:
            result: The ActionResult from the simulation engine
            environment: The NetworkTopology (not used here)
        """
        # Route the observation to whichever specialist acted
        if self._last_specialist and self._last_specialist in self.specialists:
            self.specialists[self._last_specialist].observe(result, environment)

        # Update MetaCoordinator's Q-table with the routing reward
        reward = result.reward
        state_after = self._last_state
        self.update_q_value(self._last_state, self._last_specialist, reward, state_after)
        self.record_result(result)

    def _sim_state_to_profile(self, topology) -> dict:
        """Convert simulation topology into a recon profile for fingerprinting.

        The simulation uses NetworkTopology objects with nodes and services.
        We need to convert that into the same format our fingerprint_target()
        expects (open_ports, services, headers, etc.).
        """
        ports = set()
        services = set()
        for node in topology.nodes.values():
            for svc in node.services:
                ports.add(svc.port)
                services.add(svc.name)
        return {
            'target': 'sim',
            'open_ports': list(ports),
            'services': list(services),
            'headers': {},
            'banners': {},
            'endpoints': [],
            'params': [],
        }

    def _build_sim_context(self, topology) -> AttackContext:
        """Build an AttackContext from simulation topology data."""
        return AttackContext(
            target='sim',
            recon=self._sim_state_to_profile(topology),
            services=[svc.name for node in topology.nodes.values() for svc in node.services],
        )

    # ═══════════════════════════════════════════════════════════
    #  CONVERGENCE REPORTING — How well is the system learning?
    # ═══════════════════════════════════════════════════════════

    def save_routing_model(self):
        """Save the routing DQN to disk."""
        from pathlib import Path
        self.routing_dqn.save(Path('data/models/neural/meta_router_dqn.pt'))

    def load_routing_model(self) -> bool:
        """Load the routing DQN from disk."""
        from pathlib import Path
        return self.routing_dqn.load(Path('data/models/neural/meta_router_dqn.pt'))

    def get_all_convergence(self) -> dict:
        """Report convergence metrics for MetaCoordinator + all 7 specialists.

        Returns a dict with the MetaCoordinator's Q-table stats plus
        each specialist's DQN model stats (parameters, training steps,
        loss, epsilon, replay buffer size, success rate, etc.)

        Used by the dashboard to show overall system training progress.
        """
        routing_stats = self.routing_dqn.get_stats()
        report = {
            'meta': {
                'model_type': 'DQN',
                'model_parameters': routing_stats['parameters'],
                'training_steps': routing_stats['training_steps'],
                'avg_loss': round(routing_stats['avg_loss'], 4),
                'q_table_size': sum(len(v) for v in self.q_table.values()),
                'routing_decisions': len(self.routing_history),
                'epsilon': round(routing_stats['epsilon'], 4),
                'learning_rate': round(routing_stats['learning_rate'], 6),
            }
        }
        # Add each specialist's convergence data
        for sid, spec in self.specialists.items():
            report[sid] = spec.get_convergence_status()
        return report

    def get_campaign_summary(self) -> dict:
        """Get a summary of the attack campaign — sim engine compatible.

        Returns routing statistics: how many times each specialist was used,
        how many succeeded, overall success rate.
        """
        successful_routes = [r for r in self.routing_history if r.success]
        return {
            'agent': self.name,
            'team': 'red',
            'architecture': 'specialist',         # Identifies this as the new architecture
            'total_routes': len(self.routing_history),
            'successful_routes': len(successful_routes),
            'specialist_usage': {
                sid: len([r for r in self.routing_history if r.specialist == sid])
                for sid in self.SPECIALIST_IDS
            },
            **self.get_stats(),
        }

    def get_state_key(self) -> str:
        """MetaCoordinator's own state key for the AgentBase Q-table.

        Uses routing history length and success count as state dimensions.
        This is separate from fingerprint_target() which is per-target.
        """
        routes = len(self.routing_history)
        successes = len([r for r in self.routing_history if r.success])
        return f'routes{self._bin(routes)}_success{self._bin(successes)}'

    def _bin(self, n: int) -> str:
        """Bin a count into categories: 0, Low (1-2), Medium (3-5), High (6+)."""
        if n == 0: return '0'
        if n <= 2: return 'L'
        if n <= 5: return 'M'
        return 'H'
