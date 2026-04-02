"""ARES - MetaCoordinator: The Routing Brain
Examines a target profile and decides which specialist(s) to deploy,
in what order. Has its own Q-table mapping target profiles to
specialist selections.

State space: ~480 states (6 dimensions)
Action space: 7+1 actions (7 specialists + rescan)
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
    target: str
    state: str
    specialist: str
    success: bool
    fitness: float
    duration: float = 0.0
    timestamp: float = field(default_factory=time.time)


class MetaCoordinator(AgentBase):
    """Routes attacks to the right specialist based on target profile."""

    SPECIALIST_IDS = ['cmdi', 'sqli', 'path', 'ssti', 'deser', 'auth', 'brute']

    def __init__(self):
        super().__init__(name='MetaCoordinator', team='red')
        # Lazy imports to avoid circular dependency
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
        self.routing_history: list[RoutingDecision] = []
        self._last_specialist: str = ''
        self._last_state: str = ''

    def fingerprint_target(self, recon_data: dict) -> str:
        """Convert recon data to state key for Q-table."""
        has_web = 'yes' if any(
            p in [80, 443, 8080, 8443]
            for p in recon_data.get('open_ports', [])
        ) else 'no'
        services = self._classify_services(recon_data.get('services', []))
        tech = self._detect_tech_stack(
            recon_data.get('headers', {}),
            recon_data.get('banners', {})
        )
        inputs = self._count_input_points(recon_data.get('endpoints', []))
        defense = self._assess_defenses(recon_data)
        tried = min(3, len([
            r for r in self.routing_history
            if r.target == recon_data.get('target', '')
        ]))
        return f'w{has_web}_s{services}_t{tech}_i{inputs}_d{defense}_tr{tried}'

    def _classify_services(self, services: list) -> str:
        if not services:
            return 'none'
        svc_names = [str(s).lower() for s in services]
        combined = ' '.join(svc_names)
        if 'http' in combined or 'apache' in combined or 'nginx' in combined:
            return 'web'
        if 'ssh' in combined or 'ftp' in combined:
            return 'remote'
        if 'mysql' in combined or 'postgres' in combined or 'redis' in combined:
            return 'db'
        return 'other'

    def _detect_tech_stack(self, headers: dict, banners: dict) -> str:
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
        n = len(endpoints)
        if n == 0: return 'none'
        if n <= 3: return 'few'
        if n <= 10: return 'some'
        return 'many'

    def _assess_defenses(self, recon_data: dict) -> str:
        indicators = 0
        if recon_data.get('waf_detected'):
            indicators += 2
        if recon_data.get('rate_limited'):
            indicators += 1
        if recon_data.get('https_only'):
            indicators += 1
        if indicators == 0: return 'none'
        if indicators <= 2: return 'basic'
        return 'heavy'

    def _get_prior_attempts(self, target: str) -> list[RoutingDecision]:
        return [r for r in self.routing_history if r.target == target]

    async def attack_target(self, target: str, recon_data: dict) -> dict:
        """Main entry: fingerprint target, pick specialist, execute."""
        start = time.time()
        state = self.fingerprint_target(recon_data)
        self._last_state = state

        # Pick specialist via Q-table
        specialist_id = self.select_action_type(
            self.SPECIALIST_IDS, state_key=state
        )
        self._last_specialist = specialist_id
        specialist = self.specialists[specialist_id]

        # Build attack context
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

        # Specialist executes its focused attack
        result = specialist.attack(context)

        # Meta-coordinator learns from outcome
        reward = 10.0 if result.success else -1.0 + result.fitness_score
        next_state = self.fingerprint_target(recon_data)
        self.update_q_value(state, specialist_id, reward, next_state)
        self.replay_buffer.store(state, specialist_id, reward, next_state)

        duration = time.time() - start

        # Record routing decision
        decision = RoutingDecision(
            target=target, state=state, specialist=specialist_id,
            success=result.success, fitness=result.fitness_score,
            duration=duration,
        )
        self.routing_history.append(decision)

        return {
            'specialist': specialist_id,
            'specialist_name': specialist.SPECIALIST_NAME,
            'success': result.success,
            'fitness': result.fitness_score,
            'reward': reward,
            'technique': result.technique_used,
            'payload': result.payload_used,
            'duration': duration,
            'state': state,
            'result': result,
        }

    # --- Sim engine compatibility ---

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """Drop-in replacement for RedTeamCoordinator.decide()."""
        topology = environment
        profile = self._sim_state_to_profile(topology)
        state = self.fingerprint_target(profile)
        self._last_state = state

        spec_id = self.select_action_type(self.SPECIALIST_IDS, state_key=state)
        self._last_specialist = spec_id
        specialist = self.specialists[spec_id]

        context = self._build_sim_context(topology)
        action = specialist.decide_sim_action(context)
        action.params['meta_specialist'] = spec_id
        return action

    def observe(self, result: ActionResult, environment: Any) -> None:
        """Route observation to the specialist that acted + update meta Q-table."""
        if self._last_specialist and self._last_specialist in self.specialists:
            self.specialists[self._last_specialist].observe(result, environment)

        # Update meta-coordinator Q-table
        reward = result.reward
        state_after = self._last_state  # simplified
        self.update_q_value(self._last_state, self._last_specialist, reward, state_after)
        self.record_result(result)

    def _sim_state_to_profile(self, topology) -> dict:
        """Convert sim topology to a recon profile for fingerprinting."""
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
        """Build AttackContext from sim topology."""
        return AttackContext(
            target='sim',
            recon=self._sim_state_to_profile(topology),
            services=[svc.name for node in topology.nodes.values() for svc in node.services],
        )

    # --- Convergence reporting ---

    def get_all_convergence(self) -> dict:
        """Report convergence for meta + all specialists."""
        report = {
            'meta': {
                'q_table_size': sum(len(v) for v in self.q_table.values()),
                'routing_decisions': len(self.routing_history),
                'epsilon': round(self.epsilon, 4),
                'learning_rate': round(self.learning_rate, 4),
            }
        }
        for sid, spec in self.specialists.items():
            report[sid] = spec.get_convergence_status()
        return report

    def get_campaign_summary(self) -> dict:
        """Compatible with sim engine's get_campaign_summary() calls."""
        successful_routes = [r for r in self.routing_history if r.success]
        return {
            'agent': self.name,
            'team': 'red',
            'architecture': 'specialist',
            'total_routes': len(self.routing_history),
            'successful_routes': len(successful_routes),
            'specialist_usage': {
                sid: len([r for r in self.routing_history if r.specialist == sid])
                for sid in self.SPECIALIST_IDS
            },
            **self.get_stats(),
        }

    def get_state_key(self) -> str:
        """Meta-coordinator uses its own state representation."""
        routes = len(self.routing_history)
        successes = len([r for r in self.routing_history if r.success])
        return f'routes{self._bin(routes)}_success{self._bin(successes)}'

    def _bin(self, n: int) -> str:
        if n == 0: return '0'
        if n <= 2: return 'L'
        if n <= 5: return 'M'
        return 'H'
