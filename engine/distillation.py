"""ARES - Knowledge Distillation Engine
=============================================
This is how ARES becomes autonomous: Claude teaches, specialists learn,
then Claude becomes optional.

CONCEPT: "Knowledge Distillation" means transferring intelligence from
a large model (Claude Sonnet 4 = teacher) into smaller models (our DQN
specialists = students). After enough training data, the students can
make decisions as good as the teacher — without calling the API.

TRAINING FLOW:
  1. Claude analyzes a target (recon, endpoints, services)
  2. Claude recommends: "send CMDi specialist, try newline_inject on /cgi-bin/health"
  3. The specialist executes and gets a real outcome (RCE / blocked / error)
  4. The Distiller records: {what Claude saw, what Claude decided, what happened}
  5. These records are used to update specialist Q-tables/DQNs with shaped rewards
  6. After enough records, the specialists make the same decisions without Claude

THE PLAYBOOK:
  The distiller also builds an offline "playbook" — a deterministic decision
  tree derived from Claude's choices. It records:
  - Which endpoints worked on which target types
  - Which auth bypasses succeeded
  - Which specialist + technique combos achieved RCE
  - Which params are most injectable

  When running WITHOUT Claude, the playbook provides the initial strategy,
  and the DQN fine-tunes the execution.

DATA STORED:
  - decisions.json: Every Claude decision + outcome (up to 500)
  - playbook: Aggregated patterns (success chains, auth patterns, endpoint map)
"""

from __future__ import annotations
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Decision:
    """A single Claude decision + outcome for training.

    This captures the COMPLETE context of one attack cycle:
    - What Claude SAW (target, endpoints, recon)
    - What Claude DECIDED (priority endpoints, params, attack order)
    - What actually HAPPENED (RCE? which specialist? how fast?)

    Each Decision becomes a training example for the specialist DQNs.
    Success decisions get +10 reward on the winning technique.
    Failure decisions get -0.3 on the attempted techniques.
    """
    timestamp: float
    # ── What Claude saw (input to the decision) ──
    target: str              # IP/hostname being attacked
    endpoints: list          # Discovered URL paths
    recon_summary: str       # Claude's analysis of the target
    # What Claude decided
    priority_endpoints: list
    recommended_params: dict  # endpoint -> [params]
    attack_order: list  # specialist IDs
    auth_hints: list
    reasoning: str
    # What actually happened
    auth_bypass_found: str  # "endpoint?param=value" or ""
    rce_achieved: bool
    rce_chain: str  # "auth:param=val -> cmdi:technique (param)"
    rce_time: float
    specialist_used: str
    technique_used: str
    param_used: str
    endpoint_used: str
    total_steps: int

    def to_dict(self):
        return self.__dict__


class Distiller:
    """Distills Claude's decisions into specialist Q-table updates."""

    def __init__(self, data_dir: str = "data/distillation"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.decisions: list[Decision] = []
        self.playbook: dict = {}  # Learned decision tree
        self._load()

    def _load(self):
        path = self.data_dir / "decisions.json"
        if path.exists():
            try:
                with open(path) as f:
                    data = json.load(f)
                self.decisions = [Decision(**d) for d in data.get("decisions", [])]
                self.playbook = data.get("playbook", {})
            except (json.JSONDecodeError, TypeError):
                pass

    def _save(self):
        with open(self.data_dir / "decisions.json", "w") as f:
            json.dump({
                "decisions": [d.to_dict() for d in self.decisions[-500:]],
                "playbook": self.playbook,
                "updated": time.time(),
                "total_decisions": len(self.decisions),
            }, f, indent=2)

    def record_decision(self, decision: Decision):
        """Record a Claude decision + outcome."""
        self.decisions.append(decision)
        self._update_playbook(decision)
        self._save()

    def distill_to_specialists(self, meta_coordinator) -> dict:
        """Apply all recorded decisions as Q-table updates to specialists.

        This is the core training step — converts Claude's reasoning into
        reinforcement learning rewards that shape specialist behavior.
        """
        updates = {sid: 0 for sid in meta_coordinator.SPECIALIST_IDS}
        updates['meta'] = 0

        for decision in self.decisions:
            if not decision.rce_achieved:
                continue

            # === Train MetaCoordinator: which specialist to pick ===
            # Build a state key from the recon
            recon = {
                'target': decision.target,
                'open_ports': [80],
                'services': ['http'],
                'headers': {}, 'banners': {},
                'endpoints': decision.endpoints,
                'params': [],
            }
            state = meta_coordinator.fingerprint_target(recon)
            specialist_id = decision.specialist_used.split('+')[-1]  # "auth+cmdi" -> "cmdi"

            # Big reward for the winning specialist
            meta_coordinator.update_q_value(state, specialist_id, 10.0, state)
            updates['meta'] += 1

            # Negative reward for non-winning specialists
            for sid in meta_coordinator.SPECIALIST_IDS:
                if sid != specialist_id:
                    meta_coordinator.update_q_value(state, sid, -0.5, state)

            # === Train winning specialist: which technique to use ===
            if specialist_id in meta_coordinator.specialists:
                spec = meta_coordinator.specialists[specialist_id]
                from agents.red_team.specialist_base import AttackContext
                ctx = AttackContext(
                    target=decision.target,
                    endpoints=decision.endpoints,
                    params=decision.recommended_params.get(decision.endpoint_used, []),
                )
                spec_state = spec.get_specialist_state_key(ctx)

                # Big reward for the winning technique
                spec.update_q_value(spec_state, decision.technique_used, 10.0, spec_state)
                updates[specialist_id] = updates.get(specialist_id, 0) + 1

                # Small negative for other techniques
                for tech in spec.AVAILABLE_ACTIONS:
                    if tech != decision.technique_used:
                        spec.update_q_value(spec_state, tech, -0.3, spec_state)

            # === Train auth specialist if auth bypass was part of the chain ===
            if 'auth' in decision.specialist_used and decision.auth_bypass_found:
                auth_spec = meta_coordinator.specialists['auth']
                auth_ctx = AttackContext(target=decision.target, endpoints=decision.endpoints)
                auth_state = auth_spec.get_specialist_state_key(auth_ctx)
                auth_spec.update_q_value(auth_state, 'forced_browsing', 8.0, auth_state)
                updates['auth'] = updates.get('auth', 0) + 1

            # === Train param selection: which params work on which endpoints ===
            if decision.param_used and decision.endpoint_used:
                ep_key = decision.endpoint_used.replace('/', '_').strip('_')
                self.playbook.setdefault('param_winners', {})
                self.playbook['param_winners'].setdefault(ep_key, {})
                param = decision.param_used
                self.playbook['param_winners'][ep_key][param] = \
                    self.playbook['param_winners'][ep_key].get(param, 0) + 1

        self._save()
        return updates

    def _update_playbook(self, decision: Decision):
        """Update the offline playbook from a new decision."""
        if not decision.rce_achieved:
            # Record failure patterns too
            self.playbook.setdefault('failures', [])
            if len(self.playbook['failures']) < 100:
                self.playbook['failures'].append({
                    'endpoints': decision.endpoints[:5],
                    'reasoning': decision.reasoning[:200],
                })
            return

        # Record success patterns
        self.playbook.setdefault('success_chains', [])
        self.playbook['success_chains'].append({
            'chain': decision.rce_chain,
            'specialist': decision.specialist_used,
            'technique': decision.technique_used,
            'param': decision.param_used,
            'endpoint': decision.endpoint_used,
            'auth_bypass': decision.auth_bypass_found,
            'time': decision.rce_time,
        })

        # Track auth bypass patterns
        if decision.auth_bypass_found:
            self.playbook.setdefault('auth_patterns', {})
            bypass = decision.auth_bypass_found
            self.playbook['auth_patterns'][bypass] = \
                self.playbook['auth_patterns'].get(bypass, 0) + 1

        # Track endpoint -> specialist mapping
        self.playbook.setdefault('endpoint_specialist_map', {})
        ep = decision.endpoint_used
        if ep:
            self.playbook['endpoint_specialist_map'].setdefault(ep, {})
            spec = decision.specialist_used
            self.playbook['endpoint_specialist_map'][ep][spec] = \
                self.playbook['endpoint_specialist_map'][ep].get(spec, 0) + 1

        # Track which AI-recommended priorities actually worked
        if decision.endpoint_used in decision.priority_endpoints:
            rank = decision.priority_endpoints.index(decision.endpoint_used)
            self.playbook.setdefault('priority_accuracy', [])
            self.playbook['priority_accuracy'].append(rank)

    def get_offline_recommendation(self, endpoints: list) -> dict:
        """Use the playbook to make a decision WITHOUT calling Claude.
        This is what the specialists use after training is done.
        """
        if not self.playbook:
            return {}

        # Find endpoint most likely to work
        ep_map = self.playbook.get('endpoint_specialist_map', {})
        best_ep = ''
        best_score = 0
        for ep in endpoints:
            if ep in ep_map:
                total = sum(ep_map[ep].values())
                if total > best_score:
                    best_score = total
                    best_ep = ep

        # Find best specialist for that endpoint
        best_specialist = 'cmdi'
        if best_ep and best_ep in ep_map:
            best_specialist = max(ep_map[best_ep], key=ep_map[best_ep].get)

        # Find best params
        ep_key = best_ep.replace('/', '_').strip('_')
        param_winners = self.playbook.get('param_winners', {}).get(ep_key, {})
        best_params = sorted(param_winners, key=param_winners.get, reverse=True)[:5]

        # Find auth patterns
        auth_patterns = self.playbook.get('auth_patterns', {})
        best_auth = sorted(auth_patterns, key=auth_patterns.get, reverse=True)[:3] if auth_patterns else []

        # Get success chains
        chains = self.playbook.get('success_chains', [])
        chain_counts = {}
        for c in chains:
            key = c.get('chain', '')
            chain_counts[key] = chain_counts.get(key, 0) + 1
        best_chains = sorted(chain_counts, key=chain_counts.get, reverse=True)[:3]

        return {
            'priority_endpoint': best_ep,
            'specialist': best_specialist,
            'params': best_params or ['cmd', 'c', 'exec'],
            'auth_patterns': best_auth,
            'best_chains': best_chains,
            'confidence': best_score,
        }

    def get_stats(self) -> dict:
        successes = [d for d in self.decisions if d.rce_achieved]
        return {
            'total_decisions': len(self.decisions),
            'successes': len(successes),
            'success_rate': len(successes) / max(1, len(self.decisions)),
            'avg_time': sum(d.rce_time for d in successes) / max(1, len(successes)),
            'playbook_entries': {
                'success_chains': len(self.playbook.get('success_chains', [])),
                'auth_patterns': len(self.playbook.get('auth_patterns', {})),
                'endpoint_map': len(self.playbook.get('endpoint_specialist_map', {})),
                'param_winners': len(self.playbook.get('param_winners', {})),
            },
        }
