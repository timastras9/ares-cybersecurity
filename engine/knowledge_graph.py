"""ARES - Knowledge Graph
Shared intelligence layer. All components read from and write to this graph.
Stores attack chains, vulnerability fingerprints, payload scores,
defense rules, failure modes, and timing data.
"""

from __future__ import annotations
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class AttackChain:
    steps: list[str]
    target_fingerprint: dict
    success: bool
    duration: float
    exploit_used: str
    params: dict
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return self.__dict__


@dataclass
class VulnFingerprint:
    target_type: str  # server header, tech stack
    open_ports: list[int]
    endpoints: list[str]
    vuln_class: str  # cmd_injection, sqli, ssti, lfi, deserialize
    successful_payload: str
    param_name: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return self.__dict__


@dataclass
class FailureMode:
    target_fingerprint: dict
    attempted_vuln_class: str
    nearest_miss_fitness: float
    blocked_by: str  # WAF, filter, auth
    payloads_tried: int
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return self.__dict__


@dataclass
class SpecialistResultRecord:
    specialist_id: str
    target_fingerprint: dict
    success: bool
    fitness: float
    duration: float
    payloads_tried: int
    technique_used: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return self.__dict__


@dataclass
class RoutingDecisionRecord:
    target_fingerprint: dict
    specialist_order_tried: list
    specialist_that_succeeded: str
    total_time: float
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        return self.__dict__


class KnowledgeGraph:
    """Shared intelligence across all ARES components.
    Now tracks per-specialist results and routing decisions."""

    def __init__(self, data_dir: str = "data/knowledge"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.attack_chains: list[AttackChain] = []
        self.vuln_fingerprints: list[VulnFingerprint] = []
        self.payload_scores: dict[str, float] = {}  # payload -> best fitness
        self.defense_rules: list[dict] = []
        self.failure_modes: list[FailureMode] = []
        self.timing_data: dict[str, list[float]] = {}  # attack_type -> [durations]

        # Specialist architecture fields
        self.specialist_results: dict[str, list[SpecialistResultRecord]] = {}
        self.routing_decisions: list[RoutingDecisionRecord] = []
        self.per_specialist_payload_scores: dict[str, dict[str, float]] = {}

        self._load()

    def _load(self):
        kg_file = self.data_dir / "knowledge_graph.json"
        if kg_file.exists():
            try:
                with open(kg_file) as f:
                    data = json.load(f)
                self.attack_chains = [AttackChain(**c) for c in data.get("attack_chains", [])]
                self.vuln_fingerprints = [VulnFingerprint(**v) for v in data.get("vuln_fingerprints", [])]
                self.payload_scores = data.get("payload_scores", {})
                self.defense_rules = data.get("defense_rules", [])
                self.failure_modes = [FailureMode(**f) for f in data.get("failure_modes", [])]
                self.timing_data = data.get("timing_data", {})
                # Load specialist data
                for sid, records in data.get("specialist_results", {}).items():
                    self.specialist_results[sid] = [
                        SpecialistResultRecord(**r) for r in records
                    ]
                self.routing_decisions = [
                    RoutingDecisionRecord(**r) for r in data.get("routing_decisions", [])
                ]
                self.per_specialist_payload_scores = data.get("per_specialist_payload_scores", {})
            except (json.JSONDecodeError, TypeError):
                pass

    def _save(self):
        with open(self.data_dir / "knowledge_graph.json", "w") as f:
            json.dump({
                "attack_chains": [c.to_dict() for c in self.attack_chains[-100:]],
                "vuln_fingerprints": [v.to_dict() for v in self.vuln_fingerprints[-200:]],
                "payload_scores": dict(sorted(self.payload_scores.items(),
                                             key=lambda x: -x[1])[:500]),
                "defense_rules": self.defense_rules[-100:],
                "failure_modes": [f.to_dict() for f in self.failure_modes[-100:]],
                "timing_data": {k: v[-50:] for k, v in self.timing_data.items()},
                "specialist_results": {
                    sid: [r.to_dict() for r in records[-100:]]
                    for sid, records in self.specialist_results.items()
                },
                "routing_decisions": [r.to_dict() for r in self.routing_decisions[-200:]],
                "per_specialist_payload_scores": {
                    sid: dict(sorted(scores.items(), key=lambda x: -x[1])[:100])
                    for sid, scores in self.per_specialist_payload_scores.items()
                },
                "updated": time.time(),
            }, f, indent=2)

    def record_capture(self, result: dict):
        """Record a capture attempt (success or failure)."""
        chain = AttackChain(
            steps=[f.get("title", "")[:60] for f in result.get("findings", [])
                   if f.get("severity") in ("critical", "high")][:10],
            target_fingerprint={
                "ports": [p.get("port") for p in result.get("open_ports", [])],
                "services": [s.get("service") for s in result.get("services", [])],
            },
            success=result.get("captured", False),
            duration=result.get("duration", 0),
            exploit_used=result.get("exploit_used", ""),
            params=result.get("_params_used", {}),
        )
        self.attack_chains.append(chain)

        # Record timing
        exploit = result.get("exploit_used", "unknown")
        self.timing_data.setdefault(exploit, []).append(result.get("duration", 0))

        if not result.get("captured"):
            self.failure_modes.append(FailureMode(
                target_fingerprint=chain.target_fingerprint,
                attempted_vuln_class=exploit,
                nearest_miss_fitness=0.0,
                blocked_by="",
                payloads_tried=len(result.get("findings", [])),
            ))

        self._save()

    def record_payload_score(self, payload: str, fitness: float):
        """Update payload fitness score."""
        current = self.payload_scores.get(payload, 0)
        if fitness > current:
            self.payload_scores[payload] = fitness
            self._save()

    def record_defense_signature(self, sig: dict):
        """Record a defense signature from the blue team."""
        self.defense_rules.append(sig)
        self._save()

    def record_vuln_fingerprint(self, fingerprint: VulnFingerprint):
        """Record a discovered vulnerability pattern."""
        self.vuln_fingerprints.append(fingerprint)
        self._save()

    def get_best_strategy(self, fingerprint: dict = None) -> dict:
        """Get the best attack strategy based on accumulated knowledge."""
        if not self.attack_chains:
            return {}

        # Find successful chains
        successes = [c for c in self.attack_chains if c.success]
        if not successes:
            return {}

        # Count which exploits work most often
        exploit_counts = {}
        for c in successes:
            e = c.exploit_used
            exploit_counts[e] = exploit_counts.get(e, 0) + 1

        # Get best params
        all_params = {}
        for c in successes:
            for k, v in c.params.items():
                all_params.setdefault(k, {})
                all_params[k][v] = all_params[k].get(v, 0) + 1

        return {
            "best_exploits": sorted(exploit_counts.items(), key=lambda x: -x[1])[:5],
            "best_params": {k: sorted(v.items(), key=lambda x: -x[1])[0][0]
                           for k, v in all_params.items() if v},
            "avg_duration": sum(c.duration for c in successes) / len(successes),
            "total_successes": len(successes),
            "total_attempts": len(self.attack_chains),
        }

    def record_specialist_result(self, specialist_id: str, result: dict) -> None:
        """Record a specialist's attempt on a target."""
        record = SpecialistResultRecord(
            specialist_id=specialist_id,
            target_fingerprint=result.get('target_fingerprint', {}),
            success=result.get('success', False),
            fitness=result.get('fitness', 0.0),
            duration=result.get('duration', 0.0),
            payloads_tried=result.get('payloads_tried', 1),
            technique_used=result.get('technique', ''),
        )
        self.specialist_results.setdefault(specialist_id, []).append(record)
        self._save()

    def record_routing_decision(self, decision: dict) -> None:
        """Record meta-coordinator's routing choice and outcome."""
        record = RoutingDecisionRecord(
            target_fingerprint=decision.get('target_fingerprint', {}),
            specialist_order_tried=decision.get('specialist_order', []),
            specialist_that_succeeded=decision.get('winner', ''),
            total_time=decision.get('total_time', 0.0),
        )
        self.routing_decisions.append(record)
        self._save()

    def record_specialist_payload_score(self, specialist_id: str,
                                         payload: str, fitness: float) -> None:
        """Update per-specialist payload fitness score."""
        scores = self.per_specialist_payload_scores.setdefault(specialist_id, {})
        current = scores.get(payload, 0)
        if fitness > current:
            scores[payload] = fitness
            self._save()

    def get_best_specialist(self, fingerprint: dict) -> str:
        """Given a target fingerprint, which specialist historically succeeds most?"""
        best_id = ''
        best_rate = 0.0
        for sid, records in self.specialist_results.items():
            successes = [r for r in records if r.success]
            rate = len(successes) / max(1, len(records))
            if rate > best_rate:
                best_rate = rate
                best_id = sid
        return best_id or 'cmdi'

    def get_specialist_hints(self, specialist_id: str, fingerprint: dict) -> dict:
        """Domain-specific intelligence for a specialist attacking this target type."""
        records = self.specialist_results.get(specialist_id, [])
        successes = [r for r in records if r.success]
        techniques = {}
        for r in successes:
            t = r.technique_used
            if t:
                techniques[t] = techniques.get(t, 0) + 1
        return {
            'total_attempts': len(records),
            'success_rate': len(successes) / max(1, len(records)),
            'best_techniques': sorted(techniques.items(), key=lambda x: -x[1])[:5],
        }

    def get_reward_adjustments(self, specialist_id: str) -> dict:
        """Per-specialist reward adjustments based on real vs sim rates."""
        records = self.specialist_results.get(specialist_id, [])
        technique_rates = {}
        for r in records:
            t = r.technique_used
            if not t:
                continue
            technique_rates.setdefault(t, {'success': 0, 'total': 0})
            technique_rates[t]['total'] += 1
            if r.success:
                technique_rates[t]['success'] += 1
        return {
            t: data['success'] / max(1, data['total'])
            for t, data in technique_rates.items()
        }

    def get_priority_params(self) -> dict:
        """Get prioritized param names from successful captures."""
        strategy = self.get_best_strategy()
        return strategy.get("best_params", {})

    def get_top_payloads(self, n: int = 20) -> list[tuple[str, float]]:
        """Get top N payloads by fitness score."""
        return sorted(self.payload_scores.items(), key=lambda x: -x[1])[:n]

    def get_failure_patterns(self) -> dict:
        """Analyze failure patterns to guide evolution."""
        if not self.failure_modes:
            return {}
        blocked = {}
        for f in self.failure_modes:
            b = f.blocked_by or "unknown"
            blocked[b] = blocked.get(b, 0) + 1
        return {
            "total_failures": len(self.failure_modes),
            "blocked_by": sorted(blocked.items(), key=lambda x: -x[1]),
        }

    def stats(self) -> dict:
        return {
            "attack_chains": len(self.attack_chains),
            "successes": len([c for c in self.attack_chains if c.success]),
            "vuln_fingerprints": len(self.vuln_fingerprints),
            "payload_scores": len(self.payload_scores),
            "defense_rules": len(self.defense_rules),
            "failure_modes": len(self.failure_modes),
        }

    def summary(self) -> str:
        s = self.stats()
        lines = [
            f"\n{'='*60}",
            f"  ARES KNOWLEDGE GRAPH",
            f"{'='*60}",
            f"  Attack chains:     {s['attack_chains']} ({s['successes']} successful)",
            f"  Vuln fingerprints: {s['vuln_fingerprints']}",
            f"  Payload scores:    {s['payload_scores']}",
            f"  Defense rules:     {s['defense_rules']}",
            f"  Failure modes:     {s['failure_modes']}",
        ]
        strategy = self.get_best_strategy()
        if strategy:
            lines.append(f"\n  Best strategy:")
            for e, c in strategy.get("best_exploits", [])[:3]:
                lines.append(f"    [{c}x] {e[:50]}")
        lines.append(f"{'='*60}\n")
        return "\n".join(lines)
