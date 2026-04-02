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


class KnowledgeGraph:
    """Shared intelligence across all ARES components."""

    def __init__(self, data_dir: str = "data/knowledge"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.attack_chains: list[AttackChain] = []
        self.vuln_fingerprints: list[VulnFingerprint] = []
        self.payload_scores: dict[str, float] = {}  # payload -> best fitness
        self.defense_rules: list[dict] = []
        self.failure_modes: list[FailureMode] = []
        self.timing_data: dict[str, list[float]] = {}  # attack_type -> [durations]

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
