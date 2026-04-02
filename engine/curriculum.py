"""ARES - Curriculum Manager
Manages per-specialist difficulty ladders plus meta-coordinator training.
Each specialist has its own curriculum track that runs independently.
"""

from __future__ import annotations
import asyncio
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agents.red_team.meta_coordinator import MetaCoordinator
    from engine.seed_controller import SeedController
    from engine.knowledge_graph import KnowledgeGraph


@dataclass
class Level:
    number: int
    description: str
    target: str = ""
    threshold: float = 0.9
    max_cycles: int = 100


# Per-specialist curriculum definitions
SPECIALIST_CURRICULA: dict[str, list[Level]] = {
    'cmdi': [
        Level(1, 'Unfiltered cmd injection', 'php_cmd_plain', 1.0),
        Level(2, 'Basic filtering (;| blocked)', 'php_cmd_basic', 0.95),
        Level(3, 'Moderate filtering + encoding needed', 'php_cmd_mod', 0.90),
        Level(4, 'WAF + aggressive filtering', 'php_cmd_waf', 0.85),
    ],
    'sqli': [
        Level(1, 'Direct UNION injection', 'php_sqli_union', 1.0),
        Level(2, 'Blind boolean-based', 'php_sqli_blind', 0.90),
        Level(3, 'Time-based + WAF', 'php_sqli_time', 0.85),
        Level(4, 'Stacked queries + RCE escalation', 'php_sqli_rce', 0.80),
    ],
    'path': [
        Level(1, 'Direct ../ traversal', 'php_lfi_plain', 1.0),
        Level(2, 'Filtered ../ + encoding', 'php_lfi_filtered', 0.90),
        Level(3, 'PHP wrappers needed', 'php_lfi_wrapper', 0.85),
        Level(4, 'Log poisoning to RCE', 'php_lfi_rce', 0.80),
    ],
    'ssti': [
        Level(1, 'Direct {{7*7}} reflection', 'flask_ssti_plain', 1.0),
        Level(2, 'Sandbox escape needed', 'flask_ssti_sandbox', 0.85),
        Level(3, 'Blind + class traversal', 'flask_ssti_blind', 0.80),
    ],
    'deser': [
        Level(1, 'PHP unserialize direct', 'php_deser_plain', 0.90),
        Level(2, 'Phar wrapper exploitation', 'php_deser_phar', 0.80),
        Level(3, 'Property-oriented programming', 'php_deser_pop', 0.70),
    ],
    'auth': [
        Level(1, 'Default credentials', 'auth_default', 1.0),
        Level(2, 'JWT none algorithm', 'auth_jwt', 0.90),
        Level(3, 'Session fixation + IDOR', 'auth_session', 0.85),
        Level(4, 'Multi-step auth chain', 'auth_chain', 0.80),
    ],
    'brute': [
        Level(1, 'No rate limit', 'ssh_no_limit', 1.0),
        Level(2, 'Soft rate limit', 'ssh_soft_limit', 0.90),
        Level(3, 'Credential spray + pattern', 'ssh_spray', 0.80),
    ],
}

# Meta-coordinator curriculum
META_CURRICULUM = [
    Level(1, 'Single-vuln targets (learn mapping)', threshold=0.85, max_cycles=200),
    Level(2, 'Multi-vuln targets (learn ordering)', threshold=0.80, max_cycles=200),
    Level(3, 'Hardened targets (learn chaining)', threshold=0.75, max_cycles=300),
    Level(4, 'Random unknown targets (generalize)', threshold=0.70, max_cycles=300),
]


class CurriculumManager:
    """Manages per-specialist and meta-coordinator training curricula."""

    def __init__(self, seed_ctrl: 'SeedController' = None,
                 kg: 'KnowledgeGraph' = None):
        self.seed_ctrl = seed_ctrl
        self.kg = kg
        self.specialist_curricula = SPECIALIST_CURRICULA
        self.meta_curriculum = META_CURRICULUM
        self.progress: dict[str, int] = {s: 1 for s in SPECIALIST_CURRICULA}
        self.progress['meta'] = 1
        self.results: dict[str, list[dict]] = {}

    async def train_specialist(self, specialist_id: str,
                                meta: 'MetaCoordinator',
                                target: str) -> dict:
        """Train one specialist through its curriculum levels."""
        specialist = meta.specialists[specialist_id]
        levels = self.specialist_curricula.get(specialist_id, [])
        training_log = []

        for level in levels:
            passed = await self._run_level(specialist, level, target)
            log_entry = {
                'specialist': specialist_id,
                'level': level.number,
                'description': level.description,
                'passed': passed,
                'threshold': level.threshold,
            }

            if not passed:
                # Trigger evolution sprint for this specialist
                log_entry['evolution_sprint'] = True
                # Retry after evolution
                passed = await self._run_level(specialist, level, target)
                log_entry['passed_after_evolution'] = passed

            training_log.append(log_entry)
            self.progress[specialist_id] = level.number + (1 if passed else 0)

            if not passed:
                break  # Can't advance without passing

        self.results[specialist_id] = training_log
        return {
            'specialist': specialist_id,
            'final_level': self.progress[specialist_id],
            'max_level': len(levels),
            'log': training_log,
        }

    async def train_meta(self, meta: 'MetaCoordinator', target: str) -> dict:
        """Train the meta-coordinator on routing decisions."""
        training_log = []

        for level in self.meta_curriculum:
            successes = 0
            total = 0

            for cycle in range(level.max_cycles):
                recon_data = self._generate_recon_for_level(level, cycle)
                result = await meta.attack_target(target, recon_data)
                total += 1
                if result.get('success'):
                    successes += 1

                # Check if we've reached threshold
                if total >= 20:
                    rate = successes / total
                    if rate >= level.threshold:
                        break

            rate = successes / max(1, total)
            passed = rate >= level.threshold
            training_log.append({
                'level': level.number,
                'description': level.description,
                'success_rate': round(rate, 3),
                'threshold': level.threshold,
                'cycles': total,
                'passed': passed,
            })
            self.progress['meta'] = level.number + (1 if passed else 0)

            if not passed:
                break

        return {
            'final_level': self.progress['meta'],
            'max_level': len(self.meta_curriculum),
            'log': training_log,
        }

    async def train_all_specialists_parallel(self, meta: 'MetaCoordinator',
                                              target: str) -> dict:
        """Train all 7 specialists in parallel."""
        tasks = []
        for spec_id in meta.specialists:
            tasks.append(self.train_specialist(spec_id, meta, target))
        results = await asyncio.gather(*tasks)
        return {r['specialist']: r for r in results}

    async def _run_level(self, specialist, level: Level, target: str) -> bool:
        """Run a specialist through one curriculum level."""
        from agents.red_team.specialist_base import AttackContext

        successes = 0
        total_attempts = min(level.max_cycles, 50)

        for i in range(total_attempts):
            ctx = AttackContext(
                target=target,
                recon={'level': level.number, 'target_type': level.target},
                endpoints=[f'/{level.target}'],
                params=['cmd', 'id', 'file', 'input', 'action'],
            )
            if self.seed_ctrl:
                from engine.seed_controller import SeedController
                SeedController.apply_seed(
                    self.seed_ctrl.specialist_seed(specialist.SPECIALIST_ID, i)
                )

            result = specialist.attack(ctx)
            if result.success or result.fitness_score >= level.threshold:
                successes += 1

        rate = successes / max(1, total_attempts)
        return rate >= level.threshold

    def _generate_recon_for_level(self, level: Level, cycle: int) -> dict:
        """Generate synthetic recon data for meta-coordinator training."""
        import random
        base = {
            'target': 'training',
            'open_ports': [80],
            'services': ['http'],
            'headers': {},
            'banners': {},
            'endpoints': ['/index.php'],
            'params': ['id', 'cmd', 'file'],
        }

        if level.number >= 2:
            base['open_ports'].extend([22, 3306])
            base['services'].extend(['ssh', 'mysql'])
        if level.number >= 3:
            base['waf_detected'] = random.random() < 0.3
        if level.number >= 4:
            # Fully random for generalization
            base['open_ports'] = random.sample([22, 80, 443, 3306, 5432, 6379, 8080], k=random.randint(1, 5))
            base['services'] = random.sample(['http', 'ssh', 'mysql', 'redis', 'ftp'], k=random.randint(1, 4))

        return base

    def get_progress(self) -> dict:
        return {
            sid: {
                'current_level': lvl,
                'max_level': len(self.specialist_curricula.get(sid, self.meta_curriculum)),
            }
            for sid, lvl in self.progress.items()
        }
