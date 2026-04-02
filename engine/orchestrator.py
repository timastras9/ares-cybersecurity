"""ARES - Training Orchestrator
Master controller that runs the complete specialist-based training pipeline.
Coordinates: SeedController -> MetaCoordinator -> CurriculumManager ->
RewardShaper -> ExploitEvolution -> KnowledgeGraph -> MetricsDB
"""

from __future__ import annotations
import asyncio
import time

from engine.seed_controller import SeedController
from engine.knowledge_graph import KnowledgeGraph
from engine.reward_shaper import RewardShaper
from engine.exploit_evolution import ExploitEvolution
from engine.curriculum import CurriculumManager
from engine.continuous_learning import ContinuousLearner
from agents.red_team.meta_coordinator import MetaCoordinator


class TrainingOrchestrator:
    """Master controller for the full specialist training pipeline."""

    def __init__(self, master_seed: int = 42):
        self.seed = SeedController(master_seed)
        self.knowledge = KnowledgeGraph()
        self.meta = MetaCoordinator()
        self.curriculum = CurriculumManager(self.seed, self.knowledge)
        self.shaper = RewardShaper(self.knowledge)
        self.evolution = ExploitEvolution()
        self.learner = ContinuousLearner()
        self.start_time: float = 0
        self.stage_results: dict = {}

    async def train_full(self, target: str) -> dict:
        """Run the complete 4-stage specialist training pipeline."""
        self.start_time = time.time()

        # STAGE 1: WARM-UP (all specialists in simulation)
        print('Stage 1: Simulation warm-up...')
        stage1 = await self._stage_simulation_warmup()
        self.stage_results['warmup'] = stage1

        # STAGE 2: PER-SPECIALIST CURRICULUM (parallel)
        print('Stage 2: Specialist curriculum training...')
        stage2 = await self.curriculum.train_all_specialists_parallel(
            self.meta, target
        )
        self.stage_results['specialist_training'] = stage2

        # STAGE 3: META-COORDINATOR TRAINING
        print('Stage 3: Meta-coordinator routing training...')
        stage3 = await self.curriculum.train_meta(self.meta, target)
        self.stage_results['meta_training'] = stage3

        # STAGE 4: ADVERSARIAL HARDENING
        print('Stage 4: Adversarial hardening...')
        stage4 = await self._hardening_loop(target)
        self.stage_results['hardening'] = stage4

        return self.get_final_report()

    async def _stage_simulation_warmup(self) -> dict:
        """Run simulation warm-up with specialist architecture."""
        self.seed.apply_seed(self.seed.simulation_seed(0))

        gen_count = 0
        max_gens = 100

        while gen_count < max_gens:
            result = self.learner.engine.run_generation(200)
            gen_count += 1

            if gen_count % 10 == 0:
                convergence = self.meta.get_all_convergence()
                print(f'  Gen {gen_count}: meta_q={convergence["meta"]["q_table_size"]}')

            await asyncio.sleep(0)

        return {
            'generations': gen_count,
            'convergence': self.meta.get_all_convergence(),
        }

    async def _hardening_loop(self, target: str) -> dict:
        """Run adversarial hardening cycles."""
        results = []

        for cycle in range(20):
            self.seed.apply_seed(self.seed.target_seed(cycle))

            # Red team attacks with specialist team
            recon_data = {
                'target': target,
                'open_ports': [80, 443],
                'services': ['http', 'https'],
                'headers': {},
                'banners': {},
                'endpoints': ['/'],
                'params': ['cmd', 'id', 'file'],
                'cycle': cycle,
            }
            result = await self.meta.attack_target(target, recon_data)

            if not result.get('success'):
                # Find closest specialist, evolve their payloads
                specialist_id = result.get('specialist', 'cmdi')
                await self.evolution.evolve_specialist(
                    specialist_id,
                    context={'cycle': cycle, 'target': target},
                    generations=25,
                )

            results.append({
                'cycle': cycle,
                'success': result.get('success', False),
                'specialist': result.get('specialist', ''),
                'fitness': result.get('fitness', 0.0),
            })

            # Record to knowledge graph
            self.knowledge.record_specialist_result(
                result.get('specialist', ''),
                {
                    'target_fingerprint': recon_data,
                    'success': result.get('success', False),
                    'fitness': result.get('fitness', 0.0),
                    'duration': result.get('duration', 0.0),
                    'payloads_tried': 1,
                    'technique': result.get('technique', ''),
                }
            )

            # Compute reward adjustments
            self.shaper.compute_all(self.meta.SPECIALIST_IDS)

        successes = len([r for r in results if r['success']])
        return {
            'cycles': len(results),
            'successes': successes,
            'success_rate': successes / max(1, len(results)),
            'results': results,
        }

    def get_final_report(self) -> dict:
        """Compile final training report."""
        elapsed = time.time() - self.start_time
        convergence = self.meta.get_all_convergence()
        curriculum_progress = self.curriculum.get_progress()

        return {
            'elapsed_seconds': round(elapsed, 1),
            'convergence': convergence,
            'curriculum_progress': curriculum_progress,
            'stages': self.stage_results,
            'knowledge_stats': self.knowledge.stats(),
            'evolution_stats': {
                sid: {
                    'generation': pool.generation,
                    'best_fitness': pool.best_fitness,
                    'hall_of_fame_size': len(pool.hall_of_fame),
                }
                for sid, pool in self.evolution.pools.items()
            },
            'reward_shaper': self.shaper.get_summary(),
        }

    def get_status(self) -> dict:
        """Get current training status."""
        return {
            'running': self.learner.running,
            'convergence': self.meta.get_all_convergence(),
            'curriculum': self.curriculum.get_progress(),
            'stages_completed': list(self.stage_results.keys()),
        }
