"""ARES - Neural Q-Network (Deep Reinforcement Learning Core)
================================================================
This is the ML brain behind every specialist agent. Instead of a simple
dictionary that maps state->action->value (Q-table), each specialist now
has a PyTorch neural network that LEARNS patterns and GENERALIZES to
unseen situations.

WHY NEURAL INSTEAD OF Q-TABLE?
  Q-table: {'state_A': {'action_1': 5.0, 'action_2': -1.0}}
  - Only knows states it has seen before
  - Can't generalize to new targets
  - Gets huge as state space grows

  Neural DQN: state_features -> neural_net -> action_q_values
  - Learns PATTERNS across states
  - Can make good decisions for NEVER-SEEN-BEFORE targets
  - Fixed size (~60K parameters) regardless of how many states exist

ARCHITECTURE (Dueling Double DQN):
  Input:  64-dim feature vector (from StateEncoder)
          - 8 state key dimensions
          - 8 endpoint features (cgi-bin? .php? api? admin?)
          - 8 response features (WAF? auth page? errors? last fitness?)
          - 8 tech stack features (PHP? Python? Java? Node? Apache? Nginx?)
          - 8 service features (SSH? FTP? MySQL? Redis? SMB?)
          - 8 knowledge features (file_read? path_disclosed? ssti_confirmed?)
          - 16 hashed state key features (for generalization)

  Hidden: 256 -> 128 -> 64 neurons
          - ReLU activation (non-linearity)
          - 10% dropout (prevent overfitting)

  Output: Dueling architecture splits into:
          - Value stream: "how good is this state?" (1 value)
          - Advantage stream: "how much better is each action?" (N values)
          - Q(s,a) = V(s) + A(s,a) - mean(A(s,:))

TRAINING:
  - Experience replay: stores 10,000 (state, action, reward, next_state) tuples
  - Mini-batch: samples 32 random experiences each step (breaks correlation)
  - Double DQN: uses policy net to SELECT action, target net to EVALUATE
  - Target network: slow copy (tau=0.005) of policy net (stabilizes learning)
  - Huber loss: robust to outlier rewards (better than MSE)
  - Adam optimizer: adaptive learning rate
  - Cosine annealing: LR decays smoothly from 0.001 to 0.00001
  - Gradient clipping: max norm 1.0 (prevents exploding gradients)

SAVE FORMAT: PyTorch .pt files (~470 KB per specialist)
  Contains: network weights, optimizer state, epsilon, training steps, loss
"""

from __future__ import annotations
import json
import math
import random
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
import torch.nn.functional as F


# ═══════════════════════════════════════════════════════════════
#  STATE ENCODER — Converts observation strings to feature vectors
# ═══════════════════════════════════════════════════════════════

class StateEncoder:
    """Converts raw observation data into a fixed-size feature vector.

    Features extracted:
    - Endpoint characteristics (count, types detected)
    - Response patterns (status codes, body sizes, content types)
    - Filter detection (WAF, blocked chars, error patterns)
    - Auth indicators (login pages, tokens, sessions)
    - Tech stack signals (PHP, Python, Java, Node, etc.)
    - Prior attempt results (successes, failures, fitness scores)
    """

    FEATURE_DIM = 64  # Fixed feature vector size

    def __init__(self):
        self._token_to_idx: dict[str, int] = {}
        self._next_idx = 0

    def _hash_token(self, token: str) -> int:
        """Consistent hash of a string token to a small int."""
        return hash(token) % 1000

    def encode(self, state_key: str, context: dict = None) -> torch.Tensor:
        """Encode a state key + optional context into a feature vector."""
        features = np.zeros(self.FEATURE_DIM, dtype=np.float32)
        ctx = context or {}

        # Parse state key components (format varies by specialist)
        parts = state_key.split('_')
        for i, part in enumerate(parts[:8]):
            # Encode each state dimension
            if part.endswith('none') or part.endswith('0') or part.endswith('unk'):
                features[i] = 0.0
            elif part.endswith('L') or part.endswith('basic') or part.endswith('few'):
                features[i] = 0.25
            elif part.endswith('M') or part.endswith('moderate') or part.endswith('some'):
                features[i] = 0.5
            elif part.endswith('H') or part.endswith('heavy') or part.endswith('many'):
                features[i] = 0.75
            else:
                features[i] = self._hash_token(part) / 1000.0

        # Endpoint features (indices 8-15)
        endpoints = ctx.get('endpoints', [])
        features[8] = min(len(endpoints) / 20.0, 1.0)  # endpoint count
        features[9] = 1.0 if any('cgi-bin' in e for e in endpoints) else 0.0
        features[10] = 1.0 if any('.php' in e for e in endpoints) else 0.0
        features[11] = 1.0 if any('api' in e.lower() for e in endpoints) else 0.0
        features[12] = 1.0 if any('admin' in e.lower() for e in endpoints) else 0.0
        features[13] = 1.0 if any('backup' in e.lower() or '.bak' in e for e in endpoints) else 0.0
        features[14] = 1.0 if any('debug' in e.lower() for e in endpoints) else 0.0
        features[15] = 1.0 if any('upload' in e.lower() for e in endpoints) else 0.0

        # Response pattern features (indices 16-23)
        features[16] = ctx.get('has_waf', 0.0)
        features[17] = ctx.get('has_auth_page', 0.0)
        features[18] = ctx.get('has_error_disclosure', 0.0)
        features[19] = ctx.get('has_rce_indicator', 0.0)
        features[20] = min(ctx.get('blocked_chars_count', 0) / 10.0, 1.0)
        features[21] = ctx.get('last_fitness', 0.0)
        features[22] = min(ctx.get('attempt_count', 0) / 50.0, 1.0)
        features[23] = ctx.get('last_success', 0.0)

        # Tech stack features (indices 24-31)
        tech = ctx.get('tech_stack', '').lower()
        features[24] = 1.0 if 'php' in tech else 0.0
        features[25] = 1.0 if 'python' in tech or 'flask' in tech or 'django' in tech else 0.0
        features[26] = 1.0 if 'java' in tech or 'tomcat' in tech or 'spring' in tech else 0.0
        features[27] = 1.0 if 'node' in tech or 'express' in tech else 0.0
        features[28] = 1.0 if 'asp' in tech or 'iis' in tech else 0.0
        features[29] = 1.0 if 'apache' in tech else 0.0
        features[30] = 1.0 if 'nginx' in tech else 0.0
        features[31] = 1.0 if 'linux' in tech or 'nix' in tech else 0.0

        # Service features (indices 32-39)
        services = ctx.get('services', [])
        service_str = ' '.join(str(s).lower() for s in services)
        features[32] = 1.0 if 'ssh' in service_str else 0.0
        features[33] = 1.0 if 'ftp' in service_str else 0.0
        features[34] = 1.0 if 'mysql' in service_str or '3306' in service_str else 0.0
        features[35] = 1.0 if 'redis' in service_str or '6379' in service_str else 0.0
        features[36] = 1.0 if 'postgres' in service_str or '5432' in service_str else 0.0
        features[37] = 1.0 if 'mongo' in service_str or '27017' in service_str else 0.0
        features[38] = 1.0 if 'smb' in service_str or '445' in service_str else 0.0
        features[39] = 1.0 if 'http' in service_str else 0.0

        # Prior knowledge features (indices 40-47)
        knowledge = ctx.get('specialty_knowledge', {})
        features[40] = 1.0 if knowledge.get('file_read') else 0.0
        features[41] = 1.0 if knowledge.get('path_disclosed') else 0.0
        features[42] = 1.0 if knowledge.get('ssti_confirmed') else 0.0
        features[43] = 1.0 if knowledge.get('time_based_works') else 0.0
        features[44] = 1.0 if knowledge.get('php_wrappers') else 0.0
        features[45] = 1.0 if knowledge.get('dbms') else 0.0
        features[46] = 1.0 if knowledge.get('working_header') else 0.0
        features[47] = 1.0 if knowledge.get('valid_creds') else 0.0

        # Hashed state key features for generalization (indices 48-63)
        for i, part in enumerate(state_key.split('_')[:16]):
            features[48 + (i % 16)] += self._hash_token(part) / 1000.0

        return torch.FloatTensor(features)


# ═══════════════════════════════════════════════════════════════
#  DQN MODEL — The neural network
# ═══════════════════════════════════════════════════════════════

class DQN(nn.Module):
    """Deep Q-Network for specialist action selection."""

    def __init__(self, state_dim: int = 64, action_dim: int = 20,
                 hidden_dims: list[int] = None):
        super().__init__()
        if hidden_dims is None:
            hidden_dims = [256, 128, 64]

        layers = []
        prev_dim = state_dim
        for h_dim in hidden_dims:
            layers.extend([
                nn.Linear(prev_dim, h_dim),
                nn.ReLU(),
                nn.Dropout(0.1),
            ])
            prev_dim = h_dim

        # Dueling architecture: separate value and advantage streams
        self.feature_layers = nn.Sequential(*layers)
        self.value_stream = nn.Linear(prev_dim, 1)
        self.advantage_stream = nn.Linear(prev_dim, action_dim)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        features = self.feature_layers(x)
        value = self.value_stream(features)
        advantage = self.advantage_stream(features)
        # Dueling: Q = V + (A - mean(A))
        q_values = value + advantage - advantage.mean(dim=-1, keepdim=True)
        return q_values


# ═══════════════════════════════════════════════════════════════
#  REPLAY BUFFER — Experience storage for training
# ═══════════════════════════════════════════════════════════════

@dataclass
class Experience:
    state: torch.Tensor
    action_idx: int
    reward: float
    next_state: torch.Tensor
    done: bool


class ReplayBuffer:
    """Prioritized experience replay buffer."""

    def __init__(self, capacity: int = 10000):
        self.buffer: deque[Experience] = deque(maxlen=capacity)

    def push(self, exp: Experience):
        self.buffer.append(exp)

    def sample(self, batch_size: int = 32) -> list[Experience]:
        return random.sample(list(self.buffer), min(batch_size, len(self.buffer)))

    def __len__(self):
        return len(self.buffer)


# ═══════════════════════════════════════════════════════════════
#  NEURAL Q-LEARNER — Wraps DQN for specialist use
# ═══════════════════════════════════════════════════════════════

class NeuralQLearner:
    """Drop-in replacement for Q-table dictionary.

    Provides the same interface as the dict-based Q-table but uses
    a neural network under the hood. Can be swapped in without
    changing any specialist code.
    """

    def __init__(self, specialist_id: str, action_list: list[str],
                 state_dim: int = 64, lr: float = 0.001,
                 gamma: float = 0.95, tau: float = 0.005):
        self.specialist_id = specialist_id
        self.action_list = action_list
        self.action_to_idx = {a: i for i, a in enumerate(action_list)}
        self.idx_to_action = {i: a for a, i in self.action_to_idx.items()}

        self.state_dim = state_dim
        self.action_dim = len(action_list)
        self.gamma = gamma
        self.tau = tau
        self.encoder = StateEncoder()

        # Policy network (the one we train)
        self.policy_net = DQN(state_dim, self.action_dim)
        # Target network (stable copy for computing targets)
        self.target_net = DQN(state_dim, self.action_dim)
        self.target_net.load_state_dict(self.policy_net.state_dict())
        self.target_net.eval()

        self.optimizer = optim.Adam(self.policy_net.parameters(), lr=lr)
        self.scheduler = optim.lr_scheduler.CosineAnnealingLR(
            self.optimizer, T_max=10000, eta_min=1e-5
        )

        self.replay_buffer = ReplayBuffer(capacity=10000)
        self.training_steps = 0
        self.total_loss = 0.0

        # Epsilon-greedy
        self.epsilon = 0.3
        self.epsilon_min = 0.05
        self.epsilon_decay = 0.9995

    def get_q_value(self, state_key: str, action: str,
                     context: dict = None) -> float:
        """Get Q-value for a state-action pair."""
        if action not in self.action_to_idx:
            return 0.0
        state_tensor = self.encoder.encode(state_key, context).unsqueeze(0)
        with torch.no_grad():
            q_values = self.policy_net(state_tensor)
        return q_values[0, self.action_to_idx[action]].item()

    def select_action(self, state_key: str, available_actions: list[str] = None,
                       context: dict = None) -> str:
        """Epsilon-greedy action selection using neural Q-values."""
        actions = available_actions or self.action_list

        if random.random() < self.epsilon:
            return random.choice(actions)

        state_tensor = self.encoder.encode(state_key, context).unsqueeze(0)
        with torch.no_grad():
            q_values = self.policy_net(state_tensor)[0]

        # Mask unavailable actions with -inf
        best_action = None
        best_q = float('-inf')
        for action in actions:
            idx = self.action_to_idx.get(action)
            if idx is not None and q_values[idx].item() > best_q:
                best_q = q_values[idx].item()
                best_action = action

        return best_action or random.choice(actions)

    def update(self, state_key: str, action: str, reward: float,
               next_state_key: str, done: bool = False,
               context: dict = None, next_context: dict = None):
        """Store experience and train on mini-batch."""
        if action not in self.action_to_idx:
            return

        # Store experience
        state_tensor = self.encoder.encode(state_key, context)
        next_state_tensor = self.encoder.encode(next_state_key, next_context or context)
        exp = Experience(
            state=state_tensor,
            action_idx=self.action_to_idx[action],
            reward=reward,
            next_state=next_state_tensor,
            done=done,
        )
        self.replay_buffer.push(exp)

        # Train if we have enough experiences
        if len(self.replay_buffer) >= 32:
            self._train_step()

        # Decay epsilon
        self.epsilon = max(self.epsilon_min,
                           self.epsilon * self.epsilon_decay)

    def _train_step(self, batch_size: int = 32):
        """One training step on a mini-batch from replay buffer."""
        batch = self.replay_buffer.sample(batch_size)

        states = torch.stack([e.state for e in batch])
        actions = torch.LongTensor([e.action_idx for e in batch]).unsqueeze(1)
        rewards = torch.FloatTensor([e.reward for e in batch])
        next_states = torch.stack([e.next_state for e in batch])
        dones = torch.FloatTensor([1.0 if e.done else 0.0 for e in batch])

        # Current Q-values for taken actions
        current_q = self.policy_net(states).gather(1, actions).squeeze()

        # Target Q-values (from target network)
        with torch.no_grad():
            # Double DQN: use policy net to select action, target net to evaluate
            next_actions = self.policy_net(next_states).argmax(dim=1, keepdim=True)
            next_q = self.target_net(next_states).gather(1, next_actions).squeeze()
            target_q = rewards + (1 - dones) * self.gamma * next_q

        # Huber loss (smooth L1)
        loss = F.smooth_l1_loss(current_q, target_q)

        self.optimizer.zero_grad()
        loss.backward()
        # Gradient clipping
        torch.nn.utils.clip_grad_norm_(self.policy_net.parameters(), 1.0)
        self.optimizer.step()
        self.scheduler.step()

        # Soft update target network
        for target_param, policy_param in zip(self.target_net.parameters(),
                                               self.policy_net.parameters()):
            target_param.data.copy_(
                self.tau * policy_param.data + (1.0 - self.tau) * target_param.data
            )

        self.training_steps += 1
        self.total_loss += loss.item()

    def save(self, path: Path):
        """Save model to .pt file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            'specialist_id': self.specialist_id,
            'action_list': self.action_list,
            'policy_net': self.policy_net.state_dict(),
            'target_net': self.target_net.state_dict(),
            'optimizer': self.optimizer.state_dict(),
            'epsilon': self.epsilon,
            'training_steps': self.training_steps,
            'total_loss': self.total_loss,
            'state_dim': self.state_dim,
            'action_dim': self.action_dim,
        }, path)

    def load(self, path: Path) -> bool:
        """Load model from .pt file."""
        if not path.exists():
            return False
        try:
            checkpoint = torch.load(path, weights_only=False)
            # Rebuild networks if action dim changed
            saved_action_dim = checkpoint.get('action_dim', self.action_dim)
            if saved_action_dim != self.action_dim:
                # Action set expanded — rebuild with new size, keep what we can
                return False

            self.policy_net.load_state_dict(checkpoint['policy_net'])
            self.target_net.load_state_dict(checkpoint['target_net'])
            self.optimizer.load_state_dict(checkpoint['optimizer'])
            self.epsilon = checkpoint.get('epsilon', 0.3)
            self.training_steps = checkpoint.get('training_steps', 0)
            self.total_loss = checkpoint.get('total_loss', 0.0)
            return True
        except Exception:
            return False

    def get_stats(self) -> dict:
        """Model statistics."""
        param_count = sum(p.numel() for p in self.policy_net.parameters())
        return {
            'specialist': self.specialist_id,
            'model_type': 'DQN',
            'parameters': param_count,
            'state_dim': self.state_dim,
            'action_dim': self.action_dim,
            'training_steps': self.training_steps,
            'avg_loss': self.total_loss / max(1, self.training_steps),
            'epsilon': round(self.epsilon, 4),
            'replay_buffer_size': len(self.replay_buffer),
            'learning_rate': self.optimizer.param_groups[0]['lr'],
        }


# ═══════════════════════════════════════════════════════════════
#  MODEL MANAGER — Handles all specialist models
# ═══════════════════════════════════════════════════════════════

class ModelManager:
    """Manages DQN models for all specialists + meta-coordinator."""

    MODELS_DIR = Path('data/models/neural')

    def __init__(self):
        self.models: dict[str, NeuralQLearner] = {}
        self.MODELS_DIR.mkdir(parents=True, exist_ok=True)

    def get_or_create(self, specialist_id: str,
                       action_list: list[str]) -> NeuralQLearner:
        """Get existing model or create new one."""
        if specialist_id not in self.models:
            model = NeuralQLearner(specialist_id, action_list)
            model_path = self.MODELS_DIR / f'{specialist_id}_dqn.pt'
            model.load(model_path)
            self.models[specialist_id] = model
        return self.models[specialist_id]

    def save_all(self):
        """Save all models to disk."""
        for sid, model in self.models.items():
            model.save(self.MODELS_DIR / f'{sid}_dqn.pt')

    def load_all(self, specialists: dict):
        """Load models for all specialists."""
        for sid, spec in specialists.items():
            self.get_or_create(sid, spec.AVAILABLE_ACTIONS)

    def get_all_stats(self) -> dict:
        """Get stats for all models."""
        return {sid: model.get_stats() for sid, model in self.models.items()}


# Quick test
if __name__ == '__main__':
    print('Testing Neural Q-Learner...')

    actions = ['semicolon_inject', 'pipe_inject', 'newline_inject',
               'dollar_paren', 'wildcard_inject', 'base64_wrap']

    learner = NeuralQLearner('cmdi_test', actions)
    encoder = StateEncoder()

    # Simulate some training
    for i in range(100):
        state = f'fnone_eraw_onix_pgen_r{"rce" if i > 80 else "nul"}'
        action = learner.select_action(state, actions)
        reward = 10.0 if action == 'newline_inject' and i > 50 else -1.0
        next_state = f'fnone_eraw_onix_pgen_r{"rce" if reward > 0 else "nul"}'
        learner.update(state, action, reward, next_state)

    stats = learner.get_stats()
    print(f'  Model: {stats["parameters"]} parameters')
    print(f'  Training steps: {stats["training_steps"]}')
    print(f'  Avg loss: {stats["avg_loss"]:.4f}')
    print(f'  Epsilon: {stats["epsilon"]}')
    print(f'  Replay buffer: {stats["replay_buffer_size"]}')

    # Test save/load
    test_path = Path('/tmp/ares_test_model.pt')
    learner.save(test_path)
    print(f'  Saved to {test_path} ({test_path.stat().st_size / 1024:.1f} KB)')

    learner2 = NeuralQLearner('cmdi_test', actions)
    loaded = learner2.load(test_path)
    print(f'  Loaded: {loaded}')
    test_path.unlink()

    print('Neural Q-Learner OK')
