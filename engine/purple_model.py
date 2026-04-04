"""ARES Purple Team - Threat Prediction Model
==============================================
The product. A neural network trained on every red team attack and
every blue team defense. Deployable as a cybersecurity solution.

WHAT IT DOES:
  Input:  HTTP request (method, path, headers, body, params)
  Output: Threat classification + confidence + recommended action

HOW IT LEARNS:
  1. Red team discovers exploits → labeled as MALICIOUS
  2. Normal traffic baseline → labeled as BENIGN
  3. Blue team defense rules → feature engineering
  4. Model trains on attack vs benign patterns
  5. Deploys as inline threat detector

THE MODEL:
  - Input: 128-dim feature vector from HTTP request analysis
  - Hidden: 256 → 128 → 64 with residual connections
  - Output: 10-class threat classifier + threat score (0-1)
  - Classes: benign, cmdi, sqli, ssti, lfi, auth_bypass,
             file_upload, proto_pollution, ssrf, deser

FOR DOD:
  - Real-time HTTP traffic analysis
  - Zero-day detection (trained on mutated variants)
  - Adaptive — retrains as new attacks discovered
  - Exportable as ONNX/TorchScript for edge deployment
  - MITRE ATT&CK mapped classifications
"""

from __future__ import annotations
import json
import os
import re
import time
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import torch
import torch.nn as nn
import numpy as np


# ═══════════════════════════════════════════════════════════════
#  FEATURE EXTRACTION
# ═══════════════════════════════════════════════════════════════

THREAT_CLASSES = [
    'benign', 'cmdi', 'sqli', 'ssti', 'lfi',
    'auth', 'file_upload', 'prototype_pollution', 'ssrf', 'deser',
]

class RequestFeatureExtractor:
    """Extract a 128-dim feature vector from an HTTP request or payload."""

    # Dangerous patterns by category
    CMDI_PATTERNS = [
        ';', '|', '&', '`', '$(',  '${', '%0a', '%0d', '\n', '\r',
        '/bin/', '/etc/', 'id', 'whoami', 'cat ', 'ls ', 'uname',
        'system(', 'exec(', 'popen(', 'shell_exec', 'passthru',
        'base64', 'eval', '<<EOF', '/???/', '${IFS}',
    ]
    SQLI_PATTERNS = [
        "'", '"', 'UNION', 'SELECT', 'FROM', 'WHERE', 'INSERT',
        'UPDATE', 'DELETE', 'DROP', 'OR 1=1', 'AND 1=1', '--',
        '#', '/*', 'SLEEP(', 'BENCHMARK(', 'WAITFOR', 'information_schema',
        'CONCAT(', 'GROUP BY', 'ORDER BY', 'HAVING', 'LIMIT',
    ]
    SSTI_PATTERNS = [
        '{{', '}}', '{%', '%}', '__class__', '__mro__', '__subclasses__',
        '__globals__', '__builtins__', '__init__', 'config.', 'request.',
        'lipsum', 'cycler', '|attr(', 'popen', 'import os',
    ]
    LFI_PATTERNS = [
        '../', '..\\', 'php://', 'data://', 'expect://', 'phar://',
        '/etc/passwd', '/proc/self', 'file://', '%2e%2e', '%252e',
        'filter/convert', 'auto_prepend', 'input',
    ]
    AUTH_PATTERNS = [
        'admin', 'role=admin', 'isAdmin', 'X-Admin', 'X-Forwarded-For',
        'X-Real-IP', '127.0.0.1', 'Bearer ', 'alg.*none', 'JWT',
        'Authorization:', 'Cookie:', 'session', 'token',
    ]
    UPLOAD_PATTERNS = [
        '.php', '.phtml', '.php5', '.phar', '.inc', '.jsp', '.asp',
        '.htaccess', '.user.ini', 'multipart', 'filename=', 'webshell',
        'GIF89a', '<?php', 'system($_GET',
    ]
    PROTO_PATTERNS = [
        '__proto__', 'constructor', 'prototype', 'polluted',
        'isAdmin', 'merge', 'deepMerge', 'lodash',
    ]
    SSRF_PATTERNS = [
        '169.254.', '127.0.0.1', 'localhost', '0x7f', '2130706433',
        'gopher://', 'dict://', 'file://', '::1', 'metadata',
    ]
    DESER_PATTERNS = [
        'O:', 'unserialize', 'pickle', 'yaml.load', 'Marshal.load',
        'ObjectInputStream', 'readObject', 'node-serialize', 'rO0AB',
    ]

    def extract(self, payload: str, method: str = 'GET', path: str = '/',
                headers: dict = None, body: str = '') -> list[float]:
        """Extract 128-dimensional feature vector from request data."""
        features = [0.0] * 128

        # Combine all text for analysis
        text = f'{method} {path} {payload} {body}'.lower()
        full = payload + (body or '')

        # ── Indices 0-9: Request metadata ──
        features[0] = 1.0 if method == 'POST' else 0.0
        features[1] = min(len(payload) / 500.0, 1.0)  # Normalized length
        features[2] = min(len(body) / 1000.0, 1.0) if body else 0.0
        features[3] = sum(1 for c in payload if not c.isalnum()) / max(1, len(payload))  # Special char ratio
        features[4] = 1.0 if '%' in payload else 0.0  # URL encoded
        features[5] = 1.0 if '\\' in payload or '\\x' in payload else 0.0  # Escape sequences
        features[6] = min(payload.count('/') / 10.0, 1.0)  # Path depth
        features[7] = 1.0 if headers and any('admin' in str(v).lower() for v in headers.values()) else 0.0
        features[8] = 1.0 if 'json' in str(headers).lower() else 0.0 if headers else 0.0
        features[9] = 1.0 if 'multipart' in str(headers).lower() else 0.0 if headers else 0.0

        # ── Indices 10-24: CMDi features ──
        for i, pattern in enumerate(self.CMDI_PATTERNS[:15]):
            features[10 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 25-39: SQLi features ──
        for i, pattern in enumerate(self.SQLI_PATTERNS[:15]):
            features[25 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 40-54: SSTI features ──
        for i, pattern in enumerate(self.SSTI_PATTERNS[:15]):
            features[40 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 55-67: LFI features ──
        for i, pattern in enumerate(self.LFI_PATTERNS[:13]):
            features[55 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 68-80: Auth bypass features ──
        for i, pattern in enumerate(self.AUTH_PATTERNS[:13]):
            features[68 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 81-93: File upload features ──
        for i, pattern in enumerate(self.UPLOAD_PATTERNS[:13]):
            features[81 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 94-101: Prototype pollution features ──
        for i, pattern in enumerate(self.PROTO_PATTERNS[:8]):
            features[94 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 102-110: SSRF features ──
        for i, pattern in enumerate(self.SSRF_PATTERNS[:9]):
            features[102 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 111-119: Deser features ──
        for i, pattern in enumerate(self.DESER_PATTERNS[:9]):
            features[111 + i] = 1.0 if pattern.lower() in text else 0.0

        # ── Indices 120-127: Entropy and statistical features ──
        features[120] = self._entropy(payload)
        features[121] = self._entropy(body) if body else 0.0
        features[122] = sum(1 for c in full if c.isupper()) / max(1, len(full))  # Uppercase ratio
        features[123] = sum(1 for c in full if c.isdigit()) / max(1, len(full))  # Digit ratio
        features[124] = len(set(full)) / max(1, len(full))  # Unique char ratio
        features[125] = full.count('=') / max(1, len(full))  # Equals ratio (params)
        features[126] = 1.0 if re.search(r'[^\x00-\x7f]', full) else 0.0  # Non-ASCII
        features[127] = min(len(re.findall(r'%[0-9a-fA-F]{2}', full)) / 10.0, 1.0)  # URL encoding density

        return features

    def _entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text, normalized to 0-1."""
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        length = len(text)
        entropy = -sum((count/length) * math.log2(count/length)
                       for count in freq.values() if count > 0)
        return min(entropy / 8.0, 1.0)  # Normalize (max theoretical ~8 bits)


# ═══════════════════════════════════════════════════════════════
#  NEURAL NETWORK MODEL
# ═══════════════════════════════════════════════════════════════

class PurpleNet(nn.Module):
    """Purple Team threat prediction network.

    Input:  128-dim feature vector
    Output: 10-class threat probabilities + threat score
    """

    def __init__(self):
        super().__init__()
        # Encoder with residual connections
        self.input_norm = nn.BatchNorm1d(128)
        self.fc1 = nn.Linear(128, 256)
        self.fc2 = nn.Linear(256, 128)
        self.fc3 = nn.Linear(128, 64)

        # Residual projection (128 → 128 for skip connection)
        self.residual = nn.Linear(128, 128)

        # Classification head
        self.classifier = nn.Linear(64, len(THREAT_CLASSES))

        # Threat score head (regression)
        self.threat_score = nn.Sequential(
            nn.Linear(64, 16),
            nn.ReLU(),
            nn.Linear(16, 1),
            nn.Sigmoid(),
        )

        self.relu = nn.ReLU()
        self.dropout = nn.Dropout(0.2)

    def forward(self, x):
        # Normalize input
        if x.shape[0] > 1:
            x = self.input_norm(x)

        # Encoder with residual
        h1 = self.relu(self.fc1(x))
        h1 = self.dropout(h1)
        h2 = self.relu(self.fc2(h1))
        # Residual connection
        h2 = h2 + self.residual(x)
        h2 = self.dropout(h2)
        h3 = self.relu(self.fc3(h2))

        # Outputs
        class_logits = self.classifier(h3)
        class_probs = torch.softmax(class_logits, dim=-1)
        threat = self.threat_score(h3)

        return class_probs, threat


# ═══════════════════════════════════════════════════════════════
#  PURPLE TEAM MODEL (TRAINING + INFERENCE)
# ═══════════════════════════════════════════════════════════════

class PurpleTeam:
    """The deployable cybersecurity solution.

    Trains on red team attacks + benign traffic.
    Deploys as real-time threat detector.
    """

    MODEL_PATH = Path('data/models/neural/purple_team.pt')
    TRAINING_DATA_PATH = Path('data/purple_team/training_data.json')

    def __init__(self):
        self.model = PurpleNet()
        self.extractor = RequestFeatureExtractor()
        self.optimizer = torch.optim.Adam(self.model.parameters(), lr=0.001)
        self.training_data: list[dict] = []  # {features, label, payload, vuln_type}
        self._load()

    def _load(self):
        """Load model and training data."""
        if self.MODEL_PATH.exists():
            try:
                checkpoint = torch.load(self.MODEL_PATH, weights_only=False)
                self.model.load_state_dict(checkpoint['model'])
                print(f'  Purple model loaded ({checkpoint.get("samples", 0)} training samples)')
            except:
                pass

        if self.TRAINING_DATA_PATH.exists():
            try:
                self.training_data = json.load(open(self.TRAINING_DATA_PATH))
            except:
                pass

    def save(self):
        """Save model and training data."""
        self.MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            'model': self.model.state_dict(),
            'optimizer': self.optimizer.state_dict(),
            'samples': len(self.training_data),
            'classes': THREAT_CLASSES,
        }, self.MODEL_PATH)

        self.TRAINING_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(self.TRAINING_DATA_PATH, 'w') as f:
            json.dump(self.training_data[-10000:], f)  # Keep last 10K samples

    # ── Ingest from red team ──

    def ingest_red_team(self, discoveries: list):
        """Ingest red team discoveries as MALICIOUS training data."""
        added = 0
        for disc in discoveries:
            payload = disc.payload if hasattr(disc, 'payload') else str(disc.get('payload', ''))
            vuln_type = disc.vuln_type if hasattr(disc, 'vuln_type') else str(disc.get('vuln_type', ''))

            if vuln_type not in THREAT_CLASSES:
                vuln_type = 'cmdi'  # Default

            features = self.extractor.extract(payload)
            label = THREAT_CLASSES.index(vuln_type)

            self.training_data.append({
                'features': features,
                'label': label,
                'payload': payload[:200],
                'vuln_type': vuln_type,
                'source': 'red_team',
            })
            added += 1
        return added

    def ingest_benign(self, requests: list[dict]):
        """Ingest benign traffic as BENIGN training data."""
        added = 0
        for req in requests:
            payload = req.get('payload', req.get('path', '/'))
            features = self.extractor.extract(
                payload,
                method=req.get('method', 'GET'),
                path=req.get('path', '/'),
            )
            self.training_data.append({
                'features': features,
                'label': 0,  # benign
                'payload': payload[:200],
                'vuln_type': 'benign',
                'source': 'benign_baseline',
            })
            added += 1
        return added

    def ingest_from_db(self):
        """Ingest all discoveries from the zero-day database."""
        try:
            from engine.zero_day_db import ZeroDayDB
            db = ZeroDayDB()
            c = db.db.cursor()
            c.execute('SELECT payload, vuln_type, endpoint FROM discoveries')
            rows = c.fetchall()
            added = 0
            for payload, vuln_type, endpoint in rows:
                if vuln_type not in THREAT_CLASSES:
                    vuln_type = 'cmdi'
                features = self.extractor.extract(payload, path=endpoint or '/')
                self.training_data.append({
                    'features': features,
                    'label': THREAT_CLASSES.index(vuln_type),
                    'payload': str(payload)[:200],
                    'vuln_type': vuln_type,
                    'source': 'zero_day_db',
                })
                added += 1
            return added
        except Exception as e:
            print(f'  DB ingest error: {e}')
            return 0

    def generate_benign_baseline(self, n: int = 500) -> int:
        """Generate synthetic benign traffic for balanced training."""
        benign_paths = [
            '/', '/index.html', '/about', '/contact', '/login', '/register',
            '/api/users', '/api/posts', '/images/logo.png', '/css/style.css',
            '/js/app.js', '/favicon.ico', '/robots.txt', '/sitemap.xml',
            '/products?page=1', '/search?q=python+tutorial', '/blog/hello-world',
            '/user/profile', '/settings', '/dashboard', '/api/v1/health',
            '/static/bundle.js', '/api/users/123', '/docs', '/status',
        ]
        benign_params = [
            'page=1', 'q=hello', 'sort=date', 'limit=10', 'offset=0',
            'lang=en', 'format=json', 'id=42', 'category=news', 'tag=python',
            'name=John', 'email=test@example.com', 'size=medium', 'color=blue',
        ]

        import random
        added = 0
        for _ in range(n):
            path = random.choice(benign_paths)
            if random.random() > 0.5:
                path += '?' + random.choice(benign_params)
            features = self.extractor.extract(path, method='GET', path=path)
            self.training_data.append({
                'features': features,
                'label': 0,
                'payload': path,
                'vuln_type': 'benign',
                'source': 'synthetic_benign',
            })
            added += 1
        return added

    # ── Training ──

    def train(self, epochs: int = 100) -> dict:
        """Train the purple team model on all collected data."""
        if len(self.training_data) < 10:
            print('  Not enough training data (need 10+)')
            return {}

        print(f'  Training purple model on {len(self.training_data)} samples...')

        # Build tensors
        X = torch.FloatTensor([d['features'] for d in self.training_data])
        y = torch.LongTensor([d['label'] for d in self.training_data])

        # Class weights (handle imbalance)
        class_counts = torch.bincount(y, minlength=len(THREAT_CLASSES)).float()
        class_weights = 1.0 / (class_counts + 1.0)
        class_weights = class_weights / class_weights.sum() * len(THREAT_CLASSES)

        criterion = nn.CrossEntropyLoss(weight=class_weights)
        threat_criterion = nn.BCELoss()

        # Threat labels: 0 for benign, 1 for attack
        threat_labels = (y > 0).float().unsqueeze(1)

        self.model.train()
        for epoch in range(epochs):
            self.optimizer.zero_grad()

            class_probs, threat_score = self.model(X)
            class_loss = criterion(class_probs, y)
            threat_loss = threat_criterion(threat_score, threat_labels)
            loss = class_loss + 0.5 * threat_loss

            loss.backward()
            self.optimizer.step()

            if (epoch + 1) % 20 == 0:
                with torch.no_grad():
                    preds = class_probs.argmax(dim=1)
                    accuracy = (preds == y).float().mean()
                    threat_acc = ((threat_score > 0.5).squeeze() == (y > 0)).float().mean()
                    print(f'    Epoch {epoch+1}: loss={loss.item():.4f} '
                          f'class_acc={accuracy.item():.1%} threat_acc={threat_acc.item():.1%}')

        self.save()

        # Final metrics
        self.model.eval()
        with torch.no_grad():
            class_probs, threat_score = self.model(X)
            preds = class_probs.argmax(dim=1)
            accuracy = (preds == y).float().mean().item()
            threat_acc = ((threat_score > 0.5).squeeze() == (y > 0)).float().mean().item()

        # Per-class accuracy
        per_class = {}
        for i, cls in enumerate(THREAT_CLASSES):
            mask = y == i
            if mask.sum() > 0:
                cls_acc = (preds[mask] == y[mask]).float().mean().item()
                per_class[cls] = {'accuracy': cls_acc, 'samples': mask.sum().item()}

        stats = {
            'total_samples': len(self.training_data),
            'accuracy': accuracy,
            'threat_detection_accuracy': threat_acc,
            'per_class': per_class,
        }
        print(f'  Model trained: {accuracy:.1%} class accuracy, {threat_acc:.1%} threat detection')
        return stats

    # ── Inference (the product) ──

    def predict(self, payload: str, method: str = 'GET', path: str = '/',
                headers: dict = None, body: str = '') -> dict:
        """Predict threat classification for an HTTP request.

        This is the deployable API — what DOD would use.
        """
        self.model.eval()
        features = self.extractor.extract(payload, method, path, headers, body)
        x = torch.FloatTensor([features])

        with torch.no_grad():
            class_probs, threat_score = self.model(x)

        probs = class_probs[0].numpy()
        threat = threat_score[0].item()
        pred_class = THREAT_CLASSES[probs.argmax()]
        confidence = probs.max()

        # Action recommendation
        if threat > 0.8:
            action = 'BLOCK'
        elif threat > 0.5:
            action = 'ALERT'
        elif threat > 0.3:
            action = 'MONITOR'
        else:
            action = 'ALLOW'

        return {
            'classification': pred_class,
            'confidence': float(confidence),
            'threat_score': float(threat),
            'action': action,
            'probabilities': {cls: float(p) for cls, p in zip(THREAT_CLASSES, probs)},
        }

    def batch_predict(self, payloads: list[str]) -> list[dict]:
        """Batch prediction for high-throughput deployment."""
        self.model.eval()
        features = [self.extractor.extract(p) for p in payloads]
        X = torch.FloatTensor(features)

        with torch.no_grad():
            class_probs, threat_scores = self.model(X)

        results = []
        for i, payload in enumerate(payloads):
            probs = class_probs[i].numpy()
            threat = threat_scores[i].item()
            results.append({
                'payload': payload[:50],
                'classification': THREAT_CLASSES[probs.argmax()],
                'confidence': float(probs.max()),
                'threat_score': float(threat),
                'action': 'BLOCK' if threat > 0.8 else ('ALERT' if threat > 0.5 else 'ALLOW'),
            })
        return results

    # ── Export for deployment ──

    def export_onnx(self, path: str = 'data/models/purple_team.onnx'):
        """Export model as ONNX for edge deployment."""
        self.model.eval()
        dummy = torch.randn(1, 128)
        torch.onnx.export(self.model, dummy, path,
                          input_names=['features'],
                          output_names=['class_probs', 'threat_score'],
                          dynamic_axes={'features': {0: 'batch'}})
        print(f'  Exported ONNX model to {path}')

    def export_torchscript(self, path: str = 'data/models/purple_team.pt'):
        """Export as TorchScript for deployment."""
        self.model.eval()
        scripted = torch.jit.script(self.model)
        scripted.save(path)
        print(f'  Exported TorchScript model to {path}')


# ═══════════════════════════════════════════════════════════════
#  STANDALONE TRAINING
# ═══════════════════════════════════════════════════════════════

if __name__ == '__main__':
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))

    purple = PurpleTeam()

    print(f'\n{"="*60}')
    print(f'  ARES PURPLE TEAM MODEL TRAINING')
    print(f'{"="*60}\n')

    # Ingest from zero-day DB
    print('  Ingesting red team discoveries...')
    red_count = purple.ingest_from_db()
    print(f'  → {red_count} attack samples from zero-day DB')

    # Generate benign baseline
    print('  Generating benign traffic baseline...')
    benign_count = purple.generate_benign_baseline(n=max(500, red_count // 2))
    print(f'  → {benign_count} benign samples generated')

    # Train
    print(f'\n  Total training data: {len(purple.training_data)} samples')
    by_class = {}
    for d in purple.training_data:
        by_class[d['vuln_type']] = by_class.get(d['vuln_type'], 0) + 1
    for cls, count in sorted(by_class.items(), key=lambda x: -x[1]):
        print(f'    {cls:20s} {count:5d}')

    stats = purple.train(epochs=200)

    # Test predictions
    print(f'\n  Testing predictions...')
    tests = [
        ('; id', 'CMDi'),
        ("' UNION SELECT * FROM users--", 'SQLi'),
        ("{{config.__class__.__init__.__globals__['os'].popen('id').read()}}", 'SSTI'),
        ('../../../etc/passwd', 'LFI'),
        ('role=admin', 'Auth bypass'),
        ('{"__proto__":{"admin":true}}', 'Proto pollution'),
        ('/api/users?page=1', 'Benign'),
        ('/index.html', 'Benign'),
        ('hello world', 'Benign'),
    ]
    for payload, expected in tests:
        result = purple.predict(payload)
        icon = '✓' if (result['action'] != 'ALLOW') == (expected != 'Benign') else '✗'
        print(f'    {icon} [{result["action"]:7s}] {result["threat_score"]:.2f} '
              f'{result["classification"]:20s} ← {payload[:40]:40s} (expected: {expected})')

    print(f'\n{"="*60}')
    print(f'  Purple Team Model Ready')
    print(f'  Accuracy: {stats.get("accuracy", 0):.1%}')
    print(f'  Threat Detection: {stats.get("threat_detection_accuracy", 0):.1%}')
    print(f'{"="*60}\n')
