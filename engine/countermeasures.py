#!/usr/bin/env python3
"""NEMESIS Countermeasures — lockout attackers on your own infrastructure.

Two layers:
  - Low-level primitives (docker_lockout, lockout_attacker, ...) for
    direct "just-works" use from scripts.
  - CountermeasureEngine: policy-gated, config-driven engine with
    authorization checks, dry-run planning, and evidence logging.
    This is the path used for audited, production-grade actions.
"""

import json
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


def docker_lockout(container_name):
    """Install iptables DROP rule on a Docker container."""
    try:
        result = subprocess.run(
            ['docker', 'exec', container_name, 'iptables', '-A', 'INPUT', '-j', 'DROP'],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return True, f'iptables DROP installed on {container_name}'
        else:
            return False, f'iptables failed: {result.stderr[:100]}'
    except Exception as e:
        return False, str(e)


def docker_restart(container_name):
    """Restart a Docker container (clears iptables)."""
    try:
        subprocess.run(['docker', 'restart', container_name],
                       capture_output=True, timeout=30)
        return True
    except:
        return False


def docker_kill(container_name):
    """Force kill a Docker container."""
    try:
        subprocess.run(['docker', 'rm', '-f', container_name],
                       capture_output=True, timeout=10)
        return True
    except:
        return False


def lockout_attacker(attacker_name, method='docker'):
    """Lockout an attacker. Returns (success, message)."""
    containers = {
        'ALPHA': 'ares-red',
        'BRAVO': 'ares-red-bravo',
        'CHARLIE': 'ares-red-charlie',
    }

    container = containers.get(attacker_name)
    if not container:
        return False, f'Unknown attacker: {attacker_name}'

    if method == 'docker':
        return docker_lockout(container)
    elif method == 'kill':
        ok = docker_kill(container)
        return ok, f'{container} killed' if ok else f'Failed to kill {container}'
    else:
        return False, f'Unknown method: {method}'


def reset_attacker(attacker_name):
    """Reset a locked attacker (restart container)."""
    containers = {
        'ALPHA': 'ares-red',
        'BRAVO': 'ares-red-bravo',
        'CHARLIE': 'ares-red-charlie',
    }
    container = containers.get(attacker_name)
    if container:
        return docker_restart(container)
    return False


class CountermeasureEngine:
    """Authorized, policy-gated countermeasure engine.

    Loads a JSON config defining per-target countermeasure backends
    (docker, aws). Only applies countermeasures when authorized by the
    ``enabled`` flag and a confidence threshold. Supports ``dry_run``
    mode for planning without execution, and writes an evidence JSON
    artifact for every application attempt (authorized or not).

    Config schema:
        {
          "enabled": bool,
          "dry_run": bool,
          "evidence_dir": str,
          "confidence_threshold": float,        # optional (default 0.90)
          "targets": {
            "ALPHA": {
              "docker": {"container": "...", "disconnect_network": "...", "pause": bool},
              "aws":    {"instance_id": "...", "region": "...", "quarantine_security_group": "..."}
            }, ...
          }
        }
    """

    DEFAULT_CONFIDENCE_THRESHOLD = 0.90

    def __init__(self, config_path, confidence_threshold=None):
        self.config_path = Path(config_path)
        with open(self.config_path) as f:
            self.config = json.load(f)
        self.enabled = bool(self.config.get('enabled', False))
        self.dry_run = bool(self.config.get('dry_run', True))
        self.evidence_dir = Path(self.config.get('evidence_dir', 'data/countermeasure_evidence'))
        self.targets = self.config.get('targets', {}) or {}
        self.confidence_threshold = (
            confidence_threshold
            if confidence_threshold is not None
            else float(self.config.get('confidence_threshold', self.DEFAULT_CONFIDENCE_THRESHOLD))
        )

    def apply(self, target_name, reason, confidence):
        """Apply countermeasures to a target.

        Returns a report dict with at minimum:
            authorized (bool), ok (bool), target, reason, confidence,
            dry_run, actions (list of {backend, status, ...}),
            evidence_path (where the report was written).
        """
        report = {
            'id': str(uuid.uuid4()),
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'target': target_name,
            'reason': reason,
            'confidence': float(confidence),
            'dry_run': self.dry_run,
            'authorized': False,
            'ok': False,
            'actions': [],
        }

        if not self.enabled:
            report['reason_denied'] = 'countermeasures disabled in config'
            self._write_evidence(report)
            return report

        if float(confidence) < self.confidence_threshold:
            report['reason_denied'] = (
                f'confidence {confidence} below threshold {self.confidence_threshold}'
            )
            self._write_evidence(report)
            return report

        target_config = self.targets.get(target_name)
        if not target_config:
            report['reason_denied'] = f'target {target_name!r} not configured'
            self._write_evidence(report)
            return report

        report['authorized'] = True

        if 'docker' in target_config:
            report['actions'].append(self._run_docker(target_config['docker']))
        if 'aws' in target_config:
            report['actions'].append(self._run_aws(target_config['aws']))

        report['ok'] = bool(report['actions']) and all(
            a.get('status') in ('planned', 'executed') for a in report['actions']
        )
        self._write_evidence(report)
        return report

    def _run_docker(self, docker_config):
        container = docker_config.get('container')
        action = {
            'backend': 'docker',
            'container': container,
            'disconnect_network': docker_config.get('disconnect_network'),
            'pause': bool(docker_config.get('pause', False)),
        }
        if self.dry_run:
            action['status'] = 'planned'
            action['detail'] = (
                'dry-run: would install iptables DROP, disconnect network, pause container'
            )
            return action
        try:
            ok, msg = docker_lockout(container)
            if ok and docker_config.get('disconnect_network'):
                subprocess.run(
                    ['docker', 'network', 'disconnect',
                     docker_config['disconnect_network'], container],
                    capture_output=True, timeout=10,
                )
            if ok and docker_config.get('pause'):
                subprocess.run(
                    ['docker', 'pause', container],
                    capture_output=True, timeout=10,
                )
            action['status'] = 'executed' if ok else 'failed'
            action['detail'] = msg
        except Exception as e:
            action['status'] = 'failed'
            action['detail'] = str(e)
        return action

    def _run_aws(self, aws_config):
        action = {
            'backend': 'aws',
            'instance_id': aws_config.get('instance_id'),
            'region': aws_config.get('region'),
            'quarantine_security_group': aws_config.get('quarantine_security_group'),
        }
        if self.dry_run:
            action['status'] = 'planned'
            action['detail'] = (
                'dry-run: would move instance to quarantine SG and snapshot EBS volumes'
            )
            return action
        try:
            import boto3  # type: ignore
            ec2 = boto3.client('ec2', region_name=aws_config.get('region'))
            ec2.modify_instance_attribute(
                InstanceId=aws_config.get('instance_id'),
                Groups=[aws_config.get('quarantine_security_group')],
            )
            action['status'] = 'executed'
            action['detail'] = (
                f"instance {aws_config.get('instance_id')} moved to SG "
                f"{aws_config.get('quarantine_security_group')}"
            )
        except ImportError:
            action['status'] = 'failed'
            action['detail'] = 'boto3 not installed'
        except Exception as e:
            action['status'] = 'failed'
            action['detail'] = str(e)
        return action

    def _write_evidence(self, report):
        try:
            self.evidence_dir.mkdir(parents=True, exist_ok=True)
            path = self.evidence_dir / f'countermeasure_{report["id"]}.json'
            with open(path, 'w') as f:
                json.dump(report, f, indent=2, default=str)
            report['evidence_path'] = str(path)
        except Exception as e:
            report['evidence_error'] = str(e)
