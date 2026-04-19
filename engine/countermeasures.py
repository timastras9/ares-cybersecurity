#!/usr/bin/env python3
"""NEMESIS Countermeasure Engine.

Applies containment actions only to explicitly authorized lab targets.
Supported backends:
  - Docker containers you own locally
  - AWS EC2 instances/security groups you own

Modes:
  - off: no action
  - dry-run: log exact commands without executing
  - enforce: execute the allowlisted containment actions
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DEFAULT_CONFIG = Path("data/force_on_force/countermeasure_targets.json")
DEFAULT_EVIDENCE_DIR = Path("data/force_on_force/countermeasure_logs")


@dataclass
class CommandResult:
    argv: list[str]
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "argv": self.argv,
            "ok": self.ok,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "returncode": self.returncode,
            "skipped": self.skipped,
        }


class CountermeasureEngine:
    """Contain lab targets via allowlisted Docker/AWS actions only."""

    def __init__(self, config_path: str | Path = DEFAULT_CONFIG, mode: str | None = None):
        self.config_path = Path(config_path)
        self.config = self._load_config(self.config_path)
        self.targets = self.config.get("targets", {})
        self.enabled = bool(self.config.get("enabled", False))
        default_mode = "dry-run" if self.config.get("dry_run", True) else "enforce"
        requested_mode = mode or os.getenv("NEMESIS_COUNTERMEASURE_MODE", default_mode)
        self.mode = requested_mode if self.enabled else "off"
        self.evidence_dir = Path(self.config.get("evidence_dir", DEFAULT_EVIDENCE_DIR))
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _load_config(path: Path) -> dict[str, Any]:
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text())
        except Exception:
            return {}

    def apply(self, target_name: str, reason: str, confidence: float = 1.0,
              context: dict[str, Any] | None = None) -> dict[str, Any]:
        event = {
            "event_id": f"cm-{uuid.uuid4().hex[:10]}",
            "timestamp": time.time(),
            "target": target_name,
            "reason": reason,
            "confidence": round(confidence, 3),
            "mode": self.mode,
            "context": context or {},
            "authorized": False,
            "actions": [],
            "ok": False,
            "summary": "",
        }

        target_cfg = self.targets.get(target_name)
        if self.mode == "off":
            event["summary"] = "countermeasures disabled"
            self._append_event(event)
            return event
        if not target_cfg:
            event["summary"] = "target not allowlisted"
            self._append_event(event)
            return event

        event["authorized"] = True
        actions = []
        if "docker" in target_cfg:
            actions.append(self._apply_docker(target_name, target_cfg["docker"], event))
        if "aws" in target_cfg:
            actions.append(self._apply_aws(target_name, target_cfg["aws"], event))

        event["actions"] = actions
        event["ok"] = any(a.get("ok", False) for a in actions)
        if actions:
            action_summaries = ", ".join(a["summary"] for a in actions)
            event["summary"] = action_summaries
        else:
            event["summary"] = "no configured backends"

        self._append_event(event)
        return event

    def _apply_docker(self, target_name: str, cfg: dict[str, Any],
                      event: dict[str, Any]) -> dict[str, Any]:
        container = cfg.get("container")
        network = cfg.get("disconnect_network")
        capture_logs_tail = int(cfg.get("capture_logs_tail", 200))
        pause_container = bool(cfg.get("pause", True))
        stop_container = bool(cfg.get("stop", False))

        commands: list[CommandResult] = []
        if not container:
            return {"backend": "docker", "ok": False, "summary": "docker target missing container", "commands": []}

        evidence_prefix = self.evidence_dir / f"{target_name.lower()}_{int(event['timestamp'])}"
        commands.append(self._run(
            ["docker", "inspect", container],
            stdout_path=evidence_prefix.with_suffix(".inspect.json"),
        ))
        commands.append(self._run(
            ["docker", "logs", f"--tail={capture_logs_tail}", container],
            stdout_path=evidence_prefix.with_suffix(".logs.txt"),
        ))
        if network:
            commands.append(self._run(["docker", "network", "disconnect", "-f", network, container]))
        if pause_container:
            commands.append(self._run(["docker", "pause", container]))
        if stop_container:
            commands.append(self._run(["docker", "stop", container]))

        ok = any(cmd.ok for cmd in commands if not cmd.skipped)
        summary_bits = [f"docker:{container}"]
        if network:
            summary_bits.append(f"disconnect={network}")
        if pause_container:
            summary_bits.append("paused")
        if stop_container:
            summary_bits.append("stopped")
        return {
            "backend": "docker",
            "ok": ok or self.mode == "dry-run",
            "summary": " ".join(summary_bits),
            "commands": [cmd.to_dict() for cmd in commands],
        }

    def _apply_aws(self, target_name: str, cfg: dict[str, Any],
                   event: dict[str, Any]) -> dict[str, Any]:
        instance_id = cfg.get("instance_id")
        region = cfg.get("region", self.config.get("aws_region", "us-east-1"))
        quarantine_sg = cfg.get("quarantine_security_group")
        stop_instance = bool(cfg.get("stop_instance", False))
        tag_key = cfg.get("tag_key", "NemesisQuarantine")
        tag_value = cfg.get("tag_value", f"{target_name}-{int(event['timestamp'])}")

        commands: list[CommandResult] = []
        if not instance_id or not quarantine_sg:
            return {"backend": "aws", "ok": False, "summary": "aws target missing instance/quarantine SG", "commands": []}

        describe_path = self.evidence_dir / f"{target_name.lower()}_{int(event['timestamp'])}.aws.json"
        commands.append(self._run(
            ["aws", "ec2", "describe-instances", "--instance-ids", instance_id, "--region", region],
            stdout_path=describe_path,
        ))
        commands.append(self._run([
            "aws", "ec2", "modify-instance-attribute",
            "--instance-id", instance_id,
            "--groups", quarantine_sg,
            "--region", region,
        ]))
        commands.append(self._run([
            "aws", "ec2", "create-tags",
            "--resources", instance_id,
            "--tags", f"Key={tag_key},Value={tag_value}",
            "--region", region,
        ]))
        if stop_instance:
            commands.append(self._run([
                "aws", "ec2", "stop-instances",
                "--instance-ids", instance_id,
                "--region", region,
            ]))

        ok = any(cmd.ok for cmd in commands if not cmd.skipped)
        summary = f"aws:{instance_id} quarantine_sg={quarantine_sg}"
        if stop_instance:
            summary += " stopped"
        return {
            "backend": "aws",
            "ok": ok or self.mode == "dry-run",
            "summary": summary,
            "commands": [cmd.to_dict() for cmd in commands],
        }

    def _run(self, argv: list[str], stdout_path: Path | None = None) -> CommandResult:
        if self.mode == "dry-run":
            return CommandResult(argv=argv, ok=True, skipped=True)

        if shutil.which(argv[0]) is None:
            return CommandResult(argv=argv, ok=False, stderr=f"{argv[0]} not found", returncode=127)

        try:
            completed = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
        except Exception as exc:
            return CommandResult(argv=argv, ok=False, stderr=str(exc), returncode=1)

        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        if stdout_path:
            stdout_path.parent.mkdir(parents=True, exist_ok=True)
            stdout_path.write_text(stdout)

        return CommandResult(
            argv=argv,
            ok=completed.returncode == 0,
            stdout=stdout[:2000],
            stderr=stderr[:2000],
            returncode=completed.returncode,
        )

    def _append_event(self, event: dict[str, Any]) -> None:
        log_path = self.evidence_dir / "countermeasure_events.jsonl"
        with log_path.open("a") as fh:
            fh.write(json.dumps(event) + "\n")


if __name__ == "__main__":
    engine = CountermeasureEngine()
    print(json.dumps({
        "config_path": str(engine.config_path),
        "mode": engine.mode,
        "enabled": engine.enabled,
        "targets": sorted(engine.targets.keys()),
    }, indent=2))
