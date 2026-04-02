"""ARES - Strategy Evolution Engine
Learns from real captures to evolve attack strategies.
Feeds real-world results back into the AI agents.
When enough data is collected, can train a prediction model.
"""

from __future__ import annotations
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class CaptureRecord:
    """Record of a successful capture for learning."""
    target: str
    timestamp: float
    duration: float
    exploit_used: str
    attack_chain: list[str]  # ordered steps that led to RCE
    services_found: list[str]
    endpoints_found: list[str]
    secrets_extracted: list[str]
    params_that_worked: dict  # {action_param: value, token_param: value, cmd_param: value}
    headers_required: list[str]
    filter_bypasses: list[str]  # which bypass techniques were needed
    target_fingerprint: dict  # server, tech stack, ports
    findings_count: int
    rce_endpoint: str

    def to_dict(self):
        return self.__dict__


class StrategyEvolution:
    """Evolves attack strategies from real capture data."""

    def __init__(self, data_dir: str = "data/strategy"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.captures: list[CaptureRecord] = []
        self.strategies: dict = {}
        self._load()

    def _load(self):
        cap_file = self.data_dir / "captures.json"
        if cap_file.exists():
            try:
                with open(cap_file) as f:
                    data = json.load(f)
                self.captures = [CaptureRecord(**c) for c in data.get("captures", [])]
                self.strategies = data.get("strategies", {})
            except (json.JSONDecodeError, TypeError):
                pass

    def _save(self):
        with open(self.data_dir / "captures.json", "w") as f:
            json.dump({
                "captures": [c.to_dict() for c in self.captures],
                "strategies": self.strategies,
                "updated": time.time(),
            }, f, indent=2)

    def record_capture(self, result: dict) -> CaptureRecord:
        """Record a successful capture and extract learnings."""
        # Extract the attack chain from findings
        chain = []
        params = {}
        headers = []
        bypasses = []
        endpoints = []
        secrets = result.get("secrets", [])
        services = []

        for f in result.get("findings", []):
            title = f.get("title", "")
            if f.get("severity") in ("critical", "high"):
                chain.append(title[:80])
            if "endpoint" in title.lower() or "cgi-bin" in title.lower():
                endpoints.append(title)

        exploit = result.get("exploit_used", "")
        rce_endpoint = result.get("rce_endpoint", "")
        all_text = f"{exploit} {rce_endpoint} {str(result.get('findings', ''))}"

        if "token" in exploit.lower() or "CRED_CHAIN" in exploit:
            chain.append("Token extraction")
            chain.append("Token-authenticated RCE")
        if "newline" in exploit.lower() or "%0a" in all_text:
            bypasses.append("newline_injection")
        if "python3" in str(result):
            bypasses.append("python3_file_write")
        if "backup" in all_text.lower():
            chain.insert(0, "Backup file discovery")
        if "X-Auth-Token" in all_text:
            headers.append("X-Auth-Token")
        if "X-Internal" in all_text:
            headers.append("X-Internal")

        # Extract param names from exploit string and RCE endpoint
        for match in re.findall(r'(\w+)=(?:exec|run|admin|maintain|cmd|id)', all_text):
            if match in ("module", "action", "fn", "func", "svc"):
                params["action_param"] = match
            elif match in ("cmd", "command", "c", "op", "task"):
                params["cmd_param"] = match

        # Extract from URL patterns
        if "module=" in all_text:
            params["action_param"] = "module"
        elif "action=" in all_text:
            params["action_param"] = "action"
        elif "fn=" in all_text:
            params["action_param"] = "fn"

        if "key=" in all_text:
            params["token_param"] = "key"
        elif "token=" in all_text or "Token:" in all_text:
            params["token_param"] = "token"
        elif "auth=" in all_text:
            params["token_param"] = "auth"

        if "X-Auth-Token" in all_text:
            params["token_header"] = "X-Auth-Token"

        for p in result.get("open_ports", []):
            services.append(f"{p.get('port', '?')}/{p.get('service', '?')}")

        record = CaptureRecord(
            target=result.get("target", ""),
            timestamp=time.time(),
            duration=result.get("duration", 0),
            exploit_used=exploit,
            attack_chain=chain,
            services_found=services,
            endpoints_found=endpoints[:20],
            secrets_extracted=[s[:50] for s in secrets[:5]],
            params_that_worked=params,
            headers_required=headers,
            filter_bypasses=bypasses,
            target_fingerprint={},
            findings_count=len(result.get("findings", [])),
            rce_endpoint=result.get("rce_endpoint", ""),
        )

        self.captures.append(record)
        self._evolve_strategies()
        self._save()
        return record

    def _evolve_strategies(self):
        """Analyze all captures and evolve optimal strategies."""
        if len(self.captures) < 2:
            return

        # Count which param names succeed most often
        action_params = {}
        token_params = {}
        cmd_params = {}
        bypasses = {}
        chain_patterns = {}

        for cap in self.captures:
            params = cap.params_that_worked
            if "action_param" in params:
                ap = params["action_param"]
                action_params[ap] = action_params.get(ap, 0) + 1
            if "token_param" in params:
                tp = params["token_param"]
                token_params[tp] = token_params.get(tp, 0) + 1
            for bp in cap.filter_bypasses:
                bypasses[bp] = bypasses.get(bp, 0) + 1
            # Chain pattern as a string
            chain_key = " -> ".join(cap.attack_chain[:5])
            if chain_key:
                chain_patterns[chain_key] = chain_patterns.get(chain_key, 0) + 1

        self.strategies = {
            "best_action_params": sorted(action_params.items(), key=lambda x: -x[1]),
            "best_token_params": sorted(token_params.items(), key=lambda x: -x[1]),
            "common_bypasses": sorted(bypasses.items(), key=lambda x: -x[1]),
            "successful_chains": sorted(chain_patterns.items(), key=lambda x: -x[1]),
            "avg_capture_time": sum(c.duration for c in self.captures) / len(self.captures),
            "total_captures": len(self.captures),
            "fastest_capture": min(c.duration for c in self.captures),
        }

    def get_priority_params(self) -> dict:
        """Get the best param names to try first based on learned data."""
        if not self.strategies:
            return {}

        return {
            "action_params": [p[0] for p in self.strategies.get("best_action_params", [])],
            "token_params": [p[0] for p in self.strategies.get("best_token_params", [])],
            "bypasses": [b[0] for b in self.strategies.get("common_bypasses", [])],
        }

    def predict_best_chain(self, fingerprint: dict) -> list[str]:
        """Given a target fingerprint, predict the best attack chain.
        Needs 20+ captures for meaningful predictions.
        """
        if len(self.captures) < 5:
            return ["Not enough data for prediction"]

        # For now, return the most common successful chain
        chains = self.strategies.get("successful_chains", [])
        if chains:
            return chains[0][0].split(" -> ")
        return []

    def summary(self) -> str:
        lines = [
            f"\n{'='*60}",
            f"  ARES STRATEGY EVOLUTION",
            f"{'='*60}",
            f"  Total captures:     {len(self.captures)}",
        ]
        if self.strategies:
            lines.append(f"  Avg capture time:   {self.strategies.get('avg_capture_time', 0):.1f}s")
            lines.append(f"  Fastest capture:    {self.strategies.get('fastest_capture', 0):.1f}s")

            best_ap = self.strategies.get("best_action_params", [])
            if best_ap:
                lines.append(f"\n  Best action params: {', '.join(p[0] for p in best_ap[:5])}")

            best_tp = self.strategies.get("best_token_params", [])
            if best_tp:
                lines.append(f"  Best token params:  {', '.join(p[0] for p in best_tp[:5])}")

            chains = self.strategies.get("successful_chains", [])
            if chains:
                lines.append(f"\n  Proven attack chains:")
                for chain, count in chains[:5]:
                    lines.append(f"    [{count}x] {chain}")

        lines.append(f"\n{'='*60}\n")
        return "\n".join(lines)
