"""Red Team Coordinator — Specialist Architecture
Drop-in replacement for the legacy generalist coordinator.
Routes all attacks through the MetaCoordinator + 7 specialist agents.
The simulation engine's interface stays the same (decide/observe).
"""

from __future__ import annotations
from typing import Any, Optional

from agents.base import AgentAction, ActionResult, ActionType
from agents.red_team.meta_coordinator import MetaCoordinator

# Re-export NOISE_PROFILES for sim engine compatibility
NOISE_PROFILES = {
    ActionType.RECON_SCAN: 0.1,
    ActionType.PORT_SCAN: 0.3,
    ActionType.VULN_SCAN: 0.5,
    ActionType.EXPLOIT: 0.7,
    ActionType.BRUTE_FORCE: 0.9,
    ActionType.LATERAL_MOVE: 0.4,
    ActionType.PRIVILEGE_ESCALATE: 0.6,
    ActionType.CREDENTIAL_HARVEST: 0.3,
    ActionType.DATA_EXFILTRATE: 0.8,
    ActionType.INSTALL_BACKDOOR: 0.5,
    ActionType.C2_BEACON: 0.2,
    ActionType.PHISHING: 0.15,
}

# Kill chain phases (kept for sim engine)
KILL_CHAIN = {
    "recon": [ActionType.RECON_SCAN, ActionType.PORT_SCAN, ActionType.VULN_SCAN],
    "weaponize": [ActionType.PHISHING],
    "exploit": [ActionType.EXPLOIT, ActionType.BRUTE_FORCE],
    "install": [ActionType.INSTALL_BACKDOOR, ActionType.C2_BEACON],
    "lateral": [ActionType.LATERAL_MOVE, ActionType.CREDENTIAL_HARVEST],
    "escalate": [ActionType.PRIVILEGE_ESCALATE],
    "exfiltrate": [ActionType.DATA_EXFILTRATE],
}


class RedTeamCoordinator(MetaCoordinator):
    """Drop-in replacement using specialist architecture.

    Wraps MetaCoordinator with the same interface the simulation engine expects.
    decide() routes through MetaCoordinator -> specialist selection.
    observe() feeds back to both the acting specialist and the meta-coordinator.
    """

    def __init__(self, name: str = "RED-COORD"):
        super().__init__()
        self.name = name
        self.knowledge = {
            "discovered_nodes": {},
            "compromised_nodes": [],
            "discovered_vulns": {},
            "credentials": [],
            "backdoors": [],
            "exfiltrated_data": 0.0,
            "failed_exploits": {},
            "scan_history": [],
            "kill_chain_phase": "recon",
            "stealth_mode": False,
        }
        self.campaign_start = __import__('time').time()

    def get_state_key(self) -> str:
        """8-dimension state key for sim engine compatibility."""
        compromised = len(self.knowledge.get("compromised_nodes", []))
        discovered = len(self.knowledge.get("discovered_nodes", {}))
        phase_map = {"recon": 0, "weaponize": 1, "exploit": 2, "install": 3,
                     "lateral": 4, "escalate": 5, "exfiltrate": 6}
        phase = phase_map.get(self.knowledge.get("kill_chain_phase", "recon"), 0)
        creds = len(self.knowledge.get("credentials", []))
        return f"c{compromised}_d{discovered}_p{phase}_cr{min(creds, 5)}"

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """Decide next attack — routes through MetaCoordinator to specialists."""
        topology = environment
        self._advance_kill_chain()

        # Use MetaCoordinator's specialist routing
        action = super().decide(topology)
        return action

    def observe(self, result: ActionResult, environment: Any) -> None:
        """Process results — update knowledge base + route to specialist."""
        state_before = self.get_state_key()
        action = result.action

        # Update sim knowledge base (same as legacy)
        if action.action_type == ActionType.RECON_SCAN and result.success:
            for node_info in result.data.get("nodes_found", []):
                self.knowledge["discovered_nodes"][node_info["id"]] = node_info
            subnet = action.params.get("subnet", "")
            if subnet and subnet not in self.knowledge["scan_history"]:
                self.knowledge["scan_history"].append(subnet)

        elif action.action_type == ActionType.PORT_SCAN and result.success:
            nid = action.target_node
            if nid not in self.knowledge["discovered_nodes"]:
                self.knowledge["discovered_nodes"][nid] = {}
            self.knowledge["discovered_nodes"][nid]["ports"] = result.data.get("open_ports", [])

        elif action.action_type == ActionType.VULN_SCAN and result.success:
            nid = action.target_node
            vulns = result.data.get("vulnerabilities", [])
            self.knowledge["discovered_vulns"][nid] = vulns

        elif action.action_type == ActionType.EXPLOIT:
            if result.success:
                nid = action.target_node
                if nid not in self.knowledge["compromised_nodes"]:
                    self.knowledge["compromised_nodes"].append(nid)
            else:
                nid = action.target_node
                failed = self.knowledge["failed_exploits"].setdefault(nid, [])
                if action.target_vuln not in failed:
                    failed.append(action.target_vuln)

        elif action.action_type == ActionType.CREDENTIAL_HARVEST and result.success:
            creds = result.data.get("credentials", [])
            self.knowledge["credentials"].extend(creds)

        elif action.action_type == ActionType.INSTALL_BACKDOOR and result.success:
            self.knowledge["backdoors"].append(action.target_node)

        elif action.action_type == ActionType.DATA_EXFILTRATE and result.success:
            self.knowledge["exfiltrated_data"] += result.data.get("value", 0.0)

        elif action.action_type == ActionType.LATERAL_MOVE and result.success:
            nid = action.target_node
            if nid not in self.knowledge["compromised_nodes"]:
                self.knowledge["compromised_nodes"].append(nid)

        elif action.action_type == ActionType.PHISHING and result.success:
            nid = action.target_node
            if nid not in self.knowledge["compromised_nodes"]:
                self.knowledge["compromised_nodes"].append(nid)

        # Stealth mode adaptation
        if action.action_type in (ActionType.C2_BEACON, ActionType.LATERAL_MOVE):
            if not result.success and "isolated" in result.message.lower():
                self.knowledge["stealth_mode"] = True

        # Route observation to MetaCoordinator (which routes to specialist)
        super().observe(result, environment)

    def _advance_kill_chain(self) -> None:
        current = self.knowledge["kill_chain_phase"]
        compromised = len(self.knowledge["compromised_nodes"])
        discovered = len(self.knowledge["discovered_nodes"])

        if current == "recon" and discovered >= 3:
            self.knowledge["kill_chain_phase"] = "exploit"
        elif current == "exploit" and compromised >= 1:
            self.knowledge["kill_chain_phase"] = "install"
        elif current == "install" and len(self.knowledge["backdoors"]) >= 1:
            self.knowledge["kill_chain_phase"] = "lateral"
        elif current == "lateral" and compromised >= 3:
            self.knowledge["kill_chain_phase"] = "escalate"
        elif current == "escalate":
            self.knowledge["kill_chain_phase"] = "exfiltrate"

    def get_campaign_summary(self) -> dict:
        base = super().get_campaign_summary()
        base.update({
            "phase": self.knowledge["kill_chain_phase"],
            "nodes_discovered": len(self.knowledge["discovered_nodes"]),
            "nodes_compromised": len(self.knowledge["compromised_nodes"]),
            "vulns_found": sum(len(v) for v in self.knowledge["discovered_vulns"].values()),
            "credentials_harvested": len(self.knowledge["credentials"]),
            "backdoors_installed": len(self.knowledge["backdoors"]),
            "data_exfiltrated": round(self.knowledge["exfiltrated_data"], 2),
            "stealth_mode": self.knowledge["stealth_mode"],
        })
        return base
