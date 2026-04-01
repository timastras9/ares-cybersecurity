"""Red Team AI Coordinator - orchestrates autonomous attack campaigns."""

from __future__ import annotations
import random
import time
from typing import Any, Optional

from agents.base import AgentBase, AgentAction, ActionResult, ActionType
from network.node import NetworkNode, NodeType, ServiceState


# Noise profiles for each attack action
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

# Kill chain phases
KILL_CHAIN = {
    "recon": [ActionType.RECON_SCAN, ActionType.PORT_SCAN, ActionType.VULN_SCAN],
    "weaponize": [ActionType.PHISHING],
    "exploit": [ActionType.EXPLOIT, ActionType.BRUTE_FORCE],
    "install": [ActionType.INSTALL_BACKDOOR, ActionType.C2_BEACON],
    "lateral": [ActionType.LATERAL_MOVE, ActionType.CREDENTIAL_HARVEST],
    "escalate": [ActionType.PRIVILEGE_ESCALATE],
    "exfiltrate": [ActionType.DATA_EXFILTRATE],
}


class RedTeamCoordinator(AgentBase):
    """Autonomous red team agent that runs full attack campaigns using AI-driven decisions."""

    def __init__(self, name: str = "RED-COORD"):
        super().__init__(name, "red")
        self.knowledge = {
            "discovered_nodes": {},   # id -> partial node info
            "compromised_nodes": [],  # list of node IDs
            "discovered_vulns": {},   # node_id -> [vuln_ids]
            "credentials": [],        # harvested creds
            "backdoors": [],          # installed backdoor locations
            "exfiltrated_data": 0.0,  # total data value stolen
            "failed_exploits": {},    # node_id -> [failed vuln_ids]
            "scan_history": [],       # which subnets/nodes scanned
            "kill_chain_phase": "recon",
            "stealth_mode": False,
        }
        self.attack_plan: list[AgentAction] = []
        self.campaign_start: float = time.time()

    def get_state_key(self) -> str:
        compromised = len(self.knowledge["compromised_nodes"])
        discovered = len(self.knowledge["discovered_nodes"])
        phase_map = {"recon": 0, "weaponize": 1, "exploit": 2, "install": 3,
                     "lateral": 4, "escalate": 5, "exfiltrate": 6}
        phase = phase_map.get(self.knowledge["kill_chain_phase"], 0)
        creds = len(self.knowledge["credentials"])
        return f"c{compromised}_d{discovered}_p{phase}_cr{min(creds,5)}"

    def _advance_kill_chain(self) -> None:
        phases = list(KILL_CHAIN.keys())
        current = self.knowledge["kill_chain_phase"]
        idx = phases.index(current) if current in phases else 0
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

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """Decide next attack action based on current knowledge and Q-learning."""
        topology = environment
        self._advance_kill_chain()
        phase = self.knowledge["kill_chain_phase"]

        # Get available actions for current phase, plus always allow recon
        available = list(KILL_CHAIN.get(phase, []))
        available.extend(KILL_CHAIN["recon"])
        available = list(set(available))

        # If stealth mode, filter out high-noise actions
        if self.knowledge["stealth_mode"]:
            available = [a for a in available if NOISE_PROFILES.get(a, 0.5) < 0.6]
            if not available:
                available = [ActionType.RECON_SCAN, ActionType.C2_BEACON]

        # Q-learning action selection
        chosen_type = self.select_action_type(available)

        # Build the specific action based on type
        action = self._build_action(chosen_type, topology)
        return action

    def _build_action(self, action_type: ActionType, topology: Any) -> Optional[AgentAction]:
        """Build a concrete action with target selection."""
        nodes = topology.nodes
        compromised = self.knowledge["compromised_nodes"]
        discovered = self.knowledge["discovered_nodes"]

        if action_type == ActionType.RECON_SCAN:
            # Pick a subnet we haven't fully scanned
            subnets = list(topology.subnets.keys())
            scanned = self.knowledge["scan_history"]
            unscanned = [s for s in subnets if s not in scanned]
            target_subnet = random.choice(unscanned) if unscanned else random.choice(subnets)
            return AgentAction(action_type, params={"subnet": target_subnet})

        elif action_type == ActionType.PORT_SCAN:
            target = self._pick_target(nodes, discovered, compromised, prefer_undiscovered=True)
            if target:
                return AgentAction(action_type, target_node=target.id)

        elif action_type == ActionType.VULN_SCAN:
            target = self._pick_target(nodes, discovered, compromised, prefer_undiscovered=False)
            if target:
                return AgentAction(action_type, target_node=target.id)

        elif action_type == ActionType.EXPLOIT:
            return self._build_exploit_action(nodes, discovered, compromised)

        elif action_type == ActionType.BRUTE_FORCE:
            target = self._pick_target(nodes, discovered, compromised, prefer_undiscovered=False)
            if target:
                ssh_svc = next((s for s in target.services if s.name == "OpenSSH"), None)
                svc_name = ssh_svc.name if ssh_svc else (target.services[0].name if target.services else "")
                return AgentAction(action_type, target_node=target.id, target_service=svc_name)

        elif action_type == ActionType.LATERAL_MOVE:
            if compromised:
                source_id = random.choice(compromised)
                source = nodes.get(source_id)
                if source:
                    neighbors = topology.get_neighbors(source_id)
                    uncompromised = [n for n in neighbors if n.id not in compromised]
                    if uncompromised:
                        target = random.choice(uncompromised)
                        return AgentAction(action_type, source_node=source_id, target_node=target.id)

        elif action_type == ActionType.PRIVILEGE_ESCALATE:
            # Pick a compromised node with user-level access
            user_level = [nid for nid in compromised if nodes.get(nid) and nodes[nid].compromise_level == 1]
            if user_level:
                target_id = random.choice(user_level)
                return AgentAction(action_type, target_node=target_id)

        elif action_type == ActionType.CREDENTIAL_HARVEST:
            if compromised:
                target_id = random.choice(compromised)
                return AgentAction(action_type, target_node=target_id)

        elif action_type == ActionType.DATA_EXFILTRATE:
            # Pick highest-value compromised node
            if compromised:
                valued = [(nid, nodes[nid].data_value) for nid in compromised if nid in nodes]
                valued.sort(key=lambda x: x[1], reverse=True)
                if valued:
                    return AgentAction(action_type, target_node=valued[0][0])

        elif action_type == ActionType.INSTALL_BACKDOOR:
            if compromised:
                no_backdoor = [nid for nid in compromised if nid not in self.knowledge["backdoors"]]
                if no_backdoor:
                    return AgentAction(action_type, target_node=random.choice(no_backdoor))

        elif action_type == ActionType.C2_BEACON:
            if compromised:
                return AgentAction(action_type, target_node=random.choice(compromised))

        elif action_type == ActionType.PHISHING:
            workstations = [n for n in nodes.values()
                           if n.node_type == NodeType.WORKSTATION and n.id not in compromised]
            if workstations:
                target = random.choice(workstations)
                return AgentAction(action_type, target_node=target.id)

        # Fallback to recon
        subnets = list(topology.subnets.keys())
        return AgentAction(ActionType.RECON_SCAN, params={"subnet": random.choice(subnets)})

    def _build_exploit_action(self, nodes, discovered, compromised) -> Optional[AgentAction]:
        """Build an exploit action targeting a known vulnerability."""
        # Find nodes with discovered vulns that aren't compromised
        for node_id, info in discovered.items():
            if node_id in compromised:
                continue
            node = nodes.get(node_id)
            if not node:
                continue
            vulns = node.get_unpatched_vulns()
            failed = self.knowledge["failed_exploits"].get(node_id, [])
            exploitable = [v for v in vulns if v.id not in failed]
            if exploitable:
                # Prefer high-severity, high-complexity vulns
                exploitable.sort(key=lambda v: v.severity * v.exploit_complexity, reverse=True)
                vuln = exploitable[0]
                return AgentAction(
                    ActionType.EXPLOIT, target_node=node_id,
                    target_service=vuln.service, target_vuln=vuln.id,
                    params={"vuln_name": vuln.name, "cve": vuln.cve, "severity": vuln.severity}
                )
        # No known vulns to exploit, scan more
        return AgentAction(ActionType.VULN_SCAN,
                          target_node=random.choice(list(nodes.keys())))

    def _pick_target(self, nodes, discovered, compromised,
                     prefer_undiscovered: bool) -> Optional[NetworkNode]:
        """Smart target selection."""
        all_nodes = list(nodes.values())
        if prefer_undiscovered:
            candidates = [n for n in all_nodes if n.id not in discovered and n.id not in compromised]
        else:
            candidates = [n for n in all_nodes if n.id not in compromised]
        if not candidates:
            candidates = all_nodes
        # Weight by data value (prefer high-value targets)
        weights = [max(n.data_value, 0.1) for n in candidates]
        total = sum(weights)
        weights = [w / total for w in weights]
        return random.choices(candidates, weights=weights, k=1)[0]

    def observe(self, result: ActionResult, environment: Any) -> None:
        """Process action results and update knowledge base."""
        state_before = self.get_state_key()
        action = result.action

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

        elif action.action_type == ActionType.PRIVILEGE_ESCALATE and result.success:
            pass  # node compromise_level updated by engine

        elif action.action_type == ActionType.PHISHING and result.success:
            nid = action.target_node
            if nid not in self.knowledge["compromised_nodes"]:
                self.knowledge["compromised_nodes"].append(nid)

        # If a compromised node gets isolated, adapt
        if action.action_type in (ActionType.C2_BEACON, ActionType.LATERAL_MOVE):
            if not result.success and "isolated" in result.message.lower():
                self.knowledge["stealth_mode"] = True

        # Update Q-table
        state_after = self.get_state_key()
        self.update_q_value(state_before, action.action_type.value, result.reward, state_after)
        self.record_result(result)

    def get_campaign_summary(self) -> dict:
        return {
            "agent": self.name,
            "team": "red",
            "phase": self.knowledge["kill_chain_phase"],
            "nodes_discovered": len(self.knowledge["discovered_nodes"]),
            "nodes_compromised": len(self.knowledge["compromised_nodes"]),
            "vulns_found": sum(len(v) for v in self.knowledge["discovered_vulns"].values()),
            "credentials_harvested": len(self.knowledge["credentials"]),
            "backdoors_installed": len(self.knowledge["backdoors"]),
            "data_exfiltrated": round(self.knowledge["exfiltrated_data"], 2),
            "stealth_mode": self.knowledge["stealth_mode"],
            **self.get_stats(),
        }
