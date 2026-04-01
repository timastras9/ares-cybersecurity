"""Blue Team AI Coordinator - autonomous defense, detection, and incident response."""

from __future__ import annotations
import random
import time
from typing import Any, Optional

from agents.base import AgentBase, AgentAction, ActionResult, ActionType
from network.node import NetworkNode, NodeType, ServiceState


# Detection capabilities per action
DETECTION_CHANCE = {
    ActionType.RECON_SCAN: 0.15,
    ActionType.PORT_SCAN: 0.40,
    ActionType.VULN_SCAN: 0.55,
    ActionType.EXPLOIT: 0.60,
    ActionType.BRUTE_FORCE: 0.85,
    ActionType.LATERAL_MOVE: 0.35,
    ActionType.PRIVILEGE_ESCALATE: 0.50,
    ActionType.CREDENTIAL_HARVEST: 0.25,
    ActionType.DATA_EXFILTRATE: 0.70,
    ActionType.INSTALL_BACKDOOR: 0.40,
    ActionType.C2_BEACON: 0.30,
    ActionType.PHISHING: 0.20,
}

# Response playbooks
INCIDENT_PLAYBOOKS = {
    "reconnaissance": {
        "severity": "low",
        "actions": [ActionType.MONITOR_TRAFFIC, ActionType.DEPLOY_IDS_RULE],
    },
    "exploitation": {
        "severity": "critical",
        "actions": [ActionType.ISOLATE_NODE, ActionType.FORENSIC_CAPTURE, ActionType.PATCH_VULN],
    },
    "lateral_movement": {
        "severity": "high",
        "actions": [ActionType.ISOLATE_NODE, ActionType.BLOCK_IP, ActionType.THREAT_HUNT],
    },
    "exfiltration": {
        "severity": "critical",
        "actions": [ActionType.ISOLATE_NODE, ActionType.BLOCK_IP, ActionType.UPDATE_FIREWALL],
    },
    "persistence": {
        "severity": "high",
        "actions": [ActionType.KILL_PROCESS, ActionType.FORENSIC_CAPTURE, ActionType.RESTORE_BACKUP],
    },
}


class BlueTeamCoordinator(AgentBase):
    """Autonomous blue team agent for detection, response, and adaptive defense."""

    def __init__(self, name: str = "BLUE-COORD"):
        super().__init__(name, "blue")
        self.knowledge = {
            "active_alerts": [],          # current alerts
            "alert_history": [],          # all alerts ever
            "detected_attacks": [],       # confirmed attack actions
            "suspicious_nodes": {},       # node_id -> suspicion_score (0-1)
            "isolated_nodes": [],         # nodes we've isolated
            "patched_vulns": [],          # vulns we've patched
            "ids_rules": [],              # deployed IDS rules
            "firewall_rules": [],         # deployed firewall rules
            "forensic_captures": [],      # nodes we've captured forensics from
            "threat_intel": {},           # learned attack patterns
            "baseline_traffic": {},       # normal traffic patterns
            "incident_queue": [],         # incidents to respond to
            "blocked_ips": [],            # blocked IP addresses
            "defense_posture": "normal",  # normal, elevated, lockdown
        }
        self.detection_bonus: float = 0.0  # improves over time from IDS rules

    def get_state_key(self) -> str:
        alerts = len(self.knowledge["active_alerts"])
        suspicious = len(self.knowledge["suspicious_nodes"])
        isolated = len(self.knowledge["isolated_nodes"])
        posture_map = {"normal": 0, "elevated": 1, "lockdown": 2}
        posture = posture_map.get(self.knowledge["defense_posture"], 0)
        return f"a{alerts}_s{suspicious}_i{isolated}_p{posture}"

    def detect_attack(self, red_action: AgentAction, noise_level: float) -> Optional[dict]:
        """Attempt to detect a red team action. Returns alert dict or None."""
        base_chance = DETECTION_CHANCE.get(red_action.action_type, 0.3)
        # Boost from IDS rules
        detection_chance = min(0.95, base_chance + self.detection_bonus)
        # Noise level increases detection
        detection_chance = min(0.95, detection_chance * (0.5 + noise_level))
        # Elevated posture increases detection
        if self.knowledge["defense_posture"] == "elevated":
            detection_chance = min(0.95, detection_chance * 1.3)
        elif self.knowledge["defense_posture"] == "lockdown":
            detection_chance = min(0.98, detection_chance * 1.6)

        if random.random() < detection_chance:
            alert = {
                "id": f"ALERT-{len(self.knowledge['alert_history'])+1:04d}",
                "timestamp": time.time(),
                "action_type": red_action.action_type.value,
                "target_node": red_action.target_node,
                "source_node": red_action.source_node,
                "severity": self._classify_severity(red_action),
                "confidence": round(detection_chance, 2),
                "category": self._categorize_attack(red_action),
                "details": f"Detected {red_action.action_type.value} targeting {red_action.target_node}",
            }
            self.knowledge["active_alerts"].append(alert)
            self.knowledge["alert_history"].append(alert)
            self.knowledge["detected_attacks"].append(red_action.to_dict())

            # Update suspicion
            if red_action.target_node:
                current = self.knowledge["suspicious_nodes"].get(red_action.target_node, 0.0)
                self.knowledge["suspicious_nodes"][red_action.target_node] = min(1.0, current + 0.3)

            # Auto-escalate posture
            if len(self.knowledge["active_alerts"]) >= 5:
                self.knowledge["defense_posture"] = "lockdown"
            elif len(self.knowledge["active_alerts"]) >= 2:
                self.knowledge["defense_posture"] = "elevated"

            return alert
        return None

    def _classify_severity(self, action: AgentAction) -> str:
        critical = {ActionType.EXPLOIT, ActionType.DATA_EXFILTRATE, ActionType.PRIVILEGE_ESCALATE}
        high = {ActionType.LATERAL_MOVE, ActionType.INSTALL_BACKDOOR, ActionType.BRUTE_FORCE}
        medium = {ActionType.VULN_SCAN, ActionType.CREDENTIAL_HARVEST, ActionType.C2_BEACON}
        if action.action_type in critical:
            return "critical"
        if action.action_type in high:
            return "high"
        if action.action_type in medium:
            return "medium"
        return "low"

    def _categorize_attack(self, action: AgentAction) -> str:
        categories = {
            ActionType.RECON_SCAN: "reconnaissance",
            ActionType.PORT_SCAN: "reconnaissance",
            ActionType.VULN_SCAN: "reconnaissance",
            ActionType.EXPLOIT: "exploitation",
            ActionType.BRUTE_FORCE: "exploitation",
            ActionType.LATERAL_MOVE: "lateral_movement",
            ActionType.PRIVILEGE_ESCALATE: "exploitation",
            ActionType.CREDENTIAL_HARVEST: "lateral_movement",
            ActionType.DATA_EXFILTRATE: "exfiltration",
            ActionType.INSTALL_BACKDOOR: "persistence",
            ActionType.C2_BEACON: "persistence",
            ActionType.PHISHING: "exploitation",
        }
        return categories.get(action.action_type, "unknown")

    def decide(self, environment: Any) -> Optional[AgentAction]:
        """Decide next defensive action based on current threat landscape."""
        topology = environment

        # Priority 1: Respond to active incidents
        if self.knowledge["active_alerts"]:
            return self._respond_to_incident(topology)

        # Priority 2: Proactive threat hunting
        if self.knowledge["suspicious_nodes"]:
            return self._threat_hunt(topology)

        # Priority 3: Proactive hardening
        available = [
            ActionType.MONITOR_TRAFFIC, ActionType.ANALYZE_LOGS,
            ActionType.THREAT_HUNT, ActionType.PATCH_VULN,
            ActionType.DEPLOY_IDS_RULE, ActionType.UPDATE_FIREWALL,
            ActionType.DEPLOY_HONEYPOT,
        ]
        chosen = self.select_action_type(available)
        return self._build_defense_action(chosen, topology)

    def _respond_to_incident(self, topology: Any) -> AgentAction:
        """Execute incident response based on playbook."""
        # Get highest severity alert
        alerts = sorted(self.knowledge["active_alerts"],
                       key=lambda a: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(a["severity"], 0),
                       reverse=True)
        alert = alerts[0]
        category = alert.get("category", "reconnaissance")
        playbook = INCIDENT_PLAYBOOKS.get(category, INCIDENT_PLAYBOOKS["reconnaissance"])

        # Select action from playbook using Q-learning
        available = playbook["actions"]
        chosen = self.select_action_type(available)

        target = alert.get("target_node", "")

        if chosen == ActionType.ISOLATE_NODE:
            return AgentAction(chosen, target_node=target,
                             params={"alert_id": alert["id"], "reason": category})
        elif chosen == ActionType.BLOCK_IP:
            source = alert.get("source_node", "")
            return AgentAction(chosen, target_node=source,
                             params={"alert_id": alert["id"]})
        elif chosen == ActionType.PATCH_VULN:
            return AgentAction(chosen, target_node=target,
                             params={"alert_id": alert["id"]})
        elif chosen == ActionType.FORENSIC_CAPTURE:
            return AgentAction(chosen, target_node=target,
                             params={"alert_id": alert["id"]})
        elif chosen == ActionType.KILL_PROCESS:
            return AgentAction(chosen, target_node=target,
                             params={"alert_id": alert["id"], "process": "backdoor"})
        elif chosen == ActionType.DEPLOY_IDS_RULE:
            return AgentAction(chosen,
                             params={"pattern": alert.get("action_type", ""), "alert_id": alert["id"]})
        elif chosen == ActionType.UPDATE_FIREWALL:
            return AgentAction(chosen,
                             params={"block_category": category, "alert_id": alert["id"]})
        elif chosen == ActionType.RESTORE_BACKUP:
            return AgentAction(chosen, target_node=target,
                             params={"alert_id": alert["id"]})
        else:
            return AgentAction(ActionType.MONITOR_TRAFFIC, target_node=target)

    def _threat_hunt(self, topology: Any) -> AgentAction:
        """Proactive threat hunting on suspicious nodes."""
        suspicious = sorted(self.knowledge["suspicious_nodes"].items(),
                          key=lambda x: x[1], reverse=True)
        if suspicious:
            target_id = suspicious[0][0]
            return AgentAction(ActionType.THREAT_HUNT, target_node=target_id,
                             params={"suspicion_score": suspicious[0][1]})
        return AgentAction(ActionType.MONITOR_TRAFFIC)

    def _build_defense_action(self, action_type: ActionType, topology: Any) -> AgentAction:
        """Build proactive defense actions."""
        nodes = topology.nodes

        if action_type == ActionType.PATCH_VULN:
            # Find node with most unpatched vulns
            vuln_counts = []
            for node in nodes.values():
                vulns = node.get_unpatched_vulns()
                if vulns:
                    vuln_counts.append((node, len(vulns), max(v.severity for v in vulns)))
            if vuln_counts:
                vuln_counts.sort(key=lambda x: x[2], reverse=True)
                target = vuln_counts[0][0]
                return AgentAction(action_type, target_node=target.id)

        elif action_type == ActionType.DEPLOY_IDS_RULE:
            # Deploy rule based on learned patterns
            patterns = [a.get("action_type", "") for a in self.knowledge["detected_attacks"][-5:]]
            pattern = patterns[-1] if patterns else "port_scan"
            return AgentAction(action_type, params={"pattern": pattern})

        elif action_type == ActionType.UPDATE_FIREWALL:
            return AgentAction(action_type, params={"action": "harden"})

        elif action_type == ActionType.DEPLOY_HONEYPOT:
            subnets = list(topology.subnets.keys())
            return AgentAction(action_type, params={"subnet": random.choice(subnets)})

        elif action_type == ActionType.MONITOR_TRAFFIC:
            return AgentAction(action_type, params={"mode": "deep_inspection"})

        elif action_type == ActionType.ANALYZE_LOGS:
            return AgentAction(action_type, params={"timeframe": "last_hour"})

        elif action_type == ActionType.THREAT_HUNT:
            target = random.choice(list(nodes.values()))
            return AgentAction(action_type, target_node=target.id)

        return AgentAction(ActionType.MONITOR_TRAFFIC)

    def observe(self, result: ActionResult, environment: Any) -> None:
        """Process defense action results and learn."""
        state_before = self.get_state_key()
        action = result.action

        if action.action_type == ActionType.ISOLATE_NODE and result.success:
            if action.target_node not in self.knowledge["isolated_nodes"]:
                self.knowledge["isolated_nodes"].append(action.target_node)
            # Clear related alerts
            self.knowledge["active_alerts"] = [
                a for a in self.knowledge["active_alerts"]
                if a.get("target_node") != action.target_node
            ]

        elif action.action_type == ActionType.PATCH_VULN and result.success:
            patched = result.data.get("patched_vulns", [])
            self.knowledge["patched_vulns"].extend(patched)

        elif action.action_type == ActionType.DEPLOY_IDS_RULE and result.success:
            rule = result.data.get("rule", action.params.get("pattern", ""))
            self.knowledge["ids_rules"].append(rule)
            self.detection_bonus = min(0.25, self.detection_bonus + 0.03)

        elif action.action_type == ActionType.BLOCK_IP and result.success:
            self.knowledge["blocked_ips"].append(action.target_node)

        elif action.action_type == ActionType.FORENSIC_CAPTURE and result.success:
            self.knowledge["forensic_captures"].append(action.target_node)
            # Forensics reveal attack patterns
            intel = result.data.get("threat_intel", {})
            self.knowledge["threat_intel"].update(intel)

        elif action.action_type == ActionType.THREAT_HUNT and result.success:
            findings = result.data.get("findings", [])
            if findings:
                for f in findings:
                    alert = {
                        "id": f"HUNT-{len(self.knowledge['alert_history'])+1:04d}",
                        "timestamp": time.time(),
                        "action_type": "threat_hunt_finding",
                        "target_node": action.target_node,
                        "severity": "high",
                        "confidence": 0.8,
                        "category": "unknown",
                        "details": str(f),
                    }
                    self.knowledge["active_alerts"].append(alert)
                    self.knowledge["alert_history"].append(alert)

        elif action.action_type == ActionType.KILL_PROCESS and result.success:
            pass  # backdoor removed by engine

        elif action.action_type == ActionType.UPDATE_FIREWALL and result.success:
            self.knowledge["firewall_rules"].append(action.params)

        elif action.action_type == ActionType.RESTORE_BACKUP and result.success:
            # Node restored, remove from isolated
            if action.target_node in self.knowledge["isolated_nodes"]:
                self.knowledge["isolated_nodes"].remove(action.target_node)

        elif action.action_type == ActionType.DEPLOY_HONEYPOT and result.success:
            pass

        # De-escalate posture if alerts clearing
        if not self.knowledge["active_alerts"]:
            self.knowledge["defense_posture"] = "normal"
        elif len(self.knowledge["active_alerts"]) < 2:
            self.knowledge["defense_posture"] = "elevated"

        # Q-learning update
        state_after = self.get_state_key()
        self.update_q_value(state_before, action.action_type.value, result.reward, state_after)
        self.record_result(result)

    def get_defense_summary(self) -> dict:
        return {
            "agent": self.name,
            "team": "blue",
            "defense_posture": self.knowledge["defense_posture"],
            "active_alerts": len(self.knowledge["active_alerts"]),
            "total_alerts": len(self.knowledge["alert_history"]),
            "attacks_detected": len(self.knowledge["detected_attacks"]),
            "nodes_isolated": len(self.knowledge["isolated_nodes"]),
            "vulns_patched": len(self.knowledge["patched_vulns"]),
            "ids_rules": len(self.knowledge["ids_rules"]),
            "firewall_rules": len(self.knowledge["firewall_rules"]),
            "forensic_captures": len(self.knowledge["forensic_captures"]),
            "detection_bonus": round(self.detection_bonus, 3),
            **self.get_stats(),
        }
