"""Core simulation engine - runs adversarial red vs blue battles with evolution."""

from __future__ import annotations
import copy
import random
import time
import asyncio
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from agents.base import AgentAction, ActionResult, ActionType
from agents.red_team.coordinator import RedTeamCoordinator, NOISE_PROFILES
from agents.blue_team.coordinator import BlueTeamCoordinator
from network.topology import NetworkTopology
from network.node import NetworkNode, NodeType, ServiceState


@dataclass
class SimEvent:
    """An event in the simulation timeline."""
    tick: int
    team: str
    agent: str
    action: str
    target: str
    success: bool
    message: str
    severity: str = "info"
    reward: float = 0.0
    noise: float = 0.0
    alert: Optional[dict] = None
    data: dict = field(default_factory=dict)
    specialist_used: str = ""  # Which specialist was routed to
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "tick": self.tick, "team": self.team, "agent": self.agent,
            "action": self.action, "target": self.target, "success": self.success,
            "message": self.message, "severity": self.severity,
            "reward": round(self.reward, 2), "noise": round(self.noise, 2),
            "alert": self.alert, "data": self.data,
            "specialist_used": self.specialist_used, "timestamp": self.timestamp,
        }


class SimulationEngine:
    """Runs the adversarial simulation between red and blue teams."""

    def __init__(self, complexity: str = "medium", seed: int = None):
        import random as _random
        if seed is not None:
            _random.seed(seed)
        self.seed = seed
        self.topology = NetworkTopology()
        self.topology.generate_enterprise(complexity)
        self.red_team = RedTeamCoordinator()
        self.blue_team = BlueTeamCoordinator()
        self.tick: int = 0
        self.max_ticks: int = 200
        self.running: bool = False
        self.paused: bool = False
        self.speed: float = 1.0
        self.events: list[SimEvent] = []
        self.generation: int = 0
        self.event_callback: Optional[Callable] = None
        self.score_history: list[dict] = []
        self.generation_history: list[dict] = []
        self._replay_buffer = None  # shared experience replay

    def set_replay_buffer(self, buffer):
        """Set shared experience replay buffer for both agents."""
        self._replay_buffer = buffer
        self.red_team._replay_buffer = buffer
        self.blue_team._replay_buffer = buffer

    def set_event_callback(self, callback: Callable) -> None:
        self.event_callback = callback

    def _emit_event(self, event: SimEvent) -> None:
        self.events.append(event)
        if self.event_callback:
            self.event_callback(event)

    def execute_red_action(self, action: AgentAction) -> ActionResult:
        """Execute a red team action against the network."""
        noise = NOISE_PROFILES.get(action.action_type, 0.5)
        # Add some randomness to noise
        noise = max(0.0, min(1.0, noise + random.uniform(-0.1, 0.1)))

        if action.action_type == ActionType.RECON_SCAN:
            return self._exec_recon_scan(action, noise)
        elif action.action_type == ActionType.PORT_SCAN:
            return self._exec_port_scan(action, noise)
        elif action.action_type == ActionType.VULN_SCAN:
            return self._exec_vuln_scan(action, noise)
        elif action.action_type == ActionType.EXPLOIT:
            return self._exec_exploit(action, noise)
        elif action.action_type == ActionType.BRUTE_FORCE:
            return self._exec_brute_force(action, noise)
        elif action.action_type == ActionType.LATERAL_MOVE:
            return self._exec_lateral_move(action, noise)
        elif action.action_type == ActionType.PRIVILEGE_ESCALATE:
            return self._exec_privesc(action, noise)
        elif action.action_type == ActionType.CREDENTIAL_HARVEST:
            return self._exec_cred_harvest(action, noise)
        elif action.action_type == ActionType.DATA_EXFILTRATE:
            return self._exec_exfiltrate(action, noise)
        elif action.action_type == ActionType.INSTALL_BACKDOOR:
            return self._exec_install_backdoor(action, noise)
        elif action.action_type == ActionType.C2_BEACON:
            return self._exec_c2_beacon(action, noise)
        elif action.action_type == ActionType.PHISHING:
            return self._exec_phishing(action, noise)
        else:
            return ActionResult(False, action, reward=-1.0, message="Unknown action")

    def execute_blue_action(self, action: AgentAction) -> ActionResult:
        """Execute a blue team defensive action."""
        if action.action_type == ActionType.ISOLATE_NODE:
            return self._exec_isolate(action)
        elif action.action_type == ActionType.PATCH_VULN:
            return self._exec_patch(action)
        elif action.action_type == ActionType.BLOCK_IP:
            return self._exec_block_ip(action)
        elif action.action_type == ActionType.DEPLOY_IDS_RULE:
            return self._exec_deploy_ids(action)
        elif action.action_type == ActionType.FORENSIC_CAPTURE:
            return self._exec_forensic(action)
        elif action.action_type == ActionType.THREAT_HUNT:
            return self._exec_threat_hunt(action)
        elif action.action_type == ActionType.KILL_PROCESS:
            return self._exec_kill_process(action)
        elif action.action_type == ActionType.MONITOR_TRAFFIC:
            return self._exec_monitor(action)
        elif action.action_type == ActionType.ANALYZE_LOGS:
            return self._exec_analyze_logs(action)
        elif action.action_type == ActionType.UPDATE_FIREWALL:
            return self._exec_update_firewall(action)
        elif action.action_type == ActionType.RESTORE_BACKUP:
            return self._exec_restore(action)
        elif action.action_type == ActionType.DEPLOY_HONEYPOT:
            return self._exec_deploy_honeypot(action)
        else:
            return ActionResult(False, action, reward=-0.5, message="Unknown defense action")

    # === RED TEAM EXECUTION ===

    def _exec_recon_scan(self, action: AgentAction, noise: float) -> ActionResult:
        subnet = action.params.get("subnet", "")
        nodes_in_subnet = self.topology.get_subnet_nodes(subnet)
        found = []
        for node in nodes_in_subnet:
            if not node.isolated:
                found.append({"id": node.id, "name": node.name, "ip": node.ip_address,
                             "type": node.node_type.value})
        return ActionResult(
            success=len(found) > 0, action=action, reward=len(found) * 0.5,
            data={"nodes_found": found}, noise_level=noise,
            message=f"Discovered {len(found)} nodes in {subnet}"
        )

    def _exec_port_scan(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or node.isolated:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="Target unreachable")
        ports = [s.port for s in node.services if s.state == ServiceState.RUNNING]
        return ActionResult(
            success=True, action=action, reward=len(ports) * 0.3,
            data={"open_ports": ports, "services": [s.name for s in node.services]},
            noise_level=noise, message=f"Found {len(ports)} open ports on {node.name}"
        )

    def _exec_vuln_scan(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or node.isolated:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="Target unreachable")
        vulns = []
        for svc in node.services:
            for v in svc.vulnerabilities:
                if not v.patched and random.random() < 0.7:  # 70% detection rate
                    v.discovered_by_red = True
                    vulns.append({"id": v.id, "name": v.name, "cve": v.cve,
                                "severity": v.severity, "service": v.service})
        return ActionResult(
            success=len(vulns) > 0, action=action, reward=len(vulns) * 1.0,
            data={"vulnerabilities": vulns}, noise_level=noise,
            message=f"Found {len(vulns)} vulnerabilities on {node.name}"
        )

    def _exec_exploit(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or node.isolated:
            return ActionResult(False, action, reward=-1.0, noise_level=noise,
                              message="Target unreachable or isolated")
        # Check if it's a honeypot
        if node.node_type == NodeType.HONEYPOT:
            return ActionResult(
                True, action, reward=-5.0, noise_level=1.0,
                message=f"HONEYPOT! Exploit appeared to succeed on {node.name} but it's a trap!",
                data={"honeypot": True}
            )
        # Find the vulnerability
        vuln = None
        for svc in node.services:
            for v in svc.vulnerabilities:
                if v.id == action.target_vuln and not v.patched:
                    vuln = v
                    break
        if not vuln:
            # Try generic exploit
            unpatched = node.get_unpatched_vulns()
            if unpatched:
                vuln = random.choice(unpatched)
            else:
                return ActionResult(False, action, reward=-1.5, noise_level=noise,
                                  message=f"No exploitable vulnerabilities on {node.name}")

        # Exploit success based on complexity
        success_chance = vuln.exploit_complexity * 0.8
        if random.random() < success_chance:
            node.compromised = True
            node.compromise_level = 1  # user-level access
            reward = vuln.severity * 1.5 + node.data_value
            return ActionResult(
                True, action, reward=reward, noise_level=noise,
                message=f"EXPLOITED {node.name} via {vuln.name} ({vuln.cve})! User-level access gained.",
                data={"vuln": vuln.to_dict(), "access_level": "user"}
            )
        return ActionResult(
            False, action, reward=-1.0, noise_level=noise,
            message=f"Exploit attempt failed on {node.name} via {vuln.name}"
        )

    def _exec_brute_force(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or node.isolated:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="Target unreachable")
        success = random.random() < 0.15  # 15% brute force success
        if success:
            node.compromised = True
            node.compromise_level = 1
            return ActionResult(True, action, reward=5.0, noise_level=0.9,
                              message=f"Brute force succeeded on {node.name}! Weak credentials found.",
                              data={"credentials": [{"user": "admin", "node": node.name}]})
        return ActionResult(False, action, reward=-2.0, noise_level=0.9,
                          message=f"Brute force failed on {node.name}")

    def _exec_lateral_move(self, action: AgentAction, noise: float) -> ActionResult:
        source = self.topology.nodes.get(action.source_node)
        target = self.topology.nodes.get(action.target_node)
        if not source or not target:
            return ActionResult(False, action, reward=-1.0, noise_level=noise,
                              message="Invalid source/target")
        if target.isolated:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message=f"Target {target.name} is isolated")
        if not source.compromised:
            return ActionResult(False, action, reward=-1.0, noise_level=noise,
                              message="Source node not compromised")
        # Check connectivity
        neighbors = self.topology.get_neighbors(source.id)
        neighbor_ids = [n.id for n in neighbors]
        if target.id not in neighbor_ids:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message=f"No direct path from {source.name} to {target.name}")

        if target.node_type == NodeType.HONEYPOT:
            return ActionResult(True, action, reward=-5.0, noise_level=1.0,
                              message=f"HONEYPOT! Lateral movement to {target.name} was a trap!")

        success_chance = 0.5
        if self.red_team.knowledge["credentials"]:
            success_chance = 0.75
        if random.random() < success_chance:
            target.compromised = True
            target.compromise_level = 1
            return ActionResult(True, action, reward=target.data_value + 3.0,
                              noise_level=noise,
                              message=f"Lateral movement: {source.name} -> {target.name} succeeded!")
        return ActionResult(False, action, reward=-1.0, noise_level=noise,
                          message=f"Lateral movement to {target.name} blocked")

    def _exec_privesc(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or not node.compromised:
            return ActionResult(False, action, reward=-1.0, noise_level=noise,
                              message="Node not compromised at user level")
        local_vulns = [v for s in node.services for v in s.vulnerabilities
                      if v.service == "local" and not v.patched]
        if local_vulns:
            vuln = local_vulns[0]
            if random.random() < vuln.exploit_complexity:
                node.compromise_level = 2
                return ActionResult(True, action, reward=8.0, noise_level=noise,
                                  message=f"PRIVILEGE ESCALATION on {node.name} via {vuln.name}! Root access!",
                                  data={"access_level": "root", "vuln": vuln.name})
        # Generic privesc attempt
        if random.random() < 0.2:
            node.compromise_level = 2
            return ActionResult(True, action, reward=6.0, noise_level=noise,
                              message=f"Privilege escalation on {node.name} via misconfig!")
        return ActionResult(False, action, reward=-1.0, noise_level=noise,
                          message=f"Privilege escalation failed on {node.name}")

    def _exec_cred_harvest(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or not node.compromised:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="Cannot harvest - node not compromised")
        if node.credentials_harvested:
            return ActionResult(False, action, reward=-0.2, noise_level=noise,
                              message=f"Credentials already harvested from {node.name}")
        cred_count = random.randint(1, 4)
        creds = [{"user": f"user{i}", "type": random.choice(["password", "hash", "token"]),
                  "source": node.name} for i in range(cred_count)]
        node.credentials_harvested = True
        return ActionResult(True, action, reward=cred_count * 2.0, noise_level=noise,
                          message=f"Harvested {cred_count} credentials from {node.name}",
                          data={"credentials": creds})

    def _exec_exfiltrate(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or not node.compromised:
            return ActionResult(False, action, reward=-1.0, noise_level=noise,
                              message="Cannot exfiltrate - node not compromised")
        if node.data_value <= 0:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message=f"No valuable data on {node.name}")
        value = node.data_value
        node.data_value = 0  # data extracted
        return ActionResult(True, action, reward=value * 3.0, noise_level=noise,
                          message=f"EXFILTRATED {value:.1f} units of data from {node.name}!",
                          data={"value": value, "node": node.name})

    def _exec_install_backdoor(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or not node.compromised:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="Cannot install backdoor - not compromised")
        if random.random() < 0.8:
            return ActionResult(True, action, reward=3.0, noise_level=noise,
                              message=f"Backdoor installed on {node.name}",
                              data={"backdoor_type": random.choice(["reverse_shell", "webshell", "rootkit"])})
        return ActionResult(False, action, reward=-0.5, noise_level=noise,
                          message=f"Backdoor installation failed on {node.name}")

    def _exec_c2_beacon(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node or not node.compromised or node.isolated:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="C2 beacon failed - node unreachable or not compromised")
        return ActionResult(True, action, reward=0.5, noise_level=noise,
                          message=f"C2 beacon from {node.name} - connection alive")

    def _exec_phishing(self, action: AgentAction, noise: float) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-0.5, noise_level=noise,
                              message="Phishing target not found")
        if random.random() < 0.25:
            node.compromised = True
            node.compromise_level = 1
            return ActionResult(True, action, reward=6.0, noise_level=noise,
                              message=f"Phishing succeeded! User on {node.name} clicked payload.",
                              data={"method": "spear_phishing"})
        return ActionResult(False, action, reward=-0.5, noise_level=noise,
                          message=f"Phishing attempt on {node.name} - user didn't bite")

    # === BLUE TEAM EXECUTION ===

    def _exec_isolate(self, action: AgentAction) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-1.0, message="Node not found")
        if node.isolated:
            return ActionResult(False, action, reward=-0.5, message=f"{node.name} already isolated")
        node.isolated = True
        reward = 5.0 if node.compromised else -3.0  # penalty for isolating clean nodes
        msg = f"ISOLATED {node.name}"
        if node.compromised:
            msg += " (was compromised - good call!)"
        else:
            msg += " (was clean - unnecessary isolation!)"
        return ActionResult(True, action, reward=reward, message=msg)

    def _exec_patch(self, action: AgentAction) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-0.5, message="Node not found")
        patched = []
        for svc in node.services:
            for v in svc.vulnerabilities:
                if not v.patched:
                    v.patched = True
                    patched.append(v.id)
        if patched:
            return ActionResult(True, action, reward=len(patched) * 2.0,
                              message=f"Patched {len(patched)} vulnerabilities on {node.name}",
                              data={"patched_vulns": patched})
        return ActionResult(False, action, reward=-0.2,
                          message=f"No unpatched vulnerabilities on {node.name}")

    def _exec_block_ip(self, action: AgentAction) -> ActionResult:
        return ActionResult(True, action, reward=1.0,
                          message=f"Blocked traffic from {action.target_node}")

    def _exec_deploy_ids(self, action: AgentAction) -> ActionResult:
        pattern = action.params.get("pattern", "generic")
        return ActionResult(True, action, reward=2.0,
                          message=f"Deployed IDS rule for pattern: {pattern}",
                          data={"rule": pattern})

    def _exec_forensic(self, action: AgentAction) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-0.5, message="Node not found")
        intel = {}
        if node.compromised:
            intel = {"compromised": True, "level": node.compromise_level,
                    "backdoor_present": action.target_node in self.red_team.knowledge.get("backdoors", [])}
            return ActionResult(True, action, reward=4.0,
                              message=f"Forensic capture on {node.name}: COMPROMISED CONFIRMED!",
                              data={"threat_intel": intel, "findings": ["compromise_confirmed"]})
        return ActionResult(True, action, reward=1.0,
                          message=f"Forensic capture on {node.name}: clean",
                          data={"threat_intel": intel})

    def _exec_threat_hunt(self, action: AgentAction) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-0.5, message="Node not found")
        findings = []
        if node.compromised:
            if random.random() < 0.6:
                findings.append({"type": "anomalous_process", "node": node.name})
            if node.credentials_harvested and random.random() < 0.5:
                findings.append({"type": "credential_dump_artifacts", "node": node.name})
        reward = len(findings) * 3.0 if findings else 0.5
        return ActionResult(True, action, reward=reward,
                          message=f"Threat hunt on {node.name}: {len(findings)} findings",
                          data={"findings": findings})

    def _exec_kill_process(self, action: AgentAction) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-0.5, message="Node not found")
        # Remove backdoor if present
        if action.target_node in self.red_team.knowledge.get("backdoors", []):
            self.red_team.knowledge["backdoors"].remove(action.target_node)
            return ActionResult(True, action, reward=5.0,
                              message=f"Killed malicious process (backdoor) on {node.name}!")
        return ActionResult(True, action, reward=0.5,
                          message=f"Process check on {node.name} - no malicious processes found")

    def _exec_monitor(self, action: AgentAction) -> ActionResult:
        return ActionResult(True, action, reward=0.5,
                          message="Traffic monitoring active - baseline updated")

    def _exec_analyze_logs(self, action: AgentAction) -> ActionResult:
        compromised = [n for n in self.topology.nodes.values() if n.compromised]
        suspicious = []
        for node in compromised:
            if random.random() < 0.4:
                suspicious.append(node.name)
        if suspicious:
            return ActionResult(True, action, reward=len(suspicious) * 2.0,
                              message=f"Log analysis found suspicious activity on: {', '.join(suspicious)}",
                              data={"suspicious_nodes": suspicious})
        return ActionResult(True, action, reward=0.3, message="Log analysis: no anomalies detected")

    def _exec_update_firewall(self, action: AgentAction) -> ActionResult:
        return ActionResult(True, action, reward=1.5,
                          message="Firewall rules updated - hardened perimeter")

    def _exec_restore(self, action: AgentAction) -> ActionResult:
        node = self.topology.nodes.get(action.target_node)
        if not node:
            return ActionResult(False, action, reward=-0.5, message="Node not found")
        node.compromised = False
        node.compromise_level = 0
        node.isolated = False
        node.credentials_harvested = False
        # Remove from red team's compromised list
        if node.id in self.red_team.knowledge["compromised_nodes"]:
            self.red_team.knowledge["compromised_nodes"].remove(node.id)
        return ActionResult(True, action, reward=6.0,
                          message=f"RESTORED {node.name} from backup - clean state!")

    def _exec_deploy_honeypot(self, action: AgentAction) -> ActionResult:
        subnet = action.params.get("subnet", "10.0.0.0/24")
        # Create a new honeypot node
        subnet_base = subnet.split("/")[0].rsplit(".", 1)[0]
        hp_id = len([n for n in self.topology.nodes.values() if n.node_type == NodeType.HONEYPOT])
        from network.node import Service, ServiceState
        hp = NetworkNode(
            name=f"hp-{hp_id+2:02d}", node_type=NodeType.HONEYPOT,
            ip_address=f"{subnet_base}.{random.randint(50,200)}",
            subnet=subnet, os="linux",
            services=[
                Service("OpenSSH", 22, "7.9", ServiceState.RUNNING, [], "SSH-2.0-OpenSSH_7.9"),
                Service("Apache", 80, "2.4.41", ServiceState.RUNNING, [], "Apache/2.4.41"),
            ],
            open_ports=[22, 80], data_value=0.0,
        )
        self.topology.nodes[hp.id] = hp
        self.topology.graph.add_node(hp.id)
        self.topology.subnets.setdefault(subnet, []).append(hp.id)
        return ActionResult(True, action, reward=3.0,
                          message=f"Deployed honeypot {hp.name} in {subnet}",
                          data={"honeypot_id": hp.id})

    # === SIMULATION LOOP ===

    def run_tick(self) -> list[SimEvent]:
        """Execute one simulation tick - red acts, blue detects & responds."""
        self.tick += 1
        tick_events = []

        # 1. Red team decides and acts
        red_action = self.red_team.decide(self.topology)
        if red_action:
            red_result = self.execute_red_action(red_action)

            # Create red event
            target_name = ""
            if red_action.target_node and red_action.target_node in self.topology.nodes:
                target_name = self.topology.nodes[red_action.target_node].name
            elif red_action.params.get("subnet"):
                target_name = red_action.params["subnet"]

            # Track which specialist was used (if specialist architecture)
            specialist_used = red_action.params.get('meta_specialist', '')

            red_event = SimEvent(
                tick=self.tick, team="red", agent=self.red_team.name,
                action=red_action.action_type.value, target=target_name,
                success=red_result.success, message=red_result.message,
                severity="critical" if red_result.success and red_action.action_type in
                    (ActionType.EXPLOIT, ActionType.DATA_EXFILTRATE, ActionType.PRIVILEGE_ESCALATE)
                    else "warning" if red_result.success else "info",
                reward=red_result.reward, noise=red_result.noise_level,
                specialist_used=specialist_used,
            )
            tick_events.append(red_event)
            self._emit_event(red_event)

            # Red team observes result
            self.red_team.observe(red_result, self.topology)

            # 2. Blue team attempts detection
            alert = self.blue_team.detect_attack(red_action, red_result.noise_level)
            if alert:
                detect_event = SimEvent(
                    tick=self.tick, team="blue", agent=self.blue_team.name,
                    action="detection", target=target_name,
                    success=True, message=f"DETECTED: {alert['details']}",
                    severity=alert["severity"], alert=alert,
                )
                tick_events.append(detect_event)
                self._emit_event(detect_event)

        # 3. Blue team decides and acts
        blue_action = self.blue_team.decide(self.topology)
        if blue_action:
            blue_result = self.execute_blue_action(blue_action)

            target_name = ""
            if blue_action.target_node and blue_action.target_node in self.topology.nodes:
                target_name = self.topology.nodes[blue_action.target_node].name

            blue_event = SimEvent(
                tick=self.tick, team="blue", agent=self.blue_team.name,
                action=blue_action.action_type.value, target=target_name,
                success=blue_result.success, message=blue_result.message,
                severity="info",
                reward=blue_result.reward,
            )
            tick_events.append(blue_event)
            self._emit_event(blue_event)

            # Blue team observes result
            self.blue_team.observe(blue_result, self.topology)

        # Record scores
        self.score_history.append({
            "tick": self.tick,
            "red_score": round(self.red_team.score, 2),
            "blue_score": round(self.blue_team.score, 2),
        })

        return tick_events

    async def run_async(self, ticks: Optional[int] = None) -> None:
        """Run simulation asynchronously with configurable speed."""
        self.running = True
        max_t = ticks or self.max_ticks
        while self.running and self.tick < max_t:
            if self.paused:
                await asyncio.sleep(0.1)
                continue
            self.run_tick()
            await asyncio.sleep(self.speed)
        self.running = False

    def run_generation(self, ticks: int = 200) -> dict:
        """Run a complete generation synchronously."""
        self.tick = 0
        self.events.clear()
        self.score_history.clear()

        for _ in range(ticks):
            self.run_tick()

        result = self.get_generation_summary()
        self.generation_history.append(result)
        self.generation += 1

        # Evolve agents
        self.red_team.evolve()
        self.blue_team.evolve()

        # Reset network but keep agent learning (seeded for reproducibility)
        import random as _random
        if self.seed is not None:
            gen_seed = self.seed * 100000 + self.generation
            _random.seed(gen_seed)
        self.topology = NetworkTopology()
        self.topology.generate_enterprise("medium")

        return result

    def get_generation_summary(self) -> dict:
        compromised = sum(1 for n in self.topology.nodes.values() if n.compromised)
        total = len(self.topology.nodes)
        summary = {
            "generation": self.generation,
            "ticks": self.tick,
            "red": self.red_team.get_campaign_summary(),
            "blue": self.blue_team.get_defense_summary(),
            "network": {
                "total_nodes": total,
                "compromised_nodes": compromised,
                "compromise_rate": round(compromised / max(1, total), 3),
                "isolated_nodes": sum(1 for n in self.topology.nodes.values() if n.isolated),
            },
            "score_history": self.score_history,
        }
        # Add per-specialist convergence if using specialist architecture
        if hasattr(self.red_team, 'get_all_convergence'):
            summary["specialist_convergence"] = self.red_team.get_all_convergence()
        return summary

    def get_state(self) -> dict:
        """Get complete current state for dashboard."""
        return {
            "tick": self.tick,
            "running": self.running,
            "paused": self.paused,
            "generation": self.generation,
            "speed": self.speed,
            "topology": self.topology.to_dict(),
            "red_team": self.red_team.get_campaign_summary(),
            "blue_team": self.blue_team.get_defense_summary(),
            "recent_events": [e.to_dict() for e in self.events[-50:]],
            "score_history": self.score_history[-100:],
            "network_stats": self.topology.stats(),
        }
