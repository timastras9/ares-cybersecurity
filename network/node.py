"""Network node simulation - hosts, routers, firewalls, services."""

from __future__ import annotations
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class NodeType(Enum):
    WORKSTATION = "workstation"
    SERVER = "server"
    ROUTER = "router"
    FIREWALL = "firewall"
    DATABASE = "database"
    IOT_DEVICE = "iot_device"
    DOMAIN_CONTROLLER = "domain_controller"
    HONEYPOT = "honeypot"


class ServiceState(Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    COMPROMISED = "compromised"
    PATCHED = "patched"


@dataclass
class Vulnerability:
    id: str
    name: str
    cve: str
    severity: float  # 0.0-10.0 CVSS
    exploit_complexity: float  # 0.0-1.0 (1.0 = trivial)
    service: str
    description: str
    patched: bool = False
    discovered_by_red: bool = False
    discovered_by_blue: bool = False

    def to_dict(self):
        return {
            "id": self.id, "name": self.name, "cve": self.cve,
            "severity": self.severity, "exploit_complexity": self.exploit_complexity,
            "service": self.service, "description": self.description,
            "patched": self.patched, "discovered_by_red": self.discovered_by_red,
            "discovered_by_blue": self.discovered_by_blue,
        }


@dataclass
class Service:
    name: str
    port: int
    version: str
    state: ServiceState = ServiceState.RUNNING
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    banner: str = ""

    def to_dict(self):
        return {
            "name": self.name, "port": self.port, "version": self.version,
            "state": self.state.value,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "banner": self.banner,
        }


@dataclass
class NetworkNode:
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    name: str = ""
    node_type: NodeType = NodeType.WORKSTATION
    ip_address: str = ""
    subnet: str = ""
    os: str = "linux"
    services: list[Service] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    compromised: bool = False
    compromise_level: int = 0  # 0=none, 1=user, 2=root/admin
    isolated: bool = False
    firewall_rules: list[dict] = field(default_factory=list)
    connections: list[str] = field(default_factory=list)  # connected node IDs
    credentials_harvested: bool = False
    data_value: float = 0.0  # value of data on this node (for scoring)
    detection_level: float = 0.0  # 0.0-1.0 how much blue team knows

    def get_attack_surface(self) -> list[Service]:
        if self.isolated:
            return []
        return [s for s in self.services if s.state == ServiceState.RUNNING]

    def get_unpatched_vulns(self) -> list[Vulnerability]:
        vulns = []
        for svc in self.services:
            vulns.extend(v for v in svc.vulnerabilities if not v.patched)
        return vulns

    def to_dict(self):
        return {
            "id": self.id, "name": self.name, "type": self.node_type.value,
            "ip": self.ip_address, "subnet": self.subnet, "os": self.os,
            "services": [s.to_dict() for s in self.services],
            "open_ports": self.open_ports, "compromised": self.compromised,
            "compromise_level": self.compromise_level, "isolated": self.isolated,
            "connections": self.connections, "data_value": self.data_value,
            "detection_level": self.detection_level,
            "credentials_harvested": self.credentials_harvested,
        }
