"""Network topology generator - builds realistic enterprise networks for simulation."""

from __future__ import annotations
import random
import networkx as nx
from typing import Optional
from .node import NetworkNode, NodeType, Service, ServiceState, Vulnerability


# Realistic vulnerability database
VULN_DB = [
    Vulnerability("V001", "EternalBlue SMB RCE", "CVE-2017-0144", 9.8, 0.9, "smb",
                   "Remote code execution via SMBv1"),
    Vulnerability("V002", "Apache Struts RCE", "CVE-2017-5638", 10.0, 0.85, "http",
                   "Remote code execution via Content-Type header"),
    Vulnerability("V003", "OpenSSH Auth Bypass", "CVE-2024-6387", 8.1, 0.4, "ssh",
                   "Race condition in signal handler allows auth bypass"),
    Vulnerability("V004", "Log4Shell", "CVE-2021-44228", 10.0, 0.95, "http",
                   "JNDI injection via log message"),
    Vulnerability("V005", "PostgreSQL Privesc", "CVE-2023-5868", 7.5, 0.5, "postgres",
                   "Buffer overread in aggregate function"),
    Vulnerability("V006", "Redis Unauth RCE", "CVE-2022-0543", 10.0, 0.8, "redis",
                   "Lua sandbox escape allows command execution"),
    Vulnerability("V007", "Sudo Baron Samedit", "CVE-2021-3156", 7.8, 0.7, "local",
                   "Heap buffer overflow in sudo for local privesc"),
    Vulnerability("V008", "ProxyShell Exchange", "CVE-2021-34473", 9.8, 0.75, "http",
                   "Pre-auth path confusion in Exchange"),
    Vulnerability("V009", "Docker Escape", "CVE-2024-21626", 8.6, 0.3, "docker",
                   "Container escape via runc working directory"),
    Vulnerability("V010", "MySQL Auth Bypass", "CVE-2012-2122", 7.5, 0.9, "mysql",
                   "Authentication bypass via timing attack"),
    Vulnerability("V011", "Heartbleed", "CVE-2014-0160", 7.5, 0.95, "https",
                   "TLS heartbeat extension memory leak"),
    Vulnerability("V012", "Dirty Pipe Linux", "CVE-2022-0847", 7.8, 0.6, "local",
                   "Linux kernel pipe splice privesc"),
    Vulnerability("V013", "Spring4Shell", "CVE-2022-22965", 9.8, 0.7, "http",
                   "Spring Framework RCE via data binding"),
    Vulnerability("V014", "SMBGhost", "CVE-2020-0796", 10.0, 0.5, "smb",
                   "SMBv3 compression buffer overflow RCE"),
    Vulnerability("V015", "Grafana Path Traversal", "CVE-2021-43798", 7.5, 0.85, "http",
                   "Arbitrary file read via plugin path"),
]

# Service templates
SERVICE_TEMPLATES = {
    "ssh": Service("OpenSSH", 22, "8.9p1", banner="SSH-2.0-OpenSSH_8.9p1"),
    "http": Service("Apache", 80, "2.4.54", banner="Apache/2.4.54 (Ubuntu)"),
    "https": Service("Nginx", 443, "1.24.0", banner="nginx/1.24.0"),
    "smb": Service("Samba", 445, "4.17.5", banner="Samba 4.17.5"),
    "mysql": Service("MySQL", 3306, "8.0.32", banner="MySQL 8.0.32"),
    "postgres": Service("PostgreSQL", 5432, "15.2", banner="PostgreSQL 15.2"),
    "redis": Service("Redis", 6379, "7.0.8", banner="Redis v=7.0.8"),
    "dns": Service("BIND", 53, "9.18.12", banner="BIND 9.18.12"),
    "smtp": Service("Postfix", 25, "3.7.4", banner="Postfix ESMTP"),
    "rdp": Service("RDP", 3389, "10.0", banner="Microsoft Terminal Services"),
    "docker": Service("Docker", 2375, "24.0.7", banner="Docker Engine API v1.43"),
    "ftp": Service("vsftpd", 21, "3.0.5", banner="vsftpd 3.0.5"),
    "ldap": Service("OpenLDAP", 389, "2.6.4", banner="OpenLDAP 2.6.4"),
    "kerberos": Service("Kerberos", 88, "5", banner="Kerberos V5"),
}


def _clone_service(name: str) -> Service:
    template = SERVICE_TEMPLATES[name]
    return Service(
        name=template.name, port=template.port, version=template.version,
        state=ServiceState.RUNNING, banner=template.banner, vulnerabilities=[]
    )


def _assign_vulns(service: Service, count: int = 1) -> None:
    matching = [v for v in VULN_DB if v.service == _svc_to_vuln_key(service.name)]
    if not matching:
        matching = [v for v in VULN_DB if v.service == "local"]
    for v in random.sample(matching, min(count, len(matching))):
        import copy
        service.vulnerabilities.append(copy.deepcopy(v))


def _svc_to_vuln_key(service_name: str) -> str:
    mapping = {
        "OpenSSH": "ssh", "Apache": "http", "Nginx": "https", "Samba": "smb",
        "MySQL": "mysql", "PostgreSQL": "postgres", "Redis": "redis",
        "Docker": "docker", "Postfix": "smtp",
    }
    return mapping.get(service_name, "http")


class NetworkTopology:
    """Generates and manages a simulated enterprise network."""

    def __init__(self):
        self.nodes: dict[str, NetworkNode] = {}
        self.graph = nx.Graph()
        self.subnets: dict[str, list[str]] = {}

    def generate_enterprise(self, complexity: str = "medium") -> None:
        """Generate a realistic enterprise network topology."""
        configs = {
            "small": {"workstations": 5, "servers": 3, "subnets": 2},
            "medium": {"workstations": 12, "servers": 8, "subnets": 4},
            "large": {"workstations": 30, "servers": 15, "subnets": 6},
        }
        cfg = configs.get(complexity, configs["medium"])
        self.nodes.clear()
        self.graph.clear()
        self.subnets.clear()

        # Build subnets
        subnet_names = []
        for i in range(cfg["subnets"]):
            subnet = f"10.{i}.0.0/24"
            self.subnets[subnet] = []
            subnet_names.append(subnet)

        # DMZ subnet (index 0)
        dmz = subnet_names[0]
        # Corporate subnet (index 1)
        corp = subnet_names[1]
        # Server subnet (index 2 if exists)
        srv_net = subnet_names[2] if len(subnet_names) > 2 else subnet_names[1]
        # Restricted subnet (index 3 if exists)
        restricted = subnet_names[3] if len(subnet_names) > 3 else srv_net

        # --- Core infrastructure ---
        # Internet-facing firewall
        fw = self._create_node("fw-ext-01", NodeType.FIREWALL, dmz, 1,
                               os="pfsense", services=[], data_value=5.0)
        # Core router
        rtr = self._create_node("rtr-core-01", NodeType.ROUTER, corp, 1,
                                os="cisco_ios", services=["ssh"], data_value=3.0)
        self._connect(fw.id, rtr.id)

        # --- DMZ ---
        web = self._create_node("web-01", NodeType.SERVER, dmz, 2,
                                services=["http", "https", "ssh"], data_value=4.0)
        mail = self._create_node("mail-01", NodeType.SERVER, dmz, 3,
                                 services=["smtp", "http", "ssh"], data_value=6.0)
        dns = self._create_node("dns-01", NodeType.SERVER, dmz, 4,
                                services=["dns", "ssh"], data_value=3.0)
        for n in [web, mail, dns]:
            self._connect(fw.id, n.id)

        # --- Corporate network ---
        dc = self._create_node("dc-01", NodeType.DOMAIN_CONTROLLER, corp, 2,
                               os="windows_server",
                               services=["ldap", "kerberos", "smb", "dns", "rdp"],
                               data_value=10.0)
        self._connect(rtr.id, dc.id)

        for i in range(cfg["workstations"]):
            ws = self._create_node(
                f"ws-{i+1:03d}", NodeType.WORKSTATION, corp, 10 + i,
                os=random.choice(["windows_10", "windows_11", "ubuntu_22", "macos"]),
                services=random.sample(["ssh", "smb", "rdp"], k=random.randint(1, 2)),
                data_value=random.uniform(1.0, 3.0)
            )
            self._connect(rtr.id, ws.id)
            self._connect(dc.id, ws.id)

        # --- Server network ---
        db = self._create_node("db-01", NodeType.DATABASE, srv_net, 2,
                               services=["postgres", "ssh"], data_value=9.0)
        app = self._create_node("app-01", NodeType.SERVER, srv_net, 3,
                                services=["http", "ssh", "redis"], data_value=7.0)
        ci = self._create_node("ci-01", NodeType.SERVER, srv_net, 4,
                               services=["http", "ssh", "docker"], data_value=6.0)
        mon = self._create_node("mon-01", NodeType.SERVER, srv_net, 5,
                                services=["http", "ssh"], data_value=4.0)

        for n in [db, app, ci, mon]:
            self._connect(rtr.id, n.id)
        self._connect(app.id, db.id)
        self._connect(web.id, app.id)
        self._connect(ci.id, app.id)

        # --- Restricted / sensitive ---
        vault = self._create_node("vault-01", NodeType.SERVER, restricted, 2,
                                  services=["https", "ssh"], data_value=10.0)
        backup = self._create_node("backup-01", NodeType.SERVER, restricted, 3,
                                   services=["ssh", "ftp"], data_value=8.0)
        self._connect(rtr.id, vault.id)
        self._connect(rtr.id, backup.id)
        self._connect(db.id, backup.id)

        # Honeypot
        hp = self._create_node("hp-01", NodeType.HONEYPOT, dmz, 200,
                               services=["ssh", "http", "smb", "mysql", "ftp"],
                               data_value=0.0)
        self._connect(fw.id, hp.id)

        # Add remaining servers
        for i in range(cfg["servers"] - 5):
            svr = self._create_node(
                f"svr-{i+1:03d}", NodeType.SERVER, srv_net, 10 + i,
                services=random.sample(["http", "ssh", "redis", "docker", "postgres"], k=random.randint(2, 3)),
                data_value=random.uniform(3.0, 7.0)
            )
            self._connect(rtr.id, svr.id)

        # Inject vulnerabilities
        self._inject_vulnerabilities()

    def _create_node(self, name: str, ntype: NodeType, subnet: str, host_id: int,
                     os: str = "linux", services: list[str] | None = None,
                     data_value: float = 1.0) -> NetworkNode:
        subnet_base = subnet.split("/")[0].rsplit(".", 1)[0]
        ip = f"{subnet_base}.{host_id}"

        svcs = []
        ports = []
        for svc_name in (services or []):
            svc = _clone_service(svc_name)
            svcs.append(svc)
            ports.append(svc.port)

        node = NetworkNode(
            name=name, node_type=ntype, ip_address=ip, subnet=subnet,
            os=os, services=svcs, open_ports=ports, data_value=data_value,
        )
        self.nodes[node.id] = node
        self.graph.add_node(node.id)
        self.subnets.setdefault(subnet, []).append(node.id)
        return node

    def _connect(self, id1: str, id2: str) -> None:
        self.graph.add_edge(id1, id2)
        if id2 not in self.nodes[id1].connections:
            self.nodes[id1].connections.append(id2)
        if id1 not in self.nodes[id2].connections:
            self.nodes[id2].connections.append(id1)

    def _inject_vulnerabilities(self) -> None:
        """Inject vulnerabilities into services across the network."""
        import copy
        for node in self.nodes.values():
            if node.node_type == NodeType.FIREWALL:
                continue
            for svc in node.services:
                vuln_key = _svc_to_vuln_key(svc.name)
                matching = [v for v in VULN_DB if v.service == vuln_key]
                if matching and random.random() < 0.6:
                    vuln = copy.deepcopy(random.choice(matching))
                    svc.vulnerabilities.append(vuln)
                # Every node has a chance of local privesc
                if random.random() < 0.3:
                    local_vulns = [v for v in VULN_DB if v.service == "local"]
                    if local_vulns:
                        vuln = copy.deepcopy(random.choice(local_vulns))
                        svc.vulnerabilities.append(vuln)

    def get_node_by_name(self, name: str) -> Optional[NetworkNode]:
        for n in self.nodes.values():
            if n.name == name:
                return n
        return None

    def get_node_by_ip(self, ip: str) -> Optional[NetworkNode]:
        for n in self.nodes.values():
            if n.ip_address == ip:
                return n
        return None

    def get_neighbors(self, node_id: str) -> list[NetworkNode]:
        if node_id not in self.graph:
            return []
        return [self.nodes[nid] for nid in self.graph.neighbors(node_id) if nid in self.nodes]

    def get_reachable(self, node_id: str) -> list[NetworkNode]:
        if node_id not in self.graph:
            return []
        reachable_ids = nx.node_connected_component(self.graph, node_id)
        return [self.nodes[nid] for nid in reachable_ids if nid != node_id and nid in self.nodes]

    def get_subnet_nodes(self, subnet: str) -> list[NetworkNode]:
        return [self.nodes[nid] for nid in self.subnets.get(subnet, []) if nid in self.nodes]

    def to_dict(self) -> dict:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [{"source": u, "target": v} for u, v in self.graph.edges()],
            "subnets": {k: v for k, v in self.subnets.items()},
        }

    def stats(self) -> dict:
        total_vulns = sum(
            len(v) for n in self.nodes.values() for s in n.services for v in [s.vulnerabilities]
        )
        return {
            "total_nodes": len(self.nodes),
            "total_edges": self.graph.number_of_edges(),
            "total_subnets": len(self.subnets),
            "total_services": sum(len(n.services) for n in self.nodes.values()),
            "total_vulnerabilities": total_vulns,
            "node_types": {t.value: sum(1 for n in self.nodes.values() if n.node_type == t)
                          for t in NodeType},
        }
