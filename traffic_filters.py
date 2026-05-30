from __future__ import annotations
from layer_parser import ParsedPacket


class FilterEngine:
    def __init__(self, protocols=None, ips=None, ports=None,
                 exclude_protocols=None, exclude_ips=None):
        self.protocols = {p.upper() for p in protocols} if protocols else set()
        self.ips = set(ips) if ips else set()
        self.ports = set(ports) if ports else set()
        self.exclude_protocols = {p.upper() for p in exclude_protocols} if exclude_protocols else set()
        self.exclude_ips = set(exclude_ips) if exclude_ips else set()
        self.active = bool(self.protocols or self.ips or self.ports or
                           self.exclude_protocols or self.exclude_ips)

    def matches(self, pkt: ParsedPacket) -> bool:
        if self.exclude_protocols:
            if pkt.protocol.upper() in self.exclude_protocols:
                return False
            if pkt.app_layer and pkt.app_layer.upper() in self.exclude_protocols:
                return False
        if self.exclude_ips:
            if pkt.src_ip in self.exclude_ips or pkt.dst_ip in self.exclude_ips:
                return False
        if self.protocols:
            if not (pkt.protocol.upper() in self.protocols or
                    (pkt.app_layer and pkt.app_layer.upper() in self.protocols)):
                return False
        if self.ips:
            if not ((pkt.src_ip in self.ips) or (pkt.dst_ip in self.ips)):
                return False
        if self.ports:
            if not ((pkt.src_port is not None and pkt.src_port in self.ports) or
                    (pkt.dst_port is not None and pkt.dst_port in self.ports)):
                return False
        return True

    def describe(self) -> str:
        if not self.active:
            return "No filters active — capturing all packets"
        parts = []
        if self.protocols:
            parts.append(f"Protocols : {', '.join(sorted(self.protocols))}")
        if self.ips:
            parts.append(f"IPs       : {', '.join(sorted(self.ips))}")
        if self.ports:
            parts.append(f"Ports     : {', '.join(str(p) for p in sorted(self.ports))}")
        if self.exclude_protocols:
            parts.append(f"Exclude protocols : {', '.join(sorted(self.exclude_protocols))}")
        if self.exclude_ips:
            parts.append(f"Exclude IPs       : {', '.join(sorted(self.exclude_ips))}")
        return "\n".join(parts)


def build_bpf_filter(protocols=None, ips=None, ports=None) -> str:
    clauses = []
    proto_bpf_map = {
        "TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "ARP": "arp",
        "DNS": "udp port 53", "HTTP": "tcp port 80", "HTTPS": "tcp port 443",
        "SSH": "tcp port 22",
    }
    if protocols:
        proto_clauses = [proto_bpf_map.get(p.upper(), p.lower()) for p in protocols]
        clauses.append(proto_clauses[0] if len(proto_clauses) == 1
                       else "(" + " or ".join(proto_clauses) + ")")
    if ips:
        ip_parts = [f"host {ip}" for ip in ips]
        clauses.append(ip_parts[0] if len(ip_parts) == 1
                       else "(" + " or ".join(ip_parts) + ")")
    if ports:
        port_parts = [f"port {p}" for p in ports]
        clauses.append(port_parts[0] if len(port_parts) == 1
                       else "(" + " or ".join(port_parts) + ")")
    return " and ".join(clauses)
