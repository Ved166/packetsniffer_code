from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional
import socket
from app_settings import PORT_SERVICE_MAP, ICMP_TYPE_MAP, ARP_OP_MAP, IP_PROTO_MAP, DNS_QTYPE_MAP


@dataclass
class ParsedPacket:
    eth_src: Optional[str] = None
    eth_dst: Optional[str] = None
    eth_type: Optional[str] = None
    protocol: str = "UNKNOWN"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ttl: Optional[int] = None
    ip_version: Optional[int] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    service: Optional[str] = None
    tcp_flags: Optional[str] = None
    seq_num: Optional[int] = None
    ack_num: Optional[int] = None
    app_layer: Optional[str] = None
    dns_query: Optional[str] = None
    dns_qtype: Optional[str] = None
    dns_answer: Optional[str] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    icmp_label: Optional[str] = None
    arp_op: Optional[str] = None
    arp_src_mac: Optional[str] = None
    arp_dst_mac: Optional[str] = None
    arp_src_ip: Optional[str] = None
    arp_dst_ip: Optional[str] = None
    size: int = 0
    payload: bytes = field(default_factory=bytes)
    raw_summary: str = ""
    direction: str = "?"


_TCP_FLAG_BITS = {
    "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
    "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR",
}


def decode_tcp_flags(flags_int: int) -> str:
    names = []
    for i, char in enumerate("FSRPAUEC"):
        if flags_int & (1 << i):
            names.append(_TCP_FLAG_BITS.get(char, char))
    return " | ".join(names) if names else "NONE"


class ProtocolClassifier:

    @staticmethod
    def classify(pkt) -> ParsedPacket:
        parsed = ParsedPacket()
        parsed.size = len(pkt)
        try:
            parsed.raw_summary = pkt.summary()
        except Exception:
            parsed.raw_summary = str(pkt)

        from scapy.layers.l2 import Ether, ARP
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            parsed.eth_src = eth.src
            parsed.eth_dst = eth.dst
            parsed.eth_type = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "VLAN"}.get(eth.type, hex(eth.type))

        if pkt.haslayer(ARP):
            ProtocolClassifier._parse_arp(pkt, parsed)
            return parsed

        from scapy.layers.inet import IP, TCP, UDP, ICMP
        if pkt.haslayer(IP):
            ProtocolClassifier._parse_ip(pkt, parsed)
            if pkt.haslayer(TCP):
                ProtocolClassifier._parse_tcp(pkt, parsed)
            elif pkt.haslayer(UDP):
                ProtocolClassifier._parse_udp(pkt, parsed)
            elif pkt.haslayer(ICMP):
                ProtocolClassifier._parse_icmp(pkt, parsed)
            else:
                parsed.protocol = IP_PROTO_MAP.get(pkt[IP].proto, f"IP-PROTO-{pkt[IP].proto}")
            return parsed

        try:
            from scapy.layers.inet6 import IPv6
            if pkt.haslayer(IPv6):
                ProtocolClassifier._parse_ipv6(pkt, parsed)
                return parsed
        except ImportError:
            pass

        parsed.protocol = "UNKNOWN"
        return parsed

    @staticmethod
    def _parse_ip(pkt, parsed):
        from scapy.layers.inet import IP
        ip = pkt[IP]
        parsed.src_ip = ip.src
        parsed.dst_ip = ip.dst
        parsed.ttl = ip.ttl
        parsed.ip_version = ip.version

    @staticmethod
    def _parse_tcp(pkt, parsed):
        from scapy.layers.inet import TCP
        tcp = pkt[TCP]
        parsed.protocol = "TCP"
        parsed.src_port = tcp.sport
        parsed.dst_port = tcp.dport
        parsed.tcp_flags = decode_tcp_flags(int(tcp.flags))
        parsed.seq_num = tcp.seq
        parsed.ack_num = tcp.ack
        parsed.service = ProtocolClassifier._port_to_service(tcp.sport, tcp.dport)
        parsed.app_layer = parsed.service
        if tcp.payload:
            raw = bytes(tcp.payload)
            parsed.payload = raw
            if raw[:4] in (b"GET ", b"POST", b"HTTP", b"HEAD", b"PUT ", b"DELE"):
                parsed.app_layer = "HTTP"

    @staticmethod
    def _parse_udp(pkt, parsed):
        from scapy.layers.inet import UDP
        udp = pkt[UDP]
        parsed.protocol = "UDP"
        parsed.src_port = udp.sport
        parsed.dst_port = udp.dport
        parsed.service = ProtocolClassifier._port_to_service(udp.sport, udp.dport)
        parsed.app_layer = parsed.service
        if udp.payload:
            parsed.payload = bytes(udp.payload)
        try:
            from scapy.layers.dns import DNS
            if pkt.haslayer(DNS):
                ProtocolClassifier._parse_dns(pkt, parsed)
        except ImportError:
            pass

    @staticmethod
    def _parse_icmp(pkt, parsed):
        from scapy.layers.inet import ICMP
        icmp = pkt[ICMP]
        parsed.protocol = "ICMP"
        parsed.icmp_type = icmp.type
        parsed.icmp_code = icmp.code
        parsed.icmp_label = ICMP_TYPE_MAP.get(icmp.type, f"Type-{icmp.type}")
        parsed.app_layer = parsed.icmp_label

    @staticmethod
    def _parse_arp(pkt, parsed):
        from scapy.layers.l2 import ARP
        arp = pkt[ARP]
        parsed.protocol = "ARP"
        parsed.arp_op = ARP_OP_MAP.get(arp.op, f"Op-{arp.op}")
        parsed.arp_src_mac = arp.hwsrc
        parsed.arp_dst_mac = arp.hwdst
        parsed.arp_src_ip = arp.psrc
        parsed.arp_dst_ip = arp.pdst
        parsed.src_ip = arp.psrc
        parsed.dst_ip = arp.pdst
        parsed.app_layer = parsed.arp_op

    @staticmethod
    def _parse_ipv6(pkt, parsed):
        from scapy.layers.inet6 import IPv6
        ip6 = pkt[IPv6]
        parsed.protocol = "IPv6"
        parsed.src_ip = ip6.src
        parsed.dst_ip = ip6.dst
        parsed.ttl = ip6.hlim
        parsed.ip_version = 6
        try:
            from scapy.layers.inet6 import TCP, UDP
            if pkt.haslayer(TCP):
                ProtocolClassifier._parse_tcp(pkt, parsed)
            elif pkt.haslayer(UDP):
                ProtocolClassifier._parse_udp(pkt, parsed)
        except Exception:
            pass

    @staticmethod
    def _parse_dns(pkt, parsed):
        from scapy.layers.dns import DNS, DNSQR, DNSRR
        dns = pkt[DNS]
        parsed.app_layer = "DNS"
        parsed.protocol = "DNS"
        if dns.qdcount > 0 and pkt.haslayer(DNSQR):
            qr = pkt[DNSQR]
            try:
                parsed.dns_query = qr.qname.decode("utf-8", errors="replace").rstrip(".")
            except Exception:
                parsed.dns_query = str(qr.qname)
            parsed.dns_qtype = DNS_QTYPE_MAP.get(qr.qtype, f"Type-{qr.qtype}")
        if dns.ancount > 0 and pkt.haslayer(DNSRR):
            answers = []
            rr = pkt[DNSRR]
            while rr:
                try:
                    name = rr.rrname.decode("utf-8", errors="replace").rstrip(".")
                    answers.append(f"{name} -> {str(rr.rdata)}")
                except Exception:
                    pass
                rr = rr.payload if hasattr(rr, "payload") and rr.payload.__class__.__name__ == "DNSRR" else None
            parsed.dns_answer = " | ".join(answers[:3])

    @staticmethod
    def _port_to_service(sport, dport):
        return PORT_SERVICE_MAP.get(dport) or PORT_SERVICE_MAP.get(sport)


def get_local_ips() -> set[str]:
    ips = {"127.0.0.1", "::1"}
    try:
        import psutil
        for _iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family in (socket.AF_INET, socket.AF_INET6):
                    ips.add(addr.address.split("%")[0])
    except ImportError:
        try:
            ips.add(socket.gethostbyname(socket.gethostname()))
        except Exception:
            pass
    return ips
