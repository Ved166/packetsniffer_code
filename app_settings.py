"""Global configuration for NetScope."""

DEFAULT_INTERFACE = None
DEFAULT_PACKET_COUNT = 0
DEFAULT_TIMEOUT = None

PORT_SERVICE_MAP = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 80: "HTTP",
    110: "POP3", 143: "IMAP", 161: "SNMP", 194: "IRC", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}

ICMP_TYPE_MAP = {
    0: "Echo Reply", 3: "Destination Unreachable", 4: "Source Quench",
    5: "Redirect", 8: "Echo Request (Ping)", 9: "Router Advertisement",
    10: "Router Solicitation", 11: "Time Exceeded (TTL Expired)",
    12: "Parameter Problem", 13: "Timestamp Request",
    14: "Timestamp Reply", 30: "Traceroute",
}

ARP_OP_MAP = {
    1: "ARP Request  (Who has this IP?)", 2: "ARP Reply    (I have this IP)",
    3: "RARP Request", 4: "RARP Reply",
}

IP_PROTO_MAP = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6",
    47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}

DNS_QTYPE_MAP = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}

IDS_SYN_THRESHOLD = 20
IDS_PORT_SCAN_THRESHOLD = 15
IDS_WINDOW_SECONDS = 10
MAX_PAYLOAD_DISPLAY_BYTES = 64
SEPARATOR_WIDTH = 70
