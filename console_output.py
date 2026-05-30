from __future__ import annotations
import datetime
from typing import Optional

try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    class _NoColor:
        def __getattr__(self, _): return ""
    Fore = Back = Style = _NoColor()

from layer_parser import ParsedPacket
from capture_stats import PacketStatistics, IDSAlert
from app_settings import MAX_PAYLOAD_DISPLAY_BYTES, SEPARATOR_WIDTH

_PROTO_COLOR = {
    "TCP": Fore.GREEN, "UDP": Fore.YELLOW, "ICMP": Fore.RED,
    "DNS": Fore.CYAN, "ARP": Fore.YELLOW, "HTTP": Fore.GREEN,
    "HTTPS": Fore.GREEN, "SSH": Fore.BLUE, "FTP": Fore.MAGENTA,
    "SMTP": Fore.MAGENTA, "IPv6": Fore.BLUE, "UNKNOWN": Fore.WHITE,
}

_DIR_DISPLAY = {
    "IN":    f"{Fore.GREEN}<- IN ",
    "OUT":   f"{Fore.RED}-> OUT",
    "LOCAL": f"{Fore.BLUE}<-> LOC",
    "?":     f"{Fore.WHITE}? ???",
}


def _proto_color(p):
    return _PROTO_COLOR.get(p.upper(), Fore.WHITE)


def _dir_badge(d):
    return _DIR_DISPLAY.get(d, f"{Fore.WHITE}?")


def _fmt_addr(ip, port):
    return f"{ip}:{port}" if ip and port else ip or "?"


def _fmt_bytes(b):
    for u in ("B", "KB", "MB", "GB"):
        if b < 1024:
            return f"{b:.1f} {u}"
        b /= 1024
    return f"{b:.1f} TB"


def _bar(count, total, width=20):
    if not total:
        return " " * width
    filled = int(width * count / total)
    return f"{Fore.GREEN}{'#' * filled}{Fore.BLUE}{'.' * (width - filled)}{Style.RESET_ALL}"


def _kv(key, val, col=""):
    vc = col or Fore.WHITE
    print(f"  {Fore.BLUE}{Style.BRIGHT}{key}{Style.RESET_ALL} : {vc}{val}{Style.RESET_ALL}")


class Display:
    def __init__(self, verbose=False, show_payload=False, quiet=False):
        self.verbose = verbose
        self.show_payload = show_payload
        self.quiet = quiet
        self._pkt_counter = 0

    def print_packet(self, pkt: ParsedPacket, ids_alert=None):
        if self.quiet:
            return
        self._pkt_counter += 1
        color = _proto_color(pkt.protocol)
        ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        if self.verbose:
            self._print_verbose(pkt, color, ts, ids_alert)
        else:
            self._print_compact(pkt, color, ts, ids_alert)

    def _print_compact(self, pkt, color, ts, ids_alert):
        proto_tag = f"{color}{Style.BRIGHT}[{pkt.protocol:<6}]{Style.RESET_ALL}"
        dir_tag = _dir_badge(pkt.direction)
        src = _fmt_addr(pkt.src_ip, pkt.src_port)
        dst = _fmt_addr(pkt.dst_ip, pkt.dst_port)
        addr = f"{Fore.WHITE}{src}{Style.RESET_ALL} -> {Fore.WHITE}{dst}{Style.RESET_ALL}"
        extras = []
        if pkt.tcp_flags:
            extras.append(f"{Fore.CYAN}[{pkt.tcp_flags}]{Style.RESET_ALL}")
        if pkt.service and pkt.app_layer != pkt.service:
            extras.append(f"{Fore.MAGENTA}{pkt.service}{Style.RESET_ALL}")
        if pkt.app_layer:
            extras.append(f"{Fore.MAGENTA}{pkt.app_layer}{Style.RESET_ALL}")
        if pkt.dns_query:
            extras.append(f"{Fore.CYAN}Q:{pkt.dns_query}{Style.RESET_ALL}")
        if pkt.icmp_label:
            extras.append(f"{Fore.RED}{pkt.icmp_label}{Style.RESET_ALL}")
        if pkt.arp_op:
            extras.append(f"{Fore.YELLOW}{pkt.arp_op}{Style.RESET_ALL}")
        size_str = f"{Fore.BLUE}{pkt.size:>5}B{Style.RESET_ALL}"
        print(f"  {Fore.BLUE}{ts}{Style.RESET_ALL}  {proto_tag}  {dir_tag}  {Style.RESET_ALL}"
              f"{addr}  {size_str}  {'  '.join(extras)}")
        if ids_alert:
            self._print_ids_alert(ids_alert)

    def _print_verbose(self, pkt, color, ts, ids_alert):
        sep = f"{Fore.BLUE}{'-' * SEPARATOR_WIDTH}{Style.RESET_ALL}"
        print(sep)
        print(f"  {Fore.BLUE}#{self._pkt_counter:<5}{Style.RESET_ALL} "
              f"{Fore.BLUE}{ts}{Style.RESET_ALL}  "
              f"{color}{Style.BRIGHT}[ {pkt.protocol} ]{Style.RESET_ALL}  "
              f"{_dir_badge(pkt.direction)}{Style.RESET_ALL}  "
              f"{Fore.BLUE}{pkt.size} bytes{Style.RESET_ALL}")
        if pkt.eth_src:
            _kv("  Ethernet", f"{pkt.eth_src} -> {pkt.eth_dst}  [{pkt.eth_type}]")
        if pkt.src_ip:
            _kv("  Network ", f"{_fmt_addr(pkt.src_ip, pkt.src_port)}  ->  {_fmt_addr(pkt.dst_ip, pkt.dst_port)}")
        if pkt.ttl is not None:
            _kv("  TTL     ", str(pkt.ttl))
        if pkt.tcp_flags:
            _kv("  Flags   ", pkt.tcp_flags, Fore.CYAN)
        if pkt.seq_num is not None:
            _kv("  Seq/Ack ", f"{pkt.seq_num} / {pkt.ack_num}")
        if pkt.service:
            _kv("  Service ", pkt.service, Fore.MAGENTA)
        if pkt.app_layer and pkt.app_layer != pkt.service:
            _kv("  App     ", pkt.app_layer, Fore.MAGENTA)
        if pkt.dns_query:
            _kv("  DNS Q   ", f"{pkt.dns_query}  ({pkt.dns_qtype})", Fore.CYAN)
        if pkt.dns_answer:
            _kv("  DNS Ans ", pkt.dns_answer, Fore.CYAN)
        if pkt.icmp_label:
            _kv("  ICMP    ", f"{pkt.icmp_label}  (type={pkt.icmp_type} code={pkt.icmp_code})", Fore.RED)
        if pkt.arp_op:
            _kv("  ARP Op  ", pkt.arp_op, Fore.YELLOW)
            _kv("  ARP     ", f"{pkt.arp_src_ip} ({pkt.arp_src_mac}) -> {pkt.arp_dst_ip} ({pkt.arp_dst_mac})")
        if self.show_payload and pkt.payload:
            _print_payload(pkt.payload[:MAX_PAYLOAD_DISPLAY_BYTES])
        if ids_alert:
            self._print_ids_alert(ids_alert)

    def _print_ids_alert(self, alert: IDSAlert):
        ts = datetime.datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
        print(f"\n  {Back.RED}{Fore.WHITE}{Style.BRIGHT}  IDS ALERT  {Style.RESET_ALL}  "
              f"{Fore.RED}{Style.BRIGHT}{alert.alert_type}{Style.RESET_ALL}  "
              f"src={alert.src_ip}  {alert.detail}  [{ts}]\n")

    def print_banner(self, interface, filter_desc):
        print(f"""
{Fore.CYAN}{Style.BRIGHT}
+======================================================================+
|          NetScope - Python Network Packet Analyzer                   |
|              Cybersecurity & Networking Learning Tool                |
+======================================================================+
{Style.RESET_ALL}
  {Fore.GREEN}Interface  :{Style.RESET_ALL} {interface}
  {Fore.GREEN}Started at :{Style.RESET_ALL} {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  {Fore.GREEN}Filters    :{Style.RESET_ALL}
""")
        for line in filter_desc.splitlines():
            print(f"    {Fore.YELLOW}{line}{Style.RESET_ALL}")
        print(f"\n  {Fore.BLUE}Press Ctrl+C to stop and view final statistics.{Style.RESET_ALL}\n")
        print(f"  {Fore.BLUE}{'-' * SEPARATOR_WIDTH}{Style.RESET_ALL}")

    def print_stats(self, stats: PacketStatistics):
        snap = stats.snapshot()
        elapsed = snap["elapsed"]
        print(f"\n\n{Fore.CYAN}{Style.BRIGHT}{'=' * SEPARATOR_WIDTH}")
        print(f"  CAPTURE SUMMARY  -  {elapsed:.1f}s elapsed")
        print(f"{'=' * SEPARATOR_WIDTH}{Style.RESET_ALL}")
        print(f"\n  {Fore.GREEN}{Style.BRIGHT}General{Style.RESET_ALL}")
        print(f"    Total packets  : {Fore.WHITE}{Style.BRIGHT}{snap['total_packets']}{Style.RESET_ALL}")
        print(f"    Total bytes    : {Fore.WHITE}{_fmt_bytes(snap['total_bytes'])}{Style.RESET_ALL}")
        print(f"    Avg rate       : {Fore.WHITE}{snap['pps']:.1f} pps  /  {_fmt_bytes(snap['bps'])}/s{Style.RESET_ALL}")

        if snap["directions"]:
            print(f"\n  {Fore.GREEN}{Style.BRIGHT}Direction{Style.RESET_ALL}")
            for d, cnt in sorted(snap["directions"].items(), key=lambda x: x[1], reverse=True):
                print(f"    {d:<8} {Fore.CYAN}{cnt:>6}{Style.RESET_ALL}  {_bar(cnt, snap['total_packets'])}")

        if snap["protocols"]:
            print(f"\n  {Fore.GREEN}{Style.BRIGHT}Protocol Breakdown{Style.RESET_ALL}")
            for proto, cnt in sorted(snap["protocols"].items(), key=lambda x: x[1], reverse=True):
                size = _fmt_bytes(snap["bytes_per_proto"].get(proto, 0))
                col = _proto_color(proto)
                print(f"    {col}{proto:<10}{Style.RESET_ALL} {Fore.CYAN}{cnt:>6}{Style.RESET_ALL}  "
                      f"{_bar(cnt, snap['total_packets'])}  {Fore.BLUE}{size}{Style.RESET_ALL}")

        if snap["app_layers"]:
            print(f"\n  {Fore.GREEN}{Style.BRIGHT}Application Layer{Style.RESET_ALL}")
            for app, cnt in sorted(snap["app_layers"].items(), key=lambda x: x[1], reverse=True)[:8]:
                print(f"    {Fore.MAGENTA}{app:<14}{Style.RESET_ALL} {Fore.CYAN}{cnt:>6}{Style.RESET_ALL}  {_bar(cnt, snap['total_packets'])}")

        if snap["top_src_ips"]:
            print(f"\n  {Fore.GREEN}{Style.BRIGHT}Top Source IPs{Style.RESET_ALL}")
            for ip, cnt in snap["top_src_ips"]:
                print(f"    {Fore.WHITE}{ip:<22}{Style.RESET_ALL} {Fore.CYAN}{cnt:>6} pkts{Style.RESET_ALL}")

        if snap["top_dst_ips"]:
            print(f"\n  {Fore.GREEN}{Style.BRIGHT}Top Destination IPs{Style.RESET_ALL}")
            for ip, cnt in snap["top_dst_ips"]:
                print(f"    {Fore.WHITE}{ip:<22}{Style.RESET_ALL} {Fore.CYAN}{cnt:>6} pkts{Style.RESET_ALL}")

        if snap["top_ports"]:
            from app_settings import PORT_SERVICE_MAP
            print(f"\n  {Fore.GREEN}{Style.BRIGHT}Top Destination Ports{Style.RESET_ALL}")
            for port, cnt in snap["top_ports"]:
                svc = PORT_SERVICE_MAP.get(port, "")
                print(f"    {Fore.WHITE}{port:<8}{Fore.MAGENTA}{svc:<14}{Style.RESET_ALL} {Fore.CYAN}{cnt:>6} pkts{Style.RESET_ALL}")

        ids_total = snap["ids_alerts"]
        if ids_total:
            print(f"\n  {Back.RED}{Fore.WHITE}{Style.BRIGHT}  IDS ALERTS: {ids_total}  {Style.RESET_ALL}")
            for alert in stats.ids_alerts[-5:]:
                ts = datetime.datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
                print(f"    {Fore.RED}[{ts}] {alert.alert_type}  src={alert.src_ip}  {alert.detail}{Style.RESET_ALL}")

        print(f"\n{Fore.CYAN}{'=' * SEPARATOR_WIDTH}{Style.RESET_ALL}\n")

    def print_live_stats(self, stats: PacketStatistics):
        snap = stats.snapshot()
        print(f"  {Fore.BLUE}[Live]{Style.RESET_ALL}  "
              f"pkts={Fore.CYAN}{snap['total_packets']}{Style.RESET_ALL}  "
              f"bytes={Fore.CYAN}{_fmt_bytes(snap['total_bytes'])}{Style.RESET_ALL}  "
              f"rate={Fore.CYAN}{snap['pps']:.1f}pps{Style.RESET_ALL}  "
              f"protos={Fore.CYAN}{dict(list(snap['protocols'].items())[:4])}{Style.RESET_ALL}")


def _print_payload(data: bytes):
    print(f"  {Fore.BLUE}  Payload :{Style.RESET_ALL}")
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"    {Fore.BLUE}{i:04x}  {Style.RESET_ALL}"
              f"{Fore.WHITE}{hex_part:<48}{Style.RESET_ALL}  "
              f"{Fore.YELLOW}|{asc_part}|{Style.RESET_ALL}")
