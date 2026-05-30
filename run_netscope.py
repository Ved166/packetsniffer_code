#!/usr/bin/env python3
"""NetScope CLI entry point."""
import sys
import argparse

if sys.version_info < (3, 9):
    print("[ERROR] NetScope requires Python 3.9 or later.", file=sys.stderr)
    sys.exit(1)

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def build_parser():
    parser = argparse.ArgumentParser(
        prog="netscope",
        description="NetScope - Network Packet Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run_netscope.py --demo              Demo (no admin required)
  python run_netscope.py --interfaces        List network interfaces

Windows (live capture):
  Run PowerShell as Administrator, then:
  python run_netscope.py
  python run_netscope.py -i "Wi-Fi" -n 200
  python run_netscope.py -p TCP HTTP DNS
  python run_netscope.py --save -n 500

Linux/macOS (live capture):
  sudo python run_netscope.py
  sudo python run_netscope.py -i eth0 -n 200
        """,
    )
    cap = parser.add_argument_group("Capture Options")
    cap.add_argument("-i", "--interface", metavar="IFACE")
    cap.add_argument("-n", "--count", type=int, default=0, metavar="N")
    cap.add_argument("-t", "--timeout", type=float, metavar="SECS")

    fil = parser.add_argument_group("Filter Options")
    fil.add_argument("-p", "--protocol", nargs="+", metavar="PROTO")
    fil.add_argument("--ip", nargs="+", metavar="IP")
    fil.add_argument("--port", nargs="+", type=int, metavar="PORT")
    fil.add_argument("--exclude-proto", nargs="+", metavar="PROTO")
    fil.add_argument("--exclude-ip", nargs="+", metavar="IP")
    fil.add_argument("--bpf", metavar="EXPR")

    out = parser.add_argument_group("Output Options")
    out.add_argument("-v", "--verbose", action="store_true")
    out.add_argument("--payload", action="store_true")
    out.add_argument("-q", "--quiet", action="store_true")
    out.add_argument("--live-stats", type=int, default=50, metavar="N")
    out.add_argument("--no-color", action="store_true")

    fio = parser.add_argument_group("File Options")
    fio.add_argument("--save", action="store_true")
    fio.add_argument("--pcap-path", metavar="PATH")
    fio.add_argument("--read", metavar="FILE")
    fio.add_argument("--replay-speed", type=float, default=0.0, metavar="SECS")
    fio.add_argument("--report", metavar="PATH")

    util = parser.add_argument_group("Utility")
    util.add_argument("--interfaces", action="store_true")
    util.add_argument("--protocols", action="store_true")
    util.add_argument("--demo", action="store_true")
    return parser


def cmd_list_interfaces():
    try:
        from sniffer_engine import PacketCapture
        ifaces = PacketCapture.list_interfaces()
    except Exception:
        ifaces = []
    try:
        from colorama import Fore, Style, init
        init(autoreset=True)
    except ImportError:
        class _:
            def __getattr__(self, _): return ""
        Fore = Style = _()
    print(f"\n{Fore.CYAN}{Style.BRIGHT}  Available Network Interfaces{Style.RESET_ALL}")
    print(f"  {'-' * 50}")
    if not ifaces:
        print("  [Could not enumerate interfaces - install psutil]")
    else:
        for iface in ifaces:
            print(f"  {Fore.GREEN}{iface['name']:<16}{Style.RESET_ALL}", end="")
            if iface["ipv4"]:
                print(f"  IPv4: {Fore.WHITE}{', '.join(iface['ipv4'])}{Style.RESET_ALL}", end="")
            if iface["mac"]:
                print(f"  MAC: {Fore.BLUE}{iface['mac'][0]}{Style.RESET_ALL}", end="")
            print()
    print()


def cmd_list_protocols():
    try:
        from colorama import Fore, Style, init
        init(autoreset=True)
    except ImportError:
        class _:
            def __getattr__(self, _): return ""
        Fore = Style = _()
    protos = [
        ("TCP", "Transmission Control Protocol (reliable, connection-oriented)"),
        ("UDP", "User Datagram Protocol (fast, connectionless)"),
        ("ICMP", "Internet Control Message Protocol (ping, traceroute)"),
        ("DNS", "Domain Name System (port 53)"),
        ("HTTP", "HyperText Transfer Protocol (port 80)"),
        ("HTTPS", "HTTP Secure (port 443)"),
        ("ARP", "Address Resolution Protocol (Layer 2/3 boundary)"),
        ("SSH", "Secure Shell (port 22)"),
        ("FTP", "File Transfer Protocol (ports 20/21)"),
        ("SMTP", "Simple Mail Transfer Protocol (port 25)"),
        ("IPv6", "Internet Protocol version 6"),
    ]
    print(f"\n{Fore.CYAN}{Style.BRIGHT}  Supported Protocol Filters{Style.RESET_ALL}")
    print(f"  {'-' * 60}")
    for name, desc in protos:
        print(f"  {Fore.GREEN}{name:<8}{Style.RESET_ALL}  {desc}")
    print()


def cmd_demo():
    from layer_parser import ParsedPacket
    from console_output import Display
    from capture_stats import PacketStatistics
    import time

    print("\n  DEMO MODE - synthetic packets (no admin required)\n")
    disp = Display(verbose=True, show_payload=True)
    stats = PacketStatistics()

    demo_packets = [
        ParsedPacket(protocol="TCP", src_ip="192.168.1.5", dst_ip="93.184.216.34",
                     src_port=51520, dst_port=443, tcp_flags="SYN", size=64, direction="OUT",
                     service="HTTPS", app_layer="HTTPS", ttl=64,
                     eth_src="aa:bb:cc:dd:ee:01", eth_dst="ff:ff:ff:ff:ff:02", eth_type="IPv4"),
        ParsedPacket(protocol="DNS", src_ip="192.168.1.5", dst_ip="8.8.8.8",
                     src_port=49321, dst_port=53, size=72, direction="OUT",
                     app_layer="DNS", dns_query="example.com", dns_qtype="A", service="DNS"),
        ParsedPacket(protocol="DNS", src_ip="8.8.8.8", dst_ip="192.168.1.5",
                     src_port=53, dst_port=49321, size=120, direction="IN",
                     app_layer="DNS", dns_query="example.com", dns_qtype="A",
                     dns_answer="example.com -> 93.184.216.34"),
        ParsedPacket(protocol="TCP", src_ip="93.184.216.34", dst_ip="192.168.1.5",
                     src_port=443, dst_port=51520, tcp_flags="SYN | ACK",
                     size=60, direction="IN", service="HTTPS", app_layer="HTTPS", ttl=118),
        ParsedPacket(protocol="ICMP", src_ip="192.168.1.1", dst_ip="192.168.1.5",
                     size=84, direction="IN", icmp_type=8, icmp_code=0,
                     icmp_label="Echo Request (Ping)", app_layer="Echo Request (Ping)"),
        ParsedPacket(protocol="UDP", src_ip="192.168.1.5", dst_ip="255.255.255.255",
                     src_port=68, dst_port=67, size=342, direction="OUT",
                     service="DHCP-Server", app_layer="DHCP-Server"),
        ParsedPacket(protocol="ARP", src_ip="192.168.1.1", dst_ip="192.168.1.5",
                     size=28, direction="IN", arp_op="ARP Request  (Who has this IP?)",
                     arp_src_mac="de:ad:be:ef:00:01", arp_dst_mac="00:00:00:00:00:00",
                     arp_src_ip="192.168.1.1", arp_dst_ip="192.168.1.5"),
        ParsedPacket(protocol="TCP", src_ip="192.168.1.5", dst_ip="93.184.216.34",
                     src_port=51520, dst_port=80, tcp_flags="PSH | ACK", size=512,
                     direction="OUT", service="HTTP", app_layer="HTTP",
                     payload=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
    ]

    disp.print_banner("demo", "Demo mode - synthetic packets")
    try:
        for pkt in demo_packets:
            ids_alert = stats.update(pkt)
            disp.print_packet(pkt, ids_alert)
            time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    disp.print_stats(stats)


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.interfaces:
        cmd_list_interfaces()
        return
    if args.protocols:
        cmd_list_protocols()
        return
    if args.demo:
        cmd_demo()
        return

    if args.no_color:
        try:
            from colorama import init
            init(strip=True, convert=False)
        except ImportError:
            pass

    from traffic_filters import FilterEngine
    filter_eng = FilterEngine(
        protocols=args.protocol,
        ips=args.ip,
        ports=args.port,
        exclude_protocols=args.exclude_proto,
        exclude_ips=args.exclude_ip,
    )

    from console_output import Display
    disp = Display(
        verbose=args.verbose or args.payload,
        show_payload=args.payload,
        quiet=args.quiet,
    )

    if args.read:
        from sniffer_engine import PcapReplayer, ReportGenerator
        replayer = PcapReplayer(
            filepath=args.read,
            filter_engine=filter_eng,
            display=disp,
            speed=args.replay_speed,
        )
        replayer.replay()
        if args.report:
            ReportGenerator.generate(replayer.stats, args.report)
        return

    from sniffer_engine import PacketCapture, ReportGenerator
    bpf_protos = args.protocol if not args.bpf else None
    bpf_ips = args.ip if not args.bpf else None
    bpf_ports = args.port if not args.bpf else None

    capturer = PacketCapture(
        interface=args.interface,
        count=args.count,
        timeout=args.timeout,
        filter_engine=filter_eng,
        display=disp,
        save_pcap=args.save,
        pcap_path=args.pcap_path,
        live_stats_interval=args.live_stats,
        bpf_protocols=bpf_protos,
        bpf_ips=bpf_ips,
        bpf_ports=bpf_ports,
    )
    if args.bpf:
        capturer.bpf_filter = args.bpf
    capturer.start()
    if args.report:
        ReportGenerator.generate(capturer.stats, args.report)


if __name__ == "__main__":
    main()
