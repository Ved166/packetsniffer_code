from __future__ import annotations
import os
import sys
import time
import datetime
from pathlib import Path
from typing import Optional, Callable

from layer_parser import ParsedPacket, ProtocolClassifier, get_local_ips
from capture_stats import PacketStatistics
from traffic_filters import FilterEngine, build_bpf_filter
from console_output import Display, _fmt_bytes
from pcap_storage import PcapSaver, PcapReader, auto_pcap_filename
from app_settings import DEFAULT_INTERFACE


class PacketCapture:
    def __init__(
        self,
        interface=None,
        count=0,
        timeout=None,
        filter_engine=None,
        display=None,
        save_pcap=False,
        pcap_path=None,
        live_stats_interval=50,
        packet_callback=None,
        bpf_protocols=None,
        bpf_ips=None,
        bpf_ports=None,
    ):
        self.interface = interface or DEFAULT_INTERFACE
        self.count = count
        self.timeout = timeout
        self.filter_eng = filter_engine or FilterEngine()
        self.display = display or Display()
        self.stats = PacketStatistics()
        self.save_pcap = save_pcap
        self.pcap_path = pcap_path or auto_pcap_filename()
        self.live_stats_interval = live_stats_interval
        self.packet_callback = packet_callback
        self.bpf_filter = build_bpf_filter(bpf_protocols, bpf_ips, bpf_ports)
        self._local_ips = get_local_ips()
        self._running = False
        self._pcap_saver = None

    def start(self):
        self._check_privileges()
        self._running = True
        self.display.print_banner(self.interface or "auto", self.filter_eng.describe())
        if self.save_pcap:
            self._pcap_saver = PcapSaver(self.pcap_path)
            self._pcap_saver.__enter__()
        try:
            from scapy.all import sniff
            sniff(
                iface=self.interface,
                prn=self._packet_handler,
                count=self.count,
                timeout=self.timeout,
                filter=self.bpf_filter or None,
                store=False,
            )
        except KeyboardInterrupt:
            print("\n  Stopping capture...")
        except Exception as exc:
            print(f"\n  [ERROR] Capture failed: {exc}", file=sys.stderr)
        finally:
            self._running = False
            if self._pcap_saver:
                self._pcap_saver.close()
                print(f"  Saved packets -> {self.pcap_path}  "
                      f"({self._pcap_saver.packets_written} pkts, "
                      f"{_fmt_bytes(self._pcap_saver.file_size)})")
            self.display.print_stats(self.stats)

    def _packet_handler(self, raw_pkt):
        parsed = ProtocolClassifier.classify(raw_pkt)
        parsed.direction = self._label_direction(parsed)
        if self.filter_eng.active and not self.filter_eng.matches(parsed):
            return
        ids_alert = self.stats.update(parsed)
        self.display.print_packet(parsed, ids_alert)
        if self.stats.total_packets % self.live_stats_interval == 0:
            self.display.print_live_stats(self.stats)
        if self._pcap_saver:
            try:
                self._pcap_saver.write(raw_pkt)
            except Exception:
                pass
        if self.packet_callback:
            try:
                self.packet_callback(parsed)
            except Exception:
                pass

    def _label_direction(self, pkt: ParsedPacket) -> str:
        src_local = pkt.src_ip in self._local_ips if pkt.src_ip else False
        dst_local = pkt.dst_ip in self._local_ips if pkt.dst_ip else False
        if src_local and dst_local:
            return "LOCAL"
        if dst_local:
            return "IN"
        if src_local:
            return "OUT"
        return "?"

    @staticmethod
    def _check_privileges():
        if os.name == "nt":
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                print("[ERROR] Run PowerShell or CMD as Administrator for packet capture.", file=sys.stderr)
                print("  python run_netscope.py [options]", file=sys.stderr)
                sys.exit(1)
        else:
            if os.geteuid() != 0:
                print("[ERROR] Run as root for packet capture.", file=sys.stderr)
                print("  sudo python run_netscope.py [options]", file=sys.stderr)
                sys.exit(1)

    @staticmethod
    def list_interfaces():
        try:
            import psutil
            import socket
            ifaces = []
            for name, addrs in psutil.net_if_addrs().items():
                info = {"name": name, "ipv4": [], "ipv6": [], "mac": []}
                for a in addrs:
                    if a.family == socket.AF_INET:
                        info["ipv4"].append(a.address)
                    elif a.family == socket.AF_INET6:
                        info["ipv6"].append(a.address)
                    elif a.family == psutil.AF_LINK:
                        info["mac"].append(a.address)
                ifaces.append(info)
            return ifaces
        except ImportError:
            return []


class PcapReplayer:
    def __init__(self, filepath, filter_engine=None, display=None, speed=0.0):
        self.reader = PcapReader(filepath)
        self.filter_eng = filter_engine or FilterEngine()
        self.display = display or Display()
        self.stats = PacketStatistics()
        self.speed = speed
        self._local_ips = get_local_ips()

    def replay(self):
        meta = self.reader.summary()
        print(f"\n  Replaying: {meta['filepath']}  ({_fmt_bytes(meta['size'])})")
        self.display.print_banner("pcap-replay", self.filter_eng.describe())
        try:
            for raw_pkt in self.reader.packets():
                parsed = ProtocolClassifier.classify(raw_pkt)
                parsed.direction = self._label_direction(parsed)
                if self.filter_eng.active and not self.filter_eng.matches(parsed):
                    continue
                ids_alert = self.stats.update(parsed)
                self.display.print_packet(parsed, ids_alert)
                if self.speed > 0:
                    time.sleep(self.speed)
        except KeyboardInterrupt:
            print("\n  Replay stopped.")
        finally:
            self.display.print_stats(self.stats)

    def _label_direction(self, pkt):
        src_local = pkt.src_ip in self._local_ips if pkt.src_ip else False
        dst_local = pkt.dst_ip in self._local_ips if pkt.dst_ip else False
        if src_local and dst_local:
            return "LOCAL"
        if dst_local:
            return "IN"
        if src_local:
            return "OUT"
        return "?"


class ReportGenerator:
    @staticmethod
    def generate(stats: PacketStatistics, output_path=None) -> str:
        snap = stats.snapshot()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            "# NetScope - Packet Capture Report",
            f"Generated: {now}",
            f"Capture duration: {snap['elapsed']:.1f} seconds",
            "",
            "## Overview",
            "| Metric           | Value                        |",
            "|------------------|------------------------------|",
            f"| Total Packets    | {snap['total_packets']}       |",
            f"| Total Bytes      | {_fmt_bytes(snap['total_bytes'])} |",
            f"| Avg Packet Rate  | {snap['pps']:.1f} pps        |",
            f"| IDS Alerts       | {snap['ids_alerts']}          |",
            "",
            "## Protocol Breakdown",
            "| Protocol | Count | Bytes |",
            "|----------|-------|-------|",
        ]
        for proto, cnt in sorted(snap["protocols"].items(), key=lambda x: x[1], reverse=True):
            byt = _fmt_bytes(snap["bytes_per_proto"].get(proto, 0))
            lines.append(f"| {proto:<8} | {cnt:>5} | {byt:>10} |")
        lines += ["", "## Traffic Direction", "| Direction | Count |", "|-----------|-------|"]
        for d, cnt in sorted(snap["directions"].items(), key=lambda x: x[1], reverse=True):
            lines.append(f"| {d:<9} | {cnt:>5} |")
        lines += ["", "## Top Source IPs", "| IP Address       | Packets |", "|------------------|---------|"]
        for ip, cnt in snap["top_src_ips"]:
            lines.append(f"| {ip:<16} | {cnt:>7} |")
        lines += ["", "## Top Destination IPs", "| IP Address       | Packets |", "|------------------|---------|"]
        for ip, cnt in snap["top_dst_ips"]:
            lines.append(f"| {ip:<16} | {cnt:>7} |")
        if stats.ids_alerts:
            lines += ["", "## IDS Alerts", "| Time     | Type       | Source IP       | Detail |",
                      "|----------|------------|-----------------|--------|"]
            for alert in stats.ids_alerts:
                ts = datetime.datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
                lines.append(f"| {ts} | {alert.alert_type:<10} | {alert.src_ip:<15} | {alert.detail} |")
        report = "\n".join(lines)
        if output_path:
            Path(output_path).write_text(report, encoding="utf-8")
            print(f"  Report saved -> {output_path}")
        return report
