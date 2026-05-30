from __future__ import annotations
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional
from layer_parser import ParsedPacket
from app_settings import IDS_SYN_THRESHOLD, IDS_PORT_SCAN_THRESHOLD, IDS_WINDOW_SECONDS


@dataclass
class IDSAlert:
    timestamp: float
    alert_type: str
    src_ip: str
    detail: str


class PacketStatistics:
    def __init__(self):
        self.start_time = time.time()
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts = defaultdict(int)
        self.app_layer_counts = defaultdict(int)
        self.direction_counts = defaultdict(int)
        self.src_ip_counts = defaultdict(int)
        self.dst_ip_counts = defaultdict(int)
        self.bytes_per_protocol = defaultdict(int)
        self.dst_port_counts = defaultdict(int)
        self._rate_window = deque()
        self._rate_window_secs = 5
        self._syn_times = defaultdict(deque)
        self._port_scan = defaultdict(deque)
        self.ids_alerts = []
        self._alerted_sources = set()

    def update(self, pkt: ParsedPacket) -> Optional[IDSAlert]:
        now = time.time()
        self.total_packets += 1
        self.total_bytes += pkt.size
        self.protocol_counts[pkt.protocol] += 1
        if pkt.app_layer:
            self.app_layer_counts[pkt.app_layer] += 1
        self.direction_counts[pkt.direction] += 1
        if pkt.src_ip:
            self.src_ip_counts[pkt.src_ip] += 1
        if pkt.dst_ip:
            self.dst_ip_counts[pkt.dst_ip] += 1
        self.bytes_per_protocol[pkt.protocol] += pkt.size
        if pkt.dst_port:
            self.dst_port_counts[pkt.dst_port] += 1
        self._rate_window.append((now, pkt.size))
        cutoff = now - self._rate_window_secs
        while self._rate_window and self._rate_window[0][0] < cutoff:
            self._rate_window.popleft()
        alert = self._ids_check(pkt, now)
        if alert:
            self.ids_alerts.append(alert)
            return alert
        return None

    def _ids_check(self, pkt: ParsedPacket, now: float) -> Optional[IDSAlert]:
        cutoff = now - IDS_WINDOW_SECONDS
        if pkt.protocol == "TCP" and pkt.tcp_flags and "SYN" in pkt.tcp_flags and "ACK" not in pkt.tcp_flags:
            src = pkt.src_ip or "?"
            q = self._syn_times[src]
            q.append(now)
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= IDS_SYN_THRESHOLD and src not in self._alerted_sources:
                self._alerted_sources.add(src)
                return IDSAlert(now, "SYN_FLOOD", src, f"{len(q)} SYN packets in {IDS_WINDOW_SECONDS}s")
        if pkt.protocol in ("TCP", "UDP") and pkt.dst_port and pkt.src_ip:
            src = pkt.src_ip
            q = self._port_scan[src]
            q.append((now, pkt.dst_port))
            while q and q[0][0] < cutoff:
                q.popleft()
            distinct_ports = {entry[1] for entry in q}
            if len(distinct_ports) >= IDS_PORT_SCAN_THRESHOLD and (src + "-scan") not in self._alerted_sources:
                self._alerted_sources.add(src + "-scan")
                return IDSAlert(now, "PORT_SCAN", src, f"Probed {len(distinct_ports)} distinct ports in {IDS_WINDOW_SECONDS}s")
        if int(now) % (IDS_WINDOW_SECONDS * 2) == 0:
            self._alerted_sources.clear()
        return None

    def current_pps(self) -> float:
        return len(self._rate_window) / self._rate_window_secs if self._rate_window else 0.0

    def current_bps(self) -> float:
        if not self._rate_window:
            return 0.0
        return sum(b for _, b in self._rate_window) / self._rate_window_secs

    def elapsed_seconds(self) -> float:
        return time.time() - self.start_time

    def top_src_ips(self, n=5):
        return sorted(self.src_ip_counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def top_dst_ips(self, n=5):
        return sorted(self.dst_ip_counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def top_ports(self, n=5):
        return sorted(self.dst_port_counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def snapshot(self) -> dict:
        return {
            "elapsed": self.elapsed_seconds(),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "pps": self.current_pps(),
            "bps": self.current_bps(),
            "protocols": dict(self.protocol_counts),
            "app_layers": dict(self.app_layer_counts),
            "directions": dict(self.direction_counts),
            "top_src_ips": self.top_src_ips(),
            "top_dst_ips": self.top_dst_ips(),
            "top_ports": self.top_ports(),
            "bytes_per_proto": dict(self.bytes_per_protocol),
            "ids_alerts": len(self.ids_alerts),
        }
