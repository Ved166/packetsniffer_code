from __future__ import annotations
import datetime
from pathlib import Path
from typing import Generator

try:
    from scapy.utils import PcapWriter
    _HAS_SCAPY = True
except ImportError:
    _HAS_SCAPY = False


class PcapSaver:
    def __init__(self, filepath: str, append: bool = False):
        if not _HAS_SCAPY:
            raise RuntimeError("scapy is required for PCAP support")
        self.filepath = Path(filepath)
        self.filepath.parent.mkdir(parents=True, exist_ok=True)
        self._writer = None
        self._append = append
        self._count = 0

    def __enter__(self):
        mode = "a" if self._append and self.filepath.exists() else "w"
        self._writer = PcapWriter(str(self.filepath), append=(mode == "a"), sync=True)
        return self

    def __exit__(self, *_):
        self.close()

    def write(self, pkt):
        if self._writer is None:
            raise RuntimeError("PcapSaver not opened")
        self._writer.write(pkt)
        self._count += 1

    def close(self):
        if self._writer:
            self._writer.close()
            self._writer = None

    @property
    def packets_written(self):
        return self._count

    @property
    def file_size(self):
        try:
            return self.filepath.stat().st_size
        except FileNotFoundError:
            return 0


class PcapReader:
    def __init__(self, filepath: str):
        if not _HAS_SCAPY:
            raise RuntimeError("scapy is required for PCAP support")
        self.filepath = Path(filepath)
        if not self.filepath.exists():
            raise FileNotFoundError(f"PCAP file not found: {filepath}")

    def packets(self) -> Generator:
        from scapy.utils import PcapReader as ScapyPcapReader
        with ScapyPcapReader(str(self.filepath)) as reader:
            for pkt in reader:
                yield pkt

    def summary(self) -> dict:
        stat = self.filepath.stat()
        return {
            "filepath": str(self.filepath),
            "size": stat.st_size,
            "modified": datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(),
        }


def auto_pcap_filename(prefix="capture", directory=".") -> str:
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return str(Path(directory) / f"{prefix}_{ts}.pcap")
