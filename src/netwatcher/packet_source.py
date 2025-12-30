from __future__ import annotations

import logging
import threading
from typing import Callable, Iterable, Optional

from .analytics import PacketEvent

logger = logging.getLogger(__name__)


PacketHandler = Callable[[PacketEvent], None]


class BasePacketSource:
    def start(self, handler: PacketHandler) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def stop(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class ScapyPacketSource(BasePacketSource):
    """Live packet capture using scapy AsyncSniffer.

    Requires elevated privileges on macOS when sniffing a real interface.
    """

    def __init__(self, iface: Optional[str] = None, bpf_filter: Optional[str] = None):
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.sniffer = None

    def start(self, handler: PacketHandler) -> None:
        from scapy.all import AsyncSniffer  # imported lazily to keep startup light

        def _cb(pkt):
            ev = packet_to_event(pkt)
            if ev:
                try:
                    handler(ev)
                except Exception:  # pragma: no cover - defensive
                    logger.exception("Packet handler failed")

        self.sniffer = AsyncSniffer(
            iface=self.iface,
            filter=self.bpf_filter,
            prn=_cb,
            store=False,
        )
        self.sniffer.start()
        logger.info("Started scapy sniffer on iface=%s filter=%s", self.iface, self.bpf_filter)

    def stop(self) -> None:
        if self.sniffer:
            self.sniffer.stop()
            self.sniffer = None
            logger.info("Stopped scapy sniffer")


class DummyPacketSource(BasePacketSource):
    """Feeds a finite iterable of PacketEvent items for offline testing."""

    def __init__(self, events: Iterable[PacketEvent]):
        self.events = events
        self._thread: Optional[threading.Thread] = None
        self._stopped = threading.Event()

    def _run(self, handler: PacketHandler):
        for ev in self.events:
            if self._stopped.is_set():
                break
            handler(ev)

    def start(self, handler: PacketHandler) -> None:
        self._thread = threading.Thread(target=self._run, args=(handler,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stopped.set()
        if self._thread:
            self._thread.join(timeout=1)
            self._thread = None


def packet_to_event(pkt) -> Optional[PacketEvent]:
    """Convert a scapy packet to PacketEvent; returns None if IP layer missing."""
    try:
        ts = float(pkt.time)
        length = len(pkt)
        src_ip = dst_ip = None
        src_port = dst_port = None
        src_mac = getattr(pkt, "src", None)
        dst_mac = getattr(pkt, "dst", None)
        proto = "OTHER"

        if "IP" in pkt:
            ip = pkt["IP"]
            src_ip, dst_ip = ip.src, ip.dst
            proto = ip.proto
        elif "IPv6" in pkt:
            ip = pkt["IPv6"]
            src_ip, dst_ip = ip.src, ip.dst
            proto = ip.nh
        else:
            return None

        if "TCP" in pkt:
            layer = pkt["TCP"]
            src_port, dst_port = layer.sport, layer.dport
            proto = "TCP"
        elif "UDP" in pkt:
            layer = pkt["UDP"]
            src_port, dst_port = layer.sport, layer.dport
            proto = "UDP"

        return PacketEvent(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=str(proto),
            length=length,
            src_mac=src_mac,
            dst_mac=dst_mac,
        )
    except Exception:  # pragma: no cover - defensive
        logger.exception("Failed to convert packet")
        return None
