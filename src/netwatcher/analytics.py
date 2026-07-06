from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from statistics import mean, pstdev
from threading import RLock
from typing import Deque, Dict, List, Optional, Set


@dataclass
class DNSQueryInfo:
    """DNS question extracted from a packet (qr==0)."""
    timestamp: float
    src_ip: str
    query_name: str
    query_type: str
    response_ip: Optional[str] = None


@dataclass
class PacketEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    length: int
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    dns_query: "DNSQueryInfo | None" = None


class TrafficAnalyzer:
    """Maintains a sliding window of PacketEvent objects and produces basic alerts."""

    def __init__(
        self,
        window_seconds: int = 60,
        portscan_port_threshold: int = 20,
        bytes_spike_sigma: float = 3.0,
        bytes_spike_min_samples: int = 10,
        bytes_spike_min_bytes: int = 10000,
    ) -> None:
        self.window_seconds = window_seconds
        self.portscan_port_threshold = portscan_port_threshold
        self.bytes_spike_sigma = bytes_spike_sigma
        self.bytes_spike_min_samples = bytes_spike_min_samples
        self.bytes_spike_min_bytes = bytes_spike_min_bytes
        self.events: Deque[PacketEvent] = deque()
        self._lock = RLock()

    def observe(self, event: PacketEvent) -> None:
        with self._lock:
            self.events.append(event)
            self._prune(event.timestamp)

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self.events and self.events[0].timestamp < cutoff:
            self.events.popleft()

    def snapshot(self, now: Optional[float] = None) -> Dict[str, object]:
        if now is None:
            now = time.time()
        with self._lock:
            self._prune(now)

            bytes_per_host: Dict[str, int] = defaultdict(int)
            packets_per_host: Dict[str, int] = defaultdict(int)
            ports_per_host: Dict[str, Set[int]] = defaultdict(set)
            lengths_per_host: Dict[str, List[int]] = defaultdict(list)

            for ev in self.events:
                bytes_per_host[ev.src_ip] += ev.length
                packets_per_host[ev.src_ip] += 1
                if ev.dst_port is not None:
                    ports_per_host[ev.src_ip].add(ev.dst_port)
                lengths_per_host[ev.src_ip].append(ev.length)

        alerts: List[Dict[str, object]] = []

        # port scan heuristic: many unique destination ports in window
        for host, ports in ports_per_host.items():
            if len(ports) >= self.portscan_port_threshold:
                alerts.append({
                    "type": "port_scan",
                    "src_ip": host,
                    "unique_ports": len(ports),
                    "window_seconds": self.window_seconds,
                })

        # bytes spike heuristic per host
        for host, lengths in lengths_per_host.items():
            if len(lengths) < self.bytes_spike_min_samples:
                continue  # not enough data for a stable baseline
            mu = mean(lengths)
            sigma = pstdev(lengths)
            if sigma == 0:
                continue
            max_len = max(lengths)
            # Require both statistical anomaly AND absolute size threshold
            threshold = mu + self.bytes_spike_sigma * sigma
            if max_len > threshold and max_len >= self.bytes_spike_min_bytes:
                alerts.append({
                    "type": "bytes_spike",
                    "src_ip": host,
                    "max_packet": max_len,
                    "threshold": threshold,
                })

        return {
            "bytes_per_host": dict(bytes_per_host),
            "packets_per_host": dict(packets_per_host),
            "unique_ports_per_host": {h: len(p) for h, p in ports_per_host.items()},
            "alerts": alerts,
            "window_seconds": self.window_seconds,
        }
