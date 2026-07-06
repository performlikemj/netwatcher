"""Flow aggregation for packet events.

Accumulates per-flow byte and packet counts so that individual packets can be
persisted as connection records without one row per packet.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, List, Tuple

from .analytics import PacketEvent
from .storage.repositories import Connection

FlowKey = Tuple[str, str, "int | None", str]


@dataclass
class _FlowState:
    src_ip: str
    dst_ip: str
    dst_port: "int | None"
    protocol: str
    src_port: "int | None"
    bytes_sent: int
    packet_count: int
    start_time: float
    end_time: float


class FlowAggregator:
    """Thread-safe accumulator that folds packets into connection flows."""

    def __init__(self) -> None:
        self._flows: Dict[FlowKey, _FlowState] = {}
        self._lock = threading.Lock()

    def observe(self, ev: PacketEvent) -> None:
        key: FlowKey = (ev.src_ip, ev.dst_ip, ev.dst_port, ev.protocol)
        with self._lock:
            state = self._flows.get(key)
            if state is None:
                self._flows[key] = _FlowState(
                    src_ip=ev.src_ip,
                    dst_ip=ev.dst_ip,
                    dst_port=ev.dst_port,
                    protocol=ev.protocol,
                    src_port=ev.src_port,
                    bytes_sent=ev.length,
                    packet_count=1,
                    start_time=ev.timestamp,
                    end_time=ev.timestamp,
                )
            else:
                state.bytes_sent += ev.length
                state.packet_count += 1
                if ev.timestamp < state.start_time:
                    state.start_time = ev.timestamp
                if ev.timestamp > state.end_time:
                    state.end_time = ev.timestamp

    def drain(self) -> List[Connection]:
        """Return accumulated flows as Connection records and reset state."""
        with self._lock:
            flows = self._flows
            self._flows = {}

        return [
            Connection(
                src_ip=state.src_ip,
                dst_ip=state.dst_ip,
                protocol=state.protocol,
                start_time=state.start_time,
                end_time=state.end_time,
                src_port=state.src_port,
                dst_port=state.dst_port,
                bytes_sent=state.bytes_sent,
                packet_count=state.packet_count,
            )
            for state in flows.values()
        ]
