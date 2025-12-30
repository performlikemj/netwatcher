"""Connection pattern detection for anomalous network behavior."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from threading import RLock
from typing import Any

import numpy as np

from .base import BaseDetector, DetectorAlert


@dataclass
class ConnectionEvent:
    """Network connection event."""
    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int | None = None
    protocol: str = "tcp"
    bytes_sent: int = 0


class ConnectionPatternDetector(BaseDetector):
    """Detects anomalous connection patterns.

    Detection capabilities:
    - New external peer: First connection to unknown external IP
    - Connection burst: Sudden spike in outbound connections
    - Beaconing: Regular interval callbacks (C2 detection)
    - Lateral movement: Scanning within local network
    """

    # RFC 1918 private networks
    PRIVATE_NETWORKS = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),  # Link-local
    ]

    def __init__(
        self,
        window_seconds: int = 60,
        burst_threshold: int = 50,
        beacon_window_seconds: int = 3600,
        beacon_min_intervals: int = 5,
        beacon_tolerance: float = 0.1,
        lateral_scan_threshold: int = 10,
        alert_on_new_peer: bool = True,
        learning_mode_hours: int = 24,
    ):
        """Initialize connection detector.

        Args:
            window_seconds: Window for burst detection
            burst_threshold: Connections per window to trigger burst alert
            beacon_window_seconds: Window for beacon detection
            beacon_min_intervals: Minimum regular intervals to detect beaconing
            beacon_tolerance: Allowed deviation from regular interval (0.1 = 10%)
            lateral_scan_threshold: Internal IPs contacted to trigger lateral alert
            alert_on_new_peer: Generate alerts for new external peers
            learning_mode_hours: Hours before generating new peer alerts
        """
        self.window_seconds = window_seconds
        self.burst_threshold = burst_threshold
        self.beacon_window_seconds = beacon_window_seconds
        self.beacon_min_intervals = beacon_min_intervals
        self.beacon_tolerance = beacon_tolerance
        self.lateral_scan_threshold = lateral_scan_threshold
        self.alert_on_new_peer = alert_on_new_peer
        self.learning_mode_hours = learning_mode_hours

        self._connections: dict[str, deque[ConnectionEvent]] = defaultdict(deque)
        self._known_peers: dict[str, set[str]] = defaultdict(set)
        self._internal_contacts: dict[str, set[str]] = defaultdict(set)
        self._start_time = time.time()
        self._lock = RLock()
        self._stats = {
            "total_connections": 0,
            "new_peer_alerts": 0,
            "burst_alerts": 0,
            "beacon_alerts": 0,
            "lateral_alerts": 0,
        }

    @property
    def name(self) -> str:
        return "connection_pattern"

    def observe(self, event: Any) -> list[DetectorAlert]:
        """Process a connection event."""
        # Accept ConnectionEvent directly or extract from PacketEvent
        if isinstance(event, ConnectionEvent):
            conn = event
        elif hasattr(event, "src_ip") and hasattr(event, "dst_ip"):
            conn = ConnectionEvent(
                timestamp=getattr(event, "timestamp", time.time()),
                src_ip=event.src_ip,
                dst_ip=getattr(event, "dst_ip", None) or "",
                dst_port=getattr(event, "dst_port", None),
                protocol=getattr(event, "protocol", "tcp"),
                bytes_sent=getattr(event, "length", 0),
            )
        else:
            return []

        if not conn.dst_ip:
            return []

        alerts = []
        now = time.time()

        with self._lock:
            self._stats["total_connections"] += 1

            # Add to connection history
            host_conns = self._connections[conn.src_ip]
            host_conns.append(conn)

            # Prune old connections
            cutoff = now - max(self.window_seconds, self.beacon_window_seconds)
            while host_conns and host_conns[0].timestamp < cutoff:
                host_conns.popleft()

            is_internal = self._is_internal_ip(conn.dst_ip)

            # Check for new external peer
            if not is_internal and self.alert_on_new_peer:
                alert = self._check_new_peer(conn)
                if alert:
                    alerts.append(alert)
                self._known_peers[conn.src_ip].add(conn.dst_ip)

            # Check for connection burst
            recent = [c for c in host_conns if c.timestamp >= now - self.window_seconds]
            if len(recent) >= self.burst_threshold:
                alerts.append(self._burst_alert(conn.src_ip, len(recent)))
                self._stats["burst_alerts"] += 1

            # Check for lateral movement (internal scanning)
            if is_internal and conn.src_ip != conn.dst_ip:
                self._internal_contacts[conn.src_ip].add(conn.dst_ip)
                if len(self._internal_contacts[conn.src_ip]) >= self.lateral_scan_threshold:
                    alerts.append(self._lateral_alert(
                        conn.src_ip,
                        len(self._internal_contacts[conn.src_ip])
                    ))
                    self._stats["lateral_alerts"] += 1
                    # Reset to avoid repeated alerts
                    self._internal_contacts[conn.src_ip] = set()

            # Check for beaconing (needs enough history)
            if len(host_conns) >= self.beacon_min_intervals + 1:
                beacon_alert = self._check_beaconing(conn.src_ip, conn.dst_ip, host_conns)
                if beacon_alert:
                    alerts.append(beacon_alert)

        return alerts

    def _is_internal_ip(self, ip: str) -> bool:
        """Check if IP is in private address space."""
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self.PRIVATE_NETWORKS)
        except ValueError:
            return False

    def _check_new_peer(self, conn: ConnectionEvent) -> DetectorAlert | None:
        """Check if this is first connection to an external peer."""
        # Skip during learning mode
        if time.time() - self._start_time < self.learning_mode_hours * 3600:
            return None

        if conn.dst_ip in self._known_peers[conn.src_ip]:
            return None

        self._stats["new_peer_alerts"] += 1
        return DetectorAlert(
            alert_type="new_external_peer",
            title=f"New external connection from {conn.src_ip}",
            src_ip=conn.src_ip,
            dst_ip=conn.dst_ip,
            dst_port=conn.dst_port,
            severity=1,  # Low - informational
            description=f"First observed connection to {conn.dst_ip}",
            details={
                "dst_port": conn.dst_port,
                "protocol": conn.protocol,
                "known_peers": len(self._known_peers[conn.src_ip]),
            },
        )

    def _burst_alert(self, src_ip: str, conn_count: int) -> DetectorAlert:
        """Generate connection burst alert."""
        return DetectorAlert(
            alert_type="connection_burst",
            title=f"Connection burst from {src_ip}",
            src_ip=src_ip,
            severity=2,  # Medium
            description=f"{conn_count} connections in {self.window_seconds}s",
            details={
                "connection_count": conn_count,
                "window_seconds": self.window_seconds,
                "threshold": self.burst_threshold,
            },
        )

    def _lateral_alert(self, src_ip: str, target_count: int) -> DetectorAlert:
        """Generate lateral movement alert."""
        return DetectorAlert(
            alert_type="lateral_movement",
            title=f"Lateral movement detected from {src_ip}",
            src_ip=src_ip,
            severity=3,  # High
            description=f"Host contacted {target_count} internal IPs",
            details={
                "internal_targets": target_count,
                "threshold": self.lateral_scan_threshold,
            },
        )

    def _check_beaconing(
        self,
        src_ip: str,
        dst_ip: str,
        connections: deque[ConnectionEvent]
    ) -> DetectorAlert | None:
        """Detect regular interval beaconing (C2 callbacks).

        Uses coefficient of variation to detect regular patterns.
        """
        # Filter connections to this specific destination
        to_dst = [c for c in connections if c.dst_ip == dst_ip]
        if len(to_dst) < self.beacon_min_intervals + 1:
            return None

        # Calculate intervals between connections
        timestamps = sorted(c.timestamp for c in to_dst)
        intervals = np.diff(timestamps)

        if len(intervals) < self.beacon_min_intervals:
            return None

        # Check for regularity using coefficient of variation
        mean_interval = np.mean(intervals)
        std_interval = np.std(intervals)

        if mean_interval <= 0:
            return None

        cv = std_interval / mean_interval

        # Low CV = regular intervals = potential beaconing
        if cv <= self.beacon_tolerance:
            self._stats["beacon_alerts"] += 1
            return DetectorAlert(
                alert_type="beaconing",
                title=f"Beaconing detected from {src_ip}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                severity=4,  # Critical - likely C2
                description=f"Regular callbacks to {dst_ip} every ~{mean_interval:.0f}s",
                details={
                    "mean_interval_seconds": round(mean_interval, 1),
                    "coefficient_of_variation": round(cv, 3),
                    "callback_count": len(to_dst),
                    "tolerance": self.beacon_tolerance,
                },
            )

        return None

    def add_known_peer(self, src_ip: str, dst_ip: str) -> None:
        """Mark an external IP as known (for whitelisting)."""
        with self._lock:
            self._known_peers[src_ip].add(dst_ip)

    def snapshot(self) -> dict:
        """Return current detector state."""
        with self._lock:
            learning_remaining = max(
                0,
                self.learning_mode_hours * 3600 - (time.time() - self._start_time)
            )

            return {
                "detector": self.name,
                "active_hosts": len(self._connections),
                "learning_mode_remaining_hours": round(learning_remaining / 3600, 1),
                "total_known_peers": sum(len(p) for p in self._known_peers.values()),
                "stats": dict(self._stats),
                "config": {
                    "window_seconds": self.window_seconds,
                    "burst_threshold": self.burst_threshold,
                    "beacon_tolerance": self.beacon_tolerance,
                    "lateral_scan_threshold": self.lateral_scan_threshold,
                },
            }
