"""Behavioral baseline learning and anomaly detection."""

from __future__ import annotations

import time
from collections import defaultdict
from dataclasses import dataclass, field
from threading import RLock
from typing import Any

import numpy as np

from .base import BaseDetector, DetectorAlert


@dataclass
class DeviceMetrics:
    """Current metrics for a device."""
    bytes_total: int = 0
    packet_count: int = 0
    unique_ports: int = 0
    unique_peers: int = 0
    connection_count: int = 0


@dataclass
class BaselineProfile:
    """Learned baseline for a device.

    Uses exponential moving average for online learning.
    """
    bytes_per_interval_mean: float = 0.0
    bytes_per_interval_var: float = 0.0
    packets_per_interval_mean: float = 0.0
    packets_per_interval_var: float = 0.0
    connections_per_interval_mean: float = 0.0
    connections_per_interval_var: float = 0.0
    typical_ports: set = field(default_factory=set)
    typical_peers: set = field(default_factory=set)
    active_hours: set = field(default_factory=set)
    sample_count: int = 0
    last_updated: float = field(default_factory=time.time)

    def std(self, metric: str) -> float:
        """Get standard deviation for a metric."""
        var = getattr(self, f"{metric}_var", 0.0)
        return np.sqrt(var) if var > 0 else 0.0


class BaselineLearner(BaseDetector):
    """Learns per-device traffic baselines and detects deviations.

    Detection capabilities:
    - Traffic volume anomaly: Bytes/packets significantly above baseline
    - Unusual ports: Device using ports not seen before
    - Unusual hours: Activity outside normal operating hours
    - New peer explosion: Sudden increase in unique destinations
    """

    def __init__(
        self,
        interval_seconds: int = 300,  # 5 minute intervals
        alpha: float = 0.1,  # EMA smoothing factor
        min_samples: int = 12,  # Min intervals before alerting (~1 hour)
        sigma_threshold: float = 3.0,  # Std deviations for anomaly
        max_typical_ports: int = 50,  # Cap on remembered ports
        max_typical_peers: int = 100,  # Cap on remembered peers
    ):
        """Initialize baseline learner.

        Args:
            interval_seconds: Aggregation interval for baseline
            alpha: EMA smoothing factor (higher = more weight to recent)
            min_samples: Minimum samples before generating alerts
            sigma_threshold: Std deviations from mean to trigger alert
            max_typical_ports: Maximum ports to remember as "typical"
            max_typical_peers: Maximum peers to remember as "typical"
        """
        self.interval_seconds = interval_seconds
        self.alpha = alpha
        self.min_samples = min_samples
        self.sigma_threshold = sigma_threshold
        self.max_typical_ports = max_typical_ports
        self.max_typical_peers = max_typical_peers

        self._baselines: dict[str, BaselineProfile] = {}
        self._current_metrics: dict[str, DeviceMetrics] = defaultdict(DeviceMetrics)
        self._current_ports: dict[str, set] = defaultdict(set)
        self._current_peers: dict[str, set] = defaultdict(set)
        self._interval_start: float = time.time()
        self._lock = RLock()
        self._stats = {
            "devices_tracked": 0,
            "volume_alerts": 0,
            "port_alerts": 0,
            "hour_alerts": 0,
            "intervals_processed": 0,
        }

    @property
    def name(self) -> str:
        return "baseline"

    def observe(self, event: Any) -> list[DetectorAlert]:
        """Process a network event and update metrics."""
        if not hasattr(event, "src_ip"):
            return []

        src_ip = event.src_ip
        now = time.time()
        alerts = []

        with self._lock:
            # Check if interval has elapsed
            if now - self._interval_start >= self.interval_seconds:
                alerts = self._process_interval()
                self._interval_start = now

            # Update current interval metrics
            metrics = self._current_metrics[src_ip]
            metrics.bytes_total += getattr(event, "length", 0)
            metrics.packet_count += 1
            metrics.connection_count += 1

            if hasattr(event, "dst_port") and event.dst_port:
                self._current_ports[src_ip].add(event.dst_port)
                metrics.unique_ports = len(self._current_ports[src_ip])

            if hasattr(event, "dst_ip") and event.dst_ip:
                self._current_peers[src_ip].add(event.dst_ip)
                metrics.unique_peers = len(self._current_peers[src_ip])

        return alerts

    def _process_interval(self) -> list[DetectorAlert]:
        """Process completed interval and update baselines."""
        alerts = []
        current_hour = time.localtime().tm_hour

        self._stats["intervals_processed"] += 1

        for device_ip, metrics in self._current_metrics.items():
            # Get or create baseline
            if device_ip not in self._baselines:
                self._baselines[device_ip] = BaselineProfile()
                self._stats["devices_tracked"] += 1

            baseline = self._baselines[device_ip]
            device_alerts = self._update_baseline_and_check(
                device_ip, metrics, baseline, current_hour
            )
            alerts.extend(device_alerts)

        # Reset current interval metrics
        self._current_metrics = defaultdict(DeviceMetrics)
        self._current_ports = defaultdict(set)
        self._current_peers = defaultdict(set)

        return alerts

    def _update_baseline_and_check(
        self,
        device_ip: str,
        metrics: DeviceMetrics,
        baseline: BaselineProfile,
        current_hour: int
    ) -> list[DetectorAlert]:
        """Update baseline with new metrics and check for anomalies."""
        alerts = []

        # Update using exponential moving average
        alpha = self.alpha
        one_minus_alpha = 1 - alpha

        # Update bytes baseline
        old_mean = baseline.bytes_per_interval_mean
        baseline.bytes_per_interval_mean = (
            alpha * metrics.bytes_total + one_minus_alpha * old_mean
        )
        # Welford's online variance update for EMA
        delta = metrics.bytes_total - old_mean
        baseline.bytes_per_interval_var = (
            one_minus_alpha * (baseline.bytes_per_interval_var + alpha * delta * delta)
        )

        # Update packets baseline
        old_mean = baseline.packets_per_interval_mean
        baseline.packets_per_interval_mean = (
            alpha * metrics.packet_count + one_minus_alpha * old_mean
        )
        delta = metrics.packet_count - old_mean
        baseline.packets_per_interval_var = (
            one_minus_alpha * (baseline.packets_per_interval_var + alpha * delta * delta)
        )

        # Update connections baseline
        old_mean = baseline.connections_per_interval_mean
        baseline.connections_per_interval_mean = (
            alpha * metrics.connection_count + one_minus_alpha * old_mean
        )
        delta = metrics.connection_count - old_mean
        baseline.connections_per_interval_var = (
            one_minus_alpha * (baseline.connections_per_interval_var + alpha * delta * delta)
        )

        # Update typical ports (keep bounded)
        current_ports = self._current_ports.get(device_ip, set())
        baseline.typical_ports.update(current_ports)
        if len(baseline.typical_ports) > self.max_typical_ports:
            # Keep most recent by converting to list, though we lose ordering
            baseline.typical_ports = set(list(baseline.typical_ports)[-self.max_typical_ports:])

        # Update typical peers (keep bounded)
        current_peers = self._current_peers.get(device_ip, set())
        baseline.typical_peers.update(current_peers)
        if len(baseline.typical_peers) > self.max_typical_peers:
            baseline.typical_peers = set(list(baseline.typical_peers)[-self.max_typical_peers:])

        # Update active hours
        baseline.active_hours.add(current_hour)

        baseline.sample_count += 1
        baseline.last_updated = time.time()

        # Only generate alerts after minimum learning period
        if baseline.sample_count < self.min_samples:
            return alerts

        # Check for anomalies
        # Volume anomaly
        bytes_std = baseline.std("bytes_per_interval")
        if bytes_std > 0:
            z_score = (metrics.bytes_total - baseline.bytes_per_interval_mean) / bytes_std
            if z_score > self.sigma_threshold:
                alerts.append(DetectorAlert(
                    alert_type="baseline_volume_anomaly",
                    title=f"Traffic volume anomaly from {device_ip}",
                    src_ip=device_ip,
                    severity=2,  # Medium
                    description=f"Traffic {z_score:.1f}x std dev above baseline",
                    details={
                        "bytes_observed": metrics.bytes_total,
                        "bytes_baseline_mean": round(baseline.bytes_per_interval_mean),
                        "bytes_baseline_std": round(bytes_std),
                        "z_score": round(z_score, 2),
                    },
                ))
                self._stats["volume_alerts"] += 1

        # Unusual port detection
        if baseline.sample_count >= self.min_samples * 2:  # More learning for ports
            unusual_ports = current_ports - baseline.typical_ports
            if unusual_ports and len(unusual_ports) >= 5:
                alerts.append(DetectorAlert(
                    alert_type="baseline_unusual_ports",
                    title=f"Unusual ports used by {device_ip}",
                    src_ip=device_ip,
                    severity=2,  # Medium
                    description=f"Device using {len(unusual_ports)} unusual ports",
                    details={
                        "unusual_ports": sorted(list(unusual_ports))[:10],
                        "typical_port_count": len(baseline.typical_ports),
                    },
                ))
                self._stats["port_alerts"] += 1

        # Unusual hour detection
        if baseline.sample_count >= self.min_samples * 4:  # Need good hour coverage
            if current_hour not in baseline.active_hours and metrics.bytes_total > 10000:
                alerts.append(DetectorAlert(
                    alert_type="baseline_unusual_hour",
                    title=f"Unusual activity hour for {device_ip}",
                    src_ip=device_ip,
                    severity=1,  # Low
                    description=f"Activity at {current_hour}:00 (not typically active)",
                    details={
                        "current_hour": current_hour,
                        "typical_hours": sorted(list(baseline.active_hours)),
                        "bytes_this_interval": metrics.bytes_total,
                    },
                ))
                self._stats["hour_alerts"] += 1

        return alerts

    def get_baseline(self, device_ip: str) -> BaselineProfile | None:
        """Get baseline for a specific device."""
        with self._lock:
            return self._baselines.get(device_ip)

    def snapshot(self) -> dict:
        """Return current detector state."""
        with self._lock:
            devices_with_baseline = sum(
                1 for b in self._baselines.values()
                if b.sample_count >= self.min_samples
            )

            return {
                "detector": self.name,
                "devices_tracked": len(self._baselines),
                "devices_with_baseline": devices_with_baseline,
                "intervals_processed": self._stats["intervals_processed"],
                "stats": dict(self._stats),
                "config": {
                    "interval_seconds": self.interval_seconds,
                    "min_samples": self.min_samples,
                    "sigma_threshold": self.sigma_threshold,
                },
            }
