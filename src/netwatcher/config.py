"""Runtime configuration helpers for netwatcher."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class Settings:
    iface: str
    bpf_filter: str | None
    window_seconds: int
    portscan_port_threshold: int
    bytes_spike_sigma: float
    bytes_spike_min_samples: int
    bytes_spike_min_bytes: int
    stream_interval: float
    notify_urls: list[str]
    notify_cooldown: int
    # Storage settings
    db_path: str
    retention_alerts_days: int
    retention_traffic_days: int


def load_settings() -> Settings:
    return Settings(
        iface=os.getenv("NETWATCH_IF", "en0"),
        bpf_filter=os.getenv("NETWATCH_BPF"),
        window_seconds=int(os.getenv("NETWATCH_WINDOW_SECONDS", "60")),
        portscan_port_threshold=int(os.getenv("NETWATCH_PORTSCAN_PORTS", "20")),
        bytes_spike_sigma=float(os.getenv("NETWATCH_BYTES_SIGMA", "3.0")),
        bytes_spike_min_samples=int(os.getenv("NETWATCH_BYTES_SPIKE_MIN_SAMPLES", "10")),
        bytes_spike_min_bytes=int(os.getenv("NETWATCH_BYTES_SPIKE_MIN_BYTES", "10000")),
        stream_interval=float(os.getenv("NETWATCH_STREAM_INTERVAL", "1.0")),
        notify_urls=[u.strip() for u in os.getenv("NETWATCH_NOTIFY_URLS", "").split(",") if u.strip()],
        notify_cooldown=int(os.getenv("NETWATCH_NOTIFY_COOLDOWN", "300")),
        # Storage settings
        db_path=os.getenv("NETWATCH_DB_PATH", "~/.netwatcher/netwatcher.db"),
        retention_alerts_days=int(os.getenv("NETWATCH_RETENTION_ALERTS_DAYS", "90")),
        retention_traffic_days=int(os.getenv("NETWATCH_RETENTION_TRAFFIC_DAYS", "7")),
    )
