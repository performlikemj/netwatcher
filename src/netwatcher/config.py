"""Runtime configuration helpers for netwatcher."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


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
    # Detection stack
    detectors_enabled: bool
    rules_dir: str
    rules_enabled: bool
    # AI reports
    ai_helper_path: str
    ai_timeout: int
    ai_model_label: str
    report_schedule: str
    # IDS integration
    ids_enabled: bool
    ids_source: str
    ids_suricata_eve_path: str
    ids_snort_spool_dir: str
    ids_snort_prefix: str
    ids_snort_alert_file: str
    ids_correlation_window: float
    ids_min_priority: int
    # Home-network guard
    home_gateway_mac: str
    home_gateway_ip: str


def _default_ai_helper_path() -> str:
    """Repo-relative path to the on-device report helper binary."""
    return str(Path(__file__).resolve().parents[2] / "native" / "bin" / "nw-ai-report")


def _parse_bool(value: str, default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("true", "1", "yes", "on")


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
        # Detection stack
        detectors_enabled=_parse_bool(os.getenv("NETWATCH_DETECTORS_ENABLED"), True),
        rules_dir=os.path.expanduser(os.getenv("NETWATCH_RULES_DIR", "~/.netwatcher/rules")),
        rules_enabled=_parse_bool(os.getenv("NETWATCH_RULES_ENABLED"), True),
        # AI reports
        ai_helper_path=os.getenv("NETWATCH_AI_HELPER_PATH", _default_ai_helper_path()),
        ai_timeout=int(os.getenv("NETWATCH_AI_TIMEOUT", "120")),
        ai_model_label=os.getenv("NETWATCH_AI_MODEL", "apple-foundation-on-device"),
        report_schedule=os.getenv("NETWATCH_REPORT_SCHEDULE", "daily@08:00"),
        # IDS integration
        ids_enabled=_parse_bool(os.getenv("NETWATCH_IDS_ENABLED"), False),
        ids_source=os.getenv("NETWATCH_IDS_SOURCE", "suricata_eve"),
        ids_suricata_eve_path=os.getenv("NETWATCH_IDS_SURICATA_EVE", "/var/log/suricata/eve.json"),
        ids_snort_spool_dir=os.getenv("NETWATCH_IDS_SNORT_SPOOL_DIR", "/var/log/snort"),
        ids_snort_prefix=os.getenv("NETWATCH_IDS_SNORT_PREFIX", "unified2.alert"),
        ids_snort_alert_file=os.getenv("NETWATCH_IDS_SNORT_ALERT_FILE", "/var/log/snort/alert"),
        ids_correlation_window=float(os.getenv("NETWATCH_IDS_CORRELATION_WINDOW", "5.0")),
        ids_min_priority=int(os.getenv("NETWATCH_IDS_MIN_PRIORITY", "3")),
        # Home-network guard. Empty means "use the DB value"; if both the env var
        # and the DB value are empty the guard is disabled and we monitor
        # everywhere (the original behavior). The env vars, when set, win. The
        # gateway IP is the primary fingerprint; the MAC strengthens it when
        # readable (see network_identity).
        home_gateway_mac=os.getenv("NETWATCH_HOME_GATEWAY_MAC", "").strip().lower(),
        home_gateway_ip=os.getenv("NETWATCH_HOME_GATEWAY_IP", "").strip(),
    )
